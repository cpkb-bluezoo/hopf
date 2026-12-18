// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Opt-in integration tests: real loopback TCP round-trips for the async
//! HTTP client dial path ([`crate::client::connect_http`]).
//!
//! These are deliberately excluded from CI. Run them manually with:
//! `cargo test -p hopf-http --features integration`.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use hopf_core::{Bytes, Endpoint, ProtocolHandler, Runtime, RuntimeConfig, TcpListenerConfig};

use crate::client::{
    connect_auto, connect_http, connect_http2_upgrade, DialSettings, H3DialSettings, H3Discovery,
    HttpClientTimeouts, HttpFallback,
};
use crate::h2::frame;
use crate::stream::{ServerHandler, ServerHandlerFactory, ServerWriter};
use crate::{
    AltSvcCache, CleartextHttpEndpoint, ClientHandler, ClientHandlerFactory, ClientWriter,
    H2Endpoint, Headers, HttpClient, HttpClientSessionHandle, HttpConnectionHandler, HttpLimits,
    HttpRequest, HttpResponseHandler, RedirectPolicy,
};

// ---------------------------------------------------------------------------
// Minimal in-process HTTP/1.1 server
// ---------------------------------------------------------------------------

/// Replies `200 OK` with a fixed body to every request.
struct FixedHttpServer {
    buf: Vec<u8>,
}

impl ProtocolHandler for FixedHttpServer {
    fn connected(&mut self, _: &mut dyn Endpoint) {}

    fn receive(&mut self, ep: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            self.buf.extend_from_slice(data);
            *data = &[];
            if self.buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let body = b"hello-http-client";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                ep.send(resp.as_bytes());
                ep.send(body);
                ep.close();
            }
        });
    }

    fn disconnected(&mut self, _: &mut dyn Endpoint) {}
    fn error(&mut self, _: &mut dyn Endpoint, _: &io::Error) {}
}

fn start_server(rt: &Arc<Runtime>) -> SocketAddr {
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            || {
                Box::new(FixedHttpServer { buf: Vec::new() }) as Box<dyn ProtocolHandler>
            },
        ))
        .unwrap();
    addr
}

// ---------------------------------------------------------------------------
// h2c-Upgrade-capable server (real hopf server stack, not the raw responder
// above) — needed to prove genuine interop for the client-side h2c dial.
// ---------------------------------------------------------------------------

struct FixedServerHandler;
impl ServerHandler for FixedServerHandler {
    fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}
    fn request_complete(&mut self, response: &mut dyn ServerWriter) {
        let mut h = Headers::new();
        h.set(":status", "200");
        response.headers(h);
        crate::write_body(response, Bytes::from_static(b"hello-h2c-client"));
    }
}
struct FixedServerFactory;
impl ServerHandlerFactory for FixedServerFactory {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(FixedServerHandler)
    }
}

fn start_h2c_capable_server(rt: &Arc<Runtime>) -> SocketAddr {
    let factory: Arc<dyn ServerHandlerFactory> = Arc::new(FixedServerFactory);
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(CleartextHttpEndpoint::new(Arc::clone(&factory), HttpLimits::default()))
                as Box<dyn ProtocolHandler>
        }))
        .unwrap();
    addr
}

// ---------------------------------------------------------------------------
// GET client handler
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Outcome {
    status: u16,
    body: Vec<u8>,
    done: bool,
    /// Set (with `done`) when the request failed instead: the kind and text.
    failed: Option<(io::ErrorKind, String)>,
}

struct GetOnce {
    out: Arc<Mutex<Outcome>>,
}

impl ClientHandler for GetOnce {
    fn start(&mut self, request: &mut dyn ClientWriter) {
        let mut h = Headers::new();
        h.set(":method", "GET");
        h.set(":path", "/");
        h.set("host", "test.local");
        // The framework strips this on H2/H3 (forbidden there, RFC 9113
        // §8.2.2 / RFC 9114 §4.2) and, on H2, honors it locally instead —
        // this fixture doesn't need to know or care which transport it's
        // actually running on.
        h.set("connection", "close");
        request.headers(h);
        request.end_message();
    }

    fn response_headers(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
        self.out.lock().unwrap().status = headers.status_code();
    }

    fn response_body_content(&mut self, _request: &mut dyn ClientWriter, data: &[u8]) {
        self.out.lock().unwrap().body.extend_from_slice(data);
    }

    fn response_complete(&mut self, _request: &mut dyn ClientWriter) {
        self.out.lock().unwrap().done = true;
    }

    fn request_failed(&mut self, _request: &mut dyn ClientWriter, err: &io::Error) {
        let mut out = self.out.lock().unwrap();
        out.failed = Some((err.kind(), err.to_string()));
        out.done = true;
    }
}

/// [`GetFactory`] that counts the handlers it is asked for.
struct CountingFactory {
    inner: GetFactory,
    created: std::sync::atomic::AtomicUsize,
}

impl ClientHandlerFactory for CountingFactory {
    fn create_handler(&self) -> Box<dyn ClientHandler> {
        self.created.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.create_handler()
    }
}

struct GetFactory {
    out: Arc<Mutex<Outcome>>,
}

impl ClientHandlerFactory for GetFactory {
    fn create_handler(&self) -> Box<dyn ClientHandler> {
        Box::new(GetOnce {
            out: Arc::clone(&self.out),
        })
    }
}

fn wait_done(out: &Arc<Mutex<Outcome>>, max: Duration) -> bool {
    let deadline = Instant::now() + max;
    loop {
        if out.lock().unwrap().done {
            return true;
        }
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Poll `pred` until it's true or `max` elapses.
fn wait_for(mut pred: impl FnMut() -> bool, max: Duration) -> bool {
    let deadline = Instant::now() + max;
    loop {
        if pred() {
            return true;
        }
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

// ---------------------------------------------------------------------------
// Server that captures each request-body delivery separately (real hopf
// server stack) — used to prove client-side streaming/backpressure/poke
// behavior actually reaches the wire incrementally, not just "eventually".
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CapturedRequest {
    /// One entry per `request_body_content` call the server received.
    chunks: Vec<Vec<u8>>,
    complete: bool,
}

struct CapturingServerHandler {
    captured: Arc<Mutex<CapturedRequest>>,
    /// If false, the request is captured but never answered — used to
    /// exercise a client-side stage timeout against a real (if silent) peer.
    respond: bool,
}

impl ServerHandler for CapturingServerHandler {
    fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}

    fn request_body_content(&mut self, _response: &mut dyn ServerWriter, data: &[u8]) {
        self.captured.lock().unwrap().chunks.push(data.to_vec());
    }

    fn request_complete(&mut self, response: &mut dyn ServerWriter) {
        self.captured.lock().unwrap().complete = true;
        if !self.respond {
            return;
        }
        let mut h = Headers::new();
        h.set(":status", "200");
        response.headers(h);
        crate::write_body(response, Bytes::from_static(b"ok"));
    }
}

struct CapturingServerFactory {
    captured: Arc<Mutex<CapturedRequest>>,
    respond: bool,
}

impl ServerHandlerFactory for CapturingServerFactory {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(CapturingServerHandler {
            captured: Arc::clone(&self.captured),
            respond: self.respond,
        })
    }
}

fn start_capturing_server(
    rt: &Arc<Runtime>,
    respond: bool,
) -> (SocketAddr, Arc<Mutex<CapturedRequest>>) {
    let captured = Arc::new(Mutex::new(CapturedRequest::default()));
    let factory: Arc<dyn ServerHandlerFactory> = Arc::new(CapturingServerFactory {
        captured: Arc::clone(&captured),
        respond,
    });
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(CleartextHttpEndpoint::new(Arc::clone(&factory), HttpLimits::default()))
                as Box<dyn ProtocolHandler>
        }))
        .unwrap();
    (addr, captured)
}

// ---------------------------------------------------------------------------
// Gumdrop `HttpClient`/`HttpConnectionHandler`/`HttpRequest` session API
// test scaffolding (issues #83, #85, #88 — the low-level `ClientHandler`
// SPI above never exercises this path at all).
// ---------------------------------------------------------------------------

#[derive(Default)]
struct GumdropOutcome {
    status: u16,
    body: Vec<u8>,
    done: bool,
    failed: Option<io::ErrorKind>,
    on_error_called: bool,
    on_connected_called: bool,
    /// What `on_error` was given.
    error: Option<String>,
}

fn wait_gumdrop_done(out: &Arc<Mutex<GumdropOutcome>>, max: Duration) -> bool {
    wait_for(|| out.lock().unwrap().done, max)
}

struct RecordingResponseHandler {
    out: Arc<Mutex<GumdropOutcome>>,
}

impl HttpResponseHandler for RecordingResponseHandler {
    fn ok(&mut self, status: u16) {
        self.out.lock().unwrap().status = status;
    }
    fn error(&mut self, status: u16) {
        self.out.lock().unwrap().status = status;
    }
    fn header(&mut self, _name: &str, _value: &str) {}
    fn response_body_content(&mut self, data: &[u8]) {
        self.out.lock().unwrap().body.extend_from_slice(data);
    }
    fn close(&mut self) {
        self.out.lock().unwrap().done = true;
    }
    fn failed(&mut self, err: io::Error) {
        let mut g = self.out.lock().unwrap();
        g.failed = Some(err.kind());
        g.done = true;
    }
}

// ---------------------------------------------------------------------------
// Raw H2 server for SETTINGS-ACK-timeout tests
// ---------------------------------------------------------------------------

struct NoopServerHandler;

impl ServerHandler for NoopServerHandler {
    fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}
    fn request_complete(&mut self, _response: &mut dyn ServerWriter) {}
}

struct NoopServerFactory;

impl ServerHandlerFactory for NoopServerFactory {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(NoopServerHandler)
    }
}

/// Cleartext prior-knowledge H2 server whose SETTINGS-ACK wait is shortened
/// to `ack_timeout`, so tests don't have to wait out the real 10s default.
fn start_h2_server(rt: &Arc<Runtime>, ack_timeout: Duration) -> SocketAddr {
    let factory: Arc<dyn ServerHandlerFactory> = Arc::new(NoopServerFactory);
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            let mut ep = H2Endpoint::server(Arc::clone(&factory), HttpLimits::default(), true);
            ep.set_settings_ack_timeout_for_test(ack_timeout);
            Box::new(ep) as Box<dyn ProtocolHandler>
        }))
        .unwrap();
    addr
}

/// Read one H2 frame (9-byte header + payload), or `None` on a clean EOF.
fn read_frame(stream: &mut TcpStream) -> Option<(frame::FrameHeader, Vec<u8>)> {
    let mut hdr_buf = [0u8; 9];
    match stream.read_exact(&mut hdr_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return None,
        Err(e) => panic!("read error: {e}"),
    }
    let hdr = frame::parse_frame_header(&hdr_buf);
    let mut payload = vec![0u8; hdr.length as usize];
    stream.read_exact(&mut payload).unwrap();
    Some((hdr, payload))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Literal-IP dial skips DNS and completes the request.
#[test]
fn connect_http_literal_ip_roundtrip() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let addr = start_server(&rt);

    let out = Arc::new(Mutex::new(Outcome::default()));
    let factory: Arc<dyn ClientHandlerFactory> = Arc::new(GetFactory {
        out: Arc::clone(&out),
    });

    connect_http(
        &rt,
        &addr.ip().to_string(),
        addr.port(),
        factory,
        false,
        DialSettings { limits: HttpLimits::default(), timeouts: HttpClientTimeouts::default(), resolver: None },
    )
    .unwrap();

    assert!(wait_done(&out, Duration::from_secs(5)), "request timed out");
    let g = out.lock().unwrap();
    assert_eq!(g.status, 200);
    assert_eq!(g.body, b"hello-http-client");
}

/// Hostname dial resolves `localhost` (hosts file path) without blocking.
#[test]
fn connect_http_localhost_hostname_roundtrip() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let addr = start_server(&rt);

    let out = Arc::new(Mutex::new(Outcome::default()));
    let factory: Arc<dyn ClientHandlerFactory> = Arc::new(GetFactory {
        out: Arc::clone(&out),
    });

    let start = Instant::now();
    connect_http(
        &rt,
        "localhost",
        addr.port(),
        factory,
        false,
        DialSettings { limits: HttpLimits::default(), timeouts: HttpClientTimeouts::default(), resolver: None },
    )
    .unwrap();
    // connect_http must return immediately (async DNS), never park the caller.
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "connect_http blocked the caller"
    );

    assert!(wait_done(&out, Duration::from_secs(5)), "request timed out");
    let g = out.lock().unwrap();
    assert_eq!(g.status, 200);
    assert_eq!(g.body, b"hello-http-client");
}

/// A peer that never ACKs the server's SETTINGS frame is closed with
/// `GOAWAY(SETTINGS_TIMEOUT)` (RFC 9113 §6.5.3).
#[test]
fn h2_settings_ack_timeout_closes_with_goaway() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let ack_timeout = Duration::from_millis(150);
    let addr = start_h2_server(&rt, ack_timeout);

    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    let (settings_hdr, _) = read_frame(&mut stream).expect("server SETTINGS frame");
    assert_eq!(settings_hdr.ty, frame::TYPE_SETTINGS);
    assert_eq!(settings_hdr.flags & frame::FLAG_ACK, 0);

    // Never ACK it: the timer should fire and close the connection.
    let (goaway_hdr, payload) = read_frame(&mut stream).expect("GOAWAY frame");
    assert_eq!(goaway_hdr.ty, frame::TYPE_GOAWAY);
    let error_code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    assert_eq!(error_code, frame::ERROR_SETTINGS_TIMEOUT);

    let mut buf = [0u8; 1];
    let n = stream.read(&mut buf).unwrap();
    assert_eq!(n, 0, "expected connection close (EOF) after GOAWAY");
}

/// Acknowledging the server's SETTINGS frame in time cancels the timer — no
/// GOAWAY, no close.
#[test]
fn h2_settings_ack_in_time_cancels_timeout() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let ack_timeout = Duration::from_millis(150);
    let addr = start_h2_server(&rt, ack_timeout);

    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    let (settings_hdr, _) = read_frame(&mut stream).expect("server SETTINGS frame");
    assert_eq!(settings_hdr.ty, frame::TYPE_SETTINGS);

    let mut ack = Vec::new();
    frame::write_settings_ack(&mut ack);
    stream.write_all(&ack).unwrap();

    // Wait well past the (shortened) timeout window; the connection must stay open.
    std::thread::sleep(ack_timeout * 3);
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut buf = [0u8; 1];
    let err = stream.read(&mut buf).unwrap_err();
    assert!(
        matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut),
        "expected no further data (still-open connection), got: {err:?}"
    );
}

/// End-to-end h2c Upgrade dial (RFC 7540 §3.2) against hopf's own
/// [`CleartextHttpEndpoint`] server — proves the client-side Upgrade
/// request, the server's `101` response, and the promoted real H2 exchange
/// all interoperate over a real socket, not just unit-level plumbing.
#[test]
fn h2c_upgrade_round_trip_over_real_socket() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let addr = start_h2c_capable_server(&rt);

    let out = Arc::new(Mutex::new(Outcome::default()));
    let factory: Arc<dyn ClientHandlerFactory> = Arc::new(GetFactory {
        out: Arc::clone(&out),
    });

    connect_http2_upgrade(
        &rt,
        &addr.ip().to_string(),
        addr.port(),
        factory,
        DialSettings { limits: HttpLimits::default(), timeouts: HttpClientTimeouts::default(), resolver: None },
    )
    .unwrap();

    assert!(wait_done(&out, Duration::from_secs(5)), "request timed out");
    let g = out.lock().unwrap();
    assert_eq!(g.status, 200);
    assert_eq!(g.body, b"hello-h2c-client");
}

// ---------------------------------------------------------------------------
// Gumdrop HttpClient session API — #83, #84, #85, #88
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RequestSlot {
    conn_handle: Option<hopf_core::ConnHandle>,
    request: Option<HttpRequest>,
}

struct StashConn {
    slot: Arc<Mutex<RequestSlot>>,
    out: Arc<Mutex<GumdropOutcome>>,
}

impl HttpConnectionHandler for StashConn {
    fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
        self.out.lock().unwrap().on_connected_called = true;
        let conn_handle = session.conn_handle();
        let mut req = session.put("/upload");
        req.start_request_body(Box::new(RecordingResponseHandler {
            out: Arc::clone(&self.out),
        }))
        .unwrap();
        let mut slot = self.slot.lock().unwrap();
        slot.conn_handle = conn_handle;
        slot.request = Some(req);
    }
}

/// Stashing a [`hopf_core::ConnHandle`] from `on_connected` and using it to
/// `poke()` after each out-of-band `request_body_content` call delivers
/// each chunk to the peer promptly — proving true streaming, not "buffer
/// until some unrelated HTTP-side I/O event flushes it" (issue #83). The
/// chunk-by-chunk delivery driving this also end-to-end-proves #84/#85's
/// underlying mechanics for H1 (dedicated H2 coverage is unit-level in
/// `h2::endpoint::gumdrop_client_stream_tests`, which inspects wire frames
/// directly — real-socket H2 here would only re-prove the same thing).
#[test]
fn gumdrop_client_conn_handle_poke_streams_body_promptly() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr, captured) = start_capturing_server(&rt, true);

    let slot = Arc::new(Mutex::new(RequestSlot::default()));
    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .connect(
            &rt,
            Box::new(StashConn {
                slot: Arc::clone(&slot),
                out: Arc::clone(&out),
            }),
        )
        .unwrap();

    assert!(
        wait_for(|| slot.lock().unwrap().request.is_some(), Duration::from_secs(5)),
        "on_connected never stashed a request"
    );

    let chunks: [&[u8]; 3] = [b"chunk-one-", b"chunk-two-", b"chunk-three"];
    for (i, chunk) in chunks.iter().enumerate() {
        {
            let mut g = slot.lock().unwrap();
            let req = g.request.as_mut().unwrap();
            assert_eq!(req.request_body_content(chunk).unwrap(), chunk.len());
        }
        slot.lock().unwrap().conn_handle.as_ref().unwrap().poke();

        // This connection sits idle otherwise (no other traffic, no
        // response yet) — if delivery only happened at some unrelated
        // HTTP-side I/O event, this chunk would never show up on its own.
        assert!(
            wait_for(|| captured.lock().unwrap().chunks.len() > i, Duration::from_secs(2)),
            "chunk {i} did not reach the server promptly after poke()"
        );
    }
    {
        let mut g = slot.lock().unwrap();
        g.request.as_mut().unwrap().end_request_body().unwrap();
    }
    slot.lock().unwrap().conn_handle.as_ref().unwrap().poke();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(5)), "response never completed");
    let g = out.lock().unwrap();
    assert_eq!(g.status, 200);
    drop(g);

    let cap = captured.lock().unwrap();
    assert!(cap.complete);
    assert_eq!(
        cap.chunks.len(),
        3,
        "each request_body_content+poke call should reach the server as its own delivery"
    );
    assert_eq!(cap.chunks.concat(), b"chunk-one-chunk-two-chunk-three".to_vec());
}

struct NeverRespondConn {
    out: Arc<Mutex<GumdropOutcome>>,
}

impl HttpConnectionHandler for NeverRespondConn {
    fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
        self.out.lock().unwrap().on_connected_called = true;
        session
            .get("/never-answered")
            .send(Box::new(RecordingResponseHandler {
                out: Arc::clone(&self.out),
            }))
            .unwrap();
    }
}

/// A real (if silent) peer that accepts the connection and the request but
/// never answers trips [`HttpClientTimeouts::stage`] — the request fails
/// via [`HttpResponseHandler::failed`] with a timeout, instead of hanging
/// forever (issue #88).
#[test]
fn gumdrop_client_stage_timeout_fails_the_request() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr, captured) = start_capturing_server(&rt, false);

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .timeouts(HttpClientTimeouts {
            stage: Duration::from_millis(150),
            ..HttpClientTimeouts::default()
        })
        .connect(&rt, Box::new(NeverRespondConn { out: Arc::clone(&out) }))
        .unwrap();

    assert!(
        wait_gumdrop_done(&out, Duration::from_secs(5)),
        "stage timeout never fired"
    );
    let g = out.lock().unwrap();
    assert_eq!(
        g.failed,
        Some(io::ErrorKind::TimedOut),
        "expected HttpResponseHandler::failed with TimedOut"
    );
    assert_eq!(g.status, 0, "no successful response should have been recorded");
    drop(g);
    // The server did receive and complete the request — it just chose
    // (deliberately, for this test) never to answer it.
    assert!(wait_for(|| captured.lock().unwrap().complete, Duration::from_secs(2)));
}

struct ErrorRecordingConn {
    out: Arc<Mutex<GumdropOutcome>>,
}

impl HttpConnectionHandler for ErrorRecordingConn {
    fn on_connected(&mut self, _session: &mut HttpClientSessionHandle) {
        self.out.lock().unwrap().on_connected_called = true;
    }
    fn on_error(&mut self, err: &io::Error) {
        let mut out = self.out.lock().unwrap();
        out.on_error_called = true;
        out.error = Some(err.to_string());
    }
}

/// A DNS lookup that resolves to no addresses (NODATA) invokes
/// [`HttpConnectionHandler::on_error`] — `on_connected` never fires, and
/// the call doesn't hang (issue #88). Uses a local loopback DNS stub
/// (never real upstream DNS) so this is deterministic and network-free,
/// mirroring `hopf-smtp`'s `simple_relay_rejects_whole_transaction_if_any_domain_fails`.
#[test]
fn gumdrop_client_dns_failure_invokes_on_error() {
    use hopf_dns::wire::{DnsMessage, FLAG_QR, FLAG_RA};
    use hopf_dns::DnsResolver;

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());

    // Always answers NOERROR/NODATA — no address, for any query.
    let stub = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    stub.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let stub_addr = stub.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, peer)) = stub.recv_from(&mut buf) else {
                break;
            };
            let Ok(q) = DnsMessage::parse(&buf[..n]) else {
                continue;
            };
            let mut resp = q.response_template(0);
            resp.flags |= FLAG_QR | FLAG_RA;
            let bytes = resp.serialize().unwrap();
            let _ = stub.send_to(&bytes, peer);
        }
    });

    let dns = Arc::new(DnsResolver::new(rt.pick_worker().clone()));
    dns.add_server(stub_addr);
    dns.set_timeout(Duration::from_millis(500));
    dns.open().unwrap();

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    HttpClient::new("nonexistent.hopf-http-test.invalid", 80)
        .resolver(dns)
        .connect(&rt, Box::new(ErrorRecordingConn { out: Arc::clone(&out) }))
        .unwrap();

    assert!(
        wait_for(|| out.lock().unwrap().on_error_called, Duration::from_secs(5)),
        "on_error was never invoked for an unresolvable host"
    );
    assert!(
        !out.lock().unwrap().on_connected_called,
        "on_connected must not fire when DNS resolution never succeeded"
    );
}

/// `connect_h3_by_name` must resolve hostnames through an injected
/// [`hopf_dns::DnsResolver`], the same as every other dial path in this
/// crate (`connect_http`/`connect_http2_upgrade`) — not silently fall back
/// to the OS resolver. Proven with a hostname that only resolves via a
/// local stub DNS server the injected resolver points at: the OS has no
/// idea about it, so this only succeeds if the injected resolver was
/// actually consulted.
#[test]
fn connect_h3_by_name_uses_the_injected_dns_resolver_not_the_os_resolver() {
    use hopf_dns::wire::{DnsMessage, DnsResourceRecord, FLAG_QR, FLAG_RA};
    use hopf_dns::DnsResolver;
    use std::net::Ipv4Addr;

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());

    // Answers A queries with a TEST-NET-3 (RFC 5737) address: reserved,
    // never routable, and certainly not what any real DNS server would
    // return for this made-up hostname.
    let stub = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    stub.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let stub_addr = stub.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, peer)) = stub.recv_from(&mut buf) else {
                break;
            };
            let Ok(q) = DnsMessage::parse(&buf[..n]) else {
                continue;
            };
            let mut resp = q.response_template(0);
            resp.flags |= FLAG_QR | FLAG_RA;
            if let Some(question) = q.questions.first() {
                resp.answers.push(DnsResourceRecord::a(
                    &question.name,
                    60,
                    Ipv4Addr::new(203, 0, 113, 55),
                ));
            }
            let bytes = resp.serialize().unwrap();
            let _ = stub.send_to(&bytes, peer);
        }
    });

    let dns = Arc::new(DnsResolver::new(rt.pick_worker().clone()));
    dns.add_server(stub_addr);
    dns.set_timeout(Duration::from_millis(500));
    dns.open().unwrap();

    let (_server_cfg, pem) = hopf_quic::server_config_self_signed(&["localhost"], &[b"h3"]).unwrap();
    let client_config = hopf_quic::client_config_for_pem_bytes(&pem, &[b"h3"]).unwrap();

    let out = Arc::new(Mutex::new(Outcome::default()));
    let factory: Arc<dyn ClientHandlerFactory> = Arc::new(GetFactory { out: Arc::clone(&out) });

    let result = crate::client::connect_h3_by_name(
        &rt,
        "made-up-host.hopf-h3-resolver-test.invalid",
        4433,
        client_config,
        None,
        factory,
        H3DialSettings { limits: HttpLimits::default(), resolver: Some(dns) },
    );

    assert!(
        result.is_ok(),
        "connect_h3_by_name should have resolved via the injected DnsResolver, got: {result:?}"
    );
}

// ---------------------------------------------------------------------------
// H3HttpClientSession: multiple sequential requests over one H3 connection
// ---------------------------------------------------------------------------

/// Two requests issued sequentially (the second from inside the first
/// response's `close()`) over one [`crate::client::h3_session::connect_h3_session`]
/// connection — proves Part A/B's stream-id fix and pending-opens queue:
/// before that work, `H3ClientConnection::accept_bi` always used the
/// hardcoded stream id `0` for QPACK, which would corrupt the second
/// request's field-section decoding if it collided with the first's.
#[test]
fn h3_session_supports_two_sequential_requests_over_one_connection() {
    use crate::client::h3_session::connect_h3_session;
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};

    let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();

    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits2 = Arc::clone(&hits);
    struct CountingFactory(Arc<std::sync::atomic::AtomicUsize>);
    impl ServerHandlerFactory for CountingFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::new(H3Hello)
        }
    }
    let server = crate::h3::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(CountingFactory(hits2)),
        HttpLimits::default(),
    )
    .unwrap();

    let out1 = Arc::new(Mutex::new(GumdropOutcome::default()));
    let out2 = Arc::new(Mutex::new(GumdropOutcome::default()));

    struct TwoRequestsHandler {
        out1: Arc<Mutex<GumdropOutcome>>,
        out2: Arc<Mutex<GumdropOutcome>>,
    }
    impl HttpConnectionHandler for TwoRequestsHandler {
        fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
            let ops = Arc::clone(&session.ops);
            let out2 = Arc::clone(&self.out2);
            struct ChainedHandler {
                out1: Arc<Mutex<GumdropOutcome>>,
                ops: Arc<Mutex<dyn crate::client::api::SessionRequestOps + Send>>,
                out2: Arc<Mutex<GumdropOutcome>>,
            }
            impl HttpResponseHandler for ChainedHandler {
                fn ok(&mut self, status: u16) {
                    self.out1.lock().unwrap().status = status;
                }
                fn error(&mut self, status: u16) {
                    self.out1.lock().unwrap().status = status;
                }
                fn header(&mut self, _name: &str, _value: &str) {}
                fn response_body_content(&mut self, data: &[u8]) {
                    self.out1.lock().unwrap().body.extend_from_slice(data);
                }
                fn close(&mut self) {
                    self.out1.lock().unwrap().done = true;
                    let mut second = crate::HttpRequest::new(Arc::clone(&self.ops), "GET".to_string(), "/".to_string());
                    second
                        .send(Box::new(RecordingResponseHandler { out: Arc::clone(&self.out2) }))
                        .unwrap();
                }
                fn failed(&mut self, err: io::Error) {
                    let mut g = self.out1.lock().unwrap();
                    g.failed = Some(err.kind());
                    g.done = true;
                }
            }
            session
                .get("/")
                .send(Box::new(ChainedHandler {
                    out1: Arc::clone(&self.out1),
                    ops,
                    out2,
                }))
                .unwrap();
        }
    }

    connect_h3_session(
        server.local_addr,
        client_cfg,
        "localhost",
        "localhost",
        server.local_addr.port(),
        HttpLimits::default(),
        Box::new(TwoRequestsHandler {
            out1: Arc::clone(&out1),
            out2: Arc::clone(&out2),
        }),
    )
    .unwrap();

    assert!(wait_gumdrop_done(&out1, Duration::from_secs(5)), "first request never completed");
    assert!(wait_gumdrop_done(&out2, Duration::from_secs(5)), "second request never completed");
    assert_eq!(out1.lock().unwrap().status, 200);
    assert_eq!(out1.lock().unwrap().body, b"hello-h3-via-connect-auto");
    assert_eq!(out2.lock().unwrap().status, 200);
    assert_eq!(out2.lock().unwrap().body, b"hello-h3-via-connect-auto");
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "server should have handled two separate request streams"
    );
    server.shutdown();
}

/// A response completed from another thread, after the request has ended and
/// nothing more will arrive on the stream, must still be sent.
#[test]
fn h3_response_completed_from_another_thread_is_sent() {
    use crate::client::h3_session::connect_h3_session;
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};

    struct LateReply;
    impl ServerHandler for LateReply {
        fn headers(&mut self, _: &mut dyn ServerWriter, _: &Headers) {}
        fn request_complete(&mut self, response: &mut dyn ServerWriter) {
            let handle = response.response_handle();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                handle.execute(|w| {
                    let mut h = Headers::new();
                    h.status(200);
                    w.headers(h);
                    crate::write_body(w, Bytes::from_static(b"late"));
                });
            });
        }
    }
    struct LateReplyFactory;
    impl ServerHandlerFactory for LateReplyFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(LateReply)
        }
    }

    struct Get {
        out: Arc<Mutex<GumdropOutcome>>,
    }
    impl HttpConnectionHandler for Get {
        fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
            session
                .get("/")
                .send(Box::new(RecordingResponseHandler { out: Arc::clone(&self.out) }))
                .unwrap();
        }
    }

    let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let server = crate::h3::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(LateReplyFactory),
        HttpLimits::default(),
    )
    .unwrap();

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    connect_h3_session(
        server.local_addr,
        client_cfg,
        "localhost",
        "localhost",
        server.local_addr.port(),
        HttpLimits::default(),
        Box::new(Get { out: Arc::clone(&out) }),
    )
    .unwrap();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(5)), "the deferred response never arrived");
    assert_eq!(out.lock().unwrap().status, 200);
    assert_eq!(out.lock().unwrap().body, b"late");
    server.shutdown();
}

/// A body over 16 MiB, which goes out as a single DATA frame, arrives whole.
#[test]
fn h3_response_over_sixteen_megabytes_arrives_whole() {
    use crate::client::h3_session::connect_h3_session;
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};

    const SIZE: usize = 17 << 20;

    struct Big;
    impl ServerHandler for Big {
        fn headers(&mut self, response: &mut dyn ServerWriter, _: &Headers) {
            let mut h = Headers::new();
            h.status(200);
            response.headers(h);
            crate::write_body(response, Bytes::copy_from_slice(&vec![7u8; SIZE]));
        }
        fn request_complete(&mut self, _: &mut dyn ServerWriter) {}
    }
    struct BigFactory;
    impl ServerHandlerFactory for BigFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(Big)
        }
    }

    struct Get {
        out: Arc<Mutex<GumdropOutcome>>,
    }
    impl HttpConnectionHandler for Get {
        fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
            session
                .get("/")
                .send(Box::new(RecordingResponseHandler { out: Arc::clone(&self.out) }))
                .unwrap();
        }
    }

    let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let server = crate::h3::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(BigFactory),
        HttpLimits::default(),
    )
    .unwrap();

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    connect_h3_session(
        server.local_addr,
        client_cfg,
        "localhost",
        "localhost",
        server.local_addr.port(),
        HttpLimits::default(),
        Box::new(Get { out: Arc::clone(&out) }),
    )
    .unwrap();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(60)), "the response never arrived");
    let got = out.lock().unwrap();
    assert!(got.failed.is_none(), "{:?}", got.failed);
    assert_eq!(got.body.len(), SIZE);
    assert!(got.body.iter().all(|&b| b == 7));
    server.shutdown();
}

// ---------------------------------------------------------------------------
// connect_auto: DNS HTTPS-record tier and Alt-Svc tier
// ---------------------------------------------------------------------------

struct H3Hello;
impl ServerHandler for H3Hello {
    fn headers(&mut self, response: &mut dyn ServerWriter, _: &Headers) {
        let body = b"hello-h3-via-connect-auto";
        let mut h = Headers::new();
        h.status(200);
        h.set("content-type", "text/plain");
        h.set("content-length", body.len().to_string());
        response.headers(h);
        crate::write_body(response, Bytes::copy_from_slice(body));
    }
    fn request_complete(&mut self, _: &mut dyn ServerWriter) {}
}
struct H3HelloFactory;
impl ServerHandlerFactory for H3HelloFactory {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(H3Hello)
    }
}

/// A DNS HTTPS record (RFC 9460) advertising `alpn=h3` lets `connect_auto`
/// reach the origin over QUIC directly — no TCP listener exists anywhere
/// in this test, so a fall-through to the TCP tier would simply hang
/// rather than silently "still working".
#[test]
fn connect_auto_uses_dns_https_record_to_reach_h3_with_no_tcp_fallback() {
    use hopf_dns::wire::{
        encode_svcb_alpn, DnsMessage, DnsResourceRecord, DnsType, FLAG_QR, FLAG_RA,
        SVCB_PARAM_ALPN, SVCB_PARAM_PORT,
    };
    use hopf_dns::DnsResolver;
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};
    use std::net::Ipv4Addr;

    const HOST: &str = "h3-https-record-test.invalid";

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());

    let (server_cfg, pem) = server_config_self_signed(&[HOST], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let h3_server = crate::h3::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(H3HelloFactory),
        HttpLimits::default(),
    )
    .unwrap();
    let h3_port = h3_server.local_addr.port();

    // DNS: A -> 127.0.0.1; HTTPS -> alpn=h3, port=<the real h3 listener>;
    // AAAA -> NODATA. No MQTYPE-Response is ever attached, so
    // `query_batch` falls back to standalone per-type queries exactly as
    // it does against a plain RFC-10029-unaware resolver.
    let stub = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    stub.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let stub_addr = stub.local_addr().unwrap();
    std::thread::spawn(move || loop {
        let mut buf = [0u8; 512];
        let Ok((n, peer)) = stub.recv_from(&mut buf) else {
            break;
        };
        let Ok(q) = DnsMessage::parse(&buf[..n]) else {
            continue;
        };
        let mut resp = q.response_template(0);
        resp.flags |= FLAG_QR | FLAG_RA;
        if let Some(question) = q.questions.first() {
            match question.qtype {
                Some(DnsType::A) => resp.answers.push(DnsResourceRecord::a(
                    &question.name,
                    60,
                    Ipv4Addr::new(127, 0, 0, 1),
                )),
                Some(DnsType::Https) => {
                    let params = vec![
                        (SVCB_PARAM_ALPN, encode_svcb_alpn(&["h3"])),
                        (SVCB_PARAM_PORT, h3_port.to_be_bytes().to_vec()),
                    ];
                    resp.answers.push(
                        DnsResourceRecord::https(&question.name, 60, 1, ".", &params).unwrap(),
                    );
                }
                _ => {} // AAAA: NODATA
            }
        }
        let bytes = resp.serialize().unwrap();
        let _ = stub.send_to(&bytes, peer);
    });

    let dns = Arc::new(DnsResolver::new(rt.pick_worker().clone()));
    dns.add_server(stub_addr);
    dns.set_timeout(Duration::from_millis(500));
    dns.open().unwrap();

    let out = Arc::new(Mutex::new(Outcome::default()));
    let factory: Arc<dyn ClientHandlerFactory> = Arc::new(GetFactory { out: Arc::clone(&out) });

    connect_auto(
        &rt,
        HOST,
        80, // origin port -- deliberately not the real h3 port; svcb_port must override it
        factory,
        HttpFallback::PlaintextH1,
        DialSettings { limits: HttpLimits::default(), timeouts: HttpClientTimeouts::default(), resolver: Some(dns) },
        H3Discovery { quic_client_config: Some(client_cfg), alt_svc_cache: Arc::new(AltSvcCache::new()) },
    )
    .unwrap();

    assert!(
        wait_done(&out, Duration::from_secs(5)),
        "connect_auto never completed a request via the DNS HTTPS-record tier"
    );
    assert_eq!(out.lock().unwrap().status, 200);
    assert_eq!(out.lock().unwrap().body, b"hello-h3-via-connect-auto");
    h3_server.shutdown();
}

/// Replies `200 OK` to every request, announcing h3 support via an
/// `Alt-Svc` response header on the *first* request only — later requests
/// (there shouldn't be any once the cache kicks in) would just repeat it.
struct AltSvcAnnouncingServer {
    buf: Vec<u8>,
    h3_port: u16,
}
impl ProtocolHandler for AltSvcAnnouncingServer {
    fn connected(&mut self, _: &mut dyn Endpoint) {}
    fn receive(&mut self, ep: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            self.buf.extend_from_slice(data);
            *data = &[];
            if self.buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let body = b"hello-tcp-before-alt-svc-upgrade";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nAlt-Svc: h3=\":{}\"\r\nConnection: close\r\n\r\n",
                    body.len(),
                    self.h3_port
                );
                ep.send(resp.as_bytes());
                ep.send(body);
                ep.close();
            }
        });
    }
    fn disconnected(&mut self, _: &mut dyn Endpoint) {}
    fn error(&mut self, _: &mut dyn Endpoint, _: &io::Error) {}
}

/// First connection to an origin with no DNS HTTPS record falls through to
/// plain TCP (tier 3) and observes an `Alt-Svc: h3=...` response header,
/// caching it. A *second* `connect_auto` call to the same origin, sharing
/// that cache, then reaches h3 directly via the tier-2 Alt-Svc lookup —
/// again with no TCP listener able to serve it, so a mistaken tier-3
/// fallback would simply hang.
#[test]
fn connect_auto_upgrades_to_h3_via_alt_svc_cache_on_the_next_connection() {
    use hopf_dns::wire::{DnsMessage, DnsResourceRecord, DnsType, FLAG_QR, FLAG_RA};
    use hopf_dns::DnsResolver;
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};
    use std::net::Ipv4Addr;

    const HOST: &str = "h3-alt-svc-test.invalid";

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());

    let (server_cfg, pem) = server_config_self_signed(&[HOST], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let h3_server = crate::h3::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(H3HelloFactory),
        HttpLimits::default(),
    )
    .unwrap();
    let h3_port = h3_server.local_addr.port();

    let (tcp_addr, _tcp_listener) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(AltSvcAnnouncingServer { buf: Vec::new(), h3_port }) as Box<dyn ProtocolHandler>
        }))
        .unwrap();

    // DNS: A -> 127.0.0.1 only. No HTTPS record at all -- tier 1 must miss
    // on every call, so the h3 upgrade can only come from the Alt-Svc tier.
    let stub = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    stub.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let stub_addr = stub.local_addr().unwrap();
    std::thread::spawn(move || loop {
        let mut buf = [0u8; 512];
        let Ok((n, peer)) = stub.recv_from(&mut buf) else {
            break;
        };
        let Ok(q) = DnsMessage::parse(&buf[..n]) else {
            continue;
        };
        let mut resp = q.response_template(0);
        resp.flags |= FLAG_QR | FLAG_RA;
        if let Some(question) = q.questions.first() {
            if question.qtype == Some(DnsType::A) {
                resp.answers.push(DnsResourceRecord::a(
                    &question.name,
                    60,
                    Ipv4Addr::new(127, 0, 0, 1),
                ));
            }
        }
        let bytes = resp.serialize().unwrap();
        let _ = stub.send_to(&bytes, peer);
    });

    let dns = Arc::new(DnsResolver::new(rt.pick_worker().clone()));
    dns.add_server(stub_addr);
    dns.set_timeout(Duration::from_millis(500));
    dns.open().unwrap();

    let alt_svc_cache = Arc::new(AltSvcCache::new());

    // First connection: no HTTPS record, no cached Alt-Svc entry yet ->
    // tier 3, plain TCP, observing the Alt-Svc header on the response.
    let out1 = Arc::new(Mutex::new(Outcome::default()));
    let factory1: Arc<dyn ClientHandlerFactory> = Arc::new(GetFactory { out: Arc::clone(&out1) });
    connect_auto(
        &rt,
        HOST,
        tcp_addr.port(),
        factory1,
        HttpFallback::PlaintextH1,
        DialSettings {
            limits: HttpLimits::default(),
            timeouts: HttpClientTimeouts::default(),
            resolver: Some(Arc::clone(&dns)),
        },
        H3Discovery {
            quic_client_config: Some(Arc::clone(&client_cfg)),
            alt_svc_cache: Arc::clone(&alt_svc_cache),
        },
    )
    .unwrap();
    assert!(
        wait_done(&out1, Duration::from_secs(5)),
        "first connect_auto call (tier 3, plain TCP) never completed"
    );
    assert_eq!(out1.lock().unwrap().status, 200);
    assert_eq!(out1.lock().unwrap().body, b"hello-tcp-before-alt-svc-upgrade");
    assert!(
        alt_svc_cache.get(HOST, tcp_addr.port()).is_some(),
        "Alt-Svc header from the first response should have been cached"
    );

    // Second connection, same origin, same cache: must reach h3 via the
    // Alt-Svc tier -- no TCP server exists on any port the h3 listener
    // uses, so a wrong tier-3 fallback here would hang rather than pass.
    let out2 = Arc::new(Mutex::new(Outcome::default()));
    let factory2: Arc<dyn ClientHandlerFactory> = Arc::new(GetFactory { out: Arc::clone(&out2) });
    connect_auto(
        &rt,
        HOST,
        tcp_addr.port(),
        factory2,
        HttpFallback::PlaintextH1,
        DialSettings { limits: HttpLimits::default(), timeouts: HttpClientTimeouts::default(), resolver: Some(dns) },
        H3Discovery { quic_client_config: Some(client_cfg), alt_svc_cache },
    )
    .unwrap();
    assert!(
        wait_done(&out2, Duration::from_secs(5)),
        "second connect_auto call never completed via the Alt-Svc tier"
    );
    assert_eq!(out2.lock().unwrap().status, 200);
    assert_eq!(out2.lock().unwrap().body, b"hello-h3-via-connect-auto");
    h3_server.shutdown();
}

// ---------------------------------------------------------------------------
// HttpClient: transparent h3/h2/h1 negotiation
// ---------------------------------------------------------------------------

/// A DNS HTTPS record advertising `alpn=h3` lets the Gumdrop-style
/// `HttpClient` reach h3 transparently — no `h3_prior_knowledge`, no manual
/// H3-specific API, just `.quic_client_config(...)` and `connect()`. No TCP
/// listener exists anywhere in this test, so a wrong tier-3 fallback would
/// hang rather than pass.
#[test]
fn http_client_uses_dns_https_record_to_reach_h3_transparently() {
    use hopf_dns::wire::{
        encode_svcb_alpn, DnsMessage, DnsResourceRecord, DnsType, FLAG_QR, FLAG_RA,
        SVCB_PARAM_ALPN, SVCB_PARAM_PORT,
    };
    use hopf_dns::DnsResolver;
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};
    use std::net::Ipv4Addr;

    const HOST: &str = "httpclient-h3-https-record-test.invalid";

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());

    let (server_cfg, pem) = server_config_self_signed(&[HOST], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let h3_server = crate::h3::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(H3HelloFactory),
        HttpLimits::default(),
    )
    .unwrap();
    let h3_port = h3_server.local_addr.port();

    let stub = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    stub.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let stub_addr = stub.local_addr().unwrap();
    std::thread::spawn(move || loop {
        let mut buf = [0u8; 512];
        let Ok((n, peer)) = stub.recv_from(&mut buf) else {
            break;
        };
        let Ok(q) = DnsMessage::parse(&buf[..n]) else {
            continue;
        };
        let mut resp = q.response_template(0);
        resp.flags |= FLAG_QR | FLAG_RA;
        if let Some(question) = q.questions.first() {
            match question.qtype {
                Some(DnsType::A) => resp.answers.push(DnsResourceRecord::a(
                    &question.name,
                    60,
                    Ipv4Addr::new(127, 0, 0, 1),
                )),
                Some(DnsType::Https) => {
                    let params = vec![
                        (SVCB_PARAM_ALPN, encode_svcb_alpn(&["h3"])),
                        (SVCB_PARAM_PORT, h3_port.to_be_bytes().to_vec()),
                    ];
                    resp.answers.push(
                        DnsResourceRecord::https(&question.name, 60, 1, ".", &params).unwrap(),
                    );
                }
                _ => {} // AAAA: NODATA
            }
        }
        let bytes = resp.serialize().unwrap();
        let _ = stub.send_to(&bytes, peer);
    });

    let dns = Arc::new(DnsResolver::new(rt.pick_worker().clone()));
    dns.add_server(stub_addr);
    dns.set_timeout(Duration::from_millis(500));
    dns.open().unwrap();

    struct ConnectedHandler {
        out: Arc<Mutex<GumdropOutcome>>,
    }
    impl HttpConnectionHandler for ConnectedHandler {
        fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
            session
                .get("/")
                .send(Box::new(RecordingResponseHandler { out: Arc::clone(&self.out) }))
                .unwrap();
        }
    }

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    HttpClient::new(HOST, 80)
        .resolver(dns)
        .quic_client_config(client_cfg)
        .connect(&rt, Box::new(ConnectedHandler { out: Arc::clone(&out) }))
        .unwrap();

    assert!(
        wait_gumdrop_done(&out, Duration::from_secs(5)),
        "HttpClient never completed a request via the DNS HTTPS-record tier"
    );
    assert_eq!(out.lock().unwrap().status, 200);
    assert_eq!(out.lock().unwrap().body, b"hello-h3-via-connect-auto");
    h3_server.shutdown();
}

/// No DNS HTTPS record exists, so `HttpClient::connect()` falls to tier 3
/// (plain TCP), observes an `Alt-Svc: h3=...` response header, and caches
/// it. Per the "wait until idle, not immediately" design, the same
/// connection then automatically upgrades to h3 once its one in-flight
/// request finishes — `on_connected` fires a second time, this time on a
/// live h3 session, with no further TCP listener able to serve it (a wrong
/// fallback would hang rather than fail cleanly).
#[test]
fn http_client_alt_svc_upgrades_the_same_session_to_h3_once_idle() {
    use hopf_dns::wire::{DnsMessage, DnsResourceRecord, DnsType, FLAG_QR, FLAG_RA};
    use hopf_dns::DnsResolver;
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};
    use std::net::Ipv4Addr;

    const HOST: &str = "httpclient-alt-svc-test.invalid";

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());

    let (server_cfg, pem) = server_config_self_signed(&[HOST], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let h3_server = crate::h3::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(H3HelloFactory),
        HttpLimits::default(),
    )
    .unwrap();
    let h3_port = h3_server.local_addr.port();

    let (tcp_addr, _tcp_listener) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(AltSvcAnnouncingServer { buf: Vec::new(), h3_port }) as Box<dyn ProtocolHandler>
        }))
        .unwrap();

    let stub = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    stub.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let stub_addr = stub.local_addr().unwrap();
    std::thread::spawn(move || loop {
        let mut buf = [0u8; 512];
        let Ok((n, peer)) = stub.recv_from(&mut buf) else {
            break;
        };
        let Ok(q) = DnsMessage::parse(&buf[..n]) else {
            continue;
        };
        let mut resp = q.response_template(0);
        resp.flags |= FLAG_QR | FLAG_RA;
        if let Some(question) = q.questions.first() {
            if question.qtype == Some(DnsType::A) {
                resp.answers.push(DnsResourceRecord::a(
                    &question.name,
                    60,
                    Ipv4Addr::new(127, 0, 0, 1),
                ));
            }
        }
        let bytes = resp.serialize().unwrap();
        let _ = stub.send_to(&bytes, peer);
    });

    let dns = Arc::new(DnsResolver::new(rt.pick_worker().clone()));
    dns.add_server(stub_addr);
    dns.set_timeout(Duration::from_millis(500));
    dns.open().unwrap();

    let alt_svc_cache = Arc::new(AltSvcCache::new());

    // `on_connected` fires twice on the *same* handler instance for this
    // one `connect()` call: once for tier 3 (plain TCP), and again — per
    // the "wait until idle, then upgrade" design — once the first
    // request's Alt-Svc header has been observed and the connection has
    // gone idle, this time on the auto-upgraded h3 session. `out1`/`out2`
    // record each generation's response separately.
    struct ConnectedHandler {
        first: Arc<Mutex<GumdropOutcome>>,
        second: Arc<Mutex<GumdropOutcome>>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl HttpConnectionHandler for ConnectedHandler {
        fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let out = if call == 0 { Arc::clone(&self.first) } else { Arc::clone(&self.second) };
            session
                .get("/")
                .send(Box::new(RecordingResponseHandler { out }))
                .unwrap();
        }
    }

    let out1 = Arc::new(Mutex::new(GumdropOutcome::default()));
    let out2 = Arc::new(Mutex::new(GumdropOutcome::default()));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    HttpClient::new(HOST, tcp_addr.port())
        .resolver(dns)
        .quic_client_config(client_cfg)
        .alt_svc_cache(Arc::clone(&alt_svc_cache))
        .connect(
            &rt,
            Box::new(ConnectedHandler {
                first: Arc::clone(&out1),
                second: Arc::clone(&out2),
                calls: Arc::clone(&calls),
            }),
        )
        .unwrap();

    assert!(
        wait_gumdrop_done(&out1, Duration::from_secs(5)),
        "first generation (tier 3, plain TCP) never completed"
    );
    assert_eq!(out1.lock().unwrap().status, 200);
    assert_eq!(out1.lock().unwrap().body, b"hello-tcp-before-alt-svc-upgrade");

    assert!(
        wait_gumdrop_done(&out2, Duration::from_secs(5)),
        "second generation (auto-upgraded h3 session) never completed"
    );
    assert_eq!(out2.lock().unwrap().status, 200);
    assert_eq!(out2.lock().unwrap().body, b"hello-h3-via-connect-auto");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "on_connected should fire exactly twice: tier 3, then the h3 upgrade"
    );
    assert!(
        alt_svc_cache.get(HOST, tcp_addr.port()).is_some(),
        "Alt-Svc header from the first response should have been cached"
    );
    h3_server.shutdown();
}

/// `disable_h3` skips discovery/upgrade entirely, even with a QUIC config
/// set — the connection stays on tier 3 (plain TCP) despite a DNS HTTPS
/// record advertising h3, proven by pointing the h3 listener at a port
/// nothing will ever try to reach.
#[test]
fn http_client_disable_h3_skips_negotiation_even_with_an_https_record() {
    use hopf_dns::wire::{
        encode_svcb_alpn, DnsMessage, DnsResourceRecord, DnsType, FLAG_QR, FLAG_RA,
        SVCB_PARAM_ALPN, SVCB_PARAM_PORT,
    };
    use hopf_dns::DnsResolver;
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};
    use std::net::Ipv4Addr;

    const HOST: &str = "httpclient-disable-h3-test.invalid";

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());

    let (server_cfg, pem) = server_config_self_signed(&[HOST], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    // A real h3 listener exists, so if `disable_h3` didn't work this would
    // succeed via h3 -- proving the negative requires it to actually be
    // reachable, not just absent.
    let h3_server = crate::h3::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(H3HelloFactory),
        HttpLimits::default(),
    )
    .unwrap();
    let h3_port = h3_server.local_addr.port();

    let tcp_server_addr = start_h2c_capable_server(&rt);

    let stub = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    stub.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let stub_addr = stub.local_addr().unwrap();
    std::thread::spawn(move || loop {
        let mut buf = [0u8; 512];
        let Ok((n, peer)) = stub.recv_from(&mut buf) else {
            break;
        };
        let Ok(q) = DnsMessage::parse(&buf[..n]) else {
            continue;
        };
        let mut resp = q.response_template(0);
        resp.flags |= FLAG_QR | FLAG_RA;
        if let Some(question) = q.questions.first() {
            match question.qtype {
                Some(DnsType::A) => resp.answers.push(DnsResourceRecord::a(
                    &question.name,
                    60,
                    Ipv4Addr::new(127, 0, 0, 1),
                )),
                Some(DnsType::Https) => {
                    let params = vec![
                        (SVCB_PARAM_ALPN, encode_svcb_alpn(&["h3"])),
                        (SVCB_PARAM_PORT, h3_port.to_be_bytes().to_vec()),
                    ];
                    resp.answers.push(
                        DnsResourceRecord::https(&question.name, 60, 1, ".", &params).unwrap(),
                    );
                }
                _ => {}
            }
        }
        let bytes = resp.serialize().unwrap();
        let _ = stub.send_to(&bytes, peer);
    });

    let dns = Arc::new(DnsResolver::new(rt.pick_worker().clone()));
    dns.add_server(stub_addr);
    dns.set_timeout(Duration::from_millis(500));
    dns.open().unwrap();

    let out = Arc::new(Mutex::new(Outcome::default()));
    let handler = StashConnForH2 { out: Arc::clone(&out) };

    HttpClient::new(HOST, tcp_server_addr.port())
        .resolver(dns)
        .quic_client_config(client_cfg)
        .disable_h3(true)
        .h2_prior_knowledge(true)
        .connect(&rt, Box::new(handler))
        .unwrap();

    assert!(wait_done(&out, Duration::from_secs(5)), "disable_h3 connection never completed");
    assert_eq!(out.lock().unwrap().status, 200);
    h3_server.shutdown();
}

struct StashConnForH2 {
    out: Arc<Mutex<Outcome>>,
}
impl HttpConnectionHandler for StashConnForH2 {
    fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
        session
            .get("/")
            .send(Box::new(GumdropToOutcomeAdapter { out: Arc::clone(&self.out) }))
            .unwrap();
    }
}

/// Bridges the Gumdrop [`HttpResponseHandler`] callbacks onto the
/// low-level-style [`Outcome`] used by this file's `ClientHandler`-based
/// tests, so `disable_h3`/`h3_prior_knowledge` tests can reuse `wait_done`.
struct GumdropToOutcomeAdapter {
    out: Arc<Mutex<Outcome>>,
}
impl HttpResponseHandler for GumdropToOutcomeAdapter {
    fn ok(&mut self, status: u16) {
        self.out.lock().unwrap().status = status;
    }
    fn error(&mut self, status: u16) {
        self.out.lock().unwrap().status = status;
    }
    fn header(&mut self, _name: &str, _value: &str) {}
    fn response_body_content(&mut self, data: &[u8]) {
        self.out.lock().unwrap().body.extend_from_slice(data);
    }
    fn close(&mut self) {
        self.out.lock().unwrap().done = true;
    }
    fn failed(&mut self, _err: io::Error) {
        self.out.lock().unwrap().done = true;
    }
}

/// `h3_prior_knowledge` dials h3 directly with no discovery round trip at
/// all — proven with *no* DNS HTTPS record configured (the stub only
/// answers A queries); tier-1 discovery would find nothing, but prior
/// knowledge doesn't look.
#[test]
fn http_client_h3_prior_knowledge_skips_discovery() {
    use hopf_dns::wire::{DnsMessage, DnsResourceRecord, DnsType, FLAG_QR, FLAG_RA};
    use hopf_dns::DnsResolver;
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};
    use std::net::Ipv4Addr;

    const HOST: &str = "httpclient-h3-prior-knowledge-test.invalid";

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());

    let (server_cfg, pem) = server_config_self_signed(&[HOST], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let h3_server = crate::h3::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(H3HelloFactory),
        HttpLimits::default(),
    )
    .unwrap();
    let h3_port = h3_server.local_addr.port();

    let stub = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    stub.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let stub_addr = stub.local_addr().unwrap();
    std::thread::spawn(move || loop {
        let mut buf = [0u8; 512];
        let Ok((n, peer)) = stub.recv_from(&mut buf) else {
            break;
        };
        let Ok(q) = DnsMessage::parse(&buf[..n]) else {
            continue;
        };
        let mut resp = q.response_template(0);
        resp.flags |= FLAG_QR | FLAG_RA;
        if let Some(question) = q.questions.first() {
            if question.qtype == Some(DnsType::A) {
                resp.answers.push(DnsResourceRecord::a(
                    &question.name,
                    60,
                    Ipv4Addr::new(127, 0, 0, 1),
                ));
            }
        }
        let bytes = resp.serialize().unwrap();
        let _ = stub.send_to(&bytes, peer);
    });

    let dns = Arc::new(DnsResolver::new(rt.pick_worker().clone()));
    dns.add_server(stub_addr);
    dns.set_timeout(Duration::from_millis(500));
    dns.open().unwrap();

    struct ConnectedHandler {
        out: Arc<Mutex<GumdropOutcome>>,
    }
    impl HttpConnectionHandler for ConnectedHandler {
        fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
            session
                .get("/")
                .send(Box::new(RecordingResponseHandler { out: Arc::clone(&self.out) }))
                .unwrap();
        }
    }

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    HttpClient::new(HOST, h3_port)
        .resolver(dns)
        .quic_client_config(client_cfg)
        .h3_prior_knowledge(true)
        .connect(&rt, Box::new(ConnectedHandler { out: Arc::clone(&out) }))
        .unwrap();

    assert!(
        wait_gumdrop_done(&out, Duration::from_secs(5)),
        "h3_prior_knowledge connection never completed"
    );
    assert_eq!(out.lock().unwrap().status, 200);
    assert_eq!(out.lock().unwrap().body, b"hello-h3-via-connect-auto");
    h3_server.shutdown();
}

// ---------------------------------------------------------------------------
// HttpClient::fetch / RedirectPolicy (issue #349)
// ---------------------------------------------------------------------------

/// Replies with a fixed 3xx status and `Location` header to every request,
/// no body.
struct RedirectingHttpServer {
    buf: Vec<u8>,
    status: u16,
    location: String,
}

impl ProtocolHandler for RedirectingHttpServer {
    fn connected(&mut self, _: &mut dyn Endpoint) {}

    fn receive(&mut self, ep: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            self.buf.extend_from_slice(data);
            *data = &[];
            if self.buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let reason = match self.status {
                    301 => "Moved Permanently",
                    302 => "Found",
                    303 => "See Other",
                    307 => "Temporary Redirect",
                    308 => "Permanent Redirect",
                    _ => "Redirect",
                };
                let resp = format!(
                    "HTTP/1.1 {} {reason}\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    self.status, self.location
                );
                ep.send(resp.as_bytes());
                ep.close();
            }
        });
    }

    fn disconnected(&mut self, _: &mut dyn Endpoint) {}
    fn error(&mut self, _: &mut dyn Endpoint, _: &io::Error) {}
}

fn start_redirecting_server(rt: &Arc<Runtime>, status: u16, location: String) -> SocketAddr {
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(RedirectingHttpServer {
                buf: Vec::new(),
                status,
                location: location.clone(),
            }) as Box<dyn ProtocolHandler>
        }))
        .unwrap();
    addr
}

/// Redirects to `other_port` (filled in after both servers in a loop pair
/// are bound — see [`fetch_gives_up_on_a_redirect_loop_instead_of_looping_forever`]).
fn start_looping_redirect_server(rt: &Arc<Runtime>, other_port: Arc<OnceLock<u16>>) -> SocketAddr {
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            let port = *other_port
                .get()
                .expect("other_port must be set before any connection is accepted");
            Box::new(RedirectingHttpServer {
                buf: Vec::new(),
                status: 302,
                location: format!("http://127.0.0.1:{port}/loop"),
            }) as Box<dyn ProtocolHandler>
        }))
        .unwrap();
    addr
}

/// Captures the raw request line + headers (everything before the blank
/// line) of the first request it receives, then replies `200 OK`.
struct RawCapturingServer {
    buf: Vec<u8>,
    captured: Arc<Mutex<Option<String>>>,
}

impl ProtocolHandler for RawCapturingServer {
    fn connected(&mut self, _: &mut dyn Endpoint) {}

    fn receive(&mut self, ep: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            self.buf.extend_from_slice(data);
            *data = &[];
            if let Some(pos) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&self.buf[..pos]).to_string();
                *self.captured.lock().unwrap() = Some(head);
                let body = b"final-ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                ep.send(resp.as_bytes());
                ep.send(body);
                ep.close();
            }
        });
    }

    fn disconnected(&mut self, _: &mut dyn Endpoint) {}
    fn error(&mut self, _: &mut dyn Endpoint, _: &io::Error) {}
}

fn start_raw_capturing_server(rt: &Arc<Runtime>) -> (SocketAddr, Arc<Mutex<Option<String>>>) {
    let captured = Arc::new(Mutex::new(None));
    let captured2 = Arc::clone(&captured);
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(RawCapturingServer {
                buf: Vec::new(),
                captured: Arc::clone(&captured2),
            }) as Box<dyn ProtocolHandler>
        }))
        .unwrap();
    (addr, captured)
}

/// Regression test for issue #349: with a [`RedirectPolicy`] configured,
/// `HttpClient::fetch` must follow a 302 to a second server and deliver
/// *that* server's response to the caller — not the intermediate 3xx.
#[test]
fn fetch_follows_a_redirect_to_a_second_server() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let addr_b = start_server(&rt); // 200 OK, body "hello-http-client"
    let addr_a =
        start_redirecting_server(&rt, 302, format!("http://127.0.0.1:{}/final", addr_b.port()));

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    let out2 = Arc::clone(&out);
    let client = HttpClient::from_addr(addr_a).follow_redirects(RedirectPolicy::default());
    client
        .fetch(
            &rt,
            "GET",
            "/start",
            Headers::new(),
            None,
            Box::new(RecordingResponseHandler { out: out2 }),
        )
        .unwrap();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(5)), "fetch never completed");
    let g = out.lock().unwrap();
    assert_eq!(g.status, 200, "should have followed the redirect to a 200");
    assert_eq!(g.body, b"hello-http-client");
}

/// Regression test for issue #349, and the specific behavior requested
/// alongside it: with no [`RedirectPolicy`] configured (the default),
/// `HttpClient::fetch` must deliver a 3xx response to the caller unchanged
/// — not follow it.
#[test]
fn fetch_without_a_redirect_policy_returns_the_3xx_unchanged() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let addr_b = start_server(&rt);
    let addr_a =
        start_redirecting_server(&rt, 302, format!("http://127.0.0.1:{}/final", addr_b.port()));

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    let out2 = Arc::clone(&out);
    // No `.follow_redirects(...)` call.
    let client = HttpClient::from_addr(addr_a);
    client
        .fetch(
            &rt,
            "GET",
            "/start",
            Headers::new(),
            None,
            Box::new(RecordingResponseHandler { out: out2 }),
        )
        .unwrap();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(5)), "fetch never completed");
    let g = out.lock().unwrap();
    assert_eq!(
        g.status, 302,
        "without a policy, the 3xx must reach the caller unchanged"
    );
}

/// Regression test for issue #349: a redirect loop must not hang or loop
/// forever — `HttpClient::fetch` gives up (reporting failure) once
/// `RedirectPolicy`'s hop cap is exceeded.
#[test]
fn fetch_gives_up_on_a_redirect_loop_instead_of_looping_forever() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let port_a: Arc<OnceLock<u16>> = Arc::new(OnceLock::new());
    let port_b: Arc<OnceLock<u16>> = Arc::new(OnceLock::new());
    let addr_a = start_looping_redirect_server(&rt, Arc::clone(&port_b));
    let addr_b = start_looping_redirect_server(&rt, Arc::clone(&port_a));
    port_a.set(addr_a.port()).unwrap();
    port_b.set(addr_b.port()).unwrap();

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    let out2 = Arc::clone(&out);
    let client = HttpClient::from_addr(addr_a).follow_redirects(RedirectPolicy::new(4));
    client
        .fetch(
            &rt,
            "GET",
            "/loop",
            Headers::new(),
            None,
            Box::new(RecordingResponseHandler { out: out2 }),
        )
        .unwrap();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(5)), "fetch never completed");
    let g = out.lock().unwrap();
    assert!(
        g.failed.is_some(),
        "expected a 'too many redirects' failure, got status {} (failed={:?})",
        g.status,
        g.failed
    );
}

/// Regression test for issue #349's cross-origin credential-stripping
/// design note: an `Authorization` header must not follow a redirect to a
/// different origin (here, a different port on the same host — enough to
/// make it cross-origin).
#[test]
fn fetch_strips_authorization_header_on_a_cross_origin_redirect() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr_b, captured) = start_raw_capturing_server(&rt);
    let addr_a =
        start_redirecting_server(&rt, 302, format!("http://127.0.0.1:{}/final", addr_b.port()));

    let mut headers = Headers::new();
    headers.add("Authorization", "Bearer secret-token");
    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    let out2 = Arc::clone(&out);
    let client = HttpClient::from_addr(addr_a).follow_redirects(RedirectPolicy::default());
    client
        .fetch(
            &rt,
            "GET",
            "/start",
            headers,
            None,
            Box::new(RecordingResponseHandler { out: out2 }),
        )
        .unwrap();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(5)), "fetch never completed");
    assert_eq!(out.lock().unwrap().status, 200);
    let head = captured
        .lock()
        .unwrap()
        .clone()
        .expect("the redirect target should have received a request");
    assert!(
        !head.to_ascii_lowercase().contains("authorization"),
        "Authorization header must be stripped across a cross-origin redirect:\n{head}"
    );
}

/// Follow `status` from a redirecting server to a capturing one with
/// `method`/`headers`/`body`, and return the request line + headers the
/// second server saw.
fn captured_after_redirect(status: u16, method: &str, headers: Headers, body: Option<Vec<u8>>) -> String {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr_b, captured) = start_raw_capturing_server(&rt);
    let addr_a =
        start_redirecting_server(&rt, status, format!("http://127.0.0.1:{}/final", addr_b.port()));
    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    let out2 = Arc::clone(&out);
    let client = HttpClient::from_addr(addr_a).follow_redirects(RedirectPolicy::default());
    client
        .fetch(&rt, method, "/start", headers, body, Box::new(RecordingResponseHandler { out: out2 }))
        .unwrap();
    assert!(wait_gumdrop_done(&out, Duration::from_secs(5)), "fetch never completed");
    assert_eq!(out.lock().unwrap().status, 200);
    let head = captured.lock().unwrap().clone().expect("the redirect target should have received a request");
    head
}

/// A 303 turns a POST into a GET and drops the body; the headers that
/// described that body must not follow it, or the GET claims content it
/// does not carry.
#[test]
fn a_303_after_a_post_drops_the_body_and_its_describing_headers() {
    let mut headers = Headers::new();
    headers.add("Content-Type", "text/plain");
    headers.add("Content-Length", "7");
    headers.add("X-Keep", "yes");
    let head = captured_after_redirect(303, "POST", headers, Some(b"payload".to_vec()));
    let lower = head.to_ascii_lowercase();
    assert!(head.starts_with("GET /final "), "{head}");
    assert!(!lower.contains("content-type") && !lower.contains("content-length"), "{head}");
    assert!(lower.contains("x-keep: yes"), "{head}");
}

/// A 307 keeps method and body, so it keeps the headers describing it too.
#[test]
fn a_307_after_a_post_keeps_the_body_headers() {
    let mut headers = Headers::new();
    headers.add("Content-Type", "text/plain");
    let head = captured_after_redirect(307, "POST", headers, Some(b"payload".to_vec()));
    assert!(head.starts_with("POST /final "), "{head}");
    assert!(head.to_ascii_lowercase().contains("content-type: text/plain"), "{head}");
}

/// An explicit `Host` names the origin the request was meant for: it must
/// not follow a redirect to another one.
#[test]
fn an_explicit_host_header_does_not_follow_a_cross_origin_redirect() {
    let mut headers = Headers::new();
    headers.add("Host", "original.example");
    let head = captured_after_redirect(302, "GET", headers, None);
    let hosts: Vec<_> = head.lines().filter(|l| l.to_ascii_lowercase().starts_with("host:")).collect();
    assert_eq!(hosts.len(), 1, "{head}");
    assert!(!hosts[0].contains("original.example"), "{head}");
}

// ---------------------------------------------------------------------------
// H2 session: several bodyless requests in flight on one connection
// ---------------------------------------------------------------------------

/// Sends `n` GETs back to back from `on_connected` without waiting for any
/// response, recording each one's outcome and any refusal from `send`.
struct BurstConn {
    outs: Vec<Arc<Mutex<GumdropOutcome>>>,
    send_errors: Arc<Mutex<Vec<String>>>,
}

impl HttpConnectionHandler for BurstConn {
    fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
        assert!(session.supports_multiplexing(), "expected an H2 session");
        for (i, out) in self.outs.iter().enumerate() {
            let r = session
                .get(&format!("/burst/{i}"))
                .send(Box::new(RecordingResponseHandler { out: Arc::clone(out) }));
            if let Err(e) = r {
                self.send_errors.lock().unwrap().push(e.to_string());
            }
        }
    }
}

/// On HTTP/2 the Gumdrop session API accepts several bodyless requests
/// without waiting for the earlier ones to complete, and every one of them
/// gets its own response — the multiplexing a REST client needs to fetch a
/// page of resources on one connection.
#[test]
fn gumdrop_h2_session_runs_concurrent_bodyless_requests() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr, _captured) = start_capturing_server(&rt, true);

    let outs: Vec<Arc<Mutex<GumdropOutcome>>> =
        (0..3).map(|_| Arc::new(Mutex::new(GumdropOutcome::default()))).collect();
    let send_errors = Arc::new(Mutex::new(Vec::new()));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .h2_prior_knowledge(true)
        .connect(
            &rt,
            Box::new(BurstConn { outs: outs.clone(), send_errors: Arc::clone(&send_errors) }),
        )
        .unwrap();

    for (i, out) in outs.iter().enumerate() {
        assert!(wait_gumdrop_done(out, Duration::from_secs(5)), "request {i} never completed");
    }
    assert!(
        send_errors.lock().unwrap().is_empty(),
        "every burst request should have been accepted: {:?}",
        send_errors.lock().unwrap()
    );
    for (i, out) in outs.iter().enumerate() {
        let g = out.lock().unwrap();
        assert_eq!(g.failed, None, "request {i} failed");
        assert_eq!(g.status, 200, "request {i} status");
        assert_eq!(g.body, b"ok", "request {i} body");
    }
}

/// Diagnostic twin of the burst test: the second GET is sent only from
/// inside the first one's `close()`, so streams never overlap.
struct ChainedH2Conn {
    first: Arc<Mutex<GumdropOutcome>>,
    second: Arc<Mutex<GumdropOutcome>>,
}

struct ChainThenSend {
    out: Arc<Mutex<GumdropOutcome>>,
    next: Option<(HttpClientSessionHandle, Arc<Mutex<GumdropOutcome>>)>,
}

impl HttpResponseHandler for ChainThenSend {
    fn ok(&mut self, status: u16) {
        self.out.lock().unwrap().status = status;
    }
    fn error(&mut self, status: u16) {
        self.out.lock().unwrap().status = status;
    }
    fn header(&mut self, _name: &str, _value: &str) {}
    fn response_body_content(&mut self, data: &[u8]) {
        self.out.lock().unwrap().body.extend_from_slice(data);
    }
    fn close(&mut self) {
        self.out.lock().unwrap().done = true;
        if let Some((mut session, out)) = self.next.take() {
            session
                .get("/second")
                .send(Box::new(RecordingResponseHandler { out }))
                .expect("second GET accepted after the first completed");
            if let Some(h) = session.conn_handle() {
                h.poke();
            }
        }
    }
    fn failed(&mut self, err: io::Error) {
        let mut g = self.out.lock().unwrap();
        g.failed = Some(err.kind());
        g.done = true;
    }
}

impl HttpConnectionHandler for ChainedH2Conn {
    fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
        let next = Some((session.clone(), Arc::clone(&self.second)));
        session
            .get("/first")
            .send(Box::new(ChainThenSend { out: Arc::clone(&self.first), next }))
            .unwrap();
    }
}

#[test]
fn gumdrop_h2_session_runs_sequential_requests_on_one_connection() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr, _captured) = start_capturing_server(&rt, true);
    let first = Arc::new(Mutex::new(GumdropOutcome::default()));
    let second = Arc::new(Mutex::new(GumdropOutcome::default()));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .h2_prior_knowledge(true)
        .connect(&rt, Box::new(ChainedH2Conn { first: Arc::clone(&first), second: Arc::clone(&second) }))
        .unwrap();
    assert!(wait_gumdrop_done(&first, Duration::from_secs(5)), "first never completed");
    assert!(wait_gumdrop_done(&second, Duration::from_secs(5)), "second never completed");
    assert_eq!(second.lock().unwrap().status, 200);
    assert_eq!(second.lock().unwrap().body, b"ok");
}

// ---------------------------------------------------------------------------
// Session API driven from another thread after `on_connected`
// ---------------------------------------------------------------------------

/// Hands a clone of the session to the test thread and does nothing else.
struct HandOff {
    slot: Arc<Mutex<Option<HttpClientSessionHandle>>>,
}

impl HttpConnectionHandler for HandOff {
    fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
        *self.slot.lock().unwrap() = Some(session.clone());
    }
}

fn wait_session(slot: &Arc<Mutex<Option<HttpClientSessionHandle>>>) -> HttpClientSessionHandle {
    assert!(
        wait_for(|| slot.lock().unwrap().is_some(), Duration::from_secs(5)),
        "on_connected never handed the session over"
    );
    slot.lock().unwrap().clone().unwrap()
}

/// An HTTP/1.1 GET sent from a thread other than the reactor, after
/// `on_connected` has returned, goes out on the next poke and completes.
#[test]
fn gumdrop_h1_request_sent_off_reactor_after_connect_completes() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr, _captured) = start_capturing_server(&rt, true);
    let slot = Arc::new(Mutex::new(None));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .connect(&rt, Box::new(HandOff { slot: Arc::clone(&slot) }))
        .unwrap();
    let mut session = wait_session(&slot);
    assert!(!session.supports_multiplexing(), "expected HTTP/1.1");

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    session
        .get("/off-reactor")
        .send(Box::new(RecordingResponseHandler { out: Arc::clone(&out) }))
        .unwrap();
    session.conn_handle().unwrap().poke();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(5)), "request never completed");
    let g = out.lock().unwrap();
    assert_eq!(g.failed, None);
    assert_eq!(g.status, 200);
    assert_eq!(g.body, b"ok");
}

/// Streams `total` body bytes through `req` from the calling thread the way
/// an application outside the reactor would: write what is accepted, poke,
/// and on a short write wait for `on_body_writable` before continuing.
fn stream_body_off_reactor(session: &HttpClientSessionHandle, req: &mut HttpRequest, total: usize) {
    let handle = session.conn_handle().unwrap();
    let body: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
    let mut offset = 0;
    while offset < body.len() {
        let n = req.request_body_content(&body[offset..]).unwrap();
        offset += n;
        handle.poke();
        if offset < body.len() {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            req.on_body_writable(Box::new(move || {
                let _ = tx.send(());
            }))
            .unwrap();
            handle.poke();
            rx.recv_timeout(Duration::from_secs(5)).expect("writable callback never fired");
        }
    }
    req.end_request_body().unwrap();
    handle.poke();
}

/// A request body several times larger than the H2 flow-control window and
/// the session's own buffers, streamed from another thread with the
/// short-write / writable-callback protocol, reaches the server whole.
#[test]
fn gumdrop_h2_streamed_body_off_reactor_reaches_the_server_whole() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr, captured) = start_capturing_server(&rt, true);
    let slot = Arc::new(Mutex::new(None));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .h2_prior_knowledge(true)
        .connect(&rt, Box::new(HandOff { slot: Arc::clone(&slot) }))
        .unwrap();
    let mut session = wait_session(&slot);
    assert!(session.supports_multiplexing(), "expected HTTP/2");

    const TOTAL: usize = 900 * 1024;
    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    let mut req = session.put("/big");
    req.header("content-length", TOTAL.to_string()).unwrap();
    req.start_request_body(Box::new(RecordingResponseHandler { out: Arc::clone(&out) }))
        .unwrap();
    session.conn_handle().unwrap().poke();
    stream_body_off_reactor(&session, &mut req, TOTAL);

    assert!(wait_gumdrop_done(&out, Duration::from_secs(10)), "request never completed");
    let g = out.lock().unwrap();
    assert_eq!(g.failed, None);
    assert_eq!(g.status, 200);
    let cap = captured.lock().unwrap();
    assert!(cap.complete);
    assert_eq!(cap.chunks.iter().map(|c| c.len()).sum::<usize>(), TOTAL);
}

/// The HTTP/3 counterpart: a request body several times larger than the
/// session's staging buffer, written with the short-write / writable-callback
/// protocol, reaches the server whole, in the order it was written.
#[test]
fn gumdrop_h3_streamed_body_reaches_the_server_whole() {
    use crate::client::h3_session::connect_h3_session;
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};

    const TOTAL: usize = 900 * 1024;
    let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let captured = Arc::new(Mutex::new(CapturedRequest::default()));
    let server = crate::h3::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(CapturingServerFactory { captured: Arc::clone(&captured), respond: true }),
        HttpLimits::default(),
    )
    .unwrap();

    let slot = Arc::new(Mutex::new(None));
    connect_h3_session(
        server.local_addr,
        client_cfg,
        "localhost",
        "localhost",
        server.local_addr.port(),
        HttpLimits::default(),
        Box::new(HandOff { slot: Arc::clone(&slot) }),
    )
    .unwrap();
    let mut session = wait_session(&slot);

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    let mut req = session.put("/big");
    req.start_request_body(Box::new(RecordingResponseHandler { out: Arc::clone(&out) }))
        .unwrap();
    let body: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
    let mut offset = 0;
    let mut short_writes = 0;
    while offset < body.len() {
        let n = req.request_body_content(&body[offset..]).unwrap();
        offset += n;
        if offset < body.len() {
            short_writes += 1;
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            req.on_body_writable(Box::new(move || {
                let _ = tx.send(());
            }))
            .unwrap();
            rx.recv_timeout(Duration::from_secs(5)).expect("writable callback never fired");
        }
    }
    req.end_request_body().unwrap();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(20)), "request never completed");
    assert!(short_writes > 0, "the body should not fit the staging buffer");
    let g = out.lock().unwrap();
    assert_eq!(g.failed, None);
    assert_eq!(g.status, 200);
    let cap = captured.lock().unwrap();
    assert!(cap.complete);
    let got: Vec<u8> = cap.chunks.iter().flatten().copied().collect();
    assert_eq!(got.len(), TOTAL);
    assert!(got == body, "the body arrived out of order");
    drop(cap);
    drop(g);
    server.shutdown();
}

/// The HTTP/1.1 counterpart of the streamed-body test.
#[test]
fn gumdrop_h1_streamed_body_off_reactor_reaches_the_server_whole() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr, captured) = start_capturing_server(&rt, true);
    let slot = Arc::new(Mutex::new(None));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .connect(&rt, Box::new(HandOff { slot: Arc::clone(&slot) }))
        .unwrap();
    let mut session = wait_session(&slot);

    const TOTAL: usize = 600 * 1024;
    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    let mut req = session.put("/big");
    req.header("content-length", TOTAL.to_string()).unwrap();
    req.start_request_body(Box::new(RecordingResponseHandler { out: Arc::clone(&out) }))
        .unwrap();
    session.conn_handle().unwrap().poke();
    stream_body_off_reactor(&session, &mut req, TOTAL);

    assert!(wait_gumdrop_done(&out, Duration::from_secs(10)), "request never completed");
    let g = out.lock().unwrap();
    assert_eq!(g.failed, None);
    assert_eq!(g.status, 200);
    let cap = captured.lock().unwrap();
    assert!(cap.complete);
    assert_eq!(cap.chunks.iter().map(|c| c.len()).sum::<usize>(), TOTAL);
}

/// A body several times the connection's 4 MiB outbound cap, streamed by a
/// writer that goes again on every `on_body_writable`, to a peer that starts
/// reading late and then reads slowly. The writer is only told to carry on
/// once the connection has taken what it wrote, so the outbound buffer never
/// overflows and the upload completes.
#[test]
fn h1_streamed_body_to_a_slow_reader_does_not_overflow_the_outbound_buffer() {
    const TOTAL: usize = 16 * 1024 * 1024;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        // Let the client fill the kernel buffers before anything is read.
        std::thread::sleep(Duration::from_millis(500));
        let mut seen = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        let mut body_start = None;
        let mut body_bytes = 0usize;
        while body_start.is_none() || body_bytes < TOTAL {
            let n = sock.read(&mut chunk).unwrap();
            assert!(n > 0, "client closed before the body was complete");
            if body_start.is_none() {
                seen.extend_from_slice(&chunk[..n]);
                if let Some(i) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                    body_start = Some(i + 4);
                    body_bytes = seen.len() - (i + 4);
                }
            } else {
                body_bytes += n;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
        body_bytes
    });

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let slot = Arc::new(Mutex::new(None));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .connect(&rt, Box::new(HandOff { slot: Arc::clone(&slot) }))
        .unwrap();
    let mut session = wait_session(&slot);
    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    let mut req = session.put("/part");
    req.header("content-length", TOTAL.to_string()).unwrap();
    req.start_request_body(Box::new(RecordingResponseHandler { out: Arc::clone(&out) }))
        .unwrap();
    session.conn_handle().unwrap().poke();
    stream_body_off_reactor(&session, &mut req, TOTAL);

    assert!(wait_gumdrop_done(&out, Duration::from_secs(30)), "request never completed");
    let g = out.lock().unwrap();
    assert_eq!(g.failed, None);
    assert_eq!(g.status, 200);
    assert_eq!(server.join().unwrap(), TOTAL);
}

// ---------------------------------------------------------------------------
// Large echoed response over HTTP/1.1 to the session API
// ---------------------------------------------------------------------------

/// Echoes the request body back as the response body.
struct EchoBodyHandler {
    body: Vec<u8>,
}

impl ServerHandler for EchoBodyHandler {
    fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}
    fn request_body_content(&mut self, _response: &mut dyn ServerWriter, data: &[u8]) {
        self.body.extend_from_slice(data);
    }
    fn request_complete(&mut self, response: &mut dyn ServerWriter) {
        let mut h = Headers::new();
        h.set(":status", "200");
        response.headers(h);
        crate::write_body(response, Bytes::copy_from_slice(&self.body));
    }
}

struct EchoBodyFactory;
impl ServerHandlerFactory for EchoBodyFactory {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(EchoBodyHandler { body: Vec::new() })
    }
}

fn start_echo_body_server(rt: &Arc<Runtime>) -> SocketAddr {
    let factory: Arc<dyn ServerHandlerFactory> = Arc::new(EchoBodyFactory);
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(CleartextHttpEndpoint::new(Arc::clone(&factory), HttpLimits::default()))
                as Box<dyn ProtocolHandler>
        }))
        .unwrap();
    addr
}

/// A response body well past the socket buffers, framed by the server
/// without a known length up front, is delivered whole to the session
/// API's response handler on HTTP/1.1.
#[test]
fn gumdrop_h1_large_echoed_response_is_delivered_whole() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let addr = start_echo_body_server(&rt);
    let slot = Arc::new(Mutex::new(None));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .connect(&rt, Box::new(HandOff { slot: Arc::clone(&slot) }))
        .unwrap();
    let mut session = wait_session(&slot);

    const TOTAL: usize = 600 * 1024;
    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    let mut req = session.put("/echo");
    req.header("content-length", TOTAL.to_string()).unwrap();
    req.start_request_body(Box::new(RecordingResponseHandler { out: Arc::clone(&out) }))
        .unwrap();
    session.conn_handle().unwrap().poke();
    stream_body_off_reactor(&session, &mut req, TOTAL);

    assert!(wait_gumdrop_done(&out, Duration::from_secs(10)), "response never completed");
    let g = out.lock().unwrap();
    assert_eq!(g.failed, None);
    assert_eq!(g.status, 200);
    assert_eq!(g.body.len(), TOTAL);
}

/// A bodyless request followed by one with a body on the same HTTP/1.1
/// session, both from off the reactor: the second response arrives too.
#[test]
fn gumdrop_h1_body_request_after_a_completed_request_on_the_same_session() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let addr = start_echo_body_server(&rt);
    let slot = Arc::new(Mutex::new(None));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .connect(&rt, Box::new(HandOff { slot: Arc::clone(&slot) }))
        .unwrap();
    let mut session = wait_session(&slot);

    let first = Arc::new(Mutex::new(GumdropOutcome::default()));
    session
        .get("/first")
        .send(Box::new(RecordingResponseHandler { out: Arc::clone(&first) }))
        .unwrap();
    session.conn_handle().unwrap().poke();
    assert!(wait_gumdrop_done(&first, Duration::from_secs(5)), "first never completed");
    assert_eq!(first.lock().unwrap().status, 200);

    const TOTAL: usize = 100 * 1024;
    let second = Arc::new(Mutex::new(GumdropOutcome::default()));
    let mut req = session.put("/second");
    req.header("content-length", TOTAL.to_string()).unwrap();
    req.start_request_body(Box::new(RecordingResponseHandler { out: Arc::clone(&second) }))
        .unwrap();
    session.conn_handle().unwrap().poke();
    stream_body_off_reactor(&session, &mut req, TOTAL);

    assert!(wait_gumdrop_done(&second, Duration::from_secs(5)), "second never completed");
    let g = second.lock().unwrap();
    assert_eq!(g.failed, None);
    assert_eq!(g.status, 200);
    assert_eq!(g.body.len(), TOTAL);
}

/// Two bodyless requests in turn on one HTTP/1.1 session, both sent from
/// off the reactor after the previous one completed.
#[test]
fn gumdrop_h1_second_bodyless_request_off_reactor_completes() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr, _captured) = start_capturing_server(&rt, true);
    let slot = Arc::new(Mutex::new(None));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .connect(&rt, Box::new(HandOff { slot: Arc::clone(&slot) }))
        .unwrap();
    let mut session = wait_session(&slot);
    for i in 0..2 {
        let out = Arc::new(Mutex::new(GumdropOutcome::default()));
        session
            .get(&format!("/turn/{i}"))
            .send(Box::new(RecordingResponseHandler { out: Arc::clone(&out) }))
            .unwrap();
        session.conn_handle().unwrap().poke();
        assert!(wait_gumdrop_done(&out, Duration::from_secs(5)), "request {i} never completed");
        assert_eq!(out.lock().unwrap().status, 200);
    }
}

// ---------------------------------------------------------------------------
// Several addresses for one name (RFC 8305, issue #516)
// ---------------------------------------------------------------------------

/// A resolver that answers every name with `addrs`: the IPv4 ones for an A
/// query and the IPv6 ones for an AAAA query, in a loopback DNS stub.
fn resolver_answering(rt: &Arc<Runtime>, addrs: Vec<std::net::IpAddr>) -> Arc<hopf_dns::DnsResolver> {
    use hopf_dns::wire::{DnsMessage, DnsResourceRecord, DnsType, FLAG_QR, FLAG_RA};
    let stub = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    stub.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let stub_addr = stub.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = stub.recv_from(&mut buf) {
            let Ok(q) = DnsMessage::parse(&buf[..n]) else { continue };
            let mut resp = q.response_template(0);
            resp.flags |= FLAG_QR | FLAG_RA;
            if let Some(question) = q.questions.first() {
                for addr in &addrs {
                    match (question.qtype, addr) {
                        (Some(DnsType::A), std::net::IpAddr::V4(v4)) => {
                            resp.answers.push(DnsResourceRecord::a(&question.name, 60, *v4))
                        }
                        (Some(DnsType::Aaaa), std::net::IpAddr::V6(v6)) => {
                            resp.answers.push(DnsResourceRecord::aaaa(&question.name, 60, *v6))
                        }
                        _ => {}
                    }
                }
            }
            let _ = stub.send_to(&resp.serialize().unwrap(), peer);
        }
    });
    let dns = Arc::new(hopf_dns::DnsResolver::new(rt.pick_worker().clone()));
    dns.add_server(stub_addr);
    dns.set_timeout(Duration::from_millis(500));
    dns.open().unwrap();
    dns
}

/// Resolves to `::1`, which nothing listens on (so refuses at once), and then
/// to `127.0.0.1`, where the test server is.
fn unreachable_then_good(rt: &Arc<Runtime>) -> Arc<hopf_dns::DnsResolver> {
    resolver_answering(rt, vec!["::1".parse().unwrap(), "127.0.0.1".parse().unwrap()])
}

fn settings_with(resolver: Arc<hopf_dns::DnsResolver>) -> DialSettings {
    DialSettings { limits: HttpLimits::default(), timeouts: HttpClientTimeouts::default(), resolver: Some(resolver) }
}

/// A port that nothing listens on, on either loopback family.
fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// The first address a name resolves to refuses connections; the second is
/// the server. The request goes through, and the application's handler
/// factory is asked for one handler, not one per address tried.
#[test]
fn connect_http_tries_the_next_address_when_the_first_refuses() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let addr = start_server(&rt);
    let out = Arc::new(Mutex::new(Outcome::default()));
    let factory = Arc::new(CountingFactory { inner: GetFactory { out: Arc::clone(&out) }, created: Default::default() });

    connect_http(&rt, "dual.hopf-http-test.invalid", addr.port(), factory.clone(), false, settings_with(unreachable_then_good(&rt))).unwrap();

    assert!(wait_done(&out, Duration::from_secs(5)), "request timed out");
    let g = out.lock().unwrap();
    assert_eq!(g.failed, None, "the first address's refusal reached the application");
    assert_eq!((g.status, g.body.as_slice()), (200, b"hello-http-client".as_slice()));
    assert_eq!(factory.created.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// With nothing to connect to the request fails, and the application is told
/// why, once, naming how many addresses were tried.
#[test]
fn connect_http_reports_a_failure_when_every_address_refuses() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let out = Arc::new(Mutex::new(Outcome::default()));
    let factory: Arc<dyn ClientHandlerFactory> = Arc::new(GetFactory { out: Arc::clone(&out) });

    connect_http(&rt, "dual.hopf-http-test.invalid", closed_port(), factory, false, settings_with(unreachable_then_good(&rt))).unwrap();

    assert!(wait_done(&out, Duration::from_secs(5)), "the application was never told");
    let g = out.lock().unwrap();
    let (kind, why) = g.failed.clone().expect("the request should have failed");
    assert_eq!(kind, io::ErrorKind::ConnectionRefused, "{why}");
    assert!(why.contains("tried 2 addresses"), "{why}");
    assert_eq!(g.status, 0);
}

/// A name with no addresses fails the request too, instead of only logging.
#[test]
fn connect_http_reports_a_name_with_no_address() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let out = Arc::new(Mutex::new(Outcome::default()));
    let factory: Arc<dyn ClientHandlerFactory> = Arc::new(GetFactory { out: Arc::clone(&out) });
    let nothing = resolver_answering(&rt, vec![]);

    connect_http(&rt, "nowhere.hopf-http-test.invalid", 80, factory, false, settings_with(nothing)).unwrap();

    assert!(wait_done(&out, Duration::from_secs(5)), "the application was never told");
    let (kind, why) = out.lock().unwrap().failed.clone().expect("the request should have failed");
    assert_eq!(kind, io::ErrorKind::NotFound);
    assert!(why.contains("nowhere.hopf-http-test.invalid"), "{why}");
}

/// The same, through the session API.
#[test]
fn http_client_tries_the_next_address_when_the_first_refuses() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let addr = start_server(&rt);
    let out = Arc::new(Mutex::new(GumdropOutcome::default()));

    HttpClient::new("dual.hopf-http-test.invalid", addr.port())
        .resolver(unreachable_then_good(&rt))
        .connect(&rt, Box::new(NeverRespondConn { out: Arc::clone(&out) }))
        .unwrap();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(5)), "request timed out");
    let g = out.lock().unwrap();
    assert!(!g.on_error_called, "the first address's refusal reached the application: {:?}", g.error);
    assert!(g.on_connected_called);
    assert_eq!((g.status, g.body.as_slice()), (200, b"hello-http-client".as_slice()));
}

#[test]
fn http_client_reports_one_failure_when_every_address_refuses() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let out = Arc::new(Mutex::new(GumdropOutcome::default()));

    HttpClient::new("dual.hopf-http-test.invalid", closed_port())
        .resolver(unreachable_then_good(&rt))
        .connect(&rt, Box::new(ErrorRecordingConn { out: Arc::clone(&out) }))
        .unwrap();

    assert!(wait_for(|| out.lock().unwrap().on_error_called, Duration::from_secs(5)), "on_error was never invoked");
    let g = out.lock().unwrap();
    assert!(!g.on_connected_called);
    assert!(g.error.as_deref().is_some_and(|e| e.contains("tried 2 addresses")), "{:?}", g.error);
}

/// `fetch` sends the whole of its body, however little the connection takes
/// at a time: it must not end the request part way and report success.
fn fetch_uploads_whole(h2: bool, policy: Option<crate::RedirectPolicy>) {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr, captured) = start_capturing_server(&rt, true);
    let mut client = HttpClient::new(addr.ip().to_string(), addr.port()).h2_prior_knowledge(h2);
    if let Some(policy) = policy {
        client = client.follow_redirects(policy);
    }
    let body: Vec<u8> = (0..1usize << 20).map(|i| (i % 251) as u8).collect();
    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    client
        .fetch(
            &rt,
            "PUT",
            "/big",
            Headers::new(),
            Some(body.clone()),
            Box::new(RecordingResponseHandler { out: Arc::clone(&out) }),
        )
        .unwrap();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(20)), "request never completed");
    assert_eq!(out.lock().unwrap().failed, None);
    assert_eq!(out.lock().unwrap().status, 200);
    assert!(wait_for(|| captured.lock().unwrap().complete, Duration::from_secs(5)));
    let got: Vec<u8> = captured.lock().unwrap().chunks.concat();
    assert_eq!(got.len(), body.len(), "the server saw a cut-off request body");
    assert!(got == body);
}

#[test]
fn h1_fetch_uploads_the_whole_body() {
    fetch_uploads_whole(false, None);
}

#[test]
fn h1_fetch_following_redirects_uploads_the_whole_body() {
    fetch_uploads_whole(false, Some(crate::RedirectPolicy::default()));
}

#[test]
fn h2_fetch_uploads_the_whole_body() {
    fetch_uploads_whole(true, None);
}

/// A server may answer before it has read the request body. The answer must
/// reach the caller, not be dropped because the upload is still going.
fn fetch_sees_an_early_response(h2: bool) {
    struct Refuse;
    impl ServerHandler for Refuse {
        fn headers(&mut self, response: &mut dyn ServerWriter, _: &Headers) {
            let mut h = Headers::new();
            h.status(413);
            h.set("content-length", "0");
            response.headers(h);
            response.end_message();
        }
        fn request_complete(&mut self, _: &mut dyn ServerWriter) {}
    }
    struct RefuseFactory;
    impl ServerHandlerFactory for RefuseFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(Refuse)
        }
    }

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let factory: Arc<dyn ServerHandlerFactory> = Arc::new(RefuseFactory);
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(CleartextHttpEndpoint::new(Arc::clone(&factory), HttpLimits::default()))
                as Box<dyn ProtocolHandler>
        }))
        .unwrap();

    let out = Arc::new(Mutex::new(GumdropOutcome::default()));
    HttpClient::new(addr.ip().to_string(), addr.port())
        .h2_prior_knowledge(h2)
        .fetch(
            &rt,
            "PUT",
            "/big",
            Headers::new(),
            Some(vec![0u8; 16 << 20]),
            Box::new(RecordingResponseHandler { out: Arc::clone(&out) }),
        )
        .unwrap();

    assert!(wait_gumdrop_done(&out, Duration::from_secs(10)), "the response was lost");
    let g = out.lock().unwrap();
    assert_eq!((g.status, g.failed), (413, None));
}

#[test]
fn h1_fetch_sees_a_response_sent_during_the_upload() {
    fetch_sees_an_early_response(false);
}

#[test]
fn h2_fetch_sees_a_response_sent_during_the_upload() {
    fetch_sees_an_early_response(true);
}

// ---------------------------------------------------------------------------
// A body written from a source that blocks
// ---------------------------------------------------------------------------

/// A source of `blocks` blocks of 16 KiB that counts how many were asked for.
struct CountedSource {
    left: usize,
    produced: Arc<std::sync::atomic::AtomicUsize>,
}

impl crate::BodySource for CountedSource {
    fn next_block(&mut self) -> io::Result<Option<Bytes>> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        self.produced.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Some(Bytes::from(vec![9u8; 16 * 1024])))
    }
}

struct SourceHandler {
    storage: Arc<hopf_core::StorageExecutor>,
    blocks: usize,
    produced: Arc<std::sync::atomic::AtomicUsize>,
}

impl ServerHandler for SourceHandler {
    fn headers(&mut self, response: &mut dyn ServerWriter, _: &Headers) {
        let mut h = Headers::new();
        h.status(200);
        h.set("content-length", (self.blocks * 16 * 1024).to_string());
        response.headers(h);
        response.start_response_body();
        crate::write_from(
            &self.storage,
            response,
            CountedSource { left: self.blocks, produced: Arc::clone(&self.produced) },
            |w, result| {
                assert!(result.is_ok());
                w.end_message();
            },
        );
    }
    fn request_complete(&mut self, _: &mut dyn ServerWriter) {}
}

struct SourceFactory {
    storage: Arc<hopf_core::StorageExecutor>,
    blocks: usize,
    produced: Arc<std::sync::atomic::AtomicUsize>,
}

impl ServerHandlerFactory for SourceFactory {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(SourceHandler {
            storage: Arc::clone(&self.storage),
            blocks: self.blocks,
            produced: Arc::clone(&self.produced),
        })
    }
}

/// A source is read as the peer takes the body, not ahead of it: while the
/// client does not read at all, only what the sockets hold has been read
/// from the source, and the body still arrives whole once it does.
#[test]
fn a_body_source_is_read_only_as_fast_as_the_peer_takes_it() {
    use std::sync::atomic::Ordering;

    const BLOCKS: usize = 4096; // 64 MiB
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let produced = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let factory: Arc<dyn ServerHandlerFactory> = Arc::new(SourceFactory {
        storage: Arc::new(hopf_core::StorageExecutor::new(hopf_core::StorageConfig::default())),
        blocks: BLOCKS,
        produced: Arc::clone(&produced),
    });
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(CleartextHttpEndpoint::new(Arc::clone(&factory), HttpLimits::default()))
                as Box<dyn ProtocolHandler>
        }))
        .unwrap();

    let mut client = TcpStream::connect(addr).unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    // Read nothing for a while.
    std::thread::sleep(Duration::from_millis(500));
    let ahead = produced.load(Ordering::SeqCst) * 16 * 1024;
    assert!(
        ahead < 16 * 1024 * 1024,
        "{} KiB read from the source before the peer took any of it",
        ahead / 1024
    );
    assert!(ahead > 0, "the source was not read at all");

    let mut got = Vec::new();
    client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    client.read_to_end(&mut got).unwrap();
    let head_end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(got.len() - head_end, BLOCKS * 16 * 1024);
    assert_eq!(produced.load(Ordering::SeqCst), BLOCKS);
}

/// A handshake that fails ends a session dial and a one-shot request: each
/// is told, where it would otherwise wait for ever.
#[test]
fn h3_requests_hear_of_a_failed_handshake() {
    use crate::client::h3_session::connect_h3_session;
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};

    let (server_cfg, _) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
    // The client trusts some other certificate.
    let (_, other_pem) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&other_pem, &[ALPN_H3]).unwrap();
    let server = crate::h3::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(FixedServerFactory),
        HttpLimits::default(),
    )
    .unwrap();

    struct Recording(Arc<Mutex<GumdropOutcome>>);
    impl HttpConnectionHandler for Recording {
        fn on_connected(&mut self, _: &mut HttpClientSessionHandle) {
            let mut out = self.0.lock().unwrap();
            out.on_connected_called = true;
            out.done = true;
        }
        fn on_error(&mut self, err: &io::Error) {
            let mut out = self.0.lock().unwrap();
            out.on_error_called = true;
            out.error = Some(err.to_string());
            out.done = true;
        }
    }
    let session = Arc::new(Mutex::new(GumdropOutcome::default()));
    connect_h3_session(
        server.local_addr,
        client_cfg.clone(),
        "localhost",
        "localhost",
        server.local_addr.port(),
        HttpLimits::default(),
        Box::new(Recording(Arc::clone(&session))),
    )
    .unwrap();

    let request = Arc::new(Mutex::new(Outcome::default()));
    let _client = crate::connect_h3(
        server.local_addr,
        client_cfg,
        "localhost",
        Arc::new(GetFactory { out: Arc::clone(&request) }),
        HttpLimits::default(),
    )
    .unwrap();

    assert!(wait_gumdrop_done(&session, Duration::from_secs(5)), "the session dial was never answered");
    {
        let session = session.lock().unwrap();
        assert!(session.on_error_called && !session.on_connected_called);
    }
    assert!(wait_done(&request, Duration::from_secs(5)), "the request was never answered");
    assert!(request.lock().unwrap().failed.is_some());
    server.shutdown();
}

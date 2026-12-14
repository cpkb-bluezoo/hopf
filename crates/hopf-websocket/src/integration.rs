// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Runtime TCP smokes (enable with `--features integration`).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use hopf_core::{ConnHandle, ProtocolHandler, Runtime, RuntimeConfig, TcpListenerConfig};
use hopf_http::{
    connect_http, CleartextHttpEndpoint, ClientHandler, ClientHandlerFactory, ClientWriter,
    DialSettings, Headers, HttpClientTimeouts, HttpLimits, ServerHandlerFactory,
};
use crate::{
    calculate_accept, write_frame, EchoFactory, Opcode, WebSocketConfig, WebSocketFactory,
    WebSocketOpening, WsEventHandler, WsSession, WsUpgradeHandler,
};

fn listen_ws() -> (Runtime, std::net::SocketAddr) {
    let factory = Arc::new(WebSocketFactory::new(
        EchoFactory,
        WebSocketConfig::default(),
    ));
    let rt = Runtime::start(RuntimeConfig::default()).unwrap();
    let factory2 = Arc::clone(&factory);
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            move || {
                Box::new(CleartextHttpEndpoint::new(
                    Arc::clone(&factory2) as Arc<dyn ServerHandlerFactory>,
                    HttpLimits::default(),
                )) as Box<dyn ProtocolHandler>
            },
        ))
        .unwrap();
    (rt, addr)
}

#[test]
fn h1_websocket_echo() {
    let (rt, addr) = listen_ws();
    thread::sleep(Duration::from_millis(50));

    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    c.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let req = format!(
        "GET /echo HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    c.write_all(req.as_bytes()).unwrap();

    let mut buf = [0u8; 4096];
    let n = c.read(&mut buf).unwrap();
    let resp = String::from_utf8_lossy(&buf[..n]);
    assert!(resp.contains("101"), "{resp}");
    assert!(resp.contains(&calculate_accept(key)), "{resp}");

    // Any bytes after the header block in the same read are leftover; ignore.
    let mut frame = Vec::new();
    write_frame(&mut frame, true, Opcode::Text, Some([1, 2, 3, 4]), b"hi");
    c.write_all(&frame).unwrap();

    let mut out = Vec::new();
    for _ in 0..20 {
        match c.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.windows(4).any(|w| w == [0x81, 0x02, b'h', b'i']) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    assert!(
        out.windows(4).any(|w| w == [0x81, 0x02, b'h', b'i']),
        "echo frame missing in {out:?}"
    );

    rt.shutdown();
}

/// The other half of [`h1_websocket_echo`]: hopf's own HTTP client, driving
/// its real `ClientHandler`/`ClientWriter` machinery (via
/// [`hopf_http::connect_http`]), performs the WebSocket opening handshake
/// with [`WebSocketOpening`] and installs [`WsUpgradeHandler::client`] on a
/// successful `101` — exercising the shared client-side protocol-upgrade
/// path end to end against a real server, not a hand-rolled socket.
#[derive(Default)]
struct ClientOutcome {
    opened: bool,
    echoed_text: Option<String>,
    failed: Option<String>,
}

struct WsClientEvents {
    out: Arc<Mutex<ClientOutcome>>,
}

impl WsEventHandler for WsClientEvents {
    fn opened(&mut self, session: &mut WsSession<'_>, _conn: &ConnHandle) {
        self.out.lock().unwrap().opened = true;
        session.send_text("hi from the client");
    }

    fn text_message(&mut self, _session: &mut WsSession<'_>, text: &str) {
        self.out.lock().unwrap().echoed_text = Some(text.to_string());
    }
}

struct WsClientHandler {
    opening: WebSocketOpening,
    out: Arc<Mutex<ClientOutcome>>,
}

impl ClientHandler for WsClientHandler {
    fn start(&mut self, request: &mut dyn ClientWriter) {
        self.opening.write_request(request, "/echo", "localhost");
    }

    fn switching_protocols(&mut self, request: &mut dyn ClientWriter, headers: &Headers) {
        if let Err(e) = self.opening.validate_response(headers) {
            self.out.lock().unwrap().failed = Some(e.to_string());
            return;
        }
        let events = Box::new(WsClientEvents {
            out: Arc::clone(&self.out),
        });
        // No real cross-thread re-entry is exercised by this test, so a
        // stub `ConnHandle` (matching the one this crate's own low-level
        // frame/session unit tests use) stands in for the connection's
        // real handle.
        let conn = ConnHandle::from_execute(Arc::new(|task| task()));
        if !request.upgrade(Box::new(WsUpgradeHandler::client(events, 1 << 20, conn))) {
            self.out.lock().unwrap().failed = Some("ClientWriter::upgrade refused".into());
        }
    }

    fn response_headers(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
        self.out.lock().unwrap().failed =
            Some(format!("expected 101, got {}", headers.status_code()));
    }

    fn request_failed(&mut self, _request: &mut dyn ClientWriter, err: &std::io::Error) {
        self.out.lock().unwrap().failed = Some(err.to_string());
    }

    fn response_complete(&mut self, _request: &mut dyn ClientWriter) {}
}

struct WsClientFactory {
    out: Arc<Mutex<ClientOutcome>>,
}

impl ClientHandlerFactory for WsClientFactory {
    fn create_handler(&self) -> Box<dyn ClientHandler> {
        Box::new(WsClientHandler {
            opening: WebSocketOpening::new(None),
            out: Arc::clone(&self.out),
        })
    }
}

#[test]
fn h1_websocket_client_round_trip() {
    let (rt, addr) = listen_ws();
    let rt = Arc::new(rt);
    thread::sleep(Duration::from_millis(50));

    let out = Arc::new(Mutex::new(ClientOutcome::default()));
    let factory: Arc<dyn ClientHandlerFactory> = Arc::new(WsClientFactory {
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

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        {
            let g = out.lock().unwrap();
            if g.failed.is_some() || g.echoed_text.is_some() {
                break;
            }
        }
        if std::time::Instant::now() > deadline {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let g = out.lock().unwrap();
    assert!(g.failed.is_none(), "client-side upgrade failed: {:?}", g.failed);
    assert!(g.opened, "WsEventHandler::opened never fired");
    assert_eq!(g.echoed_text.as_deref(), Some("hi from the client"));
}

// ── ConnHandle writes on HTTP/2 and HTTP/3 tunnels ──────────────────────────

/// What each end received through the other's [`ConnHandle`].
#[derive(Default)]
struct Pushed {
    at_server: Vec<u8>,
    at_client: Vec<u8>,
    server_saw_close: bool,
    client_saw_close: bool,
}

/// Who closes through its handle once it has said its piece.
#[derive(Clone, Copy, PartialEq)]
enum Closer {
    Neither,
    Server,
    Client,
}

/// Pushes to the client from another thread, as a broker would.
struct PushingEvents(Arc<Mutex<Pushed>>, Closer);

impl crate::WsEventHandlerFactory for PushingEvents {
    fn create(&self, _: &str, _: &Headers, conn: ConnHandle) -> Box<dyn WsEventHandler> {
        let framed = crate::framed_ws_conn_handle(&conn, crate::WsRole::Server);
        let closes = self.1 == Closer::Server;
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            framed.send(b"from server".to_vec());
            if closes {
                framed.close();
            }
        });
        Box::new(ServerEnd(Arc::clone(&self.0)))
    }
}

struct ServerEnd(Arc<Mutex<Pushed>>);

impl WsEventHandler for ServerEnd {
    fn opened(&mut self, _: &mut WsSession<'_>, _: &ConnHandle) {}
    fn binary_message(&mut self, _: &mut WsSession<'_>, data: &[u8]) {
        self.0.lock().unwrap().at_server.extend_from_slice(data);
    }
    fn closed(&mut self, _: &mut WsSession<'_>, _: u16, _: &str) {
        self.0.lock().unwrap().server_saw_close = true;
    }
}

/// Answers what it receives through its own handle.
struct ClientEnd {
    closes: bool,
    pushed: Arc<Mutex<Pushed>>,
    conn: Option<ConnHandle>,
}

impl WsEventHandler for ClientEnd {
    fn opened(&mut self, _: &mut WsSession<'_>, conn: &ConnHandle) {
        self.conn = Some(crate::framed_ws_conn_handle(conn, crate::WsRole::Client));
    }
    fn binary_message(&mut self, _: &mut WsSession<'_>, data: &[u8]) {
        self.pushed.lock().unwrap().at_client.extend_from_slice(data);
        let conn = self.conn.as_ref().unwrap();
        conn.send(b"from client".to_vec());
        if self.closes {
            conn.close();
        }
    }
    fn closed(&mut self, _: &mut WsSession<'_>, _: u16, _: &str) {
        self.pushed.lock().unwrap().client_saw_close = true;
    }
}

/// An RFC 8441 / RFC 9220 Extended CONNECT client.
struct TunnelClient(Arc<Mutex<Pushed>>, Closer);

impl ClientHandler for TunnelClient {
    fn start(&mut self, request: &mut dyn ClientWriter) {
        let mut h = Headers::new();
        h.set(":method", "CONNECT");
        h.set(":protocol", "websocket");
        h.set(":path", "/");
        h.set("host", "localhost");
        h.set("sec-websocket-version", "13");
        request.headers(h);
    }

    fn switching_protocols(&mut self, request: &mut dyn ClientWriter, _: &Headers) {
        let events = Box::new(ClientEnd {
            closes: self.1 == Closer::Client,
            pushed: Arc::clone(&self.0),
            conn: None,
        });
        let conn = request.conn_handle();
        assert!(request.upgrade(Box::new(WsUpgradeHandler::client(events, 1 << 20, conn))));
    }

    fn response_headers(&mut self, _: &mut dyn ClientWriter, headers: &Headers) {
        panic!("tunnel refused: {}", headers.status_code());
    }

    fn response_complete(&mut self, _: &mut dyn ClientWriter) {}
}

struct TunnelClientFactory(Arc<Mutex<Pushed>>, Closer);

impl ClientHandlerFactory for TunnelClientFactory {
    fn create_handler(&self) -> Box<dyn ClientHandler> {
        Box::new(TunnelClient(Arc::clone(&self.0), self.1))
    }
}

fn wait_until(pushed: &Arc<Mutex<Pushed>>, done: impl Fn(&Pushed) -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline && !done(&pushed.lock().unwrap()) {
        thread::sleep(Duration::from_millis(20));
    }
}

fn assert_both_ends_hear(pushed: &Arc<Mutex<Pushed>>) {
    wait_until(pushed, |p| !p.at_server.is_empty());
    let g = pushed.lock().unwrap();
    assert_eq!(g.at_client, b"from server", "server's ConnHandle");
    assert_eq!(g.at_server, b"from client", "client's ConnHandle");
}

fn pushing_factory(pushed: &Arc<Mutex<Pushed>>, closer: Closer) -> Arc<dyn ServerHandlerFactory> {
    Arc::new(WebSocketFactory::new(
        PushingEvents(Arc::clone(pushed), closer),
        WebSocketConfig::default(),
    ))
}

/// Run a tunnel over HTTP/2 until `done`, then hand back what was seen.
fn h2_tunnel(closer: Closer, done: impl Fn(&Pushed) -> bool) -> Arc<Mutex<Pushed>> {
    let pushed = Arc::new(Mutex::new(Pushed::default()));
    let factory = pushing_factory(&pushed, closer);
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(CleartextHttpEndpoint::new(Arc::clone(&factory), HttpLimits::default()))
                as Box<dyn ProtocolHandler>
        }))
        .unwrap();

    connect_http(
        &rt,
        &addr.ip().to_string(),
        addr.port(),
        Arc::new(TunnelClientFactory(Arc::clone(&pushed), closer)),
        true,
        DialSettings { limits: HttpLimits::default(), timeouts: HttpClientTimeouts::default(), resolver: None },
    )
    .unwrap();

    wait_until(&pushed, done);
    pushed
}

/// As [`h2_tunnel`], over HTTP/3.
fn h3_tunnel(closer: Closer, done: impl Fn(&Pushed) -> bool) -> Arc<Mutex<Pushed>> {
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};

    let pushed = Arc::new(Mutex::new(Pushed::default()));
    let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
    let server = hopf_http::listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        pushing_factory(&pushed, closer),
        HttpLimits::default(),
    )
    .unwrap();
    let _client = hopf_http::connect_h3(
        server.local_addr,
        client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap(),
        "localhost",
        Arc::new(TunnelClientFactory(Arc::clone(&pushed), closer)),
        HttpLimits::default(),
    )
    .unwrap();

    wait_until(&pushed, done);
    pushed
}

#[test]
fn h2_conn_handle_writes_go_through_the_tunnel() {
    assert_both_ends_hear(&h2_tunnel(Closer::Neither, |p| !p.at_server.is_empty()));
}

#[test]
fn h3_conn_handle_writes_go_through_the_tunnel() {
    assert_both_ends_hear(&h3_tunnel(Closer::Neither, |p| !p.at_server.is_empty()));
}

#[test]
fn h2_server_conn_handle_close_ends_the_tunnel() {
    let pushed = h2_tunnel(Closer::Server, |p| p.client_saw_close);
    let g = pushed.lock().unwrap();
    assert_eq!(g.at_client, b"from server", "sent before closing");
    assert!(g.client_saw_close);
}

#[test]
fn h3_server_conn_handle_close_ends_the_tunnel() {
    let pushed = h3_tunnel(Closer::Server, |p| p.client_saw_close);
    let g = pushed.lock().unwrap();
    assert_eq!(g.at_client, b"from server", "sent before closing");
    assert!(g.client_saw_close);
}

#[test]
fn h2_client_conn_handle_close_ends_the_tunnel() {
    let pushed = h2_tunnel(Closer::Client, |p| p.server_saw_close);
    let g = pushed.lock().unwrap();
    assert_eq!(g.at_server, b"from client", "sent before closing");
    assert!(g.server_saw_close);
}

#[test]
fn h3_client_conn_handle_close_ends_the_tunnel() {
    let pushed = h3_tunnel(Closer::Client, |p| p.server_saw_close);
    let g = pushed.lock().unwrap();
    assert_eq!(g.at_server, b"from client", "sent before closing");
    assert!(g.server_saw_close);
}

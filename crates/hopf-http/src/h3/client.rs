// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! HTTP/3 client connection and request-stream adapters.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};

use std::collections::VecDeque;

use hopf_core::{Bytes, Endpoint, LoopBuf, ProtocolHandler, WRITE_HIGH_WATER};
use hopf_quic::{
    connect_quic_hooks, DatagramDecode, QuicClientConfig, QuicConnApi, QuicConnection,
    QuicDriverHandle, StreamId, StreamKey,
};

use crate::tunnel::{stream_handle, TunnelSink};
use crate::{
    ClientHandler, ClientHandlerFactory, ClientRequestHandle, ClientWritableCallback, ClientWriter,
    ClientWriterTask, Headers, HttpLimits, ProtocolUpgradeHandler,
};

use super::endpoint::{decode_h3_datagram, H3PeerState, H3UniStream};
use super::{frame, message_body, qpack, stream_phase, H3FrameHandler, H3Parser};

/// Client-initiated stream factories queued to be opened on a live H3
/// connection — FIFO: each [`QuicConnApi::open_bi`] call recorded by
/// [`H3ClientConnection::drain_pending_opens`] is matched, in order, to the
/// next `accept_bi` call the driver makes for it (see
/// [`crate::client::h3_session`] for the multi-request session that
/// populates this from outside the driver thread).
pub(crate) type PendingOpens = Arc<Mutex<std::collections::VecDeque<Arc<dyn ClientHandlerFactory>>>>;
/// One-shot signal of how the QUIC handshake came out: `Ok` once it has
/// completed (see [`H3ClientConnection::connected`]), or why the connection
/// ended without that.
pub(crate) type OnReady = Arc<Mutex<Option<Box<dyn FnOnce(io::Result<()>) + Send>>>>;

/// HTTP/3 client connection installed in the QUIC hooks driver.
pub struct H3ClientConnection {
    limits: HttpLimits,
    peer_state: Arc<Mutex<H3PeerState>>,
    qpack: Arc<qpack::H3Qpack>,
    qpack_encoder_stream_key: Option<StreamKey>,
    qpack_decoder_stream_key: Option<StreamKey>,
    pending_opens: PendingOpens,
    on_ready: OnReady,
}

impl H3ClientConnection {
    /// Create an HTTP/3 client connection that eagerly opens exactly one
    /// request stream once connected, driving it from `factory` — the
    /// shape every existing caller ([`connect_h3`]) still wants. For a
    /// connection whose requests are decided over time (a session issuing
    /// many sequential requests), see `connect_h3_session`.
    pub fn new(factory: Arc<dyn ClientHandlerFactory>, limits: HttpLimits) -> Self {
        let pending_opens: PendingOpens = Arc::new(Mutex::new(std::collections::VecDeque::from([factory])));
        Self::with_shared_state(pending_opens, Arc::new(Mutex::new(None)), limits)
    }

    pub(crate) fn with_shared_state(pending_opens: PendingOpens, on_ready: OnReady, limits: HttpLimits) -> Self {
        Self {
            limits,
            peer_state: Arc::new(Mutex::new(H3PeerState::default())),
            qpack: Arc::new(qpack::H3Qpack::new()),
            qpack_encoder_stream_key: None,
            qpack_decoder_stream_key: None,
            pending_opens,
            on_ready,
        }
    }

    /// Record one `open_bi` per factory currently queued (whatever's
    /// queued *now* — anything pushed after this call waits for the next
    /// `drive` tick, prompted via [`hopf_quic::QuicDriverHandle::poke_hooks`]).
    /// `hopf-quic`'s driver attaches each recorded open to the next
    /// [`Self::accept_bi`] call it makes for this connection, in the same
    /// order, so factories are handed out FIFO.
    fn drain_pending_opens(&mut self, api: &mut dyn QuicConnApi) {
        // RFC 9114 §5.2: after a peer GOAWAY, MUST NOT initiate new requests.
        if self.peer_state.lock().unwrap().goaway_received.is_some() {
            return;
        }
        let count = self.pending_opens.lock().unwrap().len();
        for _ in 0..count {
            let _ = api.open_bi();
        }
    }

    /// Write any QPACK instruction bytes queued since the last flush onto
    /// our own encoder/decoder uni streams — the only opportunity to do so
    /// outside `connected()` (see [`hopf_quic::QuicConnection::drive`]).
    fn flush_qpack(&self, api: &mut dyn QuicConnApi) {
        let (enc, dec) = self.qpack.take_pending();
        if let (Some(key), false) = (self.qpack_encoder_stream_key, enc.is_empty()) {
            api.write(key, &enc);
        }
        if let (Some(key), false) = (self.qpack_decoder_stream_key, dec.is_empty()) {
            api.write(key, &dec);
        }
    }
}

impl QuicConnection for H3ClientConnection {
    fn connected(&mut self, api: &mut dyn QuicConnApi) {
        if let Some(stream) = api.open_uni() {
            let mut bytes = vec![0x00];
            frame::write_settings(
                &mut bytes,
                qpack::MAX_TABLE_CAPACITY as u64,
                0, // SETTINGS_QPACK_BLOCKED_STREAMS — non-blocking encoder
                frame::DEFAULT_MAX_FIELD_SECTION_SIZE,
            );
            api.write(stream, &bytes);
        }
        if let Some(stream) = api.open_uni() {
            api.write(stream, &[0x02]); // QPACK encoder stream type
            self.qpack_encoder_stream_key = Some(stream);
        }
        if let Some(stream) = api.open_uni() {
            api.write(stream, &[0x03]); // QPACK decoder stream type
            self.qpack_decoder_stream_key = Some(stream);
        }
        self.flush_qpack(api);
        // Request stream(s) — whatever's queued so far (the single seed
        // factory for [`Self::new`]'s callers, or nothing yet for a
        // session that hasn't issued its first request).
        self.drain_pending_opens(api);
        let on_ready = self.on_ready.lock().unwrap().take();
        if let Some(cb) = on_ready {
            cb(Ok(()));
        }
    }

    fn lost(&mut self, err: &io::Error) {
        let on_ready = self.on_ready.lock().unwrap().take();
        if let Some(cb) = on_ready {
            cb(Err(io::Error::new(err.kind(), err.to_string())));
        }
        // Requests that never got a stream: nothing else will tell them.
        let waiting = std::mem::take(&mut *self.pending_opens.lock().unwrap());
        for factory in waiting {
            factory.create_handler().request_failed(&mut NullClientWriter(None), err);
        }
    }

    fn accept_bi(&mut self, stream_id: StreamId) -> Box<dyn ProtocolHandler> {
        // RFC 9114: clients MUST NOT accept server-initiated bidirectional
        // streams (IDs where stream_id % 4 == 1).
        if !stream_id.is_client_bidi() {
            return Box::new(RejectServerInitiatedBiStream);
        }
        let factory = self
            .pending_opens
            .lock()
            .unwrap()
            .pop_front()
            .expect("accept_bi called without a matching queued factory — drain_pending_opens/open_bi calls must stay 1:1 with queued factories");
        Box::new(H3ClientStream::new(
            factory,
            self.limits,
            stream_id.as_u64(),
            Arc::clone(&self.qpack),
            Arc::clone(&self.peer_state),
        ))
    }

    fn accept_uni(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
        Box::new(H3UniStream::new(Arc::clone(&self.peer_state), Arc::clone(&self.qpack), true))
    }

    fn drive(&mut self, api: &mut dyn QuicConnApi) {
        self.flush_qpack(api);
        self.drain_pending_opens(api);
    }

    fn decode_datagram(&mut self, data: &[u8]) -> DatagramDecode {
        decode_h3_datagram(&self.peer_state, data)
    }
}

/// Dial an HTTP/3 peer (ALPN `h3`), eagerly opening exactly one request
/// stream driven by `factory` once connected.
pub fn connect_h3(
    addr: SocketAddr,
    client_config: Arc<QuicClientConfig>,
    server_name: impl Into<String>,
    factory: Arc<dyn ClientHandlerFactory>,
    limits: HttpLimits,
) -> io::Result<QuicDriverHandle> {
    let connection_factory = Arc::new(move || {
        Box::new(H3ClientConnection::new(Arc::clone(&factory), limits)) as Box<dyn QuicConnection>
    });
    connect_quic_hooks(addr, client_config, server_name, connection_factory)
}

/// Dial an HTTP/3 peer for session-based use, where the caller decides
/// requests over time rather than eagerly at connect time (see
/// [`crate::client::h3_session::H3HttpClientSession`]).
///
/// No stream is opened here — the caller pushes factories onto the
/// returned queue and calls [`QuicDriverHandle::poke_hooks`] each time
/// (the connection may not even be established yet; queued factories are
/// opened once it is, same as [`connect_h3`]'s single eager stream).
/// `on_ready` fires exactly once, from the driver thread: with `Ok` when the
/// QUIC/TLS handshake completes, the caller's cue that issuing requests is
/// now meaningful (nothing stops it earlier either, they would wait in the
/// queue), or with the reason if the connection ends without that.
pub(crate) fn connect_h3_session(
    addr: SocketAddr,
    client_config: Arc<QuicClientConfig>,
    server_name: impl Into<String>,
    limits: HttpLimits,
    on_ready: Box<dyn FnOnce(io::Result<()>) + Send>,
) -> io::Result<(QuicDriverHandle, PendingOpens)> {
    let pending_opens: PendingOpens = Arc::new(Mutex::new(std::collections::VecDeque::new()));
    let pending_opens2 = Arc::clone(&pending_opens);
    let on_ready_slot: OnReady = Arc::new(Mutex::new(Some(on_ready)));
    let handle = connect_quic_hooks(
        addr,
        client_config,
        server_name,
        Arc::new(move || {
            Box::new(H3ClientConnection::with_shared_state(
                Arc::clone(&pending_opens2),
                Arc::clone(&on_ready_slot),
                limits,
            )) as Box<dyn QuicConnection>
        }),
    )?;
    Ok((handle, pending_opens))
}

/// The request as written during [`ClientHandler::start`]: its headers and
/// trailers are held until it is sent, its body goes into the request's
/// shared state like any other write.
struct H3ClientWriter {
    request_headers: Option<Headers>,
    trailers: Option<Headers>,
    done: bool,
    /// Request side for writes after `start` (see [`ClientRequestHandle`]).
    control: Arc<H3ClientRequestControl>,
}

/// Outbound request held while waiting for peer SETTINGS so Extended
/// CONNECT can consult [`H3PeerState::peer_enable_connect_protocol`].
struct PendingOutbound {
    headers: Headers,
    trailers: Option<Headers>,
    done: bool,
}

/// True when this is Extended CONNECT (`CONNECT` + `:protocol`, RFC 9220).
fn is_extended_connect(headers: &Headers) -> bool {
    headers
        .get(":method")
        .is_some_and(|m| m.eq_ignore_ascii_case("CONNECT"))
        && headers.get(":protocol").is_some()
}

const EXTENDED_CONNECT_NOT_ENABLED: &str =
    "peer does not support Extended CONNECT (RFC 9220): SETTINGS_ENABLE_CONNECT_PROTOCOL was not advertised";

/// Shared state of one request's side for writes made after
/// [`ClientHandler::start`] through a [`ClientRequestHandle`], applied by
/// the stream when the connection is next poked.
struct H3ClientRequestControl {
    conn: Mutex<hopf_core::ConnHandle>,
    shared: Mutex<H3ClientRequestShared>,
}

struct H3ClientRequestShared {
    /// Written and not yet sent, by reference as it was given.
    body: VecDeque<Bytes>,
    body_len: usize,
    /// How much the stream could take at its last pass, before what is in
    /// `body`.
    room: usize,
    /// Run once there is room to write more body.
    writable: Option<ClientWritableCallback>,
    /// Sent after the body, once the request ends.
    trailers: Option<Headers>,
    end: bool,
    cancel: bool,
    /// Set once the stream has switched to an upgraded tunnel.
    tunnel: bool,
    /// A tunnel's write-ready callback and the handle it runs through.
    tunnel_ready: Option<(hopf_core::WriteReadyCallback, hopf_core::ConnHandle)>,
    /// The handler has asked for the response body to be held back.
    body_paused: bool,
}

impl Default for H3ClientRequestShared {
    fn default() -> Self {
        Self {
            body: VecDeque::new(),
            body_len: 0,
            room: WRITE_HIGH_WATER,
            writable: None,
            trailers: None,
            end: false,
            cancel: false,
            tunnel: false,
            tunnel_ready: None,
            body_paused: false,
        }
    }
}

impl H3ClientRequestShared {
    /// Take what fits of `data` into the queue.
    fn take_body(&mut self, data: &mut Bytes) {
        if data.is_empty() {
            return;
        }
        if self.end || self.cancel {
            // The request is over: nothing goes out and nothing waits.
            data.clear();
            return;
        }
        let n = data.len().min(self.room.saturating_sub(self.body_len));
        if n == 0 {
            return;
        }
        self.body_len += n;
        self.body.push_back(data.split_to(n));
    }
}

/// The tunnel side of a client stream's [`hopf_core::ConnHandle`].
#[derive(Clone)]
struct H3ClientSink {
    control: Weak<H3ClientRequestControl>,
    stream: hopf_core::ConnHandle,
}

impl H3ClientSink {
    fn update(&self, change: impl FnOnce(&mut H3ClientRequestShared)) {
        let Some(control) = self.control.upgrade() else {
            return;
        };
        {
            let mut shared = control.shared.lock().unwrap();
            if shared.end {
                return;
            }
            change(&mut shared);
        }
        self.stream.poke();
    }
}

impl TunnelSink for H3ClientSink {
    fn is_tunnel(&self) -> bool {
        self.control
            .upgrade()
            .is_some_and(|c| c.shared.lock().unwrap().tunnel)
    }

    fn write(&self, data: &[u8]) {
        self.update(|shared| {
            shared.body_len += data.len();
            shared.body.push_back(Bytes::copy_from_slice(data));
        });
    }

    fn write_room(&self, connection_room: usize) -> usize {
        self.control.upgrade().map_or(0, |c| {
            let shared = c.shared.lock().unwrap();
            shared.room.saturating_sub(shared.body_len).min(connection_room)
        })
    }

    fn on_write_ready(
        &self,
        handle: &hopf_core::ConnHandle,
        callback: Option<hopf_core::WriteReadyCallback>,
        _connection: &mut dyn Endpoint,
    ) {
        let Some(control) = self.control.upgrade() else {
            return;
        };
        control.shared.lock().unwrap().tunnel_ready = callback.map(|cb| (cb, handle.clone()));
        // The pass that runs it is the stream's own.
        self.stream.poke();
    }

    fn finish(&self) {
        self.update(|shared| shared.end = true);
    }

    fn close_request(&self, endpoint: &mut dyn Endpoint) {
        endpoint.close();
    }
}

impl H3ClientRequestControl {
    fn new(stream: hopf_core::ConnHandle) -> Arc<Self> {
        Arc::new_cyclic(|control| {
            let sink = H3ClientSink {
                control: control.clone(),
                stream: stream.clone(),
            };
            Self {
                conn: Mutex::new(stream_handle(stream, sink)),
                shared: Mutex::new(H3ClientRequestShared::default()),
            }
        })
    }

    fn conn_handle(&self) -> hopf_core::ConnHandle {
        self.conn.lock().unwrap().clone()
    }

    /// Hold back the response body (`true`) or let it come again. A resume
    /// has the stream run, to deliver what was held and read on.
    fn hold_body(&self, paused: bool) {
        self.shared.lock().unwrap().body_paused = paused;
        if !paused {
            self.conn_handle().poke();
        }
    }

    fn handle(self: &Arc<Self>) -> ClientRequestHandle {
        let control = Arc::clone(self);
        let held = Arc::clone(self);
        ClientRequestHandle::from_runner(
            self.conn_handle(),
            Arc::new(move |task: ClientWriterTask| {
                let control = Arc::clone(&control);
                let conn = control.conn_handle();
                conn.execute(Box::new(move || {
                    let mut writer = H3ClientSessionWriter { control: Arc::clone(&control) };
                    task(&mut writer);
                    control.conn_handle().poke();
                }));
            }),
        )
        .with_body_hold(Arc::new(move |paused| held.hold_body(paused)))
    }
}

/// The writer a deferred request task gets.
struct H3ClientSessionWriter {
    control: Arc<H3ClientRequestControl>,
}

impl ClientWriter for H3ClientSessionWriter {
    fn headers(&mut self, _: Headers) {}
    fn start_request_body(&mut self) {}
    fn body_content(&mut self, data: &mut Bytes) {
        self.control.shared.lock().unwrap().take_body(data);
    }
    fn on_writable(&mut self, callback: ClientWritableCallback) {
        self.control.shared.lock().unwrap().writable = Some(callback);
    }
    fn end_message(&mut self) {
        let mut shared = self.control.shared.lock().unwrap();
        shared.end = true;
        shared.writable = None;
    }
    fn cancel(&mut self) {
        let mut shared = self.control.shared.lock().unwrap();
        shared.cancel = true;
        shared.writable = None;
    }
    fn pause_body(&mut self) {
        self.control.hold_body(true);
    }
    fn resume_body(&mut self) {
        self.control.hold_body(false);
    }
    fn version(&self) -> crate::version::HttpVersion {
        crate::version::HttpVersion::Http3
    }
    fn conn_handle(&self) -> hopf_core::ConnHandle {
        self.control.conn_handle()
    }
    fn request_handle(&self) -> ClientRequestHandle {
        self.control.handle()
    }
}

impl H3ClientWriter {
    fn new(control: Arc<H3ClientRequestControl>) -> Self {
        Self {
            request_headers: None,
            trailers: None,
            done: false,
            control,
        }
    }
}

impl ClientWriter for H3ClientWriter {
    fn headers(&mut self, mut headers: Headers) {
        if !headers.contains(":scheme") {
            headers.add_pseudo(":scheme", "https");
        }
        if !headers.contains(":authority") {
            if let Some(host) = headers.get("host").map(|s| s.to_string()) {
                headers.add_pseudo(":authority", host);
            }
        }
        // H3 has no connection-specific fields at all (RFC 9114 §4.2) and
        // no equivalent of H2's client-initiated graceful shutdown to act
        // on `Connection: close` with — the caller building the request
        // has no reason to know that, so this just quietly disappears
        // rather than reaching the wire as a protocol violation.
        crate::utils::strip_connection_specific_request_headers(&mut headers);
        self.request_headers = Some(headers);
    }

    fn start_request_body(&mut self) {}

    fn body_content(&mut self, data: &mut Bytes) {
        self.control.shared.lock().unwrap().take_body(data);
    }

    fn on_writable(&mut self, callback: ClientWritableCallback) {
        self.control.shared.lock().unwrap().writable = Some(callback);
    }

    fn trailers(&mut self, headers: Headers) {
        self.trailers = Some(headers);
        self.done = true;
    }

    fn end_message(&mut self) {
        self.done = true;
        self.control.shared.lock().unwrap().writable = None;
    }

    fn pause_body(&mut self) {
        self.control.hold_body(true);
    }

    fn resume_body(&mut self) {
        self.control.hold_body(false);
    }

    fn version(&self) -> crate::version::HttpVersion {
        crate::version::HttpVersion::Http3
    }

    fn conn_handle(&self) -> hopf_core::ConnHandle {
        self.control.conn_handle()
    }

    fn request_handle(&self) -> ClientRequestHandle {
        self.control.handle()
    }
}

/// [`ClientWriter`] passed to response callbacks: the request is no longer
/// written through it (use the request handle for that), but the response
/// body can be held back and released through it. A request that has failed
/// has no stream to hold back, hence `None`.
struct NullClientWriter(Option<Arc<H3ClientRequestControl>>);

impl ClientWriter for NullClientWriter {
    fn headers(&mut self, _: Headers) {}
    fn start_request_body(&mut self) {}
    fn body_content(&mut self, data: &mut Bytes) {
        data.clear();
    }
    fn on_writable(&mut self, _: ClientWritableCallback) {}
    fn end_message(&mut self) {}
    fn pause_body(&mut self) {
        if let Some(control) = &self.0 {
            control.hold_body(true);
        }
    }
    fn resume_body(&mut self) {
        if let Some(control) = &self.0 {
            control.hold_body(false);
        }
    }

    fn version(&self) -> crate::version::HttpVersion {
        crate::version::HttpVersion::Http3
    }

    fn conn_handle(&self) -> hopf_core::ConnHandle {
        // Only reached for a request that's already failed/completed — not
        // a meaningful connection to hand out; see
        // `ClientWriter::conn_handle`'s own doc comment.
        hopf_core::ConnHandle::from_execute(Arc::new(|task| task()))
    }
}

/// [`ClientWriter`] passed to
/// [`ClientHandler::switching_protocols`](crate::stream::ClientHandler::switching_protocols)
/// on a client stream — the request is already fully sent by this point, so
/// everything except [`ClientWriter::upgrade`] is a no-op.
struct H3ClientUpgradeWriter<'a> {
    pending: &'a mut Option<Box<dyn ProtocolUpgradeHandler>>,
    conn: hopf_core::ConnHandle,
}

impl ClientWriter for H3ClientUpgradeWriter<'_> {
    fn headers(&mut self, _: Headers) {}
    fn start_request_body(&mut self) {}
    fn body_content(&mut self, data: &mut Bytes) {
        data.clear();
    }
    fn on_writable(&mut self, _: ClientWritableCallback) {}
    fn end_message(&mut self) {}
    fn pause_body(&mut self) {}
    fn resume_body(&mut self) {}

    fn upgrade(&mut self, handler: Box<dyn ProtocolUpgradeHandler>) -> bool {
        if self.pending.is_some() {
            return false;
        }
        *self.pending = Some(handler);
        true
    }

    fn version(&self) -> crate::version::HttpVersion {
        crate::version::HttpVersion::Http3
    }

    fn conn_handle(&self) -> hopf_core::ConnHandle {
        self.conn.clone()
    }
}

/// Validate a response header list's `:status` pseudo-header (RFC 9114
/// §4.3.2): present, first, and a well-formed 3-digit numeric value. No
/// other pseudo-header is legal in a response.
fn validate_response_status(pairs: &[(String, String)]) -> Result<(), ()> {
    let mut iter = pairs.iter();
    let Some((name, value)) = iter.next() else {
        return Err(());
    };
    if name != ":status" {
        return Err(());
    }
    if value.len() != 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    if iter.any(|(n, _)| n.starts_with(':')) {
        return Err(());
    }
    Ok(())
}

/// Rejects server-initiated bidirectional streams on an HTTP/3 client.
struct RejectServerInitiatedBiStream;

impl ProtocolHandler for RejectServerInitiatedBiStream {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        endpoint.close_connection(frame::H3_STREAM_CREATION_ERROR);
    }

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut LoopBuf) {
        buf.advance(buf.len());
        endpoint.close_connection(frame::H3_STREAM_CREATION_ERROR);
    }

    fn disconnected(&mut self, _: &mut dyn Endpoint) {}
    fn error(&mut self, _: &mut dyn Endpoint, _: &io::Error) {}
}

/// One outbound H3 request / inbound response on a bidirectional QUIC stream.
struct H3ClientStream {
    factory: Arc<dyn ClientHandlerFactory>,
    limits: HttpLimits,
    stream_id: u64,
    qpack: Arc<qpack::H3Qpack>,
    peer_state: Arc<Mutex<H3PeerState>>,
    parser: H3Parser,
    handler: Option<Box<dyn ClientHandler>>,
    response_headers_received: bool,
    response_body_started: bool,
    started: bool,
    /// Set when the response HEADERS failed `:status` validation — checked
    /// in `receive()`'s tail, where an `Endpoint` is available to abort
    /// the stream.
    malformed: bool,
    /// The handler has been told how the request ended: it is told once.
    settled: bool,
    /// Set when a HEADERS payload failed to QPACK-decode — checked in
    /// `receive()`'s tail, where an `Endpoint` is available to close the
    /// connection (RFC 9204 §4.5.1: `QPACK_DECOMPRESSION_FAILED`).
    qpack_error: bool,
    /// Oversized response field section — stream error `H3_EXCESSIVE_LOAD`.
    excessive_load: bool,
    /// Connection-level frame violations (e.g. unsolicited PUSH_PROMISE).
    connection_error: Option<u32>,
    /// Outbound request deferred until peer SETTINGS makes
    /// `peer_enable_connect_protocol` known (Extended CONNECT only).
    pending_outbound: Option<PendingOutbound>,
    body_tracker: message_body::MessageBodyTracker,
    message_phase: stream_phase::StreamMessagePhase,
    /// Whether the outbound request was Extended CONNECT (RFC 8441/9220) —
    /// only such a request's first `2xx` response is treated as a protocol
    /// switch rather than an ordinary response.
    is_extended_connect: bool,
    /// Installed once the app calls `ClientWriter::upgrade` from
    /// `switching_protocols` — subsequent DATA frames (and native QUIC
    /// datagrams) on this stream go to it instead of `handler`.
    upgraded: Option<Box<dyn ProtocolUpgradeHandler>>,
    /// What the stream could take when it was last offered input, for an
    /// upgraded handler.
    upgrade_room: usize,
    /// Whether the upgraded stream carries Capsule Protocol framing (RFC
    /// 9297 §3.4) rather than raw DATA-frame bytes.
    capsule_mode: bool,
    capsule_parser: crate::capsule::CapsuleParser,
    /// See [`ClientWriter::conn_handle`] — a synchronous no-op handle until
    /// [`ProtocolHandler::connected`] binds the real one.
    conn: hopf_core::ConnHandle,
    /// Request side for writes after `start`, once the request started.
    request_control: Option<Arc<H3ClientRequestControl>>,
    /// The request's HEADERS have gone out, so its body may follow.
    request_sent: bool,
    /// The request has been ended on the stream.
    request_ended: bool,
    /// Response body held back while the handler has it paused: no more
    /// than the QUIC stream's flow-control window, since the stream is not
    /// read meanwhile.
    paused_body: Vec<u8>,
    /// The QUIC stream is not being read, to hold the peer back.
    read_held: bool,
}

impl Drop for H3ClientStream {
    /// A stream that is gone is not waiting for room, and writes to it from
    /// then on go nowhere.
    fn drop(&mut self) {
        if let Some(control) = &self.request_control {
            let mut shared = control.shared.lock().unwrap();
            shared.writable = None;
            shared.tunnel_ready = None;
            shared.end = true;
        }
    }
}

impl H3ClientStream {
    fn new(
        factory: Arc<dyn ClientHandlerFactory>,
        limits: HttpLimits,
        stream_id: u64,
        qpack: Arc<qpack::H3Qpack>,
        peer_state: Arc<Mutex<H3PeerState>>,
    ) -> Self {
        Self {
            factory,
            limits,
            stream_id,
            qpack,
            peer_state,
            parser: H3Parser::new(),
            handler: None,
            response_headers_received: false,
            response_body_started: false,
            started: false,
            malformed: false,
            settled: false,
            qpack_error: false,
            excessive_load: false,
            connection_error: None,
            pending_outbound: None,
            body_tracker: message_body::MessageBodyTracker::default(),
            message_phase: stream_phase::StreamMessagePhase::default(),
            is_extended_connect: false,
            upgraded: None,
            upgrade_room: 0,
            capsule_mode: false,
            capsule_parser: crate::capsule::CapsuleParser::new(),
            conn: hopf_core::ConnHandle::from_execute(Arc::new(|task| task())),
            request_control: None,
            request_sent: false,
            request_ended: false,
            paused_body: Vec::new(),
            read_held: false,
        }
    }

    /// Apply what has been written to the request, by `start` or by a
    /// deferred task through its [`ClientRequestHandle`]: send the body as
    /// the stream will take it, then the trailers and the end, or reset the
    /// stream. Returns whether the stream was reset.
    fn flush_deferred_request_writes(&mut self, endpoint: &mut dyn Endpoint) -> bool {
        let Some(control) = self.request_control.clone() else {
            return false;
        };
        if control.shared.lock().unwrap().cancel {
            self.request_control = None;
            endpoint.abort(frame::H3_REQUEST_CANCELLED);
            return true;
        }
        if self.request_sent {
            self.pump_request(&control, endpoint, true);
        }
        false
    }

    /// Send what the request has queued as far as the stream will take it,
    /// tell the handler how much more it may write, let it write if there
    /// is room, and ask to be woken when there is none and it is waiting.
    /// A callback that registers another leaves it for the next turn, so
    /// one that never fills its room cannot hold the stream here.
    fn pump_request(
        &mut self,
        control: &Arc<H3ClientRequestControl>,
        endpoint: &mut dyn Endpoint,
        may_run: bool,
    ) {
        if self.request_ended {
            return;
        }
        self.send_request(control, endpoint);
        if self.request_ended {
            return;
        }
        let stream_room = endpoint.write_room();
        let (ready, tunnel, room, waiting) = {
            let mut shared = control.shared.lock().unwrap();
            shared.room = stream_room.saturating_sub(shared.body_len);
            let room = shared.room;
            let ready = if room > 0 && may_run { shared.writable.take() } else { None };
            let tunnel = if room > 0 && may_run { shared.tunnel_ready.take() } else { None };
            let waiting =
                shared.body_len > 0 || shared.writable.is_some() || shared.tunnel_ready.is_some();
            (ready, tunnel, room, waiting)
        };
        if let Some((callback, handle)) = tunnel {
            // On a turn of its own, through the stream's endpoint.
            handle.with_endpoint(move |endpoint| callback(endpoint));
        }
        if let Some(callback) = ready {
            callback(&mut H3ClientSessionWriter { control: Arc::clone(control) });
            // What it wrote goes out now; it is not run again in this pass.
            self.pump_request(control, endpoint, false);
            return;
        }
        if !waiting {
            return;
        }
        if room > 0 {
            // Room there is already, for a callback registered during this
            // pass.
            let registered = {
                let shared = control.shared.lock().unwrap();
                shared.writable.is_some() || shared.tunnel_ready.is_some()
            };
            if registered && !may_run {
                endpoint.handle().poke();
            }
        } else if stream_room == 0 {
            endpoint.on_write_ready(Some(Box::new(|endpoint| endpoint.poke_handler())));
        }
    }

    /// Send as much of the queued body as the stream will take, as one DATA
    /// frame whose payload is the queued buffers themselves, then the
    /// trailers and the end once none is left.
    fn send_request(&mut self, control: &Arc<H3ClientRequestControl>, endpoint: &mut dyn Endpoint) {
        let (trailers, end) = {
            let mut shared = control.shared.lock().unwrap();
            let n = shared.body_len.min(endpoint.write_room());
            if n > 0 {
                let mut header = Vec::with_capacity(9);
                frame::write_data_header(&mut header, n);
                endpoint.send(&header);
                let mut left = n;
                while left > 0 {
                    let Some(front) = shared.body.front_mut() else {
                        break;
                    };
                    let piece = if front.len() <= left {
                        shared.body.pop_front().unwrap_or_default()
                    } else {
                        front.split_to(left)
                    };
                    left -= piece.len();
                    shared.body_len -= piece.len();
                    endpoint.send_bytes(piece);
                }
            }
            let end = shared.body_len == 0 && shared.end;
            let trailers = if end { shared.trailers.take() } else { None };
            if end {
                shared.writable = None;
                shared.tunnel_ready = None;
            }
            (trailers, end)
        };
        if let Some(trailers) = trailers {
            let mut out = Vec::new();
            let block = self.qpack.encode_field_section(
                self.stream_id,
                trailers.iter().map(|h| (h.name.as_str(), h.value.as_str())),
            );
            frame::write_headers(&mut out, &block);
            endpoint.send(&out);
        }
        if end {
            self.request_ended = true;
            endpoint.close();
        }
    }

    fn emit_request(&mut self, endpoint: &mut dyn Endpoint, pending: &PendingOutbound) {
        let req_pairs: Vec<(String, String)> = pending
            .headers
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect();
        if crate::pseudo_headers::validate_request_pseudo_headers(&req_pairs).is_err() {
            self.fail(&io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed H3 request pseudo-headers",
            ));
            endpoint.abort(frame::H3_MESSAGE_ERROR);
            return;
        }
        if let Some(trailers) = &pending.trailers {
            let trailer_pairs: Vec<(String, String)> = trailers
                .iter()
                .map(|h| (h.name.clone(), h.value.clone()))
                .collect();
            if crate::utils::field_section_contains_pseudo_headers(&trailer_pairs) {
                self.fail(&io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed H3 request trailers: pseudo-headers forbidden",
                ));
                endpoint.abort(frame::H3_MESSAGE_ERROR);
                return;
            }
        }

        let req_size = frame::field_section_size(
            pending
                .headers
                .iter()
                .map(|h| (h.name.as_str(), h.value.as_str())),
        );
        let peer_max = self.peer_state.lock().unwrap().peer_max_field_section_size;
        if let Some(max) = peer_max {
            if req_size as u64 > max {
                self.fail(&io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request field section exceeds peer SETTINGS_MAX_FIELD_SECTION_SIZE",
                ));
                endpoint.abort(frame::H3_EXCESSIVE_LOAD);
                return;
            }
        }

        let mut out = Vec::new();
        let block = self.qpack.encode_field_section(
            self.stream_id,
            pending
                .headers
                .iter()
                .map(|h| (h.name.as_str(), h.value.as_str())),
        );
        frame::write_headers(&mut out, &block);
        endpoint.send(&out);
        self.request_sent = true;
        // Extended CONNECT has no traditional body — the tunnel data that
        // follows (Capsules, HTTP Datagrams) is written later via
        // `upgrade()`, not through the ordinary body API — so "done, no
        // body was ever streamed" must not be read as "request complete,
        // close the stream": that would FIN the tunnel before it's used.
        if let Some(control) = &self.request_control {
            let mut shared = control.shared.lock().unwrap();
            shared.trailers = pending.trailers.clone();
            if pending.done && !self.is_extended_connect {
                shared.end = true;
            }
        }
        // What was written during `start` goes out with the headers.
        if let Some(control) = self.request_control.clone() {
            self.pump_request(&control, endpoint, true);
        }
    }

    fn fail_extended_connect_disabled(&mut self) {
        self.fail(&io::Error::new(io::ErrorKind::Unsupported, EXTENDED_CONNECT_NOT_ENABLED));
    }

    fn start_request(&mut self, endpoint: &mut dyn Endpoint) {
        if self.started {
            return;
        }

        // Resume a previously deferred Extended CONNECT once SETTINGS is known.
        if self.handler.is_some() {
            if self.pending_outbound.is_none() {
                return;
            }
            let enable = self.peer_state.lock().unwrap().peer_enable_connect_protocol;
            match enable {
                None => return,
                Some(false) => {
                    self.pending_outbound = None;
                    self.started = true;
                    self.fail_extended_connect_disabled();
                    return;
                }
                Some(true) => {
                    let pending = self.pending_outbound.take().unwrap();
                    self.emit_request(endpoint, &pending);
                    self.started = true;
                    return;
                }
            }
        }

        let mut handler = self.factory.create_handler();
        let control = H3ClientRequestControl::new(self.conn.clone());
        let mut writer = H3ClientWriter::new(Arc::clone(&control));
        handler.start(&mut writer);
        self.request_control = Some(control);

        let pending = PendingOutbound {
            headers: writer.request_headers.take().unwrap_or_default(),
            trailers: writer.trailers,
            done: writer.done,
        };

        if is_extended_connect(&pending.headers) {
            self.is_extended_connect = true;
            let enable = self.peer_state.lock().unwrap().peer_enable_connect_protocol;
            match enable {
                Some(false) => {
                    self.handler = Some(handler);
                    self.started = true;
                    self.fail_extended_connect_disabled();
                    return;
                }
                None => {
                    // RFC 9220 / RFC 8441 §4: MUST NOT send Extended CONNECT
                    // before peer SETTINGS is known. Defer and poke when it arrives.
                    let handle = endpoint.handle();
                    self.peer_state
                        .lock()
                        .unwrap()
                        .settings_waiters
                        .push(Box::new(move || {
                            handle.poke();
                        }));
                    self.handler = Some(handler);
                    self.pending_outbound = Some(pending);
                    return;
                }
                Some(true) => {}
            }
        }

        self.handler = Some(handler);
        self.emit_request(endpoint, &pending);
        self.started = true;
    }

    /// Tell the handler the request failed, unless it already knows how the
    /// request ended.
    fn fail(&mut self, err: &io::Error) {
        if self.settled {
            return;
        }
        if let Some(handler) = &mut self.handler {
            self.settled = true;
            handler.request_failed(&mut NullClientWriter(None), err);
        }
    }

    fn body_paused(&self) -> bool {
        self.request_control
            .as_ref()
            .is_some_and(|c| c.shared.lock().unwrap().body_paused)
    }

    /// Hand a piece of the response body to the handler, or hold it while
    /// the handler has the body paused. What is held is delivered, in order,
    /// ahead of anything newer once it is resumed.
    fn deliver_response_body(&mut self, payload: &[u8]) {
        let paused = self.body_paused();
        let held;
        let payload = if paused || !self.paused_body.is_empty() {
            self.paused_body.extend_from_slice(payload);
            if paused {
                return;
            }
            held = std::mem::take(&mut self.paused_body);
            &held[..]
        } else {
            payload
        };
        let mut w = NullClientWriter(self.request_control.clone());
        if let Some(handler) = &mut self.handler {
            if !payload.is_empty() {
                if !self.response_body_started {
                    self.response_body_started = true;
                    handler.start_response_body(&mut w);
                }
                handler.response_body_content(&mut w, payload);
            }
        }
    }

    /// While the handler has the response body paused, stop reading the
    /// stream: QUIC then opens no more of its flow-control window, so the
    /// peer sends no more than the window it already has. Reading starts
    /// again once the body is resumed and what was held has been delivered.
    fn hold_reading(&mut self, endpoint: &mut dyn Endpoint) {
        let paused = self.body_paused();
        if paused && !self.read_held {
            self.read_held = true;
            endpoint.pause_read();
        } else if !paused && self.read_held && self.paused_body.is_empty() {
            self.read_held = false;
            endpoint.resume_read();
        }
    }

    fn finish_response(&mut self) {
        if self.settled {
            return;
        }
        let mut w = NullClientWriter(self.request_control.clone());
        if let Some(handler) = &mut self.handler {
            self.settled = true;
            if self.response_body_started {
                handler.end_response_body(&mut w);
            }
            handler.response_complete(&mut w);
        }
    }
}

impl H3FrameHandler for H3ClientStream {
    fn data_frame(&mut self, payload: &[u8]) {
        if !self.message_phase.data_allowed() {
            // RFC 9114 §4.1: DATA before response HEADERS is a connection error.
            self.connection_error
                .get_or_insert(frame::H3_FRAME_UNEXPECTED);
            return;
        }
        if self
            .body_tracker
            .add_data(payload.len() as u64)
            .is_err()
        {
            self.malformed = true;
            return;
        }
        if self.upgraded.is_some() {
            if self.capsule_mode {
                if !payload.is_empty() {
                    match self.capsule_parser.push(payload) {
                        Ok(capsules) => {
                            if let Some(up) = self.upgraded.as_mut() {
                                for c in capsules {
                                    if c.ty == crate::capsule::CAPSULE_DATAGRAM {
                                        if up.wants_datagrams() {
                                            up.datagram_received(&c.value);
                                        }
                                    } else {
                                        up.capsule_received(c.ty, &c.value);
                                    }
                                }
                            }
                        }
                        Err(()) => {
                            self.malformed = true;
                        }
                    }
                }
            } else if let Some(up) = self.upgraded.as_mut() {
                if !payload.is_empty() {
                    up.writable(self.upgrade_room);
                    up.receive(payload);
                }
            }
            return;
        }
        self.deliver_response_body(payload);
    }

    fn headers_frame(&mut self, payload: &[u8]) {
        if self.message_phase == stream_phase::StreamMessagePhase::AfterTrailers {
            self.connection_error
                .get_or_insert(frame::H3_FRAME_UNEXPECTED);
            return;
        }

        let Ok(pairs) = self.qpack.decode_field_section(self.stream_id, payload) else {
            self.qpack_error = true;
            return;
        };
        if pairs.len() > self.limits.max_header_count
            || frame::field_section_size_owned(&pairs)
                > frame::DEFAULT_MAX_FIELD_SECTION_SIZE as usize
        {
            self.excessive_load = true;
            return;
        }

        let mut w = NullClientWriter(self.request_control.clone());
        if !self.response_headers_received && validate_response_status(&pairs).is_err() {
            // RFC 9114 §4.3.2: malformed response → stream error. Tell the
            // app the request failed, then abort the stream in
            // `receive()`'s tail rather than silently hang it.
            self.fail(&io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed H3 response: missing or invalid :status",
            ));
            self.malformed = true;
            return;
        }

        // RFC 9114 §4.2: uppercase field names and connection-specific fields
        // → malformed.
        if !crate::utils::http_binary_field_names_are_lowercase(&pairs)
            || !crate::utils::http_connection_specific_fields_are_valid(&pairs)
        {
            self.fail(&io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed H3 response: invalid field name or value",
            ));
            self.malformed = true;
            return;
        }

        let mut headers = Headers::new();
        for (name, value) in &pairs {
            headers.add(name.clone(), value.clone());
        }
        if let Some(handler) = &mut self.handler {
            // RFC 9114 §4.1 / RFC 9110 §15.2: a 1xx HEADERS is an interim
            // response — never terminal, never trailers. The real final
            // response HEADERS still follows on the same stream.
            if !self.response_headers_received && (100..200).contains(&headers.status_code()) {
                if message_body::MessageBodyTracker::check_interim_no_content(&pairs).is_err()
                    || self.body_tracker.finish_message().is_err()
                {
                    self.fail(&io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed H3 response: interim response must not have content",
                    ));
                    self.malformed = true;
                    return;
                }
                handler.informational_response(&mut w, &headers);
                return;
            }
            if self.response_headers_received {
                if self.message_phase != stream_phase::StreamMessagePhase::InMessage {
                    self.connection_error
                        .get_or_insert(frame::H3_FRAME_UNEXPECTED);
                    return;
                }
                if self.body_tracker.finish_message().is_err() {
                    self.fail(&io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed H3 response: Content-Length does not match DATA",
                    ));
                    self.malformed = true;
                    return;
                }
                if crate::utils::field_section_contains_pseudo_headers(&pairs) {
                    self.fail(&io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed H3 response trailers: pseudo-headers forbidden",
                    ));
                    self.malformed = true;
                    return;
                }
                if self.response_body_started {
                    handler.end_response_body(&mut w);
                    self.response_body_started = false;
                }
                handler.response_trailers(&mut w, &headers);
                self.message_phase = self.message_phase.opened_trailers();
            } else {
                if self.message_phase != stream_phase::StreamMessagePhase::AwaitingHeaders {
                    self.connection_error
                        .get_or_insert(frame::H3_FRAME_UNEXPECTED);
                    return;
                }
                let forbid =
                    crate::utils::http_response_status_must_not_have_content(headers.status_code());
                if self.body_tracker.begin_message(&pairs, forbid).is_err() {
                    self.fail(&io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed H3 response: invalid Content-Length",
                    ));
                    self.malformed = true;
                    return;
                }
                self.response_headers_received = true;
                if self.is_extended_connect && (200..300).contains(&headers.status_code()) {
                    self.capsule_mode = crate::capsule::capsule_protocol_enabled(&headers);
                    let mut uw = H3ClientUpgradeWriter {
                        pending: &mut self.upgraded,
                        conn: match self.request_control.as_ref() {
                            Some(control) => control.conn_handle(),
                            None => self.conn.clone(),
                        },
                    };
                    handler.switching_protocols(&mut uw, &headers);
                    if self.upgraded.is_some() {
                        if let Some(control) = self.request_control.as_ref() {
                            control.shared.lock().unwrap().tunnel = true;
                        }
                    }
                } else {
                    handler.response_headers(&mut w, &headers);
                }
                self.message_phase = self.message_phase.opened_message();
            }
        }
    }

    fn settings_frame(&mut self, _: &[u8]) {
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn goaway_frame(&mut self, _: &[u8]) {
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn cancel_push_frame(&mut self, _: &[u8]) {
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn push_promise_frame(&mut self, _: &[u8]) {
        // hopf never sends MAX_PUSH_ID, so any PUSH_PROMISE is
        // H3_ID_ERROR (RFC 9114 §7.2.5).
        self.connection_error.get_or_insert(frame::H3_ID_ERROR);
    }
    fn max_push_id_frame(&mut self, _: &[u8]) {
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn reserved_http2_frame(&mut self, _: u64) {
        // RFC 9114 §7.2.8 — same on every stream type.
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn frame_error(&mut self, _: &str) {
        self.connection_error.get_or_insert(frame::H3_FRAME_ERROR);
    }
}

impl ProtocolHandler for H3ClientStream {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        self.conn = endpoint.handle();
        self.start_request(endpoint);
    }

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut LoopBuf) {
        // Resume Extended CONNECT deferred until peer SETTINGS (poke from
        // the control-stream SETTINGS waiter lands here with empty data).
        if !self.started {
            self.start_request(endpoint);
        }
        if self.flush_deferred_request_writes(endpoint) {
            buf.advance(buf.len());
            return;
        }
        if !self.paused_body.is_empty() && !self.body_paused() {
            self.deliver_response_body(&[]);
        }
        self.upgrade_room = endpoint.write_room();
        let mut parser = std::mem::take(&mut self.parser);
        parser.receive(buf, self);
        self.parser = parser;
        self.hold_reading(endpoint);
        if let Some(up) = self.upgraded.as_mut() {
            up.writable(endpoint.write_room());
            let wants_close = up.wants_close();
            let out = up.take_outbound();
            if !out.is_empty() {
                let mut framed = Vec::with_capacity(out.len() + 8);
                frame::write_data(&mut framed, &out);
                endpoint.send(&framed);
            }
            if up.wants_writable() {
                // Woken as soon as the stream has room, to run the handler again.
                endpoint.on_write_ready(Some(Box::new(|endpoint| endpoint.poke_handler())));
            }
            if wants_close {
                endpoint.close();
                return;
            }
        }
        if self.qpack_error {
            // RFC 9204 §4.5.1: a field section this decoder can't process
            // desynchronizes the whole connection's QPACK state, not just
            // this stream.
            endpoint.close_connection(frame::QPACK_DECOMPRESSION_FAILED);
            return;
        }
        if let Some(code) = self.connection_error.take() {
            endpoint.close_connection(code);
            return;
        }
        if self.excessive_load {
            self.fail(&io::Error::new(
                io::ErrorKind::InvalidData,
                "response field section exceeds SETTINGS_MAX_FIELD_SECTION_SIZE",
            ));
            endpoint.abort(frame::H3_EXCESSIVE_LOAD);
            return;
        }
        if self.malformed {
            // RFC 9114 §4.3.2: a malformed response is a stream error, not
            // a connection error — only this one request is affected.
            endpoint.abort(frame::H3_MESSAGE_ERROR);
        }
    }

    fn disconnected(&mut self, endpoint: &mut dyn Endpoint) {
        if let Some(up) = self.upgraded.as_mut() {
            up.closed();
            return;
        }
        if self.parser.mid_frame() {
            self.fail(&io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "stream ended inside a frame",
            ));
            endpoint.close_connection(frame::H3_FRAME_ERROR);
            return;
        }
        if self.body_tracker.finish_message().is_err() {
            self.malformed = true;
            self.fail(&io::Error::new(
                io::ErrorKind::ConnectionReset,
                "connection closed before the response completed",
            ));
            endpoint.abort(frame::H3_MESSAGE_ERROR);
            return;
        }
        if !self.response_headers_received {
            self.fail(&io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "stream ended with no response",
            ));
            return;
        }
        self.finish_response();
    }

    fn error(&mut self, _: &mut dyn Endpoint, err: &io::Error) {
        // Abnormal QUIC teardown replaces disconnected(): the response was
        // cut off, so the request failed.
        // RFC 9204 §4.4.2: this stream won't be acknowledged now — let the
        // peer's encoder release any dynamic-table references it held open
        // for it.
        self.qpack.cancel_stream(self.stream_id);
        if let Some(up) = self.upgraded.as_mut() {
            up.closed();
            return;
        }
        self.fail(err);
    }

    fn datagram_received(&mut self, endpoint: &mut dyn Endpoint, data: &[u8]) {
        if let Some(up) = self.upgraded.as_mut() {
            if up.wants_datagrams() {
                up.datagram_received(data);
                return;
            }
            endpoint.abort(super::datagram::H3_DATAGRAM_ERROR);
            return;
        }
        if let Some(handler) = self.handler.as_mut() {
            if handler.wants_datagrams() {
                handler.datagram_received(data);
                return;
            }
        }
        endpoint.abort(super::datagram::H3_DATAGRAM_ERROR);
    }
}

#[cfg(test)]
mod status_validation_tests {
    use super::*;
    use std::time::Duration;

    #[derive(Default)]
    struct RecordingEndpoint {
        closed: bool,
        abort_code: Option<u32>,
        close_connection_code: Option<u32>,
        sent: Vec<u8>,
        /// How much the stream can take until a test says more; `None` is
        /// all there could be.
        room: Option<usize>,
        /// A write-ready callback is registered.
        armed: bool,
        /// The stream is not being read.
        read_paused: bool,
    }
    impl Endpoint for RecordingEndpoint {
        fn write_room(&self) -> usize {
            self.room.unwrap_or(hopf_core::WRITE_HIGH_WATER)
        }
        fn send(&mut self, data: &[u8]) {
            self.sent.extend_from_slice(data);
            if let Some(room) = self.room.as_mut() {
                *room = room.saturating_sub(data.len());
            }
        }
        fn is_open(&self) -> bool {
            !self.closed
        }
        fn is_closing(&self) -> bool {
            self.closed
        }
        fn close(&mut self) {
            self.closed = true;
        }
        fn abort(&mut self, error_code: u32) {
            self.closed = true;
            self.abort_code = Some(error_code);
        }
        fn close_connection(&mut self, error_code: u32) {
            self.closed = true;
            self.close_connection_code = Some(error_code);
        }
        fn local_addr(&self) -> io::Result<hopf_core::PeerAddr> {
            unimplemented!("not exercised by these unit tests")
        }
        fn remote_addr(&self) -> io::Result<hopf_core::PeerAddr> {
            unimplemented!("not exercised by these unit tests")
        }
        fn security_info(&self) -> &hopf_core::SecurityInfo {
            unimplemented!("not exercised by these unit tests")
        }
        fn start_tls(&mut self) -> Result<(), hopf_core::StartTlsError> {
            unimplemented!("not exercised by these unit tests")
        }
        fn pause_read(&mut self) {
            self.read_paused = true;
        }
        fn resume_read(&mut self) {
            self.read_paused = false;
        }
        fn on_write_ready(&mut self, callback: Option<hopf_core::WriteReadyCallback>) {
            self.armed = callback.is_some();
        }
        fn execute(&self, _task: Box<dyn FnOnce() + Send>) {
            unimplemented!("not exercised by these unit tests")
        }
        fn schedule_timer(
            &self,
            _delay: Duration,
            _callback: Box<dyn FnOnce() + Send>,
        ) -> hopf_core::TimerHandle {
            unimplemented!("not exercised by these unit tests")
        }
        fn handle(&self) -> hopf_core::ConnHandle {
            // Task-only: poke from SETTINGS waiters is a no-op in these
            // unit tests — callers re-enter `start_request` / `receive`
            // explicitly after flipping `peer_enable_connect_protocol`.
            hopf_core::ConnHandle::from_execute(std::sync::Arc::new(|task| task()))
        }
    }

    #[derive(Default)]
    struct Recorded {
        status: Option<u16>,
        completed: usize,
        failed: usize,
        trailers: Vec<(String, String)>,
        informational_statuses: Vec<u16>,
    }

    struct RecordingHandler {
        rec: Arc<Mutex<Recorded>>,
    }
    impl ClientHandler for RecordingHandler {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "GET");
            h.set(":scheme", "https");
            h.set(":path", "/");
            h.set(":authority", "example.com");
            request.headers(h);
        }
        fn informational_response(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
            self.rec
                .lock()
                .unwrap()
                .informational_statuses
                .push(headers.status_code());
        }
        fn response_headers(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
            self.rec.lock().unwrap().status = Some(headers.status_code());
        }
        fn response_trailers(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
            let mut r = self.rec.lock().unwrap();
            for h in headers.iter() {
                r.trailers.push((h.name.clone(), h.value.clone()));
            }
        }
        fn response_complete(&mut self, _request: &mut dyn ClientWriter) {
            self.rec.lock().unwrap().completed += 1;
        }
        fn request_failed(&mut self, _request: &mut dyn ClientWriter, _err: &io::Error) {
            self.rec.lock().unwrap().failed += 1;
        }
    }

    struct RecordingFactory {
        rec: Arc<Mutex<Recorded>>,
    }
    impl ClientHandlerFactory for RecordingFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(RecordingHandler { rec: Arc::clone(&self.rec) })
        }
    }

    fn encode(pairs: &[(&str, &str)]) -> Vec<u8> {
        qpack::encode(pairs.iter().copied())
    }

    /// A stream with a handler already installed (via `start_request`, as
    /// `connected()` would do), ready to feed response HEADERS into.
    fn stream_with_recorder() -> (H3ClientStream, Arc<Mutex<Recorded>>) {
        let rec = Arc::new(Mutex::new(Recorded::default()));
        let factory: Arc<dyn ClientHandlerFactory> =
            Arc::new(RecordingFactory { rec: Arc::clone(&rec) });
        let qpack = Arc::new(qpack::H3Qpack::new());
        let mut stream = H3ClientStream::new(
            factory,
            HttpLimits::default(),
            0,
            qpack,
            Arc::new(Mutex::new(H3PeerState::default())),
        );
        let mut ep = RecordingEndpoint::default();
        stream.start_request(&mut ep);
        (stream, rec)
    }

    #[test]
    fn valid_status_dispatches_response_headers() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[(":status", "200"), ("content-type", "text/plain")]);
        stream.headers_frame(&payload);

        assert!(!stream.malformed);
        assert_eq!(rec.lock().unwrap().status, Some(200));
        assert_eq!(rec.lock().unwrap().failed, 0);
    }

    /// `Connection` (and the rest of RFC 9114 §4.2's connection-specific
    /// set) is meaningless on H3 — no half-duplex TCP-style close to
    /// signal — so it's just dropped rather than reaching the wire as a
    /// protocol violation. Unlike H2, there's no local behavior to honor
    /// it with either.
    #[test]
    fn writer_strips_connection_specific_headers() {
        let mut writer = H3ClientWriter::new(H3ClientRequestControl::new(
            hopf_core::ConnHandle::from_execute(Arc::new(|task| task())),
        ));
        let mut h = Headers::new();
        h.set(":method", "GET");
        h.set(":path", "/");
        h.set(":authority", "example.test");
        h.set("connection", "close");
        h.set("transfer-encoding", "chunked");
        writer.headers(h);

        let sent = writer.request_headers.as_ref().unwrap();
        assert!(sent.get("connection").is_none());
        assert!(sent.get("transfer-encoding").is_none());
        assert_eq!(sent.get(":method"), Some("GET"), "unrelated headers must survive untouched");
    }

    #[test]
    fn missing_status_marks_malformed_and_fails_the_request() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[("content-type", "text/plain")]);
        stream.headers_frame(&payload);

        assert!(stream.malformed);
        assert_eq!(rec.lock().unwrap().status, None, "must never dispatch a malformed response");
        assert_eq!(rec.lock().unwrap().failed, 1);

        let mut ep = RecordingEndpoint::default();
        let mut empty: &[u8] = &[];
        hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);
        assert!(ep.closed);
        assert_eq!(
            ep.abort_code,
            Some(frame::H3_MESSAGE_ERROR),
            "must be a stream error (RFC 9114 §4.3.2), not a connection-wide close"
        );
    }

    /// The peer disconnects (QUIC connection lost, stream reset, etc.)
    /// mid-response — headers announced a 5-byte body, but the connection
    /// drops before any of it (or the peer's FIN) arrives. The app must be
    /// told the request failed, not left hanging forever: a caller blocked
    /// on this request has no other signal to wait on.
    #[test]
    fn disconnect_mid_response_fails_the_request() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[(":status", "200"), ("content-length", "5")]);
        stream.headers_frame(&payload);
        assert_eq!(rec.lock().unwrap().status, Some(200), "headers alone should still dispatch normally");

        let mut ep = RecordingEndpoint::default();
        stream.disconnected(&mut ep);

        assert_eq!(
            rec.lock().unwrap().failed,
            1,
            "app handler must be told the request failed once the promised body never arrived"
        );
    }

    /// How many times the handler was told the response completed, and failed.
    fn outcome(rec: &Mutex<Recorded>) -> (usize, usize) {
        let r = rec.lock().unwrap();
        (r.completed, r.failed)
    }

    fn partial_response() -> (H3ClientStream, Arc<Mutex<Recorded>>) {
        let (mut stream, rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[(":status", "200")]));
        stream.data_frame(b"part");
        (stream, rec)
    }

    #[test]
    fn a_stream_error_fails_the_request_instead_of_completing_it() {
        let (mut stream, rec) = partial_response();
        let mut ep = RecordingEndpoint::default();
        stream.error(&mut ep, &io::Error::from(io::ErrorKind::ConnectionReset));
        assert_eq!(outcome(&rec), (0, 1));
    }

    #[test]
    fn a_fin_with_no_response_fails_the_request() {
        let (mut stream, rec) = stream_with_recorder();
        let mut ep = RecordingEndpoint::default();
        stream.disconnected(&mut ep);
        assert_eq!(outcome(&rec), (0, 1));
    }

    /// RFC 9114 section 7.1: a stream that ends inside a frame is a connection
    /// error, and what did arrive is not the whole response.
    #[test]
    fn a_response_ending_inside_a_frame_fails_the_request() {
        let (mut stream, rec) = stream_with_recorder();
        let mut bytes = Vec::new();
        frame::write_headers(&mut bytes, &encode(&[(":status", "200")]));
        let whole = bytes.len();
        frame::write_data(&mut bytes, b"0123456789");
        bytes.truncate(whole + 6);

        let mut ep = RecordingEndpoint::default();
        hopf_core::forward_slice(&mut stream, &mut ep, &mut &bytes[..]);
        stream.disconnected(&mut ep);
        assert_eq!(outcome(&rec), (0, 1));
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_ERROR));
    }

    #[test]
    fn a_completed_response_is_not_reported_again() {
        let (mut stream, rec) = partial_response();
        let mut ep = RecordingEndpoint::default();
        stream.disconnected(&mut ep);
        stream.error(&mut ep, &io::Error::from(io::ErrorKind::ConnectionReset));
        assert_eq!(outcome(&rec), (1, 0));
    }

    #[test]
    fn non_numeric_status_rejected() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[(":status", "abc")]);
        stream.headers_frame(&payload);
        assert!(stream.malformed);
        assert_eq!(rec.lock().unwrap().failed, 1);
    }

    #[test]
    fn extra_pseudo_header_in_response_rejected() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[(":status", "200"), (":path", "/")]);
        stream.headers_frame(&payload);
        assert!(stream.malformed);
        assert_eq!(rec.lock().unwrap().failed, 1);
    }

    #[test]
    fn trailers_are_not_run_through_status_validation() {
        let (mut stream, rec) = stream_with_recorder();
        let first = encode(&[(":status", "200")]);
        stream.headers_frame(&first);
        assert!(!stream.malformed);

        let trailers = encode(&[("grpc-status", "0")]);
        stream.headers_frame(&trailers);

        assert!(!stream.malformed, "trailers have no :status and must not be validated as one");
        assert_eq!(rec.lock().unwrap().trailers, vec![("grpc-status".to_string(), "0".to_string())]);
    }

    #[test]
    fn connection_specific_header_in_response_is_malformed() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[(":status", "200"), ("connection", "close")]);
        stream.headers_frame(&payload);
        assert!(stream.malformed);
        assert_eq!(rec.lock().unwrap().failed, 1);
        assert_eq!(rec.lock().unwrap().status, None);
    }

    #[test]
    fn connection_specific_field_in_response_trailers_is_malformed() {
        let (mut stream, rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[(":status", "200")]));
        stream.headers_frame(&encode(&[("transfer-encoding", "chunked")]));
        assert!(stream.malformed);
        assert_eq!(rec.lock().unwrap().failed, 1);
        assert!(rec.lock().unwrap().trailers.is_empty());
    }

    #[test]
    fn content_length_must_match_response_data_on_fin() {
        let (mut stream, rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[(":status", "200"), ("content-length", "5")]));
        stream.data_frame(b"hello");
        assert!(!stream.malformed);

        let mut ep = RecordingEndpoint::default();
        stream.disconnected(&mut ep);
        assert!(!ep.closed);
        assert_eq!(rec.lock().unwrap().status, Some(200));
    }

    #[test]
    fn short_response_body_vs_content_length_aborts_stream() {
        let (mut stream, rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[(":status", "200"), ("content-length", "5")]));
        stream.data_frame(b"hi");

        let mut ep = RecordingEndpoint::default();
        stream.disconnected(&mut ep);
        assert!(stream.malformed);
        assert!(ep.closed);
        assert_eq!(ep.abort_code, Some(frame::H3_MESSAGE_ERROR));
        assert_eq!(
            rec.lock().unwrap().failed,
            1,
            "a truncated response must reach the app as request_failed, not leave it hanging"
        );
    }

    #[test]
    fn response_204_must_not_include_data() {
        let (mut stream, rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[(":status", "204")]));
        stream.data_frame(b"x");
        assert!(stream.malformed);
        assert_eq!(rec.lock().unwrap().status, Some(204));
    }

    #[test]
    fn data_before_response_headers_is_frame_unexpected() {
        let (mut stream, rec) = stream_with_recorder();
        stream.data_frame(b"early");
        assert_eq!(rec.lock().unwrap().status, None);

        let mut ep = RecordingEndpoint::default();
        let mut empty: &[u8] = &[];
        hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
    }

    #[test]
    fn settings_on_client_stream_is_frame_unexpected() {
        let (mut stream, _rec) = stream_with_recorder();
        let mut frame_bytes = Vec::new();
        frame::write_settings(&mut frame_bytes, 0, 0, frame::DEFAULT_MAX_FIELD_SECTION_SIZE);

        let mut ep = RecordingEndpoint::default();
        let mut data: &[u8] = &frame_bytes;
        hopf_core::forward_slice(&mut stream, &mut ep, &mut data);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
    }

    #[test]
    fn third_response_headers_is_frame_unexpected() {
        let (mut stream, _rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[(":status", "200")]));
        stream.headers_frame(&encode(&[("grpc-status", "0")]));

        let mut ep = RecordingEndpoint::default();
        let third = encode(&[("grpc-message", "late")]);
        let mut data: &[u8] = &third;
        hopf_core::forward_slice(&mut stream, &mut ep, &mut data);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
    }

    /// A `100 Continue` / `103 Early Hints` HEADERS frame is surfaced via
    /// `informational_response` and does not consume the "first HEADERS"
    /// slot — the real final response still lands on `response_headers`,
    /// not `response_trailers` (RFC 9114 §4.1).
    #[test]
    fn interim_1xx_then_final_response_dispatch_correctly() {
        let (mut stream, rec) = stream_with_recorder();

        stream.headers_frame(&encode(&[(":status", "100")]));
        stream.headers_frame(&encode(&[(":status", "200"), ("content-type", "text/plain")]));

        let r = rec.lock().unwrap();
        assert_eq!(r.informational_statuses, vec![100]);
        assert_eq!(r.status, Some(200));
        assert!(r.trailers.is_empty(), "final response must not be mistaken for trailers");
        assert!(stream.response_headers_received);
    }

    /// Multiple interim responses (e.g. 103 then 100) are all surfaced
    /// before the final response.
    #[test]
    fn multiple_interim_responses_all_surfaced() {
        let (mut stream, rec) = stream_with_recorder();

        stream.headers_frame(&encode(&[(":status", "103"), ("link", "</style.css>; rel=preload")]));
        stream.headers_frame(&encode(&[(":status", "100")]));
        stream.headers_frame(&encode(&[(":status", "200")]));

        let r = rec.lock().unwrap();
        assert_eq!(r.informational_statuses, vec![103, 100]);
        assert_eq!(r.status, Some(200));
        assert!(r.trailers.is_empty());
    }

    /// A final response with no preceding 1xx is unaffected.
    #[test]
    fn no_interim_response_final_headers_then_trailers() {
        let (mut stream, rec) = stream_with_recorder();

        stream.headers_frame(&encode(&[(":status", "200")]));
        stream.headers_frame(&encode(&[("grpc-status", "0")]));

        let r = rec.lock().unwrap();
        assert!(r.informational_statuses.is_empty());
        assert_eq!(r.status, Some(200));
        assert_eq!(r.trailers, vec![("grpc-status".to_string(), "0".to_string())]);
    }

    #[test]
    fn pseudo_header_in_response_trailers_is_malformed() {
        let (mut stream, rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[(":status", "200")]));
        stream.headers_frame(&encode(&[(":status", "0")]));

        assert!(stream.malformed);
        assert!(rec.lock().unwrap().trailers.is_empty());

        let mut ep = RecordingEndpoint::default();
        let mut empty: &[u8] = &[];
        hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);
        assert_eq!(ep.abort_code, Some(frame::H3_MESSAGE_ERROR));
    }

    #[test]
    fn server_initiated_bi_stream_closes_connection() {
        let pending: PendingOpens = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let on_ready: OnReady = Arc::new(Mutex::new(None));
        let mut conn = H3ClientConnection::with_shared_state(
            pending,
            on_ready,
            HttpLimits::default(),
        );
        let mut handler = conn.accept_bi(StreamId::from_wire(1));
        let mut ep = RecordingEndpoint::default();
        handler.connected(&mut ep);
        assert_eq!(
            ep.close_connection_code,
            Some(frame::H3_STREAM_CREATION_ERROR)
        );
    }

    /// hopf never sends MAX_PUSH_ID, so PUSH_PROMISE on a request stream is
    /// a connection error of type H3_ID_ERROR (RFC 9114 §7.2.5).
    #[test]
    fn push_promise_on_request_stream_is_id_error() {
        let (mut stream, _rec) = stream_with_recorder();
        let mut ep = RecordingEndpoint::default();

        let mut bytes = Vec::new();
        frame::write_push_promise(&mut bytes, 0, b"");
        let mut data: &[u8] = &bytes;
        hopf_core::forward_slice(&mut stream, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_ID_ERROR));
    }

    /// Collects frame types and HEADERS payloads from a client-encoded request.
    #[derive(Default)]
    struct FrameLog {
        types: Vec<u64>,
        headers_payloads: Vec<Vec<u8>>,
        data: Vec<u8>,
    }
    impl H3FrameHandler for FrameLog {
        fn data_frame(&mut self, payload: &[u8]) {
            self.types.push(frame::DATA);
            self.data.extend_from_slice(payload);
        }
        fn headers_frame(&mut self, payload: &[u8]) {
            self.types.push(frame::HEADERS);
            self.headers_payloads.push(payload.to_vec());
        }
        fn settings_frame(&mut self, _: &[u8]) {}
        fn goaway_frame(&mut self, _: &[u8]) {}
        fn cancel_push_frame(&mut self, _: &[u8]) {}
        fn push_promise_frame(&mut self, _: &[u8]) {}
        fn max_push_id_frame(&mut self, _: &[u8]) {}
        fn frame_error(&mut self, msg: &str) {
            panic!("frame error: {msg}");
        }
    }

    struct TrailerSender;
    impl ClientHandler for TrailerSender {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "POST");
            h.set(":path", "/rpc");
            h.set("host", "example.com");
            request.headers(h);
            request.start_request_body();
            request.body_content(&mut Bytes::from_static(b"ping"));
            request.end_message();
            let mut t = Headers::new();
            t.set("grpc-status", "0");
            t.set("grpc-message", "ok");
            request.trailers(t);
        }
        fn response_headers(&mut self, _: &mut dyn ClientWriter, _: &Headers) {}
        fn response_complete(&mut self, _: &mut dyn ClientWriter) {}
    }

    struct TrailerFactory;
    impl ClientHandlerFactory for TrailerFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(TrailerSender)
        }
    }

    #[test]
    fn client_sends_request_trailers_as_second_headers_before_fin() {
        let factory: Arc<dyn ClientHandlerFactory> = Arc::new(TrailerFactory);
        let qpack = Arc::new(qpack::H3Qpack::new());
        let mut stream = H3ClientStream::new(
            factory,
            HttpLimits::default(),
            0,
            Arc::clone(&qpack),
            Arc::new(Mutex::new(H3PeerState::default())),
        );
        let mut ep = RecordingEndpoint::default();
        stream.start_request(&mut ep);

        assert!(ep.closed, "trailers complete the request → stream FIN");
        assert!(!ep.sent.is_empty());

        let mut log = FrameLog::default();
        let mut parser = H3Parser::new();
        let mut ring = LoopBuf::with_capacity(ep.sent.len().max(1));
        ring.extend_from_slice(&ep.sent);
        parser.receive(&mut ring, &mut log);

        assert_eq!(
            log.types,
            vec![frame::HEADERS, frame::DATA, frame::HEADERS],
            "HEADERS + DATA + trailer HEADERS"
        );
        assert_eq!(log.data, b"ping");
        assert_eq!(log.headers_payloads.len(), 2);

        let trailers = qpack
            .decode_field_section(0, &log.headers_payloads[1])
            .expect("trailer QPACK block");
        assert!(trailers.iter().any(|(n, v)| n == "grpc-status" && v == "0"));
        assert!(trailers.iter().any(|(n, v)| n == "grpc-message" && v == "ok"));
    }

    /// Extended CONNECT request builder (RFC 9220).
    struct ExtConnectFactory {
        failed: Arc<Mutex<usize>>,
    }
    impl ClientHandlerFactory for ExtConnectFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            let failed = Arc::clone(&self.failed);
            Box::new(ExtConnectCounting { failed })
        }
    }
    struct ExtConnectCounting {
        failed: Arc<Mutex<usize>>,
    }
    impl ClientHandler for ExtConnectCounting {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "CONNECT");
            h.set(":protocol", "websocket");
            h.set(":scheme", "https");
            h.set(":authority", "example.com");
            h.set(":path", "/chat");
            request.headers(h);
            request.end_message();
        }
        fn response_headers(&mut self, _: &mut dyn ClientWriter, _: &Headers) {}
        fn response_complete(&mut self, _: &mut dyn ClientWriter) {}
        fn request_failed(&mut self, _: &mut dyn ClientWriter, err: &io::Error) {
            assert!(
                err.to_string().contains("SETTINGS_ENABLE_CONNECT_PROTOCOL"),
                "unexpected failure: {err}"
            );
            *self.failed.lock().unwrap() += 1;
        }
    }

    fn ext_connect_stream(
        peer_enable: Option<bool>,
    ) -> (H3ClientStream, Arc<Mutex<usize>>, RecordingEndpoint) {
        let failed = Arc::new(Mutex::new(0usize));
        let factory: Arc<dyn ClientHandlerFactory> = Arc::new(ExtConnectFactory {
            failed: Arc::clone(&failed),
        });
        let peer_state = Arc::new(Mutex::new({
            let mut s = H3PeerState::default();
            s.peer_enable_connect_protocol = peer_enable;
            s
        }));
        let stream = H3ClientStream::new(
            factory,
            HttpLimits::default(),
            0,
            Arc::new(qpack::H3Qpack::new()),
            peer_state,
        );
        (stream, failed, RecordingEndpoint::default())
    }

    /// Issue #261: when the peer's SETTINGS omitted (or set to 0)
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL, Extended CONNECT must fail fast.
    #[test]
    fn extended_connect_rejected_when_peer_did_not_advertise() {
        let (mut stream, failed, mut ep) = ext_connect_stream(Some(false));
        stream.start_request(&mut ep);
        assert!(ep.sent.is_empty(), "must not send Extended CONNECT");
        assert_eq!(*failed.lock().unwrap(), 1);
        assert!(stream.started);
    }

    #[test]
    fn extended_connect_sent_when_peer_advertised() {
        let (mut stream, failed, mut ep) = ext_connect_stream(Some(true));
        stream.start_request(&mut ep);
        assert!(!ep.sent.is_empty(), "must send once peer advertised support");
        assert_eq!(*failed.lock().unwrap(), 0);
        assert!(stream.started);
    }

    /// Before SETTINGS, Extended CONNECT is deferred; a later SETTINGS=0 fails it.
    #[test]
    fn extended_connect_deferred_until_settings_then_rejected() {
        let (mut stream, failed, mut ep) = ext_connect_stream(None);
        stream.start_request(&mut ep);
        assert!(ep.sent.is_empty());
        assert!(!stream.started);
        assert_eq!(*failed.lock().unwrap(), 0);
        assert_eq!(stream.peer_state.lock().unwrap().settings_waiters.len(), 1);

        stream.peer_state.lock().unwrap().peer_enable_connect_protocol = Some(false);
        stream.start_request(&mut ep);
        assert!(ep.sent.is_empty());
        assert_eq!(*failed.lock().unwrap(), 1);
        assert!(stream.started);
    }

    /// Before SETTINGS, Extended CONNECT is deferred; SETTINGS=1 then sends it.
    #[test]
    fn extended_connect_deferred_until_settings_then_sent() {
        let (mut stream, failed, mut ep) = ext_connect_stream(None);
        stream.start_request(&mut ep);
        assert!(ep.sent.is_empty());
        assert!(!stream.started);

        stream.peer_state.lock().unwrap().peer_enable_connect_protocol = Some(true);
        // Simulate the SETTINGS waiter poke → empty receive.
        let mut empty: &[u8] = &[];
        hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);
        assert!(!ep.sent.is_empty());
        assert_eq!(*failed.lock().unwrap(), 0);
        assert!(stream.started);
    }

    /// Starts a request whose body stays open and parks the request handle
    /// for the test to write through after `start` returned.
    struct ParkingFactory {
        slot: Arc<Mutex<Option<ClientRequestHandle>>>,
    }
    impl ClientHandlerFactory for ParkingFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(ParkingHandler { slot: Arc::clone(&self.slot) })
        }
    }
    struct ParkingHandler {
        slot: Arc<Mutex<Option<ClientRequestHandle>>>,
    }
    impl ClientHandler for ParkingHandler {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "POST");
            h.set(":path", "/");
            h.set(":scheme", "https");
            h.set(":authority", "example.test");
            request.headers(h);
            request.start_request_body();
            *self.slot.lock().unwrap() = Some(request.request_handle());
        }
        fn response_headers(&mut self, _: &mut dyn ClientWriter, _: &Headers) {}
        fn response_complete(&mut self, _: &mut dyn ClientWriter) {}
    }

    fn started_stream() -> (H3ClientStream, RecordingEndpoint, ClientRequestHandle) {
        let slot = Arc::new(Mutex::new(None));
        let factory: Arc<dyn ClientHandlerFactory> =
            Arc::new(ParkingFactory { slot: Arc::clone(&slot) });
        let mut stream = H3ClientStream::new(
            factory,
            HttpLimits::default(),
            0,
            Arc::new(qpack::H3Qpack::new()),
            Arc::new(Mutex::new(H3PeerState::default())),
        );
        let mut ep = RecordingEndpoint::default();
        stream.start_request(&mut ep);
        let handle = slot.lock().unwrap().take().expect("start parked the request handle");
        assert!(!ep.closed, "the body is still open");
        ep.sent.clear();
        (stream, ep, handle)
    }

    #[test]
    fn body_written_through_the_handle_goes_out_when_the_stream_is_poked() {
        let (mut stream, mut ep, handle) = started_stream();

        handle.execute(|w| {
            w.body_content(&mut Bytes::from_static(b"hello"));
            w.end_message();
        });
        assert!(ep.sent.is_empty(), "nothing goes out until the stream runs");

        hopf_core::forward_slice(&mut stream, &mut ep, &mut &[][..]);

        let mut expected = Vec::new();
        frame::write_data(&mut expected, b"hello");
        assert_eq!(ep.sent, expected, "one DATA frame");
        assert!(ep.closed, "the end of the body closes the stream's send side");
        assert_eq!(ep.abort_code, None);
    }

    /// The DATA payload bytes in `sent`, and how many frames carried them.
    fn data_payload(sent: &[u8]) -> (usize, usize) {
        let (mut at, mut bytes, mut frames) = (0, 0, 0);
        while at < sent.len() {
            let (ty, n) = crate::varint::decode(&sent[at..]).expect("frame type");
            at += n;
            let (len, n) = crate::varint::decode(&sent[at..]).expect("frame length");
            at += n + len as usize;
            if ty == 0 {
                bytes += len as usize;
                frames += 1;
            }
        }
        (bytes, frames)
    }

    /// A body larger than the stream will take, written through the handle,
    /// is written as the stream takes it: the writer is told what did not
    /// fit, the stream asks to be woken when it has room, and the request
    /// ends exactly once, after all of it.
    #[test]
    fn a_body_through_the_handle_is_written_as_the_stream_takes_it() {
        let (mut stream, mut ep, handle) = started_stream();
        let total = 3 * hopf_core::WRITE_HIGH_WATER + 11;
        let first = Arc::new(Mutex::new(None));
        let taken = Arc::clone(&first);
        handle.execute(move |w| {
            let mut body = Bytes::from(vec![5u8; total]);
            w.body_content(&mut body);
            *taken.lock().unwrap() = Some(total - body.len());
            w.on_writable(Box::new(move |w| crate::write_request_body(w, body)));
        });
        assert_eq!(*first.lock().unwrap(), Some(hopf_core::WRITE_HIGH_WATER), "no more than the room");

        let mut sent = 0;
        let mut rounds = 0;
        ep.room = Some(1000);
        while !ep.closed {
            hopf_core::forward_slice(&mut stream, &mut ep, &mut &[][..]);
            let (bytes, _) = data_payload(&ep.sent);
            assert!(bytes - sent <= 20_000, "more than the stream had room for: {}", bytes - sent);
            sent = bytes;
            let queued = stream.request_control.as_ref().map_or(0, |c| c.shared.lock().unwrap().body_len);
            assert!(queued <= hopf_core::WRITE_HIGH_WATER, "{queued} queued");
            if !ep.closed {
                assert!(ep.armed, "waiting for room, so asks to be woken");
                ep.armed = false;
            }
            ep.room = Some(20_000);
            rounds += 1;
            assert!(rounds < 100, "no progress after {sent} bytes");
        }
        assert_eq!(sent, total);
        assert_eq!(ep.abort_code, None);
    }

    /// The tunnel on a client stream has the room its stream has, less what
    /// it already has queued, and its write-ready callback is held back
    /// until there is some.
    #[test]
    fn a_client_tunnel_has_the_room_of_its_stream_less_what_is_queued() {
        let (mut stream, mut ep, _handle) = started_stream();
        let control = stream.request_control.clone().expect("a control");
        control.shared.lock().unwrap().tunnel = true;
        let sink = H3ClientSink {
            control: Arc::downgrade(&control),
            stream: hopf_core::ConnHandle::from_execute(Arc::new(|task| task())),
        };
        ep.room = Some(40_000);

        hopf_core::forward_slice(&mut stream, &mut ep, &mut &[][..]);
        assert_eq!(sink.write_room(hopf_core::WRITE_HIGH_WATER), 40_000);
        sink.write(&vec![3u8; 10_000]);
        assert_eq!(sink.write_room(hopf_core::WRITE_HIGH_WATER), 30_000);
        assert_eq!(sink.write_room(1000), 1000, "never more than the connection has");

        // What the stream cannot take now waits, and so does the callback.
        ep.room = Some(0);
        hopf_core::forward_slice(&mut stream, &mut ep, &mut &[][..]);
        assert_eq!(sink.write_room(hopf_core::WRITE_HIGH_WATER), 0);
        control.shared.lock().unwrap().tunnel_ready = Some((
            Box::new(|_| {}),
            hopf_core::ConnHandle::from_execute(Arc::new(|task| task())),
        ));
        hopf_core::forward_slice(&mut stream, &mut ep, &mut &[][..]);
        assert!(control.shared.lock().unwrap().tunnel_ready.is_some(), "no room, so it waits");
        assert!(ep.armed, "and the stream asks to be woken");

        ep.room = Some(40_000);
        hopf_core::forward_slice(&mut stream, &mut ep, &mut &[][..]);
        assert!(control.shared.lock().unwrap().tunnel_ready.is_none(), "room, so it was run");
    }

    /// A callback waiting for room is dropped with the stream, unrun.
    #[test]
    fn a_stream_that_goes_drops_the_callback_waiting_for_room() {
        let (mut stream, mut ep, handle) = started_stream();
        ep.room = Some(0);
        let token = Arc::new(());
        let weak = Arc::downgrade(&token);
        handle.execute(move |w| {
            let mut body = Bytes::from(vec![1u8; 4 * hopf_core::WRITE_HIGH_WATER]);
            w.body_content(&mut body);
            w.on_writable(Box::new(move |_| drop(token)));
        });
        hopf_core::forward_slice(&mut stream, &mut ep, &mut &[][..]);
        assert!(weak.upgrade().is_some(), "waiting");

        drop(stream);

        assert!(weak.upgrade().is_none(), "dropped without running");
    }

    /// Pauses the response body on each piece and records what it saw.
    struct PausingResponse {
        seen: Arc<Mutex<Vec<String>>>,
        slot: Arc<Mutex<Option<ClientRequestHandle>>>,
    }
    impl ClientHandler for PausingResponse {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "GET");
            h.set(":path", "/");
            h.set(":scheme", "https");
            h.set(":authority", "example.test");
            request.headers(h);
            request.end_message();
            *self.slot.lock().unwrap() = Some(request.request_handle());
        }
        fn response_headers(&mut self, _: &mut dyn ClientWriter, _: &Headers) {}
        fn response_body_content(&mut self, request: &mut dyn ClientWriter, data: &[u8]) {
            self.seen.lock().unwrap().push(String::from_utf8_lossy(data).into_owned());
            request.pause_body();
        }
        fn response_complete(&mut self, _: &mut dyn ClientWriter) {
            self.seen.lock().unwrap().push("complete".into());
        }
    }
    struct PausingResponseFactory {
        seen: Arc<Mutex<Vec<String>>>,
        slot: Arc<Mutex<Option<ClientRequestHandle>>>,
    }
    impl ClientHandlerFactory for PausingResponseFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(PausingResponse { seen: Arc::clone(&self.seen), slot: Arc::clone(&self.slot) })
        }
    }

    /// While the response body is paused the QUIC stream is not read, which
    /// is what holds the peer to the window it already has; what had arrived
    /// is delivered in order, and reading starts again, on resume.
    #[test]
    fn a_paused_response_body_stops_the_stream_being_read_until_resumed() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let slot = Arc::new(Mutex::new(None));
        let mut stream = H3ClientStream::new(
            Arc::new(PausingResponseFactory { seen: Arc::clone(&seen), slot: Arc::clone(&slot) }),
            HttpLimits::default(),
            0,
            Arc::new(qpack::H3Qpack::new()),
            Arc::new(Mutex::new(H3PeerState::default())),
        );
        let mut ep = RecordingEndpoint::default();
        stream.start_request(&mut ep);
        let handle = slot.lock().unwrap().take().expect("start parked the request handle");

        let mut wire = Vec::new();
        let block = qpack::encode([(":status", "200")]);
        frame::write_headers(&mut wire, &block);
        frame::write_data(&mut wire, b"abc");
        frame::write_data(&mut wire, b"def");
        hopf_core::forward_slice(&mut stream, &mut ep, &mut &wire[..]);

        assert_eq!(*seen.lock().unwrap(), ["abc"], "the rest is held");
        assert!(ep.read_paused, "the stream is not read while paused");

        handle.resume_body();
        hopf_core::forward_slice(&mut stream, &mut ep, &mut &[][..]);
        // The handler paused again on what was held, so it is read no more.
        assert_eq!(*seen.lock().unwrap(), ["abc", "def"]);
        assert!(ep.read_paused, "paused again by the handler");

        handle.resume_body();
        hopf_core::forward_slice(&mut stream, &mut ep, &mut &[][..]);
        assert!(!ep.read_paused, "reading starts again");
        stream.disconnected(&mut ep);
        assert_eq!(seen.lock().unwrap().last().map(String::as_str), Some("complete"));
    }

    #[test]
    fn cancel_through_the_handle_aborts_the_stream() {
        let (mut stream, mut ep, handle) = started_stream();

        handle.execute(|w| {
            w.body_content(&mut Bytes::from_static(b"never sent"));
            w.cancel();
        });
        hopf_core::forward_slice(&mut stream, &mut ep, &mut &[][..]);

        assert!(ep.sent.is_empty(), "{:?}", ep.sent);
        assert_eq!(ep.abort_code, Some(frame::H3_REQUEST_CANCELLED));
    }
}

#[cfg(test)]
mod goaway_enforcement_tests {
    use super::*;

    #[derive(Default)]
    struct RecordingConnApi {
        open_bi_calls: usize,
        next_key: u64,
    }
    impl QuicConnApi for RecordingConnApi {
        fn open_uni(&mut self) -> Option<StreamKey> {
            let key = StreamKey::from_raw(self.next_key);
            self.next_key += 1;
            Some(key)
        }
        fn open_bi(&mut self) -> Option<StreamKey> {
            self.open_bi_calls += 1;
            let key = StreamKey::from_raw(self.next_key);
            self.next_key += 1;
            Some(key)
        }
        fn write(&mut self, _stream_key: StreamKey, _data: &[u8]) {}
        fn finish(&mut self, _stream_key: StreamKey) {}
    }

    struct NoopFactory;
    impl ClientHandlerFactory for NoopFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            unimplemented!("not exercised")
        }
    }

    /// After a peer GOAWAY, the client must not open further request streams
    /// (RFC 9114 §5.2).
    #[test]
    fn drain_pending_opens_stops_after_goaway_received() {
        let pending: PendingOpens = Arc::new(Mutex::new(std::collections::VecDeque::from([
            Arc::new(NoopFactory) as Arc<dyn ClientHandlerFactory>,
            Arc::new(NoopFactory) as Arc<dyn ClientHandlerFactory>,
        ])));
        let mut conn =
            H3ClientConnection::with_shared_state(Arc::clone(&pending), Arc::new(Mutex::new(None)), HttpLimits::default());
        let mut api = RecordingConnApi::default();

        conn.drain_pending_opens(&mut api);
        assert_eq!(api.open_bi_calls, 2, "both queued factories open before GOAWAY");

        conn.peer_state.lock().unwrap().goaway_received = Some(0);
        // Re-queue more requests as a session would after GOAWAY.
        pending.lock().unwrap().push_back(Arc::new(NoopFactory));
        pending.lock().unwrap().push_back(Arc::new(NoopFactory));
        conn.drain_pending_opens(&mut api);
        assert_eq!(
            api.open_bi_calls, 2,
            "no further open_bi after GOAWAY received"
        );
        assert_eq!(pending.lock().unwrap().len(), 4); // 2 unmatched from first drain + 2 new
    }
}

#[cfg(test)]
mod client_upgrade_tests {
    use super::*;
    use std::time::Duration;

    #[derive(Default)]
    struct RecordingEndpoint {
        closed: bool,
        abort_code: Option<u32>,
        sent: Vec<u8>,
    }
    impl Endpoint for RecordingEndpoint {
        fn write_room(&self) -> usize {
            hopf_core::WRITE_HIGH_WATER
        }
        fn send(&mut self, data: &[u8]) {
            self.sent.extend_from_slice(data);
        }
        fn is_open(&self) -> bool {
            !self.closed
        }
        fn is_closing(&self) -> bool {
            self.closed
        }
        fn close(&mut self) {
            self.closed = true;
        }
        fn abort(&mut self, error_code: u32) {
            self.closed = true;
            self.abort_code = Some(error_code);
        }
        fn close_connection(&mut self, _error_code: u32) {
            self.closed = true;
        }
        fn local_addr(&self) -> io::Result<hopf_core::PeerAddr> {
            unimplemented!("not exercised by these unit tests")
        }
        fn remote_addr(&self) -> io::Result<hopf_core::PeerAddr> {
            unimplemented!("not exercised by these unit tests")
        }
        fn security_info(&self) -> &hopf_core::SecurityInfo {
            unimplemented!("not exercised by these unit tests")
        }
        fn start_tls(&mut self) -> Result<(), hopf_core::StartTlsError> {
            unimplemented!("not exercised by these unit tests")
        }
        fn pause_read(&mut self) {}
        fn resume_read(&mut self) {}
        fn on_write_ready(&mut self, _callback: Option<hopf_core::WriteReadyCallback>) {}
        fn execute(&self, _task: Box<dyn FnOnce() + Send>) {
            unimplemented!("not exercised by these unit tests")
        }
        fn schedule_timer(
            &self,
            _delay: Duration,
            _callback: Box<dyn FnOnce() + Send>,
        ) -> hopf_core::TimerHandle {
            unimplemented!("not exercised by these unit tests")
        }
        fn handle(&self) -> hopf_core::ConnHandle {
            hopf_core::ConnHandle::from_execute(std::sync::Arc::new(|task| task()))
        }
    }

    /// Records bytes handed to it via shared state so a test can inspect it
    /// after the handler itself has moved into a `Box<dyn
    /// ProtocolUpgradeHandler>`.
    #[derive(Default)]
    struct RecordingUpgrade {
        received: Vec<u8>,
        outbound: Vec<u8>,
        closed: bool,
    }

    struct RecordingUpgradeHandler(Arc<Mutex<RecordingUpgrade>>);

    impl ProtocolUpgradeHandler for RecordingUpgradeHandler {
        fn receive(&mut self, data: &[u8]) {
            self.0.lock().unwrap().received.extend_from_slice(data);
        }
        fn take_outbound(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.0.lock().unwrap().outbound)
        }
        fn closed(&mut self) {
            self.0.lock().unwrap().closed = true;
        }
        fn wants_datagrams(&self) -> bool {
            true
        }
        fn datagram_received(&mut self, data: &[u8]) {
            self.0.lock().unwrap().received.extend_from_slice(data);
        }
    }

    #[derive(Default)]
    struct Recorded {
        switched: bool,
        final_status: Option<u16>,
        completed: usize,
        request_failed_called: bool,
    }

    struct UpgradingHandler {
        rec: Arc<Mutex<Recorded>>,
        upgrade: Arc<Mutex<RecordingUpgrade>>,
    }
    impl ClientHandler for UpgradingHandler {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "CONNECT");
            h.set(":protocol", "connect-udp");
            h.set(":scheme", "https");
            h.set(":authority", "example.com");
            h.set(":path", "/.well-known/masque/udp/target.example/443/");
            request.headers(h);
            request.end_message();
        }
        fn switching_protocols(&mut self, request: &mut dyn ClientWriter, _headers: &Headers) {
            self.rec.lock().unwrap().switched = true;
            assert!(request.upgrade(Box::new(RecordingUpgradeHandler(Arc::clone(&self.upgrade)))));
        }
        fn response_headers(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
            self.rec.lock().unwrap().final_status = Some(headers.status_code());
        }
        fn response_complete(&mut self, _request: &mut dyn ClientWriter) {
            self.rec.lock().unwrap().completed += 1;
        }
        fn request_failed(&mut self, _request: &mut dyn ClientWriter, _err: &io::Error) {
            self.rec.lock().unwrap().request_failed_called = true;
        }
    }

    struct UpgradingFactory {
        rec: Arc<Mutex<Recorded>>,
        upgrade: Arc<Mutex<RecordingUpgrade>>,
    }
    impl ClientHandlerFactory for UpgradingFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(UpgradingHandler {
                rec: Arc::clone(&self.rec),
                upgrade: Arc::clone(&self.upgrade),
            })
        }
    }

    fn encode(pairs: &[(&str, &str)]) -> Vec<u8> {
        qpack::encode(pairs.iter().copied())
    }

    /// An Extended CONNECT stream, already sent (peer advertised
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL`), ready to feed a response into.
    fn ext_connect_stream() -> (
        H3ClientStream,
        Arc<Mutex<Recorded>>,
        Arc<Mutex<RecordingUpgrade>>,
        RecordingEndpoint,
    ) {
        let rec = Arc::new(Mutex::new(Recorded::default()));
        let upgrade = Arc::new(Mutex::new(RecordingUpgrade::default()));
        let factory: Arc<dyn ClientHandlerFactory> = Arc::new(UpgradingFactory {
            rec: Arc::clone(&rec),
            upgrade: Arc::clone(&upgrade),
        });
        let peer_state = Arc::new(Mutex::new({
            let mut s = H3PeerState::default();
            s.peer_enable_connect_protocol = Some(true);
            s
        }));
        let mut stream = H3ClientStream::new(
            factory,
            HttpLimits::default(),
            0,
            Arc::new(qpack::H3Qpack::new()),
            peer_state,
        );
        let mut ep = RecordingEndpoint::default();
        stream.start_request(&mut ep);
        assert!(stream.started);
        (stream, rec, upgrade, ep)
    }

    /// Regression test for #336: `emit_request` must not FIN its own send
    /// half just because the request never streamed a traditional body.
    /// Extended CONNECT has no traditional body — the tunnel data that
    /// follows is written later via `upgrade()`/Capsules, not through the
    /// ordinary body API — so treating "done, no body written yet" as
    /// "request complete, close the stream" kills the tunnel before it can
    /// ever be used.
    #[test]
    fn extended_connect_request_does_not_close_its_own_stream() {
        let (_stream, _rec, _upgrade, ep) = ext_connect_stream();
        assert!(
            !ep.closed,
            "emit_request must not auto-close an Extended CONNECT stream just because no body was streamed"
        );
    }

    /// A `2xx` response to an Extended CONNECT request fires
    /// `switching_protocols` (never `response_headers`/`response_complete`),
    /// and installing a [`ProtocolUpgradeHandler`] via `ClientWriter::upgrade`
    /// routes subsequent DATA frames — and native QUIC datagrams — to it
    /// instead of the original handler.
    #[test]
    fn successful_extended_connect_installs_upgrade_handler_and_relays_data() {
        let (mut stream, rec, upgrade, mut ep) = ext_connect_stream();

        stream.headers_frame(&encode(&[(":status", "200")]));

        assert!(rec.lock().unwrap().switched);
        assert!(rec.lock().unwrap().final_status.is_none(), "must not be treated as an ordinary response");
        assert_eq!(rec.lock().unwrap().completed, 0);

        stream.data_frame(b"hello from the peer");
        assert_eq!(upgrade.lock().unwrap().received, b"hello from the peer");

        // Draining outbound bytes happens in `receive()`'s tail; an empty
        // poke exercises it without needing real wire-framed input.
        upgrade.lock().unwrap().outbound = b"reply".to_vec();
        ep.sent.clear();
        let mut empty: &[u8] = &[];
        hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);
        assert!(
            ep.sent.windows(5).any(|w| w == b"reply"),
            "outbound bytes must go out as a DATA frame: {:?}",
            ep.sent
        );

        // Native QUIC datagrams also route to the upgrade handler once
        // installed, not the original `ClientHandler`.
        stream.datagram_received(&mut ep, b"dgram");
        assert_eq!(upgrade.lock().unwrap().received, b"hello from the peerdgram");
    }

    /// A non-2xx response to an Extended CONNECT request (the peer declined)
    /// is treated as an ordinary response, not a protocol switch.
    #[test]
    fn declined_extended_connect_is_an_ordinary_response() {
        let (mut stream, rec, _upgrade, _ep) = ext_connect_stream();

        stream.headers_frame(&encode(&[(":status", "403")]));

        assert!(!rec.lock().unwrap().switched);
        assert_eq!(rec.lock().unwrap().final_status, Some(403));
    }

    /// Connection teardown after a successful upgrade notifies the
    /// [`ProtocolUpgradeHandler`], not the original request handler.
    #[test]
    fn disconnection_after_upgrade_closes_the_upgrade_handler() {
        let (mut stream, rec, upgrade, mut ep) = ext_connect_stream();
        stream.headers_frame(&encode(&[(":status", "200")]));
        assert!(rec.lock().unwrap().switched);

        stream.disconnected(&mut ep);

        assert!(upgrade.lock().unwrap().closed);
        assert!(!rec.lock().unwrap().request_failed_called, "the original ClientHandler must not see request_failed once upgraded");
    }
}

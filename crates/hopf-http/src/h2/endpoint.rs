// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! HTTP/2 endpoint [`ProtocolHandler`] implementation — server and client roles.
//!
//! # Server construction
//!
//! | Scenario | Constructor |
//! |---|---|
//! | TLS ALPN `h2` | [`H2Endpoint::server`] |
//! | Cleartext prior-knowledge (preface sniffed externally) | [`H2Endpoint::server`] with `send_settings_on_connected = true` |
//! | Cleartext h2c Upgrade (101 sent, preface consumed) | [`H2Endpoint::server_after_h2c_upgrade`] |
//!
//! # Client construction
//!
//! | Scenario | Constructor |
//! |---|---|
//! | Cleartext prior-knowledge | [`H2Endpoint::client`] with `secure = false` |
//! | TLS | [`H2Endpoint::client`] with `secure = true` |
//!
//! # Not yet implemented
//!
//! - PUSH_PROMISE / server push — see TODO comments.
//!
//! RFC 7540 PRIORITY frames are ignored; RFC 9218 Extensible Prioritization
//! schedules response DATA via the `Priority` header and `PRIORITY_UPDATE`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use hopf_core::{
    Bytes, Endpoint, LoopBuf, ProtocolHandler, SecurityInfo, TimerHandle, WRITE_HIGH_WATER,
};

use super::hpack::{Decoder, Encoder};
use super::outbound::Outbound;
use super::response::{ArcH2ResponseControl, H2ResponseControl, H2SessionWriter, H2WriterShared};
use crate::headers::Headers;
use crate::tunnel::{stream_handle, TunnelSink};
use crate::limits::HttpLimits;
use crate::version::HttpVersion;
use crate::stream::{ClientRequestHandle, ClientWritableCallback, ClientWriterTask};
use crate::stream::{
    ClientHandler, ClientHandlerFactory, ClientWriter, ConnectionInfo, ProtocolUpgradeHandler,
    ServerHandler, ServerHandlerFactory, ServerResponseHandle, ServerWriter, WritableCallback,
};

use super::flow::FlowControl;
use super::frame::{
    self, ERROR_COMPRESSION_ERROR, ERROR_ENHANCE_YOUR_CALM, ERROR_FLOW_CONTROL_ERROR,
    ERROR_FRAME_SIZE_ERROR, ERROR_NO_ERROR, ERROR_PROTOCOL_ERROR, ERROR_REFUSED_STREAM,
    ERROR_SETTINGS_TIMEOUT, ERROR_STREAM_CLOSED, FLAG_END_HEADERS, FLAG_END_STREAM,
    SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_ENABLE_PUSH, SETTINGS_HEADER_TABLE_SIZE,
    SETTINGS_INITIAL_WINDOW_SIZE, SETTINGS_MAX_CONCURRENT_STREAMS, SETTINGS_MAX_FRAME_SIZE,
    SETTINGS_MAX_HEADER_LIST_SIZE, SETTINGS_NO_RFC7540_PRIORITIES,
};
use super::parser::{H2FrameHandler, H2Parser};
use crate::priority::PriorityParams;

/// 24-byte HTTP/2 client connection preface (RFC 9113 §3.4).
pub(crate) const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Default maximum frame size (bytes).
const DEFAULT_MAX_FRAME_SIZE: usize = 16_384;

/// Default maximum header list size (bytes, advisory).
const DEFAULT_MAX_HEADER_LIST_SIZE: u32 = 8_192;

/// How long to wait for the peer to ACK our initial SETTINGS frame before
/// closing with SETTINGS_TIMEOUT (RFC 9113 §6.5.3).
const SETTINGS_ACK_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Connection state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnState {
    /// Waiting for the 24-byte client connection preface.
    ExpectPreface,
    /// Preface consumed; waiting for the first (non-ACK) SETTINGS from peer.
    ExpectSettings,
    /// Normal operation.
    Open,
    /// GOAWAY sent; draining existing streams.
    GoAway,
}

// ---------------------------------------------------------------------------
// Per-stream lifecycle state (RFC 9113 §5.1, collapsed to what hopf needs
// to distinguish)
// ---------------------------------------------------------------------------

/// A stream's lifecycle relative to `server_streams`/`client_streams` and
/// `last_stream_id`, computed on demand rather than tracked separately —
/// stream IDs are monotonically increasing and never reused (RFC 9113
/// §5.1.1), so "used, now finished" (`Closed`) is fully determined by
/// comparing against `last_stream_id` without needing an ever-growing set
/// of every ID ever closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamState {
    /// This ID has never been used by the peer — receiving most frame
    /// types for it is a connection error (RFC 9113 §5.1).
    Idle,
    /// Currently tracked in `server_streams`/`client_streams`.
    Open,
    /// This ID was used and has since finished (normal completion or
    /// RST_STREAM) — late frames get a stream error (RST_STREAM
    /// STREAM_CLOSED) rather than being silently dropped or misdiagnosed
    /// as referencing a stream that was never opened.
    Closed,
}

// ---------------------------------------------------------------------------
// Role-specific state
// ---------------------------------------------------------------------------

enum H2Role {
    Server {
        factory: Arc<dyn ServerHandlerFactory>,
        /// Upgrade-request headers to deliver on stream 1 once SETTINGS exchange completes.
        pending_upgrade: Option<Headers>,
        /// If true, `connected()` calls `send_server_settings` (cleartext prior-knowledge).
        send_settings_on_connected: bool,
    },
    Client {
        factory: Arc<dyn ClientHandlerFactory>,
        /// If true this is a TLS connection; affects default `:scheme` and kickoff timing.
        secure: bool,
        /// Next odd stream ID to allocate.
        next_stream_id: u32,
        /// When false, the session layer opens streams itself (see
        /// [`Self::open_client_stream`]) as requests become ready, instead
        /// of this auto-kickoff.
        auto_kickoff_first_request: bool,
    },
}

/// Stream IDs queued by deferred [`ResponseControl::execute`] flush callbacks.
struct H2DeferredFlush {
    streams: Mutex<Vec<u32>>,
}

/// The tunnel side of a server stream's [`hopf_core::ConnHandle`].
#[derive(Clone)]
struct H2ServerSink {
    shared: Weak<Mutex<H2WriterShared>>,
    deferred: Arc<H2DeferredFlush>,
    stream_id: u32,
    conn: hopf_core::ConnHandle,
}

impl H2ServerSink {
    /// Change the stream's outbound state and have the connection send it.
    fn update(&self, change: impl FnOnce(&mut H2WriterShared)) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        {
            let mut shared = shared.lock().unwrap();
            if shared.upgrade_fin || shared.end_sent {
                return;
            }
            change(&mut shared);
            shared.needs_flush = true;
        }
        self.deferred.streams.lock().unwrap().push(self.stream_id);
        self.conn.poke();
    }
}

impl TunnelSink for H2ServerSink {
    fn is_tunnel(&self) -> bool {
        self.shared.upgrade().is_some_and(|s| s.lock().unwrap().upgraded)
    }

    fn write(&self, data: &[u8]) {
        self.update(|shared| {
            shared.room = shared.room.saturating_sub(data.len());
            shared.body_len += data.len();
            shared.body.push_back(Bytes::copy_from_slice(data));
        });
    }

    fn write_room(&self, connection_room: usize) -> usize {
        self.shared
            .upgrade()
            .map_or(0, |s| s.lock().unwrap().room.min(connection_room))
    }

    fn on_write_ready(
        &self,
        handle: &hopf_core::ConnHandle,
        callback: Option<hopf_core::WriteReadyCallback>,
        _connection: &mut dyn Endpoint,
    ) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        shared.lock().unwrap().tunnel_ready = callback.map(|cb| (cb, handle.clone()));
        // The pass that runs it is the connection's own.
        self.deferred.streams.lock().unwrap().push(self.stream_id);
        self.conn.poke();
    }

    fn finish(&self) {
        self.update(|shared| shared.upgrade_fin = true);
    }

    fn close_request(&self, endpoint: &mut dyn Endpoint) {
        endpoint.close();
    }
}

/// The tunnel side of a client stream's [`hopf_core::ConnHandle`].
#[derive(Clone)]
struct H2ClientSink {
    control: Weak<H2ClientRequestControl>,
    conn: hopf_core::ConnHandle,
}

impl H2ClientSink {
    fn update(&self, change: impl FnOnce(&mut H2ClientRequestShared)) {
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
        if let Some(flush) = control.flush.lock().unwrap().clone() {
            flush();
        }
        self.conn.poke();
    }
}

impl TunnelSink for H2ClientSink {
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
        // The pass that runs it is the connection's own.
        if let Some(flush) = control.flush.lock().unwrap().clone() {
            flush();
        }
        self.conn.poke();
    }

    fn finish(&self) {
        self.update(|shared| shared.end = true);
    }

    fn close_request(&self, endpoint: &mut dyn Endpoint) {
        endpoint.close();
    }
}

// ---------------------------------------------------------------------------
// Server-side per-stream state
// ---------------------------------------------------------------------------

/// Buffered response for one H2 stream (server role).
struct H2StreamWriter {
    control: Arc<H2ResponseControl>,
}

impl H2StreamWriter {
    fn new(stream_id: u32) -> Self {
        Self {
            control: H2ResponseControl::new(stream_id),
        }
    }

    fn session_writer(&mut self) -> H2SessionWriter {
        self.control.writer()
    }
}

impl ServerWriter for H2StreamWriter {
    fn headers(&mut self, headers: Headers) {
        self.session_writer().headers(headers);
    }

    fn start_response_body(&mut self) {
        self.session_writer().start_response_body();
    }

    fn body_content(&mut self, data: &mut Bytes) {
        self.session_writer().body_content(data);
    }

    fn on_writable(&mut self, callback: WritableCallback) {
        self.session_writer().on_writable(callback);
    }

    fn end_message(&mut self) {
        self.session_writer().end_message();
    }

    fn trailers(&mut self, headers: Headers) {
        self.session_writer().trailers(headers);
    }

    fn upgrade(
        &mut self,
        headers: Headers,
        handler: Box<dyn ProtocolUpgradeHandler>,
    ) -> bool {
        self.session_writer().upgrade(headers, handler)
    }

    fn conn_handle(&self) -> hopf_core::ConnHandle {
        self.control.conn_handle()
    }

    fn connection_info(&self) -> ConnectionInfo {
        self.control.connection_info()
    }

    fn response_handle(&self) -> crate::stream::ServerResponseHandle {
        ServerResponseHandle::new(ArcH2ResponseControl::new(Arc::clone(&self.control)))
    }

    fn pause_body(&mut self) {
        self.session_writer().pause_body();
    }

    fn resume_body(&mut self) {
        self.session_writer().resume_body();
    }
}

/// Live state for one HTTP/2 stream (server role).
struct H2ServerStream {
    #[allow(dead_code)]
    id: u32,
    handler: Box<dyn ServerHandler>,
    writer: H2StreamWriter,
    half_closed_remote: bool,
    /// Request body withheld while [`H2WriterShared::body_paused`].
    paused_body: Vec<u8>,
    paused_end_stream: bool,
    /// Active WebSocket / protocol upgrade on this stream.
    upgraded: Option<Box<dyn ProtocolUpgradeHandler>>,
    /// Capsule Protocol (RFC 9297 §3) after `Capsule-Protocol: ?1`.
    capsule_mode: bool,
    capsule_parser: crate::capsule::CapsuleParser,
    /// RFC 9218 priority for scheduling response DATA.
    priority: PriorityParams,
    /// Extended CONNECT (`:method: CONNECT` with `:protocol`): DATA before
    /// an upgrade is installed is tunnel data, held rather than delivered
    /// as a request body.
    extended_connect: bool,
    /// Tunnel bytes received before the upgrade handler was installed.
    pending_tunnel: Vec<u8>,
    /// The tunnel ended (END_STREAM) before the upgrade was installed.
    tunnel_fin: bool,
    /// `start_request_body` has been called: it announces the first body
    /// byte, once, however many DATA frames the body arrives in.
    request_body_started: bool,
}

/// A server stream ended by the peer or the connection before its response
/// finished: an upgraded stream's handler is told it closed, any other's
/// `ServerHandler` is told it was aborted (once, since the stream has been
/// removed by the caller; later deferred writes land in its buffer and are
/// never flushed).
fn abort_server_stream(stream: &mut H2ServerStream, err: &std::io::Error) {
    // The response will not go on, so what was waiting to continue it never runs.
    {
        let mut shared = stream.writer.control.shared.lock().unwrap();
        shared.writable = None;
        shared.tunnel_ready = None;
    }
    if let Some(up) = stream.upgraded.as_mut() {
        up.closed();
    } else {
        stream.handler.aborted(&mut stream.writer, err);
    }
}

// ---------------------------------------------------------------------------
// Client-side per-stream state
// ---------------------------------------------------------------------------

/// Buffered outbound request during `ClientHandler::start` (client role).
struct H2ClientStreamWriter {
    #[allow(dead_code)]
    stream_id: u32,
    request_headers: Option<Headers>,
    /// The body written during `start`, queued as it was given. The stream
    /// is not open yet, so what may be queued is a budget of its own.
    body: VecDeque<Bytes>,
    body_len: usize,
    /// Registered during `start`: it moves to the stream's control once the
    /// stream is open.
    writable: Option<ClientWritableCallback>,
    done: bool,
    scheme: &'static str,
    /// Set if the app's headers asked for `Connection: close` — see
    /// [`crate::utils::strip_connection_specific_request_headers`]. Read
    /// back by whichever code kicks this stream off, to close the
    /// connection once every client stream has drained instead of
    /// forwarding a header H2 forbids on the wire (RFC 9113 §8.2.2).
    close_after: bool,
    /// Request side for writes after `start` (see [`ClientRequestHandle`]).
    control: Arc<H2ClientRequestControl>,
}

impl H2ClientStreamWriter {
    fn new(stream_id: u32, scheme: &'static str) -> Self {
        Self {
            stream_id,
            request_headers: None,
            body: VecDeque::new(),
            body_len: 0,
            writable: None,
            done: false,
            scheme,
            close_after: false,
            control: H2ClientRequestControl::new(),
        }
    }
}

/// Shared state of one client stream's request side for writes made after
/// [`ClientHandler::start`] through a [`ClientRequestHandle`]: body bytes,
/// the end of the body and a cancellation, applied by the endpoint when it
/// next drains its deferred flushes.
struct H2ClientRequestControl {
    conn: Mutex<hopf_core::ConnHandle>,
    flush: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    shared: Mutex<H2ClientRequestShared>,
}

struct H2ClientRequestShared {
    /// Written and not yet taken by the stream, by reference as it was given.
    body: VecDeque<Bytes>,
    body_len: usize,
    /// How much the stream can take, as published by the connection at its
    /// last pass, before what is in `body`.
    room: usize,
    /// Run once there is room to write more body.
    writable: Option<ClientWritableCallback>,
    end: bool,
    cancel: bool,
    /// Set once the stream has switched to an upgraded tunnel.
    tunnel: bool,
    /// A tunnel's write-ready callback and the handle it runs through.
    tunnel_ready: Option<(hopf_core::WriteReadyCallback, hopf_core::ConnHandle)>,
    /// The handler has asked for the response body to be held back.
    body_paused: bool,
}

impl Default for H2ClientRequestShared {
    fn default() -> Self {
        Self {
            body: VecDeque::new(),
            body_len: 0,
            room: WRITE_HIGH_WATER,
            writable: None,
            end: false,
            cancel: false,
            tunnel: false,
            tunnel_ready: None,
            body_paused: false,
        }
    }
}

impl H2ClientRequestControl {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            conn: Mutex::new(hopf_core::ConnHandle::from_execute(Arc::new(|task| task()))),
            flush: Mutex::new(None),
            shared: Mutex::new(H2ClientRequestShared::default()),
        })
    }

    fn conn_handle(&self) -> hopf_core::ConnHandle {
        self.conn.lock().unwrap().clone()
    }

    /// Hold back the response body (`true`) or let it come again. A
    /// resume has the connection look at the stream, to deliver what was
    /// held and open its window.
    fn hold_body(&self, paused: bool) {
        self.shared.lock().unwrap().body_paused = paused;
        if !paused {
            if let Some(cb) = self.flush.lock().unwrap().clone() {
                cb();
            }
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
                    let mut writer = H2ClientSessionWriter { control: Arc::clone(&control) };
                    task(&mut writer);
                    if let Some(cb) = control.flush.lock().unwrap().clone() {
                        cb();
                    }
                    control.conn_handle().poke();
                }));
            }),
        )
        .with_body_hold(Arc::new(move |paused| held.hold_body(paused)))
    }
}

/// The writer a deferred request task gets: it feeds the stream's shared
/// state, applied on the connection thread.
struct H2ClientSessionWriter {
    control: Arc<H2ClientRequestControl>,
}

impl ClientWriter for H2ClientSessionWriter {
    fn headers(&mut self, _headers: Headers) {}
    fn start_request_body(&mut self) {}
    fn body_content(&mut self, data: &mut Bytes) {
        let mut shared = self.control.shared.lock().unwrap();
        if data.is_empty() {
            return;
        }
        if shared.end || shared.cancel {
            // The request is over: nothing goes out and nothing waits.
            data.clear();
            return;
        }
        let n = data.len().min(shared.room.saturating_sub(shared.body_len));
        if n == 0 {
            return;
        }
        shared.body_len += n;
        shared.body.push_back(data.split_to(n));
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
    fn version(&self) -> HttpVersion {
        HttpVersion::Http2
    }
    fn conn_handle(&self) -> hopf_core::ConnHandle {
        self.control.conn_handle()
    }
    fn request_handle(&self) -> ClientRequestHandle {
        self.control.handle()
    }
}

impl ClientWriter for H2ClientStreamWriter {
    fn headers(&mut self, mut headers: Headers) {
        if !headers.contains(":scheme") {
            headers.add_pseudo(":scheme", self.scheme);
        }
        if !headers.contains(":authority") {
            if let Some(host) = headers.get("host").map(|s| s.to_string()) {
                headers.add_pseudo(":authority", host);
            }
        }
        self.close_after = crate::utils::strip_connection_specific_request_headers(&mut headers);
        self.request_headers = Some(headers);
    }

    fn start_request_body(&mut self) {}

    fn body_content(&mut self, data: &mut Bytes) {
        let n = data.len().min(WRITE_HIGH_WATER.saturating_sub(self.body_len));
        if n == 0 {
            return;
        }
        self.body_len += n;
        self.body.push_back(data.split_to(n));
    }

    fn on_writable(&mut self, callback: ClientWritableCallback) {
        self.writable = Some(callback);
    }

    fn end_message(&mut self) {
        self.done = true;
        self.writable = None;
    }

    fn pause_body(&mut self) {
        self.control.hold_body(true);
    }

    fn resume_body(&mut self) {
        self.control.hold_body(false);
    }

    fn version(&self) -> HttpVersion {
        HttpVersion::Http2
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
struct NullClientWriter(Option<Arc<H2ClientRequestControl>>);

impl ClientWriter for NullClientWriter {
    fn headers(&mut self, _headers: Headers) {}
    fn start_request_body(&mut self) {}
    fn body_content(&mut self, data: &mut Bytes) {
        data.clear();
    }
    fn on_writable(&mut self, _callback: ClientWritableCallback) {}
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

    fn version(&self) -> HttpVersion {
        HttpVersion::Http2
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
struct H2ClientUpgradeWriter<'a> {
    pending: &'a mut Option<Box<dyn ProtocolUpgradeHandler>>,
    conn: hopf_core::ConnHandle,
}

impl ClientWriter for H2ClientUpgradeWriter<'_> {
    fn headers(&mut self, _headers: Headers) {}
    fn start_request_body(&mut self) {}
    fn body_content(&mut self, data: &mut Bytes) {
        data.clear();
    }
    fn on_writable(&mut self, _callback: ClientWritableCallback) {}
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

    fn version(&self) -> HttpVersion {
        HttpVersion::Http2
    }

    fn conn_handle(&self) -> hopf_core::ConnHandle {
        self.conn.clone()
    }
}

/// Live state for one outbound H2 stream (client role).
struct H2ClientStream {
    #[allow(dead_code)]
    id: u32,
    handler: Box<dyn ClientHandler>,
    /// Request side for writes after `start`; `None` for streams the unit
    /// tests insert directly.
    control: Option<Arc<H2ClientRequestControl>>,
    response_headers_received: bool,
    response_body_started: bool,
    /// Request-body bytes not yet sent because the flow-control window was
    /// exhausted; retried on every subsequent `receive()` (e.g. once the
    /// peer's WINDOW_UPDATE arrives), see `flush_client_streams()`.
    pending_body: VecDeque<Bytes>,
    /// Bytes in `pending_body`.
    pending_len: usize,
    /// Whether the final byte of `pending_body` (once fully sent) should
    /// carry END_STREAM.
    pending_end_stream: bool,
    /// Whether the outbound request was Extended CONNECT (RFC 8441/9220:
    /// `:method: CONNECT` + `:protocol`) — only such a request's first `2xx`
    /// response is treated as a protocol switch rather than an ordinary
    /// response.
    is_extended_connect: bool,
    /// Installed once the app calls `ClientWriter::upgrade` from
    /// `switching_protocols` — subsequent DATA frames on this stream go to
    /// it instead of `handler.response_body_content`.
    upgraded: Option<Box<dyn ProtocolUpgradeHandler>>,
    /// Whether the upgraded stream carries Capsule Protocol framing (RFC
    /// 9297 §3.4) rather than a raw byte/DATA-frame stream.
    capsule_mode: bool,
    capsule_parser: crate::capsule::CapsuleParser,
    /// Our END_STREAM has gone out on an upgraded stream.
    end_sent: bool,
    /// The server has ended an upgraded stream we still have bytes for.
    remote_ended: bool,
    /// Response body held back while the handler has paused it: no more
    /// than the stream's window, since its credit is withheld meanwhile.
    paused_body: Vec<u8>,
    /// The response ended while its body was held back.
    paused_end: bool,
}

impl H2ClientStream {
    /// Queue `piece` after what is queued, without copying it.
    fn push_body(&mut self, piece: Bytes) {
        self.pending_len += piece.len();
        self.pending_body.push_back(piece);
    }

    /// Take up to `n` bytes off the front of what is queued, as one piece
    /// of one buffer.
    fn take_body(&mut self, n: usize) -> Bytes {
        let Some(front) = self.pending_body.front_mut() else {
            return Bytes::new();
        };
        let chunk = if front.len() <= n {
            self.pending_body.pop_front().unwrap_or_default()
        } else {
            front.split_to(n)
        };
        self.pending_len -= chunk.len();
        chunk
    }
}

impl Drop for H2ClientStream {
    /// A stream that is gone is not waiting for room, and writes to it from
    /// then on go nowhere.
    fn drop(&mut self) {
        if let Some(control) = &self.control {
            let mut shared = control.shared.lock().unwrap();
            shared.writable = None;
            shared.tunnel_ready = None;
            shared.end = true;
        }
    }
}

// ---------------------------------------------------------------------------
// H2Endpoint
// ---------------------------------------------------------------------------

/// HTTP/2 connection endpoint — handles both server and client roles.
///
/// Register as a [`ProtocolHandler`] with the reactor. Use the appropriate
/// constructor for the connection scenario; see the module docs for a table.
pub struct H2Endpoint {
    role: H2Role,
    limits: HttpLimits,

    state: ConnState,
    /// Push frame parser (reads the connection's inbound ring).
    parser: H2Parser,
    /// The DATA frame being received was answered with a stream error
    /// already, so its remaining pieces are not answered again.
    data_rejected: bool,
    out: Outbound,
    /// How much DATA the connection may still hand to the socket in this
    /// pass: what it could take when the pass began, less what has gone
    /// into [`Self::out`] since.
    socket_room: usize,
    /// A write-ready callback is registered with the socket for the
    /// streams whose bodies are waiting on it.
    socket_armed: Arc<AtomicBool>,

    decoder: Decoder,
    encoder: Encoder,

    peer_max_frame_size: usize,
    peer_initial_window_size: i32,
    /// Peer's `SETTINGS_ENABLE_PUSH` (RFC 9113 §6.5.2 default: enabled).
    /// hopf never sends PUSH_PROMISE today, so this has no consumer yet —
    /// tracked so a future push implementation has it available and so an
    /// out-of-range value (anything but 0 or 1) is rejected as a protocol
    /// error rather than silently ignored.
    #[allow(dead_code)]
    peer_enable_push: bool,
    /// Peer's `SETTINGS_MAX_CONCURRENT_STREAMS` (RFC 9113 §6.5.2 default:
    /// unlimited). Guards client-initiated stream creation in
    /// `start_client_request()`.
    peer_max_concurrent_streams: Option<u32>,
    /// Fires if the peer never ACKs our initial SETTINGS frame; cancelled
    /// in `on_settings()` once the ACK arrives.
    settings_ack_timer: Option<TimerHandle>,
    /// How long to wait for that ACK; overridable (see
    /// `set_settings_ack_timeout_for_test`) so tests don't wait 10 real
    /// seconds for the timeout path.
    settings_ack_timeout: Duration,

    flow: FlowControl,

    /// Active server-role streams (client-initiated, odd IDs).
    server_streams: HashMap<u32, H2ServerStream>,

    /// Active client-role streams (self-initiated, odd IDs).
    client_streams: HashMap<u32, H2ClientStream>,

    /// Server role: highest stream ID received from the client (used in GOAWAY).
    /// Client role: highest stream ID we have opened.
    last_stream_id: u32,

    continuation_stream_id: u32,
    continuation_end_stream: bool,
    /// Owned scratch for CONTINUATION field-block reassembly (temporary until
    /// HPACK can consume fragments incrementally).
    continuation_block: Vec<u8>,

    /// Server role: `true` once [`H2Endpoint::shutdown_gracefully`] has sent
    /// the initial `GOAWAY(2^31-1)`. New streams are refused while this is
    /// set; the final GOAWAY (with the true last-stream-id) and connection
    /// close happen once `server_streams` drains to empty.
    graceful_shutdown: bool,

    /// Client role: `true` once any request's headers asked for
    /// `Connection: close` (see
    /// [`crate::utils::strip_connection_specific_request_headers`]) — the
    /// header itself never reaches the wire (H2 forbids it), but the app's
    /// intent still applies locally: close the connection once every
    /// client stream has drained, checked at the tail of `receive()`.
    client_wants_close: bool,

    deferred_flush: Arc<H2DeferredFlush>,

    /// PRIORITY_UPDATE received before the referenced stream opens
    /// (RFC 9218 §7); applied when the stream is created.
    pending_priority: HashMap<u32, PriorityParams>,

    /// Remote/local address and TLS metadata, captured once and handed to
    /// each server stream's [`H2ResponseControl`] as it's (re)bound.
    connection_info: ConnectionInfo,

    /// Client role only: this connection's [`ClientWriter::conn_handle`] —
    /// a synchronous no-op handle until `connected`/`security_established`
    /// binds the real one.
    conn: hopf_core::ConnHandle,
}

impl H2Endpoint {
    // -----------------------------------------------------------------------
    // Constructors
    // -----------------------------------------------------------------------

    /// Create an H2 **server** endpoint for a TLS ALPN `h2` connection, or for
    /// a cleartext connection after the 24-byte client preface has already been
    /// sniffed and consumed externally.
    ///
    /// For TLS, `send_settings_on_connected` should be `false`; server SETTINGS
    /// are sent from [`ProtocolHandler::security_established`].
    ///
    /// For cleartext prior-knowledge, set `send_settings_on_connected = true`;
    /// server SETTINGS are then sent from [`ProtocolHandler::connected`].
    pub fn server(
        factory: Arc<dyn ServerHandlerFactory>,
        limits: HttpLimits,
        send_settings_on_connected: bool,
    ) -> Self {
        Self::make(
            H2Role::Server {
                factory,
                pending_upgrade: None,
                send_settings_on_connected,
            },
            limits,
        )
    }

    /// Create an H2 **server** endpoint for an h2c Upgrade connection.
    ///
    /// Call this after:
    /// 1. The `101 Switching Protocols` response has been sent.
    /// 2. The 24-byte client connection preface has been consumed.
    ///
    /// `upgrade_headers` must contain the H2 pseudo-headers (`:method`, `:path`,
    /// `:scheme`, `:authority`) derived from the original HTTP/1.1 request.
    /// They are delivered to a new [`ServerHandler`] on stream 1 once the
    /// SETTINGS exchange completes, without waiting for a HEADERS frame.
    ///
    /// After creating, call [`H2Endpoint::send_server_settings`] and then feed
    /// any remaining buffered bytes with [`ProtocolHandler::receive`].
    pub fn server_after_h2c_upgrade(
        factory: Arc<dyn ServerHandlerFactory>,
        limits: HttpLimits,
        upgrade_headers: Headers,
    ) -> Self {
        let mut ep = Self::make(
            H2Role::Server {
                factory,
                pending_upgrade: Some(upgrade_headers),
                send_settings_on_connected: false,
            },
            limits,
        );
        // Upgrade implies the client already used stream 1; later requests must
        // use IDs ≥ 3.
        ep.last_stream_id = 1;
        ep
    }

    /// Create an H2 **client** endpoint.
    ///
    /// On connection, the endpoint writes the client connection preface and a
    /// SETTINGS frame (with `ENABLE_PUSH=0`). For `secure = false` (cleartext
    /// prior-knowledge) this happens in [`ProtocolHandler::connected`]; for
    /// `secure = true` (TLS) it happens in
    /// [`ProtocolHandler::security_established`].
    pub fn client(
        factory: Arc<dyn ClientHandlerFactory>,
        limits: HttpLimits,
        secure: bool,
    ) -> Self {
        Self::make(
            H2Role::Client {
                factory,
                secure,
                next_stream_id: 1,
                auto_kickoff_first_request: true,
            },
            limits,
        )
    }

    /// Client endpoint for the Gumdrop [`HttpRequest`](crate::HttpRequest) session API.
    ///
    /// Does not auto-send the first stream; the session layer opens it via
    /// [`Self::open_client_stream`] / [`Self::feed_client_stream_body`] as
    /// the application submits and streams a request.
    pub(crate) fn client_session(
        factory: Arc<dyn ClientHandlerFactory>,
        limits: HttpLimits,
        secure: bool,
    ) -> Self {
        Self::make(
            H2Role::Client {
                factory,
                secure,
                next_stream_id: 1,
                auto_kickoff_first_request: false,
            },
            limits,
        )
    }

    /// Create an H2 **client** endpoint for a connection just promoted from
    /// HTTP/1.1 via h2c Upgrade (RFC 7540 §3.2).
    ///
    /// `handler` is the [`ClientHandler`] whose `start()` already ran and
    /// whose request already went out as the HTTP/1.1 Upgrade request — RFC
    /// 7540 §3.2 assigns that request stream ID 1, so its response now
    /// arrives via H2 framing on stream 1 instead of more HTTP/1.1 bytes.
    /// Call [`ProtocolHandler::connected`] on the result immediately (it
    /// sends the client preface + SETTINGS), then feed it whatever bytes
    /// were buffered after the `101` response.
    pub fn client_after_h2c_upgrade(
        handler: Box<dyn ClientHandler>,
        factory: Arc<dyn ClientHandlerFactory>,
        limits: HttpLimits,
    ) -> Self {
        let mut ep = Self::make(
            H2Role::Client {
                factory,
                secure: false,
                next_stream_id: 3,
                auto_kickoff_first_request: false,
            },
            limits,
        );
        ep.last_stream_id = 1;
        ep.flow.open_stream(1, ep.peer_initial_window_size);
        ep.client_streams.insert(
            1,
            H2ClientStream {
                id: 1,
                handler,
                control: None,
                response_headers_received: false,
                response_body_started: false,
                pending_body: VecDeque::new(),
                pending_len: 0,
                pending_end_stream: false,
                is_extended_connect: false,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
                end_sent: false,
                remote_ended: false,
                paused_body: Vec::new(),
                paused_end: false,
            },
        );
        ep
    }

    fn make(role: H2Role, limits: HttpLimits) -> Self {
        Self {
            role,
            limits,
            state: ConnState::ExpectPreface,
            parser: H2Parser::with_max_frame_size(DEFAULT_MAX_FRAME_SIZE),
            data_rejected: false,
            out: Outbound::default(),
            socket_room: WRITE_HIGH_WATER,
            socket_armed: Arc::new(AtomicBool::new(false)),
            decoder: Decoder::new(4096),
            encoder: Encoder::new(4096),
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            peer_initial_window_size: super::flow::INITIAL_WINDOW_SIZE,
            peer_enable_push: true,
            peer_max_concurrent_streams: None,
            settings_ack_timer: None,
            settings_ack_timeout: SETTINGS_ACK_TIMEOUT,
            flow: FlowControl::new(),
            server_streams: HashMap::new(),
            client_streams: HashMap::new(),
            last_stream_id: 0,
            continuation_stream_id: 0,
            continuation_end_stream: false,
            continuation_block: Vec::new(),
            graceful_shutdown: false,
            client_wants_close: false,
            deferred_flush: Arc::new(H2DeferredFlush {
                streams: Mutex::new(Vec::new()),
            }),
            pending_priority: HashMap::new(),
            connection_info: ConnectionInfo::default(),
            conn: hopf_core::ConnHandle::from_execute(Arc::new(|task| task())),
        }
    }

    fn bind_server_stream_controls(&mut self, endpoint: &dyn Endpoint) {
        let H2Role::Server { .. } = &self.role else {
            return;
        };
        let conn = endpoint.handle();
        self.connection_info = ConnectionInfo::new(
            endpoint.remote_addr().ok(),
            endpoint.local_addr().ok(),
            endpoint.security_info().clone(),
        );
        for stream in self.server_streams.values_mut() {
            Self::bind_server_stream(&conn, &self.connection_info, &self.deferred_flush, stream);
        }
    }

    /// Give one server stream's response control the connection it lives on:
    /// its reactor handle, remote/local addresses and TLS metadata, and the
    /// deferred-flush hook.
    ///
    /// A stream must be bound as it is *created*, before its handler runs.
    /// Binding only the streams that already exist at the start of a
    /// `receive` leaves the stream a request creates during that call with
    /// the plaintext, address-less default while the handler is executing.
    fn bind_server_stream(
        conn: &hopf_core::ConnHandle,
        info: &ConnectionInfo,
        df: &Arc<H2DeferredFlush>,
        stream: &mut H2ServerStream,
    ) {
        let sid = stream.id;
        stream.writer.control.bind_conn(stream_handle(
            conn.clone(),
            H2ServerSink {
                shared: Arc::downgrade(&stream.writer.control.shared),
                deferred: Arc::clone(df),
                stream_id: sid,
                conn: conn.clone(),
            },
        ));
        stream.writer.control.bind_connection_info(info.clone());
        let df = Arc::clone(df);
        stream.writer.control.set_flush(Some(Arc::new(move || {
            df.streams.lock().unwrap().push(sid);
        })));
    }

    fn drain_deferred_flush(&mut self) {
        let ids: Vec<u32> = {
            let mut g = self.deferred_flush.streams.lock().unwrap();
            std::mem::take(&mut *g)
        };
        for id in ids {
            if self.client_streams.contains_key(&id) {
                self.apply_client_deferred_writes(id);
                self.deliver_paused_client_body(id);
                continue;
            }
            self.deliver_paused_request_body(id);
            self.flush_one_server_stream(id);
            // A response that has just ended frees a paused body.
            self.deliver_paused_request_body(id);
        }
    }

    /// Apply what a deferred task wrote to a client stream's request
    /// through its [`ClientRequestHandle`]: queue the body for the
    /// flow-controlled send, note the end of the body, or cancel the
    /// stream with `RST_STREAM(CANCEL)` and drop it without callbacks.
    fn apply_client_deferred_writes(&mut self, stream_id: u32) {
        let Some(stream) = self.client_streams.get_mut(&stream_id) else {
            return;
        };
        let Some(control) = stream.control.as_ref() else {
            return;
        };
        let (body, end, cancel) = {
            let mut shared = control.shared.lock().unwrap();
            shared.body_len = 0;
            (std::mem::take(&mut shared.body), std::mem::take(&mut shared.end), shared.cancel)
        };
        if cancel {
            frame::write_rst_stream(&mut self.out, stream_id, frame::ERROR_CANCEL);
            self.client_streams.remove(&stream_id);
            self.flow.close_stream(stream_id);
            return;
        }
        for piece in body {
            stream.push_body(piece);
        }
        stream.pending_end_stream |= end;
    }

    /// Install an upgrade the handler requested from a deferred task
    /// (`ServerResponseHandle::execute`), handing it the tunnel bytes held
    /// in the meantime.
    fn install_deferred_upgrade(stream: &mut H2ServerStream) {
        if stream.upgraded.is_some() {
            return;
        }
        let Some(mut up) = stream.writer.control.take_upgrade() else {
            return;
        };
        let held = std::mem::take(&mut stream.pending_tunnel);
        if !held.is_empty() {
            up.receive(&held);
        }
        if stream.tunnel_fin {
            up.closed();
        }
        stream.upgraded = Some(up);
    }

    fn deliver_server_request_body(
        stream: &mut H2ServerStream,
        data: &[u8],
        end_stream: bool,
    ) {
        // Extended CONNECT with no response started yet: this is tunnel
        // data for an upgrade still to come, not a request body.
        if stream.extended_connect && stream.upgraded.is_none() && !stream.writer.control.headers_sent() {
            if !data.is_empty() {
                stream.pending_tunnel.extend_from_slice(data);
            }
            if end_stream {
                stream.tunnel_fin = true;
                stream.half_closed_remote = true;
            }
            return;
        }
        // Held back while paused, and delivered in order once it is not:
        // what is held goes ahead of anything newer.
        let paused = stream.writer.control.body_held();
        let held;
        let (data, end_stream) = if paused || !stream.paused_body.is_empty() || stream.paused_end_stream {
            stream.paused_body.extend_from_slice(data);
            stream.paused_end_stream |= end_stream;
            if paused {
                return;
            }
            held = std::mem::take(&mut stream.paused_body);
            (&held[..], std::mem::take(&mut stream.paused_end_stream))
        } else {
            (data, end_stream)
        };
        if !data.is_empty() {
            if !stream.request_body_started {
                stream.request_body_started = true;
                stream.handler.start_request_body(&mut stream.writer);
            }
            stream
                .handler
                .request_body_content(&mut stream.writer, data);
        }
        if end_stream {
            stream.handler.end_request_body(&mut stream.writer);
            stream.handler.request_complete(&mut stream.writer);
            stream.half_closed_remote = true;
        }
    }

    fn deliver_paused_request_body(&mut self, stream_id: u32) {
        let Some(stream) = self.server_streams.get_mut(&stream_id) else {
            return;
        };
        if stream.writer.control.body_held() {
            return;
        }
        if !stream.paused_body.is_empty() || stream.paused_end_stream {
            // Empty and unended: what is held goes out ahead of it.
            Self::deliver_server_request_body(stream, &[], false);
        }
        // What the peer sent while it was held back is delivered: its
        // window can open again.
        let inc = self.flow.release_stream(stream_id);
        if inc > 0 {
            frame::write_window_update(&mut self.out, stream_id, inc);
        }
    }

    // -----------------------------------------------------------------------
    // Public helpers
    // -----------------------------------------------------------------------

    /// Write and send the server connection preface (a SETTINGS frame).
    ///
    /// For TLS, call this from [`ProtocolHandler::security_established`].
    /// For cleartext prior-knowledge or h2c upgrade, call this immediately
    /// after the client preface has been consumed.
    ///
    /// After this call the endpoint transitions to `ExpectSettings`
    /// (cleartext, preface pre-consumed) or `ExpectPreface` (TLS, client
    /// preface still expected).
    pub fn send_server_settings(&mut self, endpoint: &mut dyn Endpoint) {
        frame::write_settings(
            &mut self.out,
            &[
                (
                    SETTINGS_MAX_CONCURRENT_STREAMS,
                    self.limits.max_concurrent_streams,
                ),
                (SETTINGS_MAX_HEADER_LIST_SIZE, DEFAULT_MAX_HEADER_LIST_SIZE),
                (
                    SETTINGS_INITIAL_WINDOW_SIZE,
                    super::flow::INITIAL_WINDOW_SIZE as u32,
                ),
                (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
                (SETTINGS_NO_RFC7540_PRIORITIES, 1),
            ],
            false,
        );

        // Cleartext: the client preface was consumed externally, so skip straight
        // to waiting for client SETTINGS.  TLS: we still need to see the preface.
        let preface_consumed = match &self.role {
            H2Role::Server {
                send_settings_on_connected,
                pending_upgrade,
                ..
            } => *send_settings_on_connected || pending_upgrade.is_some(),
            H2Role::Client { .. } => false,
        };
        self.state = if preface_consumed {
            ConnState::ExpectSettings
        } else {
            ConnState::ExpectPreface
        };

        self.out.send_to(endpoint);
        self.arm_settings_ack_timer(endpoint);
    }

    /// Schedule (replacing any prior timer) a close-with-SETTINGS_TIMEOUT if
    /// the peer doesn't ACK the SETTINGS frame just sent within
    /// [`SETTINGS_ACK_TIMEOUT`] (RFC 9113 §6.5.3). Cancelled by
    /// `on_settings()` once an ACK arrives.
    fn arm_settings_ack_timer(&mut self, endpoint: &mut dyn Endpoint) {
        if let Some(timer) = self.settings_ack_timer.take() {
            timer.cancel();
        }
        let handle = endpoint.handle();
        let timer = endpoint.schedule_timer(
            self.settings_ack_timeout,
            Box::new(move || {
                handle.with_endpoint(|ep| {
                    let mut goaway = Vec::new();
                    frame::write_goaway(&mut goaway, 0, ERROR_SETTINGS_TIMEOUT);
                    ep.send(&goaway);
                    ep.close();
                });
            }),
        );
        self.settings_ack_timer = Some(timer);
    }

    /// Override the SETTINGS-ACK wait ([`SETTINGS_ACK_TIMEOUT`] by default)
    /// — for tests only, so the timeout path doesn't require waiting out
    /// the real production duration.
    #[cfg(all(test, feature = "integration"))]
    pub(crate) fn set_settings_ack_timeout_for_test(&mut self, timeout: Duration) {
        self.settings_ack_timeout = timeout;
    }

    // -----------------------------------------------------------------------
    // Client kickoff
    // -----------------------------------------------------------------------

    fn send_client_preface_and_settings(&mut self, endpoint: &mut dyn Endpoint) {
        self.out.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(
            &mut self.out,
            &[(SETTINGS_ENABLE_PUSH, 0), (SETTINGS_NO_RFC7540_PRIORITIES, 1)],
            false,
        );
        self.state = ConnState::ExpectSettings;
        self.out.send_to(endpoint);
        self.arm_settings_ack_timer(endpoint);
    }

    pub(crate) fn client_connection_ready(&self) -> bool {
        matches!(self.state, ConnState::Open)
    }

    pub(crate) fn take_outbound(&mut self) -> Vec<u8> {
        self.out.take_flat()
    }

    fn start_client_request(&mut self) {
        if let Some(limit) = self.peer_max_concurrent_streams {
            if self.client_streams.len() as u32 >= limit {
                // The peer's SETTINGS_MAX_CONCURRENT_STREAMS forbids opening
                // another stream right now. hopf's H2 client is currently
                // one-request-per-connection, so there's nowhere to queue
                // this — matches the low-level Stream API design (the
                // caller controls dial timing); a future multi-stream
                // client would retry here once a stream closes.
                return;
            }
        }

        let (stream_id, scheme) = match &mut self.role {
            H2Role::Client {
                next_stream_id,
                secure,
                ..
            } => {
                let id = *next_stream_id;
                *next_stream_id += 2;
                let s: &'static str = if *secure { "https" } else { "http" };
                (id, s)
            }
            _ => return,
        };

        let mut handler = match &self.role {
            H2Role::Client { factory, .. } => factory.create_handler(),
            _ => return,
        };

        let mut writer = H2ClientStreamWriter::new(stream_id, scheme);
        {
            let control = &writer.control;
            *control.conn.lock().unwrap() = stream_handle(
                self.conn.clone(),
                H2ClientSink {
                    control: Arc::downgrade(control),
                    conn: self.conn.clone(),
                },
            );
            let df = Arc::clone(&self.deferred_flush);
            *control.flush.lock().unwrap() = Some(Arc::new(move || {
                df.streams.lock().unwrap().push(stream_id);
            }));
        }
        handler.start(&mut writer);
        let control = Arc::clone(&writer.control);
        if let Some(callback) = writer.writable.take() {
            control.shared.lock().unwrap().writable = Some(callback);
        }

        let headers = writer.request_headers.take().unwrap_or_default();
        let body = std::mem::take(&mut writer.body);
        let body_len = writer.body_len;
        let end_stream = writer.done;
        if writer.close_after {
            self.client_wants_close = true;
        }
        // RFC 8441 / RFC 9220 Extended CONNECT: only such a request's first
        // `2xx` response should be treated as a protocol switch rather than
        // an ordinary response — see where `response_headers_received`
        // flips below.
        let is_extended_connect = headers
            .get(":method")
            .is_some_and(|m| m.eq_ignore_ascii_case("CONNECT"))
            && headers.contains(":protocol");

        let block = self
            .encoder
            .encode(headers.iter().map(|h| (h.name.as_str(), h.value.as_str())));

        // Extended CONNECT has no traditional body — the tunnel data that
        // follows (Capsules, HTTP Datagrams) is written later via
        // `upgrade()`, not through the ordinary body API — so "no body
        // written yet" must not be read as "request complete, end the
        // stream": that would FIN the tunnel before it's used.
        let ends = end_stream && !is_extended_connect;
        let ends_on_headers = ends && body.is_empty();
        let end_stream_flag = if ends_on_headers { FLAG_END_STREAM } else { 0 };
        frame::write_headers(&mut self.out, &block, end_stream_flag, stream_id);

        self.flow
            .open_stream(stream_id, self.peer_initial_window_size);

        // What was written during `start` goes out as the window and the
        // socket allow, by `flush_client_streams()` on this and every
        // later pass (e.g. once the peer's WINDOW_UPDATE arrives).
        let pending_end_stream = ends && !ends_on_headers;

        self.last_stream_id = stream_id;
        self.client_streams.insert(
            stream_id,
            H2ClientStream {
                id: stream_id,
                handler,
                control: Some(control),
                response_headers_received: false,
                response_body_started: false,
                pending_body: body,
                pending_len: body_len,
                pending_end_stream,
                is_extended_connect,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
                end_sent: false,
                remote_ended: false,
                paused_body: Vec::new(),
                paused_end: false,
            },
        );
    }

    /// Whether [`Self::open_client_stream`] would open a stream right now:
    /// the connection is past the preface/SETTINGS exchange and the peer's
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` has room. Lets a session layer
    /// keep hold of a request's handler until the stream can really open.
    pub(crate) fn can_open_client_stream(&self) -> bool {
        if !self.client_connection_ready() {
            return false;
        }
        match self.peer_max_concurrent_streams {
            Some(limit) => (self.client_streams.len() as u32) < limit,
            None => true,
        }
    }

    /// Open a new client stream and send its HEADERS frame only — no
    /// request body touched.
    ///
    /// Companion to [`Self::feed_client_stream_body`]: together they let the
    /// Gumdrop [`crate::HttpRequest`] session API open a stream as soon as
    /// `start_request_body` is called and emit DATA frames incrementally as
    /// `request_body_content` is called, instead of
    /// [`Self::start_client_request`]'s one-shot "hand me the whole body
    /// now" contract (which the lower-level [`ClientHandler`] SPI still
    /// uses unchanged). `headers` must already carry all four pseudo-headers.
    /// Returns `None` if the connection isn't ready to open a stream right
    /// now (not yet past the preface/SETTINGS exchange, or the peer's
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` is currently exhausted) — the
    /// caller should retry on a later `receive()`/poke.
    pub(crate) fn open_client_stream(
        &mut self,
        headers: Headers,
        handler: Box<dyn ClientHandler>,
        bodyless: bool,
        endpoint: &mut dyn Endpoint,
    ) -> Option<u32> {
        if !self.client_connection_ready() {
            return None;
        }
        if let Some(limit) = self.peer_max_concurrent_streams {
            if self.client_streams.len() as u32 >= limit {
                return None;
            }
        }
        let stream_id = match &mut self.role {
            H2Role::Client { next_stream_id, .. } => {
                let id = *next_stream_id;
                *next_stream_id += 2;
                id
            }
            _ => return None,
        };

        let block = self
            .encoder
            .encode(headers.iter().map(|h| (h.name.as_str(), h.value.as_str())));
        let flags = if bodyless { FLAG_END_STREAM } else { 0 };
        frame::write_headers(&mut self.out, &block, flags, stream_id);

        self.flow
            .open_stream(stream_id, self.peer_initial_window_size);
        self.last_stream_id = stream_id;
        self.client_streams.insert(
            stream_id,
            H2ClientStream {
                id: stream_id,
                handler,
                control: None,
                response_headers_received: false,
                response_body_started: false,
                pending_body: VecDeque::new(),
                pending_len: 0,
                pending_end_stream: false,
                is_extended_connect: false,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
                end_sent: false,
                remote_ended: false,
                paused_body: Vec::new(),
                paused_end: false,
            },
        );

        if !self.out.is_empty() {
            self.out.send_to(endpoint);
        }
        Some(stream_id)
    }

    /// Queue more DATA for a stream already opened by
    /// [`Self::open_client_stream`], sending as much as the current
    /// flow-control window allows and stashing the rest for the automatic
    /// retry in [`Self::flush_client_streams`]. `end_stream` marks this as
    /// the final call for the stream — safe to call with `data` empty just
    /// to flush a previously-signalled end-of-stream.
    pub(crate) fn feed_client_stream_body(
        &mut self,
        stream_id: u32,
        data: &[u8],
        end_stream: bool,
        endpoint: &mut dyn Endpoint,
    ) {
        if let Some(stream) = self.client_streams.get_mut(&stream_id) {
            if !data.is_empty() {
                stream.push_body(Bytes::copy_from_slice(data));
            }
            stream.pending_end_stream |= end_stream;
        }
        self.socket_room = endpoint.write_room().saturating_sub(self.out.len());
        self.flush_client_streams();
        if !self.out.is_empty() {
            self.out.send_to(endpoint);
        }
    }

    /// Bytes still queued (not yet sent due to flow control) for a client
    /// stream opened by [`Self::open_client_stream`]. `0` for an unknown
    /// stream id (already closed, or never opened).
    pub(crate) fn client_stream_pending_len(&self, stream_id: u32) -> usize {
        self.client_streams
            .get(&stream_id)
            .map(|s| s.pending_len)
            .unwrap_or(0)
    }

    /// Notify every in-flight client stream's [`ClientHandler`] that the
    /// connection failed, via [`ClientHandler::request_failed`], before
    /// dropping it — otherwise a reset/disconnect mid-request silently
    /// drops the response handler with no callback at all (the client-role
    /// counterpart of `flush_server_streams`-adjacent server bookkeeping;
    /// see issue #88).
    /// Connection teardown: every server stream still answering is told
    /// once that its peer is gone.
    fn abort_server_streams(&mut self, err: &std::io::Error) {
        for (_, mut stream) in std::mem::take(&mut self.server_streams) {
            abort_server_stream(&mut stream, err);
        }
    }

    fn fail_client_streams(&mut self, err: &std::io::Error) {
        for (_, mut stream) in std::mem::take(&mut self.client_streams) {
            if let Some(up) = stream.upgraded.as_mut() {
                // The app already moved on from `ClientHandler` callbacks
                // once `switching_protocols` installed this handler — tell
                // it, not the original request handler, that the
                // connection is gone.
                up.closed();
            } else {
                stream.handler.request_failed(&mut NullClientWriter(None), err);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Upgrade stream delivery
    // -----------------------------------------------------------------------

    /// After SETTINGS exchange completes, deliver the h2c upgrade request
    /// to stream 1 without expecting a client HEADERS frame.
    fn deliver_upgrade_stream(&mut self, mut upgrade_headers: Headers) {
        const STREAM_ID: u32 = 1;
        upgrade_headers.strip_server_internal();
        self.flow
            .open_stream(STREAM_ID, self.peer_initial_window_size);

        let handler = match &self.role {
            H2Role::Server { factory, .. } => factory.create_handler(),
            _ => return,
        };

        let writer = H2StreamWriter::new(STREAM_ID);
        let mut stream = H2ServerStream {
            id: STREAM_ID,
            handler,
            writer,
            half_closed_remote: true,
            paused_body: Vec::new(),
            paused_end_stream: false,
            upgraded: None,
            capsule_mode: false,
            capsule_parser: crate::capsule::CapsuleParser::new(),
            extended_connect: false,
            pending_tunnel: Vec::new(),
            tunnel_fin: false,
            request_body_started: false,
            priority: PriorityParams::default(),
        };
        Self::bind_server_stream(&self.conn, &self.connection_info, &self.deferred_flush, &mut stream);
        stream.writer.control.shared.lock().unwrap().room = self.initial_room(STREAM_ID);

        stream.handler.headers(&mut stream.writer, &upgrade_headers);
        stream.capsule_mode = crate::capsule::capsule_protocol_enabled(&upgrade_headers);
        if let Some(up) = stream.writer.control.take_upgrade() {
            stream.upgraded = Some(up);
        }
        stream.handler.request_complete(&mut stream.writer);
        if let Some(up) = stream.writer.control.take_upgrade() {
            stream.upgraded = Some(up);
        }

        self.server_streams.insert(STREAM_ID, stream);
    }

    // -----------------------------------------------------------------------
    // Frame dispatch (slice payloads — no Vec copies on the hot path)
    // -----------------------------------------------------------------------

    fn on_settings(&mut self, flags: u8, payload: &[u8]) {
        if flags & frame::FLAG_ACK != 0 {
            if let Some(timer) = self.settings_ack_timer.take() {
                timer.cancel();
            }
            return;
        }

        if payload.len() % 6 != 0 {
            self.send_goaway(ERROR_FRAME_SIZE_ERROR);
            return;
        }

        let old_initial = self.peer_initial_window_size;

        let mut i = 0;
        while i + 6 <= payload.len() {
            let id = u16::from_be_bytes([payload[i], payload[i + 1]]);
            let val = u32::from_be_bytes([
                payload[i + 2],
                payload[i + 3],
                payload[i + 4],
                payload[i + 5],
            ]);
            i += 6;

            match id {
                SETTINGS_HEADER_TABLE_SIZE => {
                    // This describes the peer's own decoder table, i.e.
                    // what our encoder may reference — never our decoder's
                    // ceiling (see hpack::Decoder::local_max).
                    self.encoder.set_max_size(val as usize);
                }
                SETTINGS_MAX_FRAME_SIZE => {
                    if !(16_384..=16_777_215).contains(&val) {
                        self.send_goaway(ERROR_PROTOCOL_ERROR);
                        return;
                    }
                    self.peer_max_frame_size = val as usize;
                    self.parser.set_max_frame_size(val as usize);
                }
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    if val > 0x7fff_ffff {
                        self.send_goaway(ERROR_FLOW_CONTROL_ERROR);
                        return;
                    }
                    let new_initial = val as i32;
                    self.flow
                        .apply_initial_window_size_change(new_initial, old_initial);
                    self.peer_initial_window_size = new_initial;
                }
                SETTINGS_ENABLE_PUSH => {
                    if val > 1 {
                        self.send_goaway(ERROR_PROTOCOL_ERROR);
                        return;
                    }
                    self.peer_enable_push = val == 1;
                }
                SETTINGS_MAX_CONCURRENT_STREAMS => {
                    self.peer_max_concurrent_streams = Some(val);
                }
                SETTINGS_NO_RFC7540_PRIORITIES => {
                    // RFC 9218 §2.1: must be 0 or 1; changes after first
                    // SETTINGS are discouraged (we only process peer's
                    // first non-ACK SETTINGS into Open once).
                    if val > 1 {
                        self.send_goaway(ERROR_PROTOCOL_ERROR);
                        return;
                    }
                }
                _ => { /* unknown setting — ignore per §6.5.2 */ }
            }
        }

        frame::write_settings_ack(&mut self.out);

        if self.state == ConnState::ExpectSettings {
            self.state = ConnState::Open;

            // Server: deliver any pending upgrade request on stream 1.
            let pending = if let H2Role::Server {
                pending_upgrade, ..
            } = &mut self.role
            {
                pending_upgrade.take()
            } else {
                None
            };
            if let Some(hdrs) = pending {
                self.deliver_upgrade_stream(hdrs);
            }

            // Client: kick off the first request when using the legacy factory API.
            if matches!(
                self.role,
                H2Role::Client {
                    auto_kickoff_first_request: true,
                    ..
                }
            ) {
                self.start_client_request();
            }
        }
    }

    fn on_headers(&mut self, stream_id: u32, flags: u8, payload: &[u8]) {
        if stream_id == 0 {
            self.send_goaway(ERROR_PROTOCOL_ERROR);
            return;
        }

        let block_fragment = frame::strip_headers_payload(payload, flags);

        if flags & FLAG_END_HEADERS == 0 {
            self.continuation_stream_id = stream_id;
            self.continuation_end_stream = flags & FLAG_END_STREAM != 0;
            self.continuation_block.clear();
            self.continuation_block.extend_from_slice(block_fragment);
            return;
        }

        self.dispatch_headers_block(stream_id, block_fragment, flags & FLAG_END_STREAM != 0);
    }

    fn on_continuation(&mut self, stream_id: u32, flags: u8, payload: &[u8]) {
        if stream_id != self.continuation_stream_id {
            self.send_goaway(ERROR_PROTOCOL_ERROR);
            return;
        }
        self.continuation_block.extend_from_slice(payload);

        if flags & FLAG_END_HEADERS != 0 {
            let end_stream = self.continuation_end_stream;
            let block = std::mem::take(&mut self.continuation_block);
            self.continuation_stream_id = 0;
            self.continuation_end_stream = false;
            self.dispatch_headers_block(stream_id, &block, end_stream);
        }
    }

    fn dispatch_headers_block(&mut self, stream_id: u32, block: &[u8], end_stream: bool) {
        match &self.role {
            H2Role::Server { .. } => {
                self.process_server_headers_block(stream_id, block, end_stream)
            }
            H2Role::Client { .. } => {
                self.process_client_response_headers(stream_id, block, end_stream)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Server: inbound request HEADERS
    // -----------------------------------------------------------------------

    fn process_server_headers_block(&mut self, stream_id: u32, block: &[u8], end_stream: bool) {
        // Stream IDs must be odd (client-initiated) and strictly greater than any previous.
        if stream_id == 0 || stream_id % 2 == 0 || stream_id <= self.last_stream_id {
            self.send_goaway(ERROR_PROTOCOL_ERROR);
            return;
        }
        if self.graceful_shutdown || self.server_streams.len() >= self.limits.max_concurrent_streams as usize {
            frame::write_rst_stream(&mut self.out, stream_id, ERROR_REFUSED_STREAM);
            return;
        }

        self.last_stream_id = stream_id;

        let pairs = match self.decoder.decode(block) {
            Ok(p) => p,
            Err(_) => {
                self.send_goaway(ERROR_COMPRESSION_ERROR);
                return;
            }
        };

        // RFC 9113 §6.5.2: reject a decoded header list that exceeds what we
        // advertised via SETTINGS_MAX_HEADER_LIST_SIZE, or HttpLimits' own
        // field-count cap. This is a stream error, not a connection error —
        // HPACK state itself is still consistent.
        if pairs.len() > self.limits.max_header_count
            || header_list_size(&pairs) > DEFAULT_MAX_HEADER_LIST_SIZE as usize
        {
            frame::write_rst_stream(&mut self.out, stream_id, ERROR_ENHANCE_YOUR_CALM);
            return;
        }

        // RFC 9113 §8.3.1 (pseudo-header presence/ordering/uniqueness) and
        // §8.2.2 (connection-specific fields, TE) — both malformed-request
        // stream errors.
        if validate_request_header_block(&pairs).is_err() {
            frame::write_rst_stream(&mut self.out, stream_id, ERROR_PROTOCOL_ERROR);
            return;
        }

        let mut headers = Headers::new();
        for (name, value) in pairs {
            headers.add(name, value);
        }

        self.flow
            .open_stream(stream_id, self.peer_initial_window_size);

        let handler = match &self.role {
            H2Role::Server { factory, .. } => factory.create_handler(),
            _ => return,
        };

        let writer = H2StreamWriter::new(stream_id);
        let mut stream = H2ServerStream {
            id: stream_id,
            handler,
            writer,
            half_closed_remote: end_stream,
            paused_body: Vec::new(),
            paused_end_stream: false,
            upgraded: None,
            capsule_mode: false,
            capsule_parser: crate::capsule::CapsuleParser::new(),
            extended_connect: false,
            pending_tunnel: Vec::new(),
            tunnel_fin: false,
            request_body_started: false,
            priority: PriorityParams::default(),
        };
        Self::bind_server_stream(&self.conn, &self.connection_info, &self.deferred_flush, &mut stream);
        stream.writer.control.shared.lock().unwrap().room = self.initial_room(stream_id);

        headers.strip_server_internal();
        stream.extended_connect = headers
            .get(":method")
            .is_some_and(|m| m.eq_ignore_ascii_case("CONNECT"))
            && headers.contains(":protocol");
        stream.handler.headers(&mut stream.writer, &headers);
        stream.capsule_mode = crate::capsule::capsule_protocol_enabled(&headers);
        stream.priority = self
            .pending_priority
            .remove(&stream_id)
            .unwrap_or_else(|| PriorityParams::from_headers(&headers));
        if let Some(up) = stream.writer.control.take_upgrade() {
            stream.upgraded = Some(up);
        }
        if end_stream && stream.upgraded.is_none() {
            stream.handler.request_complete(&mut stream.writer);
            if let Some(up) = stream.writer.control.take_upgrade() {
                stream.upgraded = Some(up);
            }
        }

        self.server_streams.insert(stream_id, stream);
    }

    // -----------------------------------------------------------------------
    // Client: inbound response HEADERS
    // -----------------------------------------------------------------------

    fn process_client_response_headers(&mut self, stream_id: u32, block: &[u8], end_stream: bool) {
        let pairs = match self.decoder.decode(block) {
            Ok(p) => p,
            Err(_) => {
                self.send_goaway(ERROR_COMPRESSION_ERROR);
                return;
            }
        };

        // RFC 9113 §8.2: uppercase field names → malformed → stream error.
        if !crate::utils::http_binary_field_names_are_lowercase(&pairs) {
            frame::write_rst_stream(&mut self.out, stream_id, ERROR_PROTOCOL_ERROR);
            return;
        }

        let mut headers = Headers::new();
        for (name, value) in pairs {
            headers.add(name, value);
        }

        let mut w = NullClientWriter(
            self.client_streams.get(&stream_id).and_then(|s| s.control.clone()),
        );
        if let Some(stream) = self.client_streams.get_mut(&stream_id) {
            // RFC 9113 §8.1 / RFC 9110 §15.2: a 1xx HEADERS is an interim
            // response — never terminal, never trailers. The real final
            // response HEADERS still follows on the same stream.
            if !stream.response_headers_received && (100..200).contains(&headers.status_code()) {
                stream.handler.informational_response(&mut w, &headers);
                return;
            }
            if stream.response_headers_received {
                if stream.response_body_started {
                    stream.handler.end_response_body(&mut w);
                    stream.response_body_started = false;
                }
                stream.handler.response_trailers(&mut w, &headers);
            } else {
                stream.response_headers_received = true;
                if stream.is_extended_connect && (200..300).contains(&headers.status_code()) {
                    stream.capsule_mode = crate::capsule::capsule_protocol_enabled(&headers);
                    let mut uw = H2ClientUpgradeWriter {
                        pending: &mut stream.upgraded,
                        conn: match stream.control.as_ref() {
                            Some(control) => control.conn_handle(),
                            None => self.conn.clone(),
                        },
                    };
                    stream.handler.switching_protocols(&mut uw, &headers);
                    if stream.upgraded.is_some() {
                        if let Some(control) = stream.control.as_ref() {
                            control.shared.lock().unwrap().tunnel = true;
                        }
                    }
                } else {
                    stream.handler.response_headers(&mut w, &headers);
                }
            }
            if end_stream {
                if let Some(up) = stream.upgraded.as_mut() {
                    // The server accepted the upgrade and immediately
                    // closed the stream on the same HEADERS frame — valid,
                    // if unusual. The app already committed to the upgrade
                    // path via `switching_protocols`; it no longer expects
                    // `response_complete`.
                    up.closed();
                } else {
                    if stream.response_body_started {
                        stream.handler.end_response_body(&mut w);
                    }
                    stream.handler.response_complete(&mut w);
                }
                self.flow.close_stream(stream_id);
                self.client_streams.remove(&stream_id);
            }
        }
    }

    /// Classify `stream_id` for the endpoint's own role (RFC 9113 §5.1) —
    /// see [`StreamState`].
    fn stream_state(&self, stream_id: u32) -> StreamState {
        match &self.role {
            H2Role::Server { .. } => {
                if self.server_streams.contains_key(&stream_id) {
                    StreamState::Open
                } else if stream_id == 0 || stream_id % 2 == 0 || stream_id > self.last_stream_id {
                    StreamState::Idle
                } else {
                    StreamState::Closed
                }
            }
            H2Role::Client { .. } => {
                if self.client_streams.contains_key(&stream_id) {
                    StreamState::Open
                } else if stream_id == 0 || stream_id > self.last_stream_id {
                    StreamState::Idle
                } else {
                    StreamState::Closed
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // DATA frames
    // -----------------------------------------------------------------------

    fn on_data(&mut self, stream_id: u32, flags: u8, payload: &[u8]) {
        match &self.role {
            H2Role::Server { .. } => self.on_server_data(stream_id, flags, payload),
            H2Role::Client { .. } => self.on_client_data(stream_id, flags, payload),
        }
    }

    fn on_server_data(&mut self, stream_id: u32, flags: u8, payload: &[u8]) {
        if stream_id == 0 || self.stream_state(stream_id) == StreamState::Idle {
            // RFC 9113 §5.1: any frame but HEADERS/PRIORITY on an idle
            // stream is a connection error.
            self.send_goaway(ERROR_PROTOCOL_ERROR);
            return;
        }

        let data = frame::strip_data_payload(payload, flags);
        let len = data.len();

        // Connection-level flow control must still be accounted for even if
        // the stream itself has since closed — the peer already spent these
        // bytes against the shared connection window. A request body the
        // handler is holding back keeps the stream's own window shut, so
        // the peer cannot send more than that window's worth meanwhile.
        let held = self.server_streams.get(&stream_id).is_some_and(|s| {
            s.upgraded.is_none()
                && (s.writer.control.body_held() || !s.paused_body.is_empty() || s.paused_end_stream)
        });
        self.account_received(stream_id, len, held);

        if self.stream_state(stream_id) == StreamState::Closed {
            // RFC 9113 §6.1: DATA on a stream that isn't open or
            // half-closed(local) gets a stream error, not silence.
            if !self.data_rejected {
                self.data_rejected = true;
                frame::write_rst_stream(&mut self.out, stream_id, ERROR_STREAM_CLOSED);
            }
            return;
        }

        let end_stream = flags & FLAG_END_STREAM != 0;
        if let Some(stream) = self.server_streams.get_mut(&stream_id) {
            Self::install_deferred_upgrade(stream);
            if stream.upgraded.is_some() {
                let capsule_mode = stream.capsule_mode;
                if capsule_mode {
                    match stream.capsule_parser.push(data) {
                        Ok(capsules) => {
                            if let Some(up) = stream.upgraded.as_mut() {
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
                            frame::write_rst_stream(&mut self.out, stream_id, ERROR_PROTOCOL_ERROR);
                            return;
                        }
                    }
                    if end_stream && stream.capsule_parser.finish().is_err() {
                        frame::write_rst_stream(&mut self.out, stream_id, ERROR_PROTOCOL_ERROR);
                        return;
                    }
                } else if let Some(up) = stream.upgraded.as_mut() {
                    if !data.is_empty() {
                        up.writable(stream.writer.control.shared.lock().unwrap().room);
                        up.receive(data);
                    }
                }
                Self::drain_upgrade(stream, end_stream);
                if end_stream {
                    stream.half_closed_remote = true;
                    if stream.writer.control.shared.lock().unwrap().end_sent {
                        self.flow.close_stream(stream_id);
                        self.server_streams.remove(&stream_id);
                    }
                }
                return;
            }
            if !stream.half_closed_remote {
                Self::deliver_server_request_body(stream, data, end_stream);
            }
        }
    }

    fn on_client_data(&mut self, stream_id: u32, flags: u8, payload: &[u8]) {
        if stream_id == 0 || self.stream_state(stream_id) == StreamState::Idle {
            // RFC 9113 §5.1: any frame but HEADERS/PRIORITY on an idle
            // stream is a connection error.
            self.send_goaway(ERROR_PROTOCOL_ERROR);
            return;
        }

        let data = frame::strip_data_payload(payload, flags);
        let len = data.len();

        // A response body the handler is holding back keeps the stream's
        // window shut: what is held is no more than that window.
        let held = self.client_streams.get(&stream_id).is_some_and(|s| {
            s.upgraded.is_none()
                && (s.control.as_ref().is_some_and(|c| c.shared.lock().unwrap().body_paused)
                    || !s.paused_body.is_empty()
                    || s.paused_end)
        });
        self.account_received(stream_id, len, held);

        if self.stream_state(stream_id) == StreamState::Closed {
            // RFC 9113 §6.1: DATA on a stream that isn't open or
            // half-closed(local) gets a stream error, not silence.
            if !self.data_rejected {
                self.data_rejected = true;
                frame::write_rst_stream(&mut self.out, stream_id, ERROR_STREAM_CLOSED);
            }
            return;
        }

        let end_stream = flags & FLAG_END_STREAM != 0;
        let room = self.client_upgrade_room(stream_id);
        if let Some(stream) = self.client_streams.get_mut(&stream_id) {
            if stream.upgraded.is_some() {
                if stream.capsule_mode {
                    if !data.is_empty() {
                        match stream.capsule_parser.push(data) {
                            Ok(capsules) => {
                                if let Some(up) = stream.upgraded.as_mut() {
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
                                frame::write_rst_stream(&mut self.out, stream_id, ERROR_PROTOCOL_ERROR);
                                return;
                            }
                        }
                    }
                } else if let Some(up) = stream.upgraded.as_mut() {
                    if !data.is_empty() {
                        up.writable(room);
                        up.receive(data);
                    }
                }
                if end_stream {
                    self.end_client_tunnel(stream_id);
                }
                return;
            }

            if Self::deliver_client_response_body(stream, data, end_stream) {
                self.flow.close_stream(stream_id);
                self.client_streams.remove(&stream_id);
            }
        }
    }

    /// Hand a response body to the handler, or hold it while the handler has
    /// it paused. What is held is delivered, in order, ahead of anything
    /// newer once it is resumed. True once the response is complete.
    fn deliver_client_response_body(stream: &mut H2ClientStream, data: &[u8], end_stream: bool) -> bool {
        let paused = stream.control.as_ref().is_some_and(|c| c.shared.lock().unwrap().body_paused);
        let held;
        let (data, end_stream) = if paused || !stream.paused_body.is_empty() || stream.paused_end {
            stream.paused_body.extend_from_slice(data);
            stream.paused_end |= end_stream;
            if paused {
                return false;
            }
            held = std::mem::take(&mut stream.paused_body);
            (&held[..], std::mem::take(&mut stream.paused_end))
        } else {
            (data, end_stream)
        };
        let mut w = NullClientWriter(stream.control.clone());
        if !data.is_empty() {
            if !stream.response_body_started {
                stream.response_body_started = true;
                stream.handler.start_response_body(&mut w);
            }
            stream.handler.response_body_content(&mut w, data);
        }
        if end_stream {
            if stream.response_body_started {
                stream.handler.end_response_body(&mut w);
            }
            stream.handler.response_complete(&mut w);
        }
        end_stream
    }

    /// Account for `len` bytes of DATA received on a stream. A stream whose
    /// receiver is holding it back is not given its window again.
    fn account_received(&mut self, stream_id: u32, len: usize, held: bool) {
        let (conn_upd, stream_upd) = if held {
            (self.flow.on_data_received_held(stream_id, len), 0)
        } else {
            self.flow.on_data_received(stream_id, len)
        };
        if conn_upd > 0 {
            frame::write_window_update(&mut self.out, 0, conn_upd);
        }
        if stream_upd > 0 {
            frame::write_window_update(&mut self.out, stream_id, stream_upd);
        }
    }

    /// The handler has resumed a client stream: deliver what was held back
    /// and open the stream's window again.
    fn deliver_paused_client_body(&mut self, stream_id: u32) {
        let Some(stream) = self.client_streams.get_mut(&stream_id) else {
            return;
        };
        if stream.control.as_ref().is_some_and(|c| c.shared.lock().unwrap().body_paused) {
            return;
        }
        let ended = if !stream.paused_body.is_empty() || stream.paused_end {
            Self::deliver_client_response_body(stream, &[], false)
        } else {
            false
        };
        if ended {
            self.flow.close_stream(stream_id);
            self.client_streams.remove(&stream_id);
            return;
        }
        let inc = self.flow.release_stream(stream_id);
        if inc > 0 {
            frame::write_window_update(&mut self.out, stream_id, inc);
        }
    }

    // -----------------------------------------------------------------------
    // PUSH_PROMISE
    // -----------------------------------------------------------------------

    fn on_push_promise(&mut self, stream_id: u32, _flags: u8, _payload: &[u8]) {
        match &self.role {
            H2Role::Server { .. } => {
                // Servers must not receive PUSH_PROMISE (RFC 9113 §8.4).
                self.send_goaway(ERROR_PROTOCOL_ERROR);
            }
            H2Role::Client { .. } => {
                // TODO: server push — RST_STREAM REFUSED_STREAM for now.
                if stream_id != 0 {
                    frame::write_rst_stream(&mut self.out, stream_id, ERROR_REFUSED_STREAM);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Other control frames
    // -----------------------------------------------------------------------

    fn on_ping(&mut self, flags: u8, payload: &[u8]) {
        if payload.len() != 8 {
            self.send_goaway(ERROR_FRAME_SIZE_ERROR);
            return;
        }
        if flags & frame::FLAG_ACK == 0 {
            let mut opaque = [0u8; 8];
            opaque.copy_from_slice(payload);
            frame::write_ping(&mut self.out, &opaque, true);
        }
    }

    fn on_rst_stream(&mut self, stream_id: u32, payload: &[u8]) {
        if payload.len() != 4 {
            self.send_goaway(ERROR_FRAME_SIZE_ERROR);
            return;
        }
        // RFC 9113 §6.4: RST_STREAM MUST NOT be sent for an idle stream;
        // receiving one is a connection error. A RST_STREAM for an
        // already-closed stream is explicitly tolerated (no reply needed).
        if self.stream_state(stream_id) == StreamState::Idle {
            self.send_goaway(ERROR_PROTOCOL_ERROR);
            return;
        }
        let error_code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        if let Some(mut stream) = self.server_streams.remove(&stream_id) {
            abort_server_stream(
                &mut stream,
                &std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    format!("stream reset by peer: RST_STREAM error code {error_code:#x}"),
                ),
            );
        }
        // Client role: the request ended abruptly, which the ClientHandler
        // contract reports as exactly one `request_failed` (never
        // `response_complete`), carrying the peer's error code.
        if let Some(mut stream) = self.client_streams.remove(&stream_id) {
            stream.handler.request_failed(
                &mut NullClientWriter(None),
                &std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    format!("stream reset by peer: RST_STREAM error code {error_code:#x}"),
                ),
            );
        }
        self.flow.close_stream(stream_id);
    }

    fn on_goaway(&mut self, payload: &[u8]) {
        self.state = ConnState::GoAway;

        // Client role: fail in-flight requests above the peer's announced
        // last-stream-id instead of leaving them to hang forever (RFC 9113
        // §6.8 — those streams were never processed by the peer).
        if matches!(self.role, H2Role::Client { .. }) && payload.len() >= 8 {
            let last_stream_id =
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
            let stale: Vec<u32> = self
                .client_streams
                .keys()
                .copied()
                .filter(|id| *id > last_stream_id)
                .collect();
            let mut w = NullClientWriter(None);
            for id in stale {
                if let Some(mut stream) = self.client_streams.remove(&id) {
                    self.flow.close_stream(id);
                    stream.handler.request_failed(
                        &mut w,
                        &std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "connection closed via GOAWAY before response completed",
                        ),
                    );
                }
            }
        }
    }

    fn on_window_update(&mut self, stream_id: u32, payload: &[u8]) {
        if payload.len() != 4 {
            self.send_goaway(ERROR_FRAME_SIZE_ERROR);
            return;
        }
        let increment =
            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
        if increment == 0 {
            self.send_goaway(ERROR_PROTOCOL_ERROR);
            return;
        }
        if !self.flow.on_window_update(stream_id, increment) {
            // RFC 9113 §6.9.1: a WINDOW_UPDATE that would push a
            // flow-control window past 2³¹−1 is a FLOW_CONTROL_ERROR. A
            // connection-level overflow has no smaller blast radius than
            // GOAWAY; a stream-level overflow only needs that one stream
            // reset.
            if stream_id == 0 {
                self.send_goaway(ERROR_FLOW_CONTROL_ERROR);
                return;
            }
            frame::write_rst_stream(&mut self.out, stream_id, ERROR_FLOW_CONTROL_ERROR);
            if let Some(mut stream) = self.server_streams.remove(&stream_id) {
                abort_server_stream(&mut stream, &std::io::Error::other("stream flow-control window overflow"));
            }
            if let Some(mut stream) = self.client_streams.remove(&stream_id) {
                stream.handler.request_failed(
                    &mut NullClientWriter(None),
                    &std::io::Error::other("stream flow-control window overflow"),
                );
            }
            self.flow.close_stream(stream_id);
        }
    }

    fn send_goaway(&mut self, error_code: u32) {
        frame::write_goaway(&mut self.out, self.last_stream_id, error_code);
        self.state = ConnState::GoAway;
    }

    /// Begin RFC 9113 §6.8's recommended two-phase graceful shutdown
    /// (server role only): send an immediate `GOAWAY(2^31-1, NO_ERROR)` to
    /// tell the peer to stop opening new streams, while in-flight server
    /// streams keep draining normally. Once every stream finishes, a final
    /// `GOAWAY` with the true last-stream-id is sent and the connection is
    /// closed — see the drain check at the end of
    /// [`ProtocolHandler::receive`](H2Endpoint::receive).
    ///
    /// A no-op if already shutting down, or called for the client role.
    pub fn shutdown_gracefully(&mut self, endpoint: &mut dyn Endpoint) {
        if self.graceful_shutdown || !matches!(self.role, H2Role::Server { .. }) {
            return;
        }
        self.graceful_shutdown = true;
        frame::write_goaway(&mut self.out, u32::MAX >> 1, ERROR_NO_ERROR);
        self.out.send_to(endpoint);
        if self.server_streams.is_empty() {
            self.finish_graceful_shutdown(endpoint);
        }
    }

    /// Send the final GOAWAY (true last-stream-id) and close, once a
    /// graceful shutdown's in-flight streams have all drained.
    fn finish_graceful_shutdown(&mut self, endpoint: &mut dyn Endpoint) {
        self.send_goaway(ERROR_NO_ERROR);
        self.out.send_to(endpoint);
        endpoint.close();
    }

    // -----------------------------------------------------------------------
    // Server response flush
    // -----------------------------------------------------------------------

    /// How much a stream may be written at its start: what its window and
    /// the connection's allow, up to what one stream may have queued.
    fn initial_room(&self, stream_id: u32) -> usize {
        self.flow.available_send(stream_id).min(WRITE_HIGH_WATER)
    }

    /// Tell each response how much more it may write: what its stream and
    /// the connection could send now, up to [`WRITE_HIGH_WATER`], less what
    /// it has queued already. A body waiting on a window or on the socket
    /// has used up its room, so its handler waits as well.
    fn publish_rooms(&mut self) {
        for (id, stream) in &self.server_streams {
            let window = self.flow.available_send(*id).min(WRITE_HIGH_WATER);
            let mut shared = stream.writer.control.shared.lock().unwrap();
            shared.room = window.saturating_sub(shared.body_len);
        }
        for (id, stream) in &self.client_streams {
            let Some(control) = &stream.control else {
                continue;
            };
            let window = self.flow.available_send(*id).min(WRITE_HIGH_WATER);
            control.shared.lock().unwrap().room = window.saturating_sub(stream.pending_len);
        }
    }

    /// Run the callback each response with room has been waiting to run,
    /// once. Returns whether any ran.
    fn run_writables(&mut self) -> bool {
        let mut ready = Vec::new();
        for stream in self.server_streams.values() {
            let mut shared = stream.writer.control.shared.lock().unwrap();
            if shared.room > 0 && !shared.end_sent && shared.writable.is_some() {
                if let Some(callback) = shared.writable.take() {
                    ready.push((Arc::clone(&stream.writer.control), callback));
                }
            }
        }
        let mut tunnels = Vec::new();
        for stream in self.server_streams.values() {
            let mut shared = stream.writer.control.shared.lock().unwrap();
            if shared.room > 0 && !shared.end_sent && shared.tunnel_ready.is_some() {
                tunnels.extend(shared.tunnel_ready.take());
            }
        }
        let mut client_ready = Vec::new();
        for stream in self.client_streams.values() {
            let Some(control) = &stream.control else {
                continue;
            };
            let mut shared = control.shared.lock().unwrap();
            if shared.room > shared.body_len && !shared.end && !shared.cancel {
                if let Some(callback) = shared.writable.take() {
                    client_ready.push((Arc::clone(control), callback));
                }
                tunnels.extend(shared.tunnel_ready.take());
            }
        }
        // An upgraded handler waiting for room is run by the flush that follows.
        let upgrades = self.server_streams.values().any(|s| {
            let shared = s.writer.control.shared.lock().unwrap();
            shared.upgrade_waiting && shared.room > 0 && !shared.end_sent
        });
        let any = !ready.is_empty() || !tunnels.is_empty() || !client_ready.is_empty() || upgrades;
        for (control, callback) in ready {
            callback(&mut control.writer());
        }
        for (control, callback) in client_ready {
            callback(&mut H2ClientSessionWriter { control });
        }
        for (callback, handle) in tunnels {
            // On a turn of its own, through the stream's endpoint.
            handle.with_endpoint(move |endpoint| callback(endpoint));
        }
        any
    }

    /// Whether a response is waiting for room that it has now.
    fn writable_ready(&self) -> bool {
        self.server_streams.values().any(|s| {
            let shared = s.writer.control.shared.lock().unwrap();
            shared.room > 0
                && !shared.end_sent
                && (shared.writable.is_some() || shared.tunnel_ready.is_some() || shared.upgrade_waiting)
        }) || self.client_streams.values().any(|s| {
            s.control.as_ref().is_some_and(|c| {
                let shared = c.shared.lock().unwrap();
                shared.room > shared.body_len
                    && !shared.end
                    && !shared.cancel
                    && (shared.writable.is_some() || shared.tunnel_ready.is_some())
            })
        })
    }

    /// Whether DATA is queued that only the socket's room is holding back.
    fn blocked_on_socket(&self) -> bool {
        self.socket_room == 0
            && (self.server_streams.iter().any(|(id, s)| {
                s.writer.control.shared.lock().unwrap().body_len > 0
                    && self.flow.available_send(*id) > 0
            }) || self.client_streams.iter().any(|(id, s)| {
                s.pending_len > 0 && self.flow.available_send(*id) > 0
            }))
    }

    /// Send what the responses have queued, as far as the windows and the
    /// socket allow, and let the ones that now have room write more. A
    /// callback that registers another leaves it for the next pass, so one
    /// that never fills its room cannot hold the connection here.
    fn pump_streams(&mut self) {
        self.drain_deferred_flush();
        self.flush_server_streams();
        self.flush_client_streams();
        self.publish_rooms();
        if self.run_writables() {
            self.drain_deferred_flush();
            self.flush_server_streams();
            self.flush_client_streams();
            self.publish_rooms();
            if self.writable_ready() {
                self.conn.poke();
            }
        }
    }

    /// Ask the socket to wake the connection when it has room, if responses
    /// are waiting for it.
    fn wait_for_socket(&mut self, endpoint: &mut dyn Endpoint) {
        if !self.blocked_on_socket() || self.socket_armed.swap(true, Ordering::AcqRel) {
            return;
        }
        let armed = Arc::clone(&self.socket_armed);
        endpoint.on_write_ready(Some(Box::new(move |endpoint| {
            armed.store(false, Ordering::Release);
            endpoint.poke_handler();
        })));
    }

    fn flush_server_streams(&mut self) {
        // RFC 9218 §10: schedule by urgency (lower first), then give
        // incremental streams concurrent bandwidth while serving
        // non-incremental streams of the same urgency one-by-one in
        // stream-id (request) order.
        //
        // "One by one" is within this flush, not one per inbound event: a
        // non-incremental stream that finishes here frees its slot for the
        // next one of the same urgency straight away. Otherwise a burst of
        // requests answered at once (the peer then sending nothing more)
        // would leave every response after the first waiting for an
        // inbound frame that never comes.
        loop {
            let mut pending: Vec<(u32, PriorityParams)> = self
                .server_streams
                .iter()
                .filter(|(_, s)| stream_needs_flush(s))
                .map(|(id, s)| (*id, s.priority))
                .collect();
            if pending.is_empty() {
                return;
            }
            pending.sort_by_key(|(id, p)| crate::priority::schedule_key(*p, u64::from(*id)));

            let mut active_non_inc: [Option<u32>; 8] = [None; 8];
            for (id, p) in &pending {
                if !p.incremental {
                    let slot = &mut active_non_inc[p.urgency as usize];
                    if slot.is_none() {
                        *slot = Some(*id);
                    }
                }
            }

            // A pass makes progress when some non-incremental stream it
            // served is finished (gone), so a stream behind it may now go.
            let mut slot_freed = false;
            for (id, p) in pending {
                if !p.incremental && active_non_inc[p.urgency as usize] != Some(id) {
                    continue;
                }
                self.flush_one_server_stream(id);
                if !p.incremental && !self.server_streams.contains_key(&id) {
                    slot_freed = true;
                }
                // `available_send(0)` would always be 0: stream 0 is never
                // opened in the per-stream table. The connection window is
                // its own counter.
                if self.flow.conn_send_window() <= 0 {
                    return;
                }
            }
            if !slot_freed {
                return;
            }
        }
    }

    /// Apply RFC 9218 priority to a server stream (header or PRIORITY_UPDATE).
    fn apply_stream_priority(&mut self, stream_id: u32, params: PriorityParams) {
        if let Some(stream) = self.server_streams.get_mut(&stream_id) {
            stream.priority = params;
        } else {
            self.pending_priority.insert(stream_id, params);
        }
    }

    /// The server has ended an upgraded stream: tell the handler, and end our
    /// side once what it still has to say has gone.
    fn end_client_tunnel(&mut self, stream_id: u32) {
        let Some(stream) = self.client_streams.get_mut(&stream_id) else {
            return;
        };
        let out = stream.upgraded.as_mut().map(|up| {
            up.closed();
            up.take_outbound()
        });
        if let Some(out) = out {
            if !out.is_empty() && !stream.end_sent {
                stream.push_body(Bytes::from(out));
            }
        }
        if !stream.end_sent {
            stream.pending_end_stream = true;
            stream.remote_ended = true;
            self.send_client_body(stream_id);
            return;
        }
        self.flow.close_stream(stream_id);
        self.client_streams.remove(&stream_id);
    }

    /// Retry any client request body left unsent by a prior flow-control
    /// stall. Called at the same point as `flush_server_streams()`, so it
    /// runs on every `receive()` — including one that just processed the
    /// peer's WINDOW_UPDATE.
    fn flush_client_streams(&mut self) {
        let ids: Vec<u32> = self.client_streams.keys().copied().collect();
        // What deferred tasks wrote through their handles joins what the
        // stream already has queued.
        for id in &ids {
            self.apply_client_deferred_writes(*id);
        }

        // Pull upgraded streams' outbound bytes into the same flow-controlled
        // `pending_body`/`pending_end_stream` path ordinary request bodies
        // use — DATA frames on an upgraded H2 stream are still subject to
        // flow control, so there's no shortcut around it here the way H1's
        // raw byte stream or H3's per-request budget allow.
        for id in ids.iter().copied() {
            let room = self.client_upgrade_room(id);
            let Some(stream) = self.client_streams.get_mut(&id) else {
                continue;
            };
            let Some(up) = stream.upgraded.as_mut() else {
                continue;
            };
            up.writable(room);
            let out = up.take_outbound();
            let closing = up.wants_close();
            if !stream.end_sent {
                if !out.is_empty() {
                    stream.push_body(Bytes::from(out));
                }
                if closing {
                    stream.pending_end_stream = true;
                }
            }
        }

        // Streams with an empty backlog but a still-pending END_STREAM need
        // a pass too — that's an explicit "no more body, but still need to
        // send the empty final DATA frame" state from
        // `feed_client_stream_body`.
        for id in ids {
            let waiting = self
                .client_streams
                .get(&id)
                .is_some_and(|s| s.pending_len > 0 || s.pending_end_stream);
            if waiting {
                self.send_client_body(id);
            }
        }
    }

    /// What an upgraded client stream can take now: its window and the
    /// connection's, up to the usual ceiling, less what it has queued.
    fn client_upgrade_room(&self, id: u32) -> usize {
        let pending = self.client_streams.get(&id).map_or(0, |s| s.pending_len);
        self.flow.available_send(id).min(WRITE_HIGH_WATER).saturating_sub(pending)
    }

    /// Send what a client stream has queued, as far as its window, the
    /// connection's and the socket's room allow, each piece as the DATA
    /// frames it makes, without being copied. The final frame carries
    /// END_STREAM only once nothing is left and the end was asked for
    /// (RFC 9113 §5.2, §6.9).
    fn send_client_body(&mut self, id: u32) {
        let max_frame = self.peer_max_frame_size;
        let Some(end_stream) = self.client_streams.get(&id).map(|s| s.pending_end_stream) else {
            return;
        };
        let mut ended = false;
        loop {
            let Some(stream) = self.client_streams.get_mut(&id) else {
                return;
            };
            if stream.pending_body.is_empty() {
                if end_stream && !ended {
                    // The body went out earlier, or there never was one:
                    // an empty DATA frame carries the end.
                    frame::write_data(&mut self.out, &[], FLAG_END_STREAM, id);
                }
                break;
            }
            let avail = self.flow.available_send(id).min(max_frame).min(self.socket_room);
            if avail == 0 {
                return;
            }
            let chunk = stream.take_body(avail);
            let n = chunk.len();
            let last = stream.pending_body.is_empty();
            let flags = if last && end_stream { FLAG_END_STREAM } else { 0 };
            ended = flags != 0;
            self.out.data_frame(id, flags, chunk);
            self.flow.consume_send(id, n);
            self.socket_room = self.socket_room.saturating_sub(n + 9);
        }
        if let Some(s) = self.client_streams.get_mut(&id) {
            s.pending_end_stream = false;
            s.end_sent |= end_stream && s.upgraded.is_some();
            if s.remote_ended {
                self.flow.close_stream(id);
                self.client_streams.remove(&id);
            }
        }
    }

    /// Collect what an upgraded handler has to send, within the room the
    /// stream has, into the stream's body.
    fn drain_upgrade(stream: &mut H2ServerStream, closed: bool) {
        let Some(up) = stream.upgraded.as_mut() else {
            return;
        };
        up.writable(stream.writer.control.shared.lock().unwrap().room);
        if closed {
            up.closed();
        }
        let wants_close = up.wants_close();
        let out = up.take_outbound();
        let waiting = up.wants_writable();
        let mut shared = stream.writer.control.shared.lock().unwrap();
        shared.upgrade_waiting = waiting;
        if !out.is_empty() {
            shared.room = shared.room.saturating_sub(out.len());
            shared.body_len += out.len();
            shared.body.push_back(Bytes::from(out));
        }
        if wants_close {
            shared.done = true;
        }
    }

    fn flush_one_server_stream(&mut self, stream_id: u32) {
        // Install an upgrade requested from a deferred task, then pull the
        // upgrade's outbound into the body buffer.
        if let Some(stream) = self.server_streams.get_mut(&stream_id) {
            Self::install_deferred_upgrade(stream);
            Self::drain_upgrade(stream, false);
        }

        let (headers, done, already_sent, upgraded, has_trailers, body_was_empty) = {
            let stream = match self.server_streams.get_mut(&stream_id) {
                Some(s) => s,
                None => return,
            };
            let mut shared = stream.writer.control.shared.lock().unwrap();
            shared.needs_flush = false;
            if shared.end_sent {
                shared.body.clear();
                shared.body_len = 0;
                return;
            }
            let upgraded = shared.upgraded || stream.upgraded.is_some();
            let upgrade_closing = upgraded
                && (shared.upgrade_fin
                    || (shared.done && stream.upgraded.as_ref().is_some_and(|u| u.wants_close())));
            if shared.response_headers.is_none()
                && !shared.headers_sent
                && shared.body_len == 0
                && shared.trailers.is_none()
            {
                return;
            }
            let headers = shared.response_headers.take();
            // Normal responses: END_STREAM when done. Upgraded streams stay open
            // until the tunnel is closed (WS Close, protocol error, `ConnHandle::close`).
            let done = (shared.done && !upgraded) || upgrade_closing;
            let has_trailers = shared.done && !upgraded && shared.trailers.is_some();
            let already_sent = shared.headers_sent;
            if headers.is_some() {
                shared.headers_sent = true;
            }
            (headers, done, already_sent, upgraded, has_trailers, shared.body_len == 0)
        };

        let headers_this_flush = headers.is_some();

        if let Some(mut headers) = headers {
            if !already_sent {
                if !headers.contains("date") {
                    headers.set("Date", crate::utils::http_date_now());
                }
                let block = self
                    .encoder
                    .encode(headers.iter().map(|h| (h.name.as_str(), h.value.as_str())));

                let end_stream_no_body = done && body_was_empty && !has_trailers;
                let extra_flags = if end_stream_no_body {
                    FLAG_END_STREAM
                } else {
                    0
                };
                frame::write_headers(&mut self.out, &block, extra_flags, stream_id);
            }
        } else if !already_sent {
            return;
        }

        // Exactly one frame carries END_STREAM: the HEADERS above, the last
        // DATA (an empty one if need be) or the trailers.
        let ended_on_headers =
            headers_this_flush && !already_sent && body_was_empty && done && !has_trailers;
        let end_stream_wanted = done && !has_trailers && !ended_on_headers;

        // What the stream has queued goes out as far as its window, the
        // connection's and the socket's room allow, each piece as the DATA
        // frames it makes, without being copied.
        let max_frame = self.peer_max_frame_size;
        let mut drained = true;
        let mut trailers = None;
        if !ended_on_headers {
            let Some(stream) = self.server_streams.get(&stream_id) else {
                return;
            };
            let control = Arc::clone(&stream.writer.control);
            let mut shared = control.shared.lock().unwrap();
            let mut end_written = false;
            loop {
                if shared.body.is_empty() {
                    if end_stream_wanted && !end_written {
                        // The body went out earlier, or there never was one:
                        // an empty DATA frame carries the end.
                        frame::write_data(&mut self.out, &[], FLAG_END_STREAM, stream_id);
                    }
                    break;
                }
                let avail = self.flow.available_send(stream_id).min(max_frame).min(self.socket_room);
                if avail == 0 {
                    drained = false;
                    break;
                }
                let n = avail.min(shared.body.front().map_or(0, Bytes::len));
                let chunk = if shared.body.front().is_some_and(|f| f.len() == n) {
                    shared.body.pop_front().unwrap_or_default()
                } else {
                    shared.body.front_mut().map(|f| f.split_to(n)).unwrap_or_default()
                };
                shared.body_len -= n;
                let last = shared.body.is_empty();
                let flags = if last && end_stream_wanted {
                    end_written = true;
                    FLAG_END_STREAM
                } else {
                    0
                };
                self.out.data_frame(stream_id, flags, chunk);
                self.flow.consume_send(stream_id, n);
                self.socket_room = self.socket_room.saturating_sub(n + 9);
            }
            if drained && has_trailers {
                trailers = shared.trailers.take();
            }
        }

        if let Some(trailers) = trailers {
            let block = self
                .encoder
                .encode(trailers.iter().map(|h| (h.name.as_str(), h.value.as_str())));
            frame::write_headers(&mut self.out, &block, FLAG_END_STREAM, stream_id);
        }

        if drained && done {
            // A tunnel's peer may carry on sending after our END_STREAM.
            let mut retire = true;
            if upgraded {
                if let Some(stream) = self.server_streams.get_mut(&stream_id) {
                    stream.writer.control.shared.lock().unwrap().end_sent = true;
                    retire = stream.half_closed_remote;
                }
            }
            if retire {
                self.flow.close_stream(stream_id);
                self.server_streams.remove(&stream_id);
            }
        }
    }
}

/// Aggregate a decoded header list's size using RFC 7541 §4.1's accounting
/// model (name length + value length + 32 bytes overhead, per entry) — the
/// same model `SETTINGS_MAX_HEADER_LIST_SIZE` bounds.
fn header_list_size(pairs: &[(String, String)]) -> usize {
    pairs.iter().map(|(name, value)| name.len() + value.len() + 32).sum()
}

/// Validate a decoded request header list against RFC 9113 §8.3.1
/// (pseudo-header presence/ordering/uniqueness, including RFC 8441 Extended
/// CONNECT — shared with HTTP/3, see [`crate::pseudo_headers`]) and §8.2.2
/// (connection-specific fields, `TE` value, HTTP/2-only). `Err(())` means
/// the request is malformed and must be rejected with a stream error.
fn validate_request_header_block(pairs: &[(String, String)]) -> Result<(), ()> {
    if !crate::utils::http_binary_field_names_are_lowercase(pairs) {
        return Err(());
    }
    crate::pseudo_headers::validate_request_pseudo_headers(pairs)?;

    if !crate::utils::http_connection_specific_fields_are_valid(pairs) {
        return Err(());
    }

    Ok(())
}

/// Whether a server stream has buffered response bytes / headers waiting to
/// be written (used by the RFC 9218 flush scheduler).
fn stream_needs_flush(stream: &H2ServerStream) -> bool {
    let shared = stream.writer.control.shared.lock().unwrap();
    shared.response_headers.is_some()
        || shared.headers_sent
        || shared.body_len > 0
        || shared.trailers.is_some()
        || shared.needs_flush
        || stream.upgraded.is_some()
}

// ---------------------------------------------------------------------------
// H2FrameHandler — zero-copy event pipeline into the endpoint
// ---------------------------------------------------------------------------

impl H2FrameHandler for H2Endpoint {
    fn data_start(&mut self, _stream_id: u32, _flags: u8, _length: u32) {
        self.data_rejected = false;
    }

    fn data_frame(&mut self, stream_id: u32, flags: u8, payload: &[u8]) {
        self.on_data(stream_id, flags, payload);
    }

    fn headers_frame(&mut self, stream_id: u32, flags: u8, payload: &[u8]) {
        self.on_headers(stream_id, flags, payload);
    }

    fn priority_frame(&mut self, _stream_id: u32, _payload: &[u8]) {
        // RFC 9113 deprecated PRIORITY; we advertise SETTINGS_NO_RFC7540_PRIORITIES=1.
    }

    fn priority_update_frame(&mut self, stream_id: u32, payload: &[u8]) {
        // RFC 9218 §7.1: frame stream id MUST be 0; servers never send these.
        if stream_id != 0 {
            self.send_goaway(ERROR_PROTOCOL_ERROR);
            return;
        }
        if matches!(self.role, H2Role::Client { .. }) {
            self.send_goaway(ERROR_PROTOCOL_ERROR);
            return;
        }
        let Some((prioritized, value)) = frame::parse_priority_update(payload) else {
            self.send_goaway(ERROR_PROTOCOL_ERROR);
            return;
        };
        if prioritized == 0 {
            self.send_goaway(ERROR_PROTOCOL_ERROR);
            return;
        }
        self.apply_stream_priority(prioritized, PriorityParams::parse(value));
    }

    fn rst_stream_frame(&mut self, stream_id: u32, payload: &[u8]) {
        self.on_rst_stream(stream_id, payload);
    }

    fn settings_frame(&mut self, flags: u8, payload: &[u8]) {
        self.on_settings(flags, payload);
    }

    fn push_promise_frame(&mut self, stream_id: u32, flags: u8, payload: &[u8]) {
        self.on_push_promise(stream_id, flags, payload);
    }

    fn ping_frame(&mut self, flags: u8, payload: &[u8]) {
        self.on_ping(flags, payload);
    }

    fn goaway_frame(&mut self, payload: &[u8]) {
        self.on_goaway(payload);
    }

    fn window_update_frame(&mut self, stream_id: u32, payload: &[u8]) {
        self.on_window_update(stream_id, payload);
    }

    fn continuation_frame(&mut self, stream_id: u32, flags: u8, payload: &[u8]) {
        self.on_continuation(stream_id, flags, payload);
    }

    fn frame_error(&mut self, error_code: u32, _stream_id: u32, _message: &str) {
        self.send_goaway(error_code);
    }
}

// ---------------------------------------------------------------------------
// ProtocolHandler impl
// ---------------------------------------------------------------------------

impl ProtocolHandler for H2Endpoint {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        self.bind_server_stream_controls(endpoint);
        self.conn = endpoint.handle();
        match &self.role {
            H2Role::Server {
                send_settings_on_connected: true,
                ..
            } => {
                self.send_server_settings(endpoint);
            }
            H2Role::Client { secure: false, .. } => {
                self.send_client_preface_and_settings(endpoint);
            }
            _ => {}
        }
    }

    fn security_established(&mut self, endpoint: &mut dyn Endpoint, _info: &SecurityInfo) {
        self.bind_server_stream_controls(endpoint);
        self.conn = endpoint.handle();
        match &self.role {
            H2Role::Server {
                send_settings_on_connected: false,
                ..
            } => {
                self.send_server_settings(endpoint);
            }
            H2Role::Client { secure: true, .. } => {
                self.send_client_preface_and_settings(endpoint);
            }
            _ => {}
        }
    }

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut LoopBuf) {
        self.bind_server_stream_controls(endpoint);

        if self.state == ConnState::ExpectPreface {
            if buf.len() < CLIENT_PREFACE.len() {
                return;
            }
            let mut preface = [0u8; CLIENT_PREFACE.len()];
            super::parser::copy_front(buf, &mut preface);
            if &preface[..] != CLIENT_PREFACE {
                frame::write_goaway(&mut self.out, 0, ERROR_PROTOCOL_ERROR);
                self.out.send_to(endpoint);
                endpoint.close();
                buf.advance(buf.len());
                return;
            }
            buf.advance(CLIENT_PREFACE.len());
            self.state = ConnState::ExpectSettings;
        }

        // Take the parser so frame callbacks can borrow `self` without
        // overlapping it.
        self.socket_room = endpoint.write_room().saturating_sub(self.out.len());
        let mut parser = std::mem::take(&mut self.parser);
        if self.state != ConnState::GoAway {
            parser.receive(buf, self);
        } else {
            buf.advance(buf.len());
        }
        self.parser = parser;

        self.socket_room = endpoint.write_room().saturating_sub(self.out.len());
        self.pump_streams();

        if self.graceful_shutdown && self.server_streams.is_empty() && self.state != ConnState::GoAway {
            self.finish_graceful_shutdown(endpoint);
        }

        if !self.out.is_empty() {
            self.out.send_to(endpoint);
        }
        self.wait_for_socket(endpoint);

        if self.state == ConnState::GoAway || (self.client_wants_close && self.client_streams.is_empty()) {
            endpoint.close();
        }
    }

    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {
        let err = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "connection closed");
        self.abort_server_streams(&err);
        self.fail_client_streams(&err);
    }

    fn error(&mut self, endpoint: &mut dyn Endpoint, err: &std::io::Error) {
        let err = std::io::Error::new(err.kind(), err.to_string());
        self.abort_server_streams(&err);
        self.fail_client_streams(&err);
        endpoint.close();
    }
}

#[cfg(test)]
mod flow_control_tests {
    use super::*;
    use crate::stream::{ServerHandler, ServerHandlerFactory};

    struct NoopFactory;
    impl ServerHandlerFactory for NoopFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }

    fn test_endpoint() -> H2Endpoint {
        H2Endpoint::server(Arc::new(NoopFactory), HttpLimits::default(), false)
    }

    /// `ep.out` must contain exactly one DATA frame; return its payload length
    /// and flags.
    fn single_data_frame(out: &[u8]) -> (usize, u8) {
        assert!(out.len() >= 9, "no frame header in output: {out:?}");
        let header = frame::parse_frame_header(&out[..9]);
        assert_eq!(header.ty, 0x0, "expected a DATA frame, got type {}", header.ty);
        assert_eq!(out.len(), 9 + header.length as usize, "unexpected trailing bytes");
        (header.length as usize, header.flags)
    }

    struct Quiet;
    impl ClientHandler for Quiet {
        fn start(&mut self, _: &mut dyn ClientWriter) {}
        fn response_headers(&mut self, _: &mut dyn ClientWriter, _: &Headers) {}
        fn response_complete(&mut self, _: &mut dyn ClientWriter) {}
    }

    /// A client stream with `window` bytes of send window and `body` queued.
    fn client_stream(ep: &mut H2Endpoint, window: i32, body: &[u8], end: bool) {
        ep.flow.open_stream(1, window);
        let mut stream = H2ClientStream {
            id: 1,
            handler: Box::new(Quiet),
            control: None,
            response_headers_received: false,
            response_body_started: false,
            pending_body: VecDeque::new(),
            pending_len: 0,
            pending_end_stream: end,
            is_extended_connect: false,
            upgraded: None,
            capsule_mode: false,
            capsule_parser: crate::capsule::CapsuleParser::new(),
            end_sent: false,
            remote_ended: false,
            paused_body: Vec::new(),
            paused_end: false,
        };
        if !body.is_empty() {
            stream.push_body(Bytes::copy_from_slice(body));
        }
        ep.client_streams.insert(1, stream);
    }

    /// The bug this guards against: `send_len` must never exceed the peer's
    /// advertised window, even when the body is bigger than it.
    #[test]
    fn flow_control_caps_send_at_available_window() {
        let mut ep = test_endpoint();
        client_stream(&mut ep, 10, &[b'x'; 25], true); // only 10 bytes of send window

        ep.flush_client_streams();

        assert_eq!(
            ep.client_streams[&1].pending_len,
            15,
            "must not send more than the window allows"
        );
        assert_eq!(ep.flow.available_send(1), 0);
        let (len, flags) = single_data_frame(&ep.out);
        assert_eq!(len, 10);
        assert_eq!(flags & FLAG_END_STREAM, 0, "more body is still pending, no END_STREAM yet");
    }

    /// Once the peer's WINDOW_UPDATE reopens the window, the remainder sends
    /// and the final frame carries END_STREAM.
    #[test]
    fn flow_control_sends_remainder_once_window_reopens() {
        let mut ep = test_endpoint();
        client_stream(&mut ep, 10, &[b'x'; 25], true);
        ep.flush_client_streams();
        ep.out.clear();

        assert!(ep.flow.on_window_update(1, 15));
        ep.flush_client_streams();

        assert_eq!(ep.client_streams[&1].pending_len, 0, "the whole body should now be sent");
        let (len, flags) = single_data_frame(&ep.out);
        assert_eq!(len, 15);
        assert_ne!(flags & FLAG_END_STREAM, 0, "final chunk must carry END_STREAM");
    }

    /// A body that fits entirely within the window in one call sends as a
    /// single frame with no remainder, matching the pre-fix common case.
    #[test]
    fn flow_control_sends_whole_body_when_window_is_sufficient() {
        let mut ep = test_endpoint();
        client_stream(&mut ep, 1000, &[b'y'; 50], true);

        ep.flush_client_streams();

        assert_eq!(ep.client_streams[&1].pending_len, 0);
        let (len, flags) = single_data_frame(&ep.out);
        assert_eq!(len, 50);
        assert_ne!(flags & FLAG_END_STREAM, 0);
    }

    /// A completely exhausted window (0 bytes available) must send nothing
    /// at all and keep the whole body queued.
    #[test]
    fn flow_control_sends_nothing_when_window_is_zero() {
        let mut ep = test_endpoint();
        client_stream(&mut ep, 0, &[b'z'; 5], true);

        ep.flush_client_streams();

        assert_eq!(ep.client_streams[&1].pending_len, 5);
        assert!(ep.out.is_empty());
    }

    /// What the socket has no room for waits, however open the window is.
    #[test]
    fn a_full_socket_holds_the_body_back_whatever_the_window() {
        let mut ep = test_endpoint();
        client_stream(&mut ep, 1000, &[b'q'; 50], true);
        ep.socket_room = 0;

        ep.flush_client_streams();

        assert_eq!(ep.client_streams[&1].pending_len, 50);
        assert!(ep.out.is_empty());
        assert!(ep.blocked_on_socket(), "the connection asks the socket to wake it");

        ep.socket_room = WRITE_HIGH_WATER;
        ep.flush_client_streams();
        let (len, flags) = single_data_frame(&ep.out);
        assert_eq!(len, 50);
        assert_ne!(flags & FLAG_END_STREAM, 0);
    }
}

#[cfg(test)]
mod settings_tests {
    use super::*;
    use crate::stream::{ClientHandler, ClientHandlerFactory, ClientWriter};

    fn settings_payload(entries: &[(u16, u32)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(entries.len() * 6);
        for (id, val) in entries {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&val.to_be_bytes());
        }
        out
    }

    struct NoopServerFactory;
    impl ServerHandlerFactory for NoopServerFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }

    fn server_endpoint() -> H2Endpoint {
        H2Endpoint::server(Arc::new(NoopServerFactory), HttpLimits::default(), false)
    }

    #[test]
    fn settings_enable_push_stored() {
        let mut ep = server_endpoint();
        assert!(ep.peer_enable_push, "RFC 9113 default is enabled");
        ep.on_settings(0, &settings_payload(&[(SETTINGS_ENABLE_PUSH, 0)]));
        assert!(!ep.peer_enable_push);
        ep.on_settings(0, &settings_payload(&[(SETTINGS_ENABLE_PUSH, 1)]));
        assert!(ep.peer_enable_push);
    }

    #[test]
    fn settings_enable_push_out_of_range_is_protocol_error() {
        let mut ep = server_endpoint();
        ep.on_settings(0, &settings_payload(&[(SETTINGS_ENABLE_PUSH, 2)]));
        assert_eq!(ep.state, ConnState::GoAway);
        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, 0x7, "expected a GOAWAY frame");
    }

    #[test]
    fn settings_max_concurrent_streams_stored() {
        let mut ep = server_endpoint();
        assert_eq!(ep.peer_max_concurrent_streams, None, "unlimited until advertised");
        ep.on_settings(0, &settings_payload(&[(SETTINGS_MAX_CONCURRENT_STREAMS, 5)]));
        assert_eq!(ep.peer_max_concurrent_streams, Some(5));
    }

    /// `HttpLimits::max_concurrent_streams` (not a hardcoded constant) governs
    /// how many client-initiated streams the server role accepts before
    /// refusing new ones with `RST_STREAM(REFUSED_STREAM)`.
    #[test]
    fn own_max_concurrent_streams_limit_is_configurable_and_enforced() {
        let limits = HttpLimits {
            max_concurrent_streams: 0,
            ..HttpLimits::default()
        };
        let mut ep = H2Endpoint::server(Arc::new(NoopServerFactory), limits, false);
        ep.process_server_headers_block(1, &[], false);
        assert!(ep.server_streams.is_empty(), "stream must not be admitted");
        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_RST_STREAM);
    }

    struct OnceFactory {
        started: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl ClientHandlerFactory for OnceFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(OnceHandler {
                started: Arc::clone(&self.started),
            })
        }
    }
    struct OnceHandler {
        started: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl ClientHandler for OnceHandler {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            self.started.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut h = Headers::new();
            h.set(":method", "GET");
            h.set(":path", "/");
            h.set("host", "example.test");
            request.headers(h);
            request.end_message();
        }
        fn response_headers(&mut self, _: &mut dyn ClientWriter, _: &Headers) {}
        fn response_complete(&mut self, _: &mut dyn ClientWriter) {}
    }

    #[test]
    fn start_client_request_refuses_when_peer_allows_zero_streams() {
        let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut ep = H2Endpoint::client(
            Arc::new(OnceFactory {
                started: Arc::clone(&started),
            }),
            HttpLimits::default(),
            false,
        );
        ep.peer_max_concurrent_streams = Some(0);

        ep.start_client_request();

        assert_eq!(started.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(ep.client_streams.is_empty());
    }

    #[test]
    fn start_client_request_proceeds_within_peer_limit() {
        let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut ep = H2Endpoint::client(
            Arc::new(OnceFactory {
                started: Arc::clone(&started),
            }),
            HttpLimits::default(),
            false,
        );
        ep.peer_max_concurrent_streams = Some(1);

        ep.start_client_request();

        assert_eq!(started.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(ep.client_streams.len(), 1);
    }

    struct ExtConnectFactory;
    impl ClientHandlerFactory for ExtConnectFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(ExtConnectHandler)
        }
    }
    struct ExtConnectHandler;
    impl ClientHandler for ExtConnectHandler {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "CONNECT");
            h.set(":protocol", "connect-udp");
            h.set(":scheme", "https");
            h.set(":authority", "example.test");
            h.set(":path", "/.well-known/masque/udp/target.example/443/");
            request.headers(h);
            request.end_message();
        }
        fn response_headers(&mut self, _: &mut dyn ClientWriter, _: &Headers) {}
        fn response_complete(&mut self, _: &mut dyn ClientWriter) {}
    }

    /// Regression test for #336: an Extended CONNECT request never streams
    /// a traditional body — the tunnel data that follows (Capsules, HTTP
    /// Datagrams) is written later via `upgrade()`, not through the
    /// ordinary body API — so `start_client_request` must not read "no
    /// body written yet" as "request complete" and set `END_STREAM` on the
    /// initial HEADERS frame: that would FIN the tunnel before it's used.
    #[test]
    fn start_client_request_does_not_end_stream_for_extended_connect() {
        let mut ep = H2Endpoint::client(Arc::new(ExtConnectFactory), HttpLimits::default(), false);

        ep.start_client_request();

        assert_eq!(ep.client_streams.len(), 1);
        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_HEADERS);
        assert_eq!(
            header.flags & FLAG_END_STREAM,
            0,
            "Extended CONNECT's HEADERS frame must not carry END_STREAM"
        );
        ep.flush_client_streams();
        assert_eq!(
            ep.out.len(),
            9 + header.length as usize,
            "nor does an empty DATA frame end the tunnel before it is used"
        );
    }

    struct BodylessFactory;
    impl ClientHandlerFactory for BodylessFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(BodylessHandler)
        }
    }
    struct BodylessHandler;
    impl ClientHandler for BodylessHandler {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "GET");
            h.set(":path", "/");
            h.set(":scheme", "https");
            h.set(":authority", "example.test");
            request.headers(h);
            request.end_message();
        }
        fn response_headers(&mut self, _: &mut dyn ClientWriter, _: &Headers) {}
        fn response_complete(&mut self, _: &mut dyn ClientWriter) {}
    }

    /// A request with no body ends its stream once, on its HEADERS: a second
    /// frame after that would be sent on a stream already half closed.
    #[test]
    fn a_bodyless_request_ends_its_stream_once() {
        let mut ep = H2Endpoint::client(Arc::new(BodylessFactory), HttpLimits::default(), false);

        ep.start_client_request();
        ep.flush_client_streams();

        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_HEADERS);
        assert_ne!(header.flags & FLAG_END_STREAM, 0);
        assert_eq!(ep.out.len(), 9 + header.length as usize, "nothing follows the HEADERS");
    }
}

#[cfg(test)]
mod deferred_upgrade_tests {
    use super::*;
    use crate::stream::{ServerHandler, ServerHandlerFactory, ServerWriter};

    fn encode_headers(pairs: &[(&str, &str)]) -> Vec<u8> {
        super::super::hpack::Encoder::new(4096).encode(pairs.iter().copied())
    }

    #[derive(Default)]
    struct Tunnel {
        received: Vec<u8>,
    }
    struct TunnelHandler(Arc<std::sync::Mutex<Tunnel>>);
    impl ProtocolUpgradeHandler for TunnelHandler {
        fn receive(&mut self, data: &[u8]) {
            self.0.lock().unwrap().received.extend_from_slice(data);
        }
        fn take_outbound(&mut self) -> Vec<u8> {
            Vec::new()
        }
    }

    /// An upgraded handler with a long message to send, a part at a time, as
    /// the stream's room allows.
    struct Sender {
        left: usize,
        rooms: Arc<std::sync::Mutex<Vec<usize>>>,
        sent: Arc<std::sync::atomic::AtomicUsize>,
        out: Vec<u8>,
    }
    impl ProtocolUpgradeHandler for Sender {
        fn receive(&mut self, _data: &[u8]) {}
        fn take_outbound(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.out)
        }
        fn writable(&mut self, room: usize) {
            self.rooms.lock().unwrap().push(room);
            let n = room.min(self.left);
            self.left -= n;
            self.sent.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
            self.out.extend(std::iter::repeat(7u8).take(n));
        }
        fn wants_writable(&self) -> bool {
            self.left > 0
        }
    }

    /// An upgraded stream offers its handler the room the stream has, and
    /// the handler writes only that: a message far larger than the window
    /// goes out as the peer opens it, never queued whole.
    #[test]
    fn an_upgraded_handler_is_offered_the_streams_room() {
        const TOTAL: usize = 1 << 20;
        let body = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut ep = H2Endpoint::server(Arc::new(DeferringFactory { body }), HttpLimits::default(), false);
        let block = encode_headers(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":path", "/chat"),
            (":authority", "example.test"),
        ]);
        ep.process_server_headers_block(1, &block, false);
        let rooms = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let stream = ep.server_streams.get_mut(&1).expect("stream");
            let mut h = Headers::new();
            h.status(200);
            let up = Sender { left: TOTAL, rooms: Arc::clone(&rooms), sent: Arc::clone(&sent), out: Vec::new() };
            assert!(stream.writer.upgrade(h, Box::new(up)));
        }
        ep.pump_streams();
        ep.pump_streams();
        ep.pump_streams();
        let first = sent.load(std::sync::atomic::Ordering::SeqCst);
        assert!(first > 0, "the handler was never offered room");
        assert!(
            first <= 2 * crate::h2::flow::INITIAL_WINDOW_SIZE as usize,
            "{first} bytes written into a window of {}",
            crate::h2::flow::INITIAL_WINDOW_SIZE
        );
        // The peer opens its windows, a part at a time, and the rest follows.
        for _ in 0..64 {
            if sent.load(std::sync::atomic::Ordering::SeqCst) == TOTAL {
                break;
            }
            ep.on_window_update(1, &(65_535u32).to_be_bytes());
            ep.on_window_update(0, &(65_535u32).to_be_bytes());
            // The socket has taken what was written.
            ep.out.clear();
            ep.socket_room = WRITE_HIGH_WATER;
            ep.pump_streams();
        }
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), TOTAL);
        assert!(rooms.lock().unwrap().iter().all(|r| *r <= 64 * 1024));
    }

    /// A handler that answers later (as after an offloaded authentication
    /// step): nothing happens in `headers`.
    struct Deferring {
        body: Arc<std::sync::Mutex<Vec<u8>>>,
    }
    impl ServerHandler for Deferring {
        fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}
        fn request_body_content(&mut self, _response: &mut dyn ServerWriter, data: &[u8]) {
            self.body.lock().unwrap().extend_from_slice(data);
        }
        fn request_complete(&mut self, _response: &mut dyn ServerWriter) {}
    }
    struct DeferringFactory {
        body: Arc<std::sync::Mutex<Vec<u8>>>,
    }
    impl ServerHandlerFactory for DeferringFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(Deferring { body: Arc::clone(&self.body) })
        }
    }

    /// An Extended CONNECT whose handler upgrades from a deferred task:
    /// tunnel DATA that arrives before the task runs reaches the upgrade
    /// handler once it is installed, not the request body. Regression: the
    /// deferred flush read the stored upgrade only to suppress END_STREAM
    /// and never installed it, so the handler was dropped and the tunnel
    /// bytes were misparsed as a body.
    #[test]
    fn data_before_a_deferred_upgrade_reaches_the_upgrade_handler() {
        let body = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut ep = H2Endpoint::server(Arc::new(DeferringFactory { body: Arc::clone(&body) }), HttpLimits::default(), false);
        let block = encode_headers(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":path", "/chat"),
            (":authority", "example.test"),
        ]);
        ep.process_server_headers_block(1, &block, false);
        assert!(ep.out.is_empty(), "no error frame expected: {:?}", ep.out);

        ep.data_frame(1, 0, b"hello");

        // The deferred task runs: what `ServerResponseHandle::execute` does.
        let tunnel = Arc::new(std::sync::Mutex::new(Tunnel::default()));
        {
            let stream = ep.server_streams.get_mut(&1).expect("stream");
            let mut h = Headers::new();
            h.status(200);
            assert!(stream.writer.upgrade(h, Box::new(TunnelHandler(Arc::clone(&tunnel)))), "late upgrade refused");
        }
        ep.flush_one_server_stream(1);

        assert_eq!(tunnel.lock().unwrap().received, b"hello", "tunnel bytes did not reach the upgrade handler");
        assert!(body.lock().unwrap().is_empty(), "tunnel bytes delivered as request body");
        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_HEADERS, "the 200 must go out");
        assert_eq!(header.flags & FLAG_END_STREAM, 0);

        ep.data_frame(1, 0, b" world");
        assert_eq!(tunnel.lock().unwrap().received, b"hello world");
        assert!(body.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    use crate::stream::{ServerHandler, ServerHandlerFactory, ServerWriter};

    fn encode_headers(pairs: &[(&str, &str)]) -> Vec<u8> {
        super::super::hpack::Encoder::new(4096).encode(pairs.iter().copied())
    }

    struct RecordingHandler {
        opened: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl ServerHandler for RecordingHandler {
        fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {
            self.opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn request_complete(&mut self, _response: &mut dyn ServerWriter) {}
    }
    struct RecordingFactory {
        opened: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl ServerHandlerFactory for RecordingFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(RecordingHandler {
                opened: Arc::clone(&self.opened),
            })
        }
    }

    fn server_endpoint_with_limits(limits: HttpLimits) -> (H2Endpoint, Arc<std::sync::atomic::AtomicUsize>) {
        let opened = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ep = H2Endpoint::server(
            Arc::new(RecordingFactory {
                opened: Arc::clone(&opened),
            }),
            limits,
            false,
        );
        (ep, opened)
    }

    fn rst_stream_error_code(out: &[u8]) -> u32 {
        assert_eq!(out.len(), 13, "expected exactly one RST_STREAM frame");
        let header = frame::parse_frame_header(&out[..9]);
        assert_eq!(header.ty, frame::TYPE_RST_STREAM);
        u32::from_be_bytes([out[9], out[10], out[11], out[12]])
    }

    #[test]
    fn valid_request_headers_open_a_stream() {
        let (mut ep, opened) = server_endpoint_with_limits(HttpLimits::default());
        let block = encode_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "example.test"),
        ]);
        ep.process_server_headers_block(1, &block, false);
        assert!(ep.out.is_empty(), "no error frame expected");
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(ep.server_streams.contains_key(&1));
    }

    #[test]
    fn missing_pseudo_header_is_rejected() {
        let (mut ep, opened) = server_endpoint_with_limits(HttpLimits::default());
        // :path is missing.
        let block = encode_headers(&[(":method", "GET"), (":scheme", "https")]);
        ep.process_server_headers_block(1, &block, false);
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!ep.server_streams.contains_key(&1));
        assert_eq!(rst_stream_error_code(&ep.out), ERROR_PROTOCOL_ERROR);
    }

    #[test]
    fn duplicate_pseudo_header_is_rejected() {
        let (mut ep, _) = server_endpoint_with_limits(HttpLimits::default());
        let block = encode_headers(&[
            (":method", "GET"),
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/"),
        ]);
        ep.process_server_headers_block(1, &block, false);
        assert_eq!(rst_stream_error_code(&ep.out), ERROR_PROTOCOL_ERROR);
    }

    #[test]
    fn pseudo_header_after_regular_header_is_rejected() {
        let (mut ep, _) = server_endpoint_with_limits(HttpLimits::default());
        let block = encode_headers(&[
            (":method", "GET"),
            ("x-early", "value"),
            (":scheme", "https"),
            (":path", "/"),
        ]);
        ep.process_server_headers_block(1, &block, false);
        assert_eq!(rst_stream_error_code(&ep.out), ERROR_PROTOCOL_ERROR);
    }

    #[test]
    fn connection_specific_header_is_rejected() {
        let (mut ep, _) = server_endpoint_with_limits(HttpLimits::default());
        let block = encode_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            ("connection", "keep-alive"),
        ]);
        ep.process_server_headers_block(1, &block, false);
        assert_eq!(rst_stream_error_code(&ep.out), ERROR_PROTOCOL_ERROR);
    }

    #[test]
    fn uppercase_field_name_is_rejected() {
        let (mut ep, opened) = server_endpoint_with_limits(HttpLimits::default());
        // Use a name absent from the HPACK static table so the encoder emits
        // a literal (static-table name matches are case-insensitive and would
        // otherwise rewrite "Content-Type" to lowercase on the wire).
        let block = encode_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            ("X-Custom-Header", "1"),
        ]);
        ep.process_server_headers_block(1, &block, false);
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(rst_stream_error_code(&ep.out), ERROR_PROTOCOL_ERROR);
    }

    #[test]
    fn te_trailers_is_accepted_other_te_values_rejected() {
        let (mut ep, opened) = server_endpoint_with_limits(HttpLimits::default());
        let block = encode_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "example.com"),
            ("te", "trailers"),
        ]);
        ep.process_server_headers_block(1, &block, false);
        assert!(ep.out.is_empty());
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 1);

        let (mut ep2, _) = server_endpoint_with_limits(HttpLimits::default());
        let block2 = encode_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "example.com"),
            ("te", "gzip"),
        ]);
        ep2.process_server_headers_block(3, &block2, false);
        assert_eq!(rst_stream_error_code(&ep2.out), ERROR_PROTOCOL_ERROR);
    }

    #[test]
    fn extended_connect_with_protocol_is_accepted() {
        let (mut ep, opened) = server_endpoint_with_limits(HttpLimits::default());
        let block = encode_headers(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":path", "/chat"),
            (":authority", "example.test"),
        ]);
        ep.process_server_headers_block(1, &block, false);
        assert!(ep.out.is_empty());
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn plain_connect_requires_authority_and_forbids_scheme_path() {
        let (mut ep, opened) = server_endpoint_with_limits(HttpLimits::default());
        let block = encode_headers(&[(":method", "CONNECT"), (":authority", "example.test:443")]);
        ep.process_server_headers_block(1, &block, false);
        assert!(ep.out.is_empty());
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 1);

        let (mut ep2, _) = server_endpoint_with_limits(HttpLimits::default());
        let block2 = encode_headers(&[
            (":method", "CONNECT"),
            (":authority", "example.test:443"),
            (":scheme", "https"),
        ]);
        ep2.process_server_headers_block(3, &block2, false);
        assert_eq!(rst_stream_error_code(&ep2.out), ERROR_PROTOCOL_ERROR);
    }

    #[test]
    fn too_many_header_fields_rejected_enhance_your_calm() {
        let limits = HttpLimits {
            max_header_count: 3,
            ..HttpLimits::default()
        };
        let (mut ep, opened) = server_endpoint_with_limits(limits);
        let block = encode_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "example.test"),
        ]);
        ep.process_server_headers_block(1, &block, false);
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(rst_stream_error_code(&ep.out), ERROR_ENHANCE_YOUR_CALM);
    }

    #[test]
    fn oversized_header_list_rejected_enhance_your_calm() {
        let (mut ep, opened) = server_endpoint_with_limits(HttpLimits::default());
        let big_value = "x".repeat(9_000);
        let block = encode_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            ("x-big", &big_value),
        ]);
        ep.process_server_headers_block(1, &block, false);
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(rst_stream_error_code(&ep.out), ERROR_ENHANCE_YOUR_CALM);
    }
}

/// Minimal [`Endpoint`] stub recording sent bytes / close calls, for tests
/// that don't need real I/O, timers, or reactor plumbing.
#[cfg(test)]
#[derive(Default)]
struct RecordingEndpoint {
    sent: Vec<u8>,
    closed: bool,
}

#[cfg(test)]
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
    fn local_addr(&self) -> std::io::Result<hopf_core::PeerAddr> {
        unimplemented!("not exercised by these unit tests")
    }
    fn remote_addr(&self) -> std::io::Result<hopf_core::PeerAddr> {
        unimplemented!("not exercised by these unit tests")
    }
    fn security_info(&self) -> &SecurityInfo {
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
    fn schedule_timer(&self, _delay: Duration, _callback: Box<dyn FnOnce() + Send>) -> TimerHandle {
        unimplemented!("not exercised by these unit tests")
    }
    fn handle(&self) -> hopf_core::ConnHandle {
        unimplemented!("not exercised by these unit tests")
    }
}

#[cfg(test)]
mod graceful_shutdown_tests {
    use super::*;
    use crate::stream::{ServerHandler, ServerHandlerFactory, ServerWriter};

    struct NoopServerFactory;
    impl ServerHandlerFactory for NoopServerFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }

    fn server_endpoint() -> H2Endpoint {
        H2Endpoint::server(Arc::new(NoopServerFactory), HttpLimits::default(), false)
    }

    /// With no in-flight streams, `shutdown_gracefully` sends both GOAWAY
    /// phases back-to-back (the "stop opening streams" signal, then
    /// immediately the final one) and closes.
    #[test]
    fn shutdown_with_no_streams_closes_immediately() {
        let mut ep = server_endpoint();
        let mut endpoint = RecordingEndpoint::default();
        ep.shutdown_gracefully(&mut endpoint);

        assert!(endpoint.closed);
        assert_eq!(endpoint.sent.len(), 34, "expected two back-to-back GOAWAY frames");
        let first = frame::parse_frame_header(&endpoint.sent[..9]);
        assert_eq!(first.ty, frame::TYPE_GOAWAY);
        let first_last_stream_id =
            u32::from_be_bytes([endpoint.sent[9], endpoint.sent[10], endpoint.sent[11], endpoint.sent[12]]);
        assert_eq!(first_last_stream_id, u32::MAX >> 1);

        let second = frame::parse_frame_header(&endpoint.sent[17..26]);
        assert_eq!(second.ty, frame::TYPE_GOAWAY);
        let second_last_stream_id = u32::from_be_bytes([
            endpoint.sent[26],
            endpoint.sent[27],
            endpoint.sent[28],
            endpoint.sent[29],
        ]);
        assert_eq!(second_last_stream_id, 0, "no streams were ever opened");
        assert_eq!(ep.state, ConnState::GoAway);
    }

    /// With a stream still open, the first call sends only the "stop
    /// opening streams" GOAWAY(2^31-1) and does not close; new streams are
    /// refused with RST_STREAM(REFUSED_STREAM) in the meantime.
    #[test]
    fn shutdown_with_open_stream_defers_close_and_refuses_new_streams() {
        let mut ep = server_endpoint();
        ep.server_streams.insert(
            1,
            H2ServerStream {
                id: 1,
                handler: Box::new(NoopHandler),
                writer: H2StreamWriter::new(1),
                half_closed_remote: true,
                paused_body: Vec::new(),
                paused_end_stream: false,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
            extended_connect: false,
            pending_tunnel: Vec::new(),
            tunnel_fin: false,
            request_body_started: false,
            priority: PriorityParams::default(),
            },
        );

        let mut endpoint = RecordingEndpoint::default();
        ep.shutdown_gracefully(&mut endpoint);

        assert!(!endpoint.closed, "must wait for the open stream to drain");
        assert_eq!(endpoint.sent.len(), 17, "expected exactly one GOAWAY frame");
        let last_stream_id =
            u32::from_be_bytes([endpoint.sent[9], endpoint.sent[10], endpoint.sent[11], endpoint.sent[12]]);
        assert_eq!(last_stream_id, u32::MAX >> 1);
        assert_ne!(ep.state, ConnState::GoAway);

        // A racing new stream is refused while draining.
        ep.process_server_headers_block(3, &[], false);
        assert!(!ep.server_streams.contains_key(&3));
        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_RST_STREAM);
    }

    struct NoopHandler;
    impl ServerHandler for NoopHandler {
        fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}
        fn request_complete(&mut self, _response: &mut dyn ServerWriter) {}
    }
}

#[cfg(test)]
mod client_goaway_tests {
    use super::*;
    use crate::stream::{ClientHandler, ClientHandlerFactory, ClientWriter};

    struct NoopClientFactory;
    impl ClientHandlerFactory for NoopClientFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }

    fn client_endpoint() -> H2Endpoint {
        H2Endpoint::client(Arc::new(NoopClientFactory), HttpLimits::default(), false)
    }

    struct FailTrackingHandler {
        failed: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl ClientHandler for FailTrackingHandler {
        fn start(&mut self, _request: &mut dyn ClientWriter) {}
        fn response_headers(&mut self, _request: &mut dyn ClientWriter, _headers: &Headers) {}
        fn response_complete(&mut self, _request: &mut dyn ClientWriter) {
            panic!("response_complete must not fire for a GOAWAY'd stream");
        }
        fn request_failed(&mut self, _request: &mut dyn ClientWriter, _err: &std::io::Error) {
            self.failed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn goaway_payload(last_stream_id: u32, error_code: u32) -> Vec<u8> {
        let mut out = Vec::new();
        frame::write_goaway(&mut out, last_stream_id, error_code);
        out[9..].to_vec()
    }

    fn insert_client_stream(ep: &mut H2Endpoint, id: u32, failed: &Arc<std::sync::atomic::AtomicUsize>) {
        ep.client_streams.insert(
            id,
            H2ClientStream {
                id,
                control: None,
                handler: Box::new(FailTrackingHandler {
                    failed: Arc::clone(failed),
                }),
                response_headers_received: false,
                response_body_started: false,
                pending_body: VecDeque::new(),
                pending_len: 0,
                pending_end_stream: false,
                is_extended_connect: false,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
                end_sent: false,
                remote_ended: false,
                paused_body: Vec::new(),
                paused_end: false,
            },
        );
        ep.flow.open_stream(id, crate::h2::flow::INITIAL_WINDOW_SIZE);
    }

    /// Streams above the peer's announced last-stream-id are failed with
    /// `request_failed`, not silently left to hang.
    #[test]
    fn goaway_fails_streams_above_last_stream_id() {
        let mut ep = client_endpoint();
        let failed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        insert_client_stream(&mut ep, 1, &failed);
        insert_client_stream(&mut ep, 3, &failed);
        insert_client_stream(&mut ep, 5, &failed);

        ep.on_goaway(&goaway_payload(3, ERROR_NO_ERROR));

        assert_eq!(failed.load(std::sync::atomic::Ordering::SeqCst), 1, "only stream 5 is above last_stream_id=3");
        assert!(ep.client_streams.contains_key(&1));
        assert!(ep.client_streams.contains_key(&3));
        assert!(!ep.client_streams.contains_key(&5));
        assert_eq!(ep.state, ConnState::GoAway);
    }

    /// `last_stream_id = 0` (e.g. the peer never processed anything) fails
    /// every in-flight stream.
    #[test]
    fn goaway_with_zero_last_stream_id_fails_everything() {
        let mut ep = client_endpoint();
        let failed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        insert_client_stream(&mut ep, 1, &failed);
        insert_client_stream(&mut ep, 3, &failed);

        ep.on_goaway(&goaway_payload(0, ERROR_PROTOCOL_ERROR));

        assert_eq!(failed.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(ep.client_streams.is_empty());
    }
}

#[cfg(test)]
mod server_abort_tests {
    use super::*;
    use crate::stream::{ServerHandler, ServerHandlerFactory, ServerWriter};

    struct NoopServerFactory;
    impl ServerHandlerFactory for NoopServerFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }

    #[derive(Default)]
    struct Seen {
        aborted: Vec<String>,
        completed: usize,
    }

    struct Recorder(Arc<std::sync::Mutex<Seen>>);
    impl ServerHandler for Recorder {
        fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}
        fn request_complete(&mut self, _response: &mut dyn ServerWriter) {
            self.0.lock().unwrap().completed += 1;
        }
        fn aborted(&mut self, _response: &mut dyn ServerWriter, err: &std::io::Error) {
            self.0.lock().unwrap().aborted.push(err.to_string());
        }
    }

    /// A server stream whose request has ended (END_STREAM seen) and whose
    /// response is still being produced.
    fn server_with_open_response(id: u32) -> (H2Endpoint, Arc<std::sync::Mutex<Seen>>) {
        let mut ep = H2Endpoint::server(Arc::new(NoopServerFactory), HttpLimits::default(), false);
        let seen = Arc::new(std::sync::Mutex::new(Seen::default()));
        ep.server_streams.insert(
            id,
            H2ServerStream {
                id,
                handler: Box::new(Recorder(Arc::clone(&seen))),
                writer: H2StreamWriter::new(id),
                half_closed_remote: true,
                paused_body: Vec::new(),
                paused_end_stream: false,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
                extended_connect: false,
                pending_tunnel: Vec::new(),
                tunnel_fin: false,
                request_body_started: false,
                priority: PriorityParams::default(),
            },
        );
        ep.flow.open_stream(id, crate::h2::flow::INITIAL_WINDOW_SIZE);
        (ep, seen)
    }

    /// A RST_STREAM after the request ended, while the response is still
    /// being produced, reaches `ServerHandler::aborted` exactly once.
    /// Regression: the stream was removed silently, so a handler answering
    /// over time kept writing into a dead stream and never learnt.
    #[test]
    fn rst_stream_after_the_request_ended_reaches_aborted_once() {
        let (mut ep, seen) = server_with_open_response(1);
        ep.on_rst_stream(1, &frame::ERROR_CANCEL.to_be_bytes());
        {
            let s = seen.lock().unwrap();
            assert_eq!(s.aborted.len(), 1, "aborted must fire exactly once: {:?}", s.aborted);
            assert!(s.aborted[0].contains("0x8"), "error code missing: {}", s.aborted[0]);
            assert_eq!(s.completed, 0);
        }
        assert!(!ep.server_streams.contains_key(&1));
        ep.on_rst_stream(1, &frame::ERROR_CANCEL.to_be_bytes());
        assert_eq!(seen.lock().unwrap().aborted.len(), 1, "a second RST_STREAM reports nothing more");
    }

    /// Connection teardown (GOAWAY from the peer, or the transport going
    /// away) aborts every open server stream once.
    #[test]
    fn connection_teardown_aborts_open_server_streams() {
        let (mut ep, seen) = server_with_open_response(3);
        let mut endpoint = RecordingEndpoint::default();
        ep.disconnected(&mut endpoint);
        let aborted = seen.lock().unwrap().aborted.clone();
        assert_eq!(aborted.len(), 1, "{aborted:?}");
        assert!(ep.server_streams.is_empty());
    }
}

#[cfg(test)]
mod client_rst_stream_tests {
    use super::*;
    use crate::stream::{ClientHandler, ClientHandlerFactory, ClientWriter};

    struct NoopClientFactory;
    impl ClientHandlerFactory for NoopClientFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }

    #[derive(Default)]
    struct Seen {
        failed: Vec<String>,
        completed: usize,
    }

    struct Recorder(Arc<std::sync::Mutex<Seen>>);
    impl ClientHandler for Recorder {
        fn start(&mut self, _request: &mut dyn ClientWriter) {}
        fn response_headers(&mut self, _request: &mut dyn ClientWriter, _headers: &Headers) {}
        fn response_complete(&mut self, _request: &mut dyn ClientWriter) {
            self.0.lock().unwrap().completed += 1;
        }
        fn request_failed(&mut self, _request: &mut dyn ClientWriter, err: &std::io::Error) {
            self.0.lock().unwrap().failed.push(err.to_string());
        }
    }

    fn client_with_stream(id: u32) -> (H2Endpoint, Arc<std::sync::Mutex<Seen>>) {
        let mut ep = H2Endpoint::client(Arc::new(NoopClientFactory), HttpLimits::default(), false);
        let seen = Arc::new(std::sync::Mutex::new(Seen::default()));
        ep.client_streams.insert(
            id,
            H2ClientStream {
                id,
                handler: Box::new(Recorder(Arc::clone(&seen))),
                control: None,
                response_headers_received: false,
                response_body_started: false,
                pending_body: VecDeque::new(),
                pending_len: 0,
                pending_end_stream: false,
                is_extended_connect: false,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
                end_sent: false,
                remote_ended: false,
                paused_body: Vec::new(),
                paused_end: false,
            },
        );
        ep.flow.open_stream(id, crate::h2::flow::INITIAL_WINDOW_SIZE);
        (ep, seen)
    }

    /// RFC 9113 section 6.4: a RST_STREAM from the server ends the request
    /// abruptly, which the ClientHandler contract reports as exactly one
    /// `request_failed`. Regression: the stream was removed silently, so a
    /// request the server refused mid-flight hung its caller forever.
    #[test]
    fn rst_stream_from_the_server_fails_the_request_once() {
        let (mut ep, seen) = client_with_stream(1);
        ep.on_rst_stream(1, &frame::ERROR_CANCEL.to_be_bytes());
        let s = seen.lock().unwrap();
        assert_eq!(s.failed.len(), 1, "request_failed must fire exactly once: {:?}", s.failed);
        assert!(s.failed[0].contains("CANCEL") || s.failed[0].contains("0x8") || s.failed[0].contains('8'), "error code missing: {}", s.failed[0]);
        assert_eq!(s.completed, 0, "response_complete must not fire");
        drop(s);
        assert!(!ep.client_streams.contains_key(&1));
        assert_ne!(ep.state, ConnState::GoAway, "a stream reset is not a connection error");
        // A second RST_STREAM for the now-closed stream is tolerated and
        // reports nothing more.
        ep.on_rst_stream(1, &frame::ERROR_CANCEL.to_be_bytes());
        assert_eq!(seen.lock().unwrap().failed.len(), 1);
    }
}

#[cfg(test)]
mod client_connection_specific_header_tests {
    use super::*;
    use crate::stream::{ClientHandler, ClientHandlerFactory, ClientWriter};

    /// `Connection` (and the rest of RFC 9113 §8.2.2's connection-specific
    /// set) must never reach the wire on H2 — but `Connection: close`
    /// specifically still needs to be understood, just acted on locally
    /// instead of forwarded as a header the peer would reject as malformed.
    #[test]
    fn client_stream_writer_strips_connection_close_and_records_it_locally() {
        let mut writer = H2ClientStreamWriter::new(1, "https");
        let mut h = Headers::new();
        h.set(":method", "GET");
        h.set(":path", "/");
        h.set("connection", "close");
        writer.headers(h);

        let sent = writer.request_headers.as_ref().unwrap();
        assert!(sent.get("connection").is_none(), "must never reach the wire on H2");
        assert!(writer.close_after, "the app's intent must still be recorded locally");
    }

    /// A request with no `Connection` header at all doesn't spuriously
    /// trigger the close-after-drain behavior.
    #[test]
    fn client_stream_writer_leaves_close_after_unset_without_the_header() {
        let mut writer = H2ClientStreamWriter::new(1, "https");
        let mut h = Headers::new();
        h.set(":method", "GET");
        h.set(":path", "/");
        writer.headers(h);

        assert!(!writer.close_after);
    }

    struct NoopClientFactory;
    impl ClientHandlerFactory for NoopClientFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }
    fn client_endpoint() -> H2Endpoint {
        H2Endpoint::client(Arc::new(NoopClientFactory), HttpLimits::default(), false)
    }

    struct NoopHandler;
    impl ClientHandler for NoopHandler {
        fn start(&mut self, _request: &mut dyn ClientWriter) {}
        fn response_headers(&mut self, _request: &mut dyn ClientWriter, _headers: &Headers) {}
        fn response_complete(&mut self, _request: &mut dyn ClientWriter) {}
    }

    fn insert_client_stream(ep: &mut H2Endpoint, id: u32) {
        ep.client_streams.insert(
            id,
            H2ClientStream {
                id,
                handler: Box::new(NoopHandler),
                control: None,
                response_headers_received: false,
                response_body_started: false,
                pending_body: VecDeque::new(),
                pending_len: 0,
                pending_end_stream: false,
                is_extended_connect: false,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
                end_sent: false,
                remote_ended: false,
                paused_body: Vec::new(),
                paused_end: false,
            },
        );
        ep.flow.open_stream(id, crate::h2::flow::INITIAL_WINDOW_SIZE);
    }

    /// Once `client_wants_close` is set and every client stream has
    /// drained, the connection closes on its own — the app never has to
    /// know it asked for something H2 can't put on the wire directly.
    #[test]
    fn closes_once_drained_when_client_wanted_close() {
        let mut ep = client_endpoint();
        ep.state = ConnState::Open;
        ep.client_wants_close = true;

        let mut endpoint = RecordingEndpoint::default();
        hopf_core::forward_slice(&mut ep, &mut endpoint, &mut &[][..]);

        assert!(endpoint.closed);
    }

    /// The same connection, but with a stream still in flight: must not
    /// close early and orphan it.
    #[test]
    fn does_not_close_while_a_client_stream_is_still_open() {
        let mut ep = client_endpoint();
        ep.state = ConnState::Open;
        ep.client_wants_close = true;
        insert_client_stream(&mut ep, 1);

        let mut endpoint = RecordingEndpoint::default();
        hopf_core::forward_slice(&mut ep, &mut endpoint, &mut &[][..]);

        assert!(!endpoint.closed);
    }

    /// No request ever asked for `Connection: close` — an idle connection
    /// with no streams must not close on its own for an unrelated reason.
    #[test]
    fn does_not_close_when_the_client_never_asked_for_it() {
        let mut ep = client_endpoint();
        ep.state = ConnState::Open;

        let mut endpoint = RecordingEndpoint::default();
        hopf_core::forward_slice(&mut ep, &mut endpoint, &mut &[][..]);

        assert!(!endpoint.closed);
    }
}

#[cfg(test)]
mod flow_control_error_tests {
    use super::*;
    use crate::stream::{ClientHandler, ClientHandlerFactory, ClientWriter};

    struct NoopClientFactory;
    impl ClientHandlerFactory for NoopClientFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }
    fn client_endpoint() -> H2Endpoint {
        H2Endpoint::client(Arc::new(NoopClientFactory), HttpLimits::default(), false)
    }

    struct FailTrackingHandler {
        failed: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl ClientHandler for FailTrackingHandler {
        fn start(&mut self, _request: &mut dyn ClientWriter) {}
        fn response_headers(&mut self, _request: &mut dyn ClientWriter, _headers: &Headers) {}
        fn response_complete(&mut self, _request: &mut dyn ClientWriter) {
            panic!("response_complete must not fire for a reset stream");
        }
        fn request_failed(&mut self, _request: &mut dyn ClientWriter, _err: &std::io::Error) {
            self.failed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn insert_client_stream(ep: &mut H2Endpoint, id: u32, failed: &Arc<std::sync::atomic::AtomicUsize>) {
        ep.client_streams.insert(
            id,
            H2ClientStream {
                id,
                control: None,
                handler: Box::new(FailTrackingHandler {
                    failed: Arc::clone(failed),
                }),
                response_headers_received: false,
                response_body_started: false,
                pending_body: VecDeque::new(),
                pending_len: 0,
                pending_end_stream: false,
                is_extended_connect: false,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
                end_sent: false,
                remote_ended: false,
                paused_body: Vec::new(),
                paused_end: false,
            },
        );
        ep.flow.open_stream(id, i32::MAX - 5);
    }

    fn window_update_payload(increment: u32) -> Vec<u8> {
        increment.to_be_bytes().to_vec()
    }

    /// RFC 9113 §6.9.1: a stream-level WINDOW_UPDATE that would push the
    /// window past 2^31-1 resets just that stream with FLOW_CONTROL_ERROR
    /// (not the whole connection), and the waiting client handler is told
    /// via `request_failed` rather than left to hang.
    #[test]
    fn stream_window_overflow_resets_only_that_stream() {
        let mut ep = client_endpoint();
        let failed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        insert_client_stream(&mut ep, 1, &failed);
        insert_client_stream(&mut ep, 3, &failed);

        ep.on_window_update(1, &window_update_payload(10));

        assert_eq!(failed.load(std::sync::atomic::Ordering::SeqCst), 1, "only stream 1 must fail");
        assert!(!ep.client_streams.contains_key(&1));
        assert!(ep.client_streams.contains_key(&3), "stream 3 is untouched");
        assert_ne!(ep.state, ConnState::GoAway, "must not tear down the whole connection");

        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_RST_STREAM);
        let error_code = u32::from_be_bytes([ep.out[9], ep.out[10], ep.out[11], ep.out[12]]);
        assert_eq!(error_code, ERROR_FLOW_CONTROL_ERROR);
    }

    /// A connection-level overflow has no smaller blast radius than the
    /// whole connection: GOAWAY(FLOW_CONTROL_ERROR).
    #[test]
    fn connection_window_overflow_sends_goaway() {
        let mut ep = client_endpoint();
        let failed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        insert_client_stream(&mut ep, 1, &failed);
        // Bring the connection window near the ceiling first.
        ep.on_window_update(0, &window_update_payload((i32::MAX - crate::h2::flow::INITIAL_WINDOW_SIZE) as u32));
        ep.out.clear();

        ep.on_window_update(0, &window_update_payload(1));

        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_GOAWAY);
        assert_eq!(ep.state, ConnState::GoAway);
    }
}

#[cfg(test)]
mod state_machine_tests {
    use super::*;
    use crate::stream::{ClientHandler, ClientHandlerFactory, ServerHandler, ServerHandlerFactory};

    struct NoopServerFactory;
    impl ServerHandlerFactory for NoopServerFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }
    fn server_endpoint() -> H2Endpoint {
        H2Endpoint::server(Arc::new(NoopServerFactory), HttpLimits::default(), false)
    }

    struct NoopClientFactory;
    impl ClientHandlerFactory for NoopClientFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }
    fn client_endpoint() -> H2Endpoint {
        H2Endpoint::client(Arc::new(NoopClientFactory), HttpLimits::default(), false)
    }

    #[test]
    fn stream_state_idle_for_id_never_seen() {
        let ep = server_endpoint();
        assert_eq!(ep.stream_state(1), StreamState::Idle);
        assert_eq!(ep.stream_state(99), StreamState::Idle);
    }

    #[test]
    fn stream_state_open_while_tracked() {
        let mut ep = server_endpoint();
        ep.last_stream_id = 1;
        ep.server_streams.insert(
            1,
            H2ServerStream {
                id: 1,
                handler: Box::new(NoopServerHandler),
                writer: H2StreamWriter::new(1),
                half_closed_remote: true,
                paused_body: Vec::new(),
                paused_end_stream: false,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
            extended_connect: false,
            pending_tunnel: Vec::new(),
            tunnel_fin: false,
            request_body_started: false,
            priority: PriorityParams::default(),
            },
        );
        assert_eq!(ep.stream_state(1), StreamState::Open);
    }

    #[test]
    fn stream_state_closed_once_used_id_is_no_longer_tracked() {
        let mut ep = server_endpoint();
        // Simulate stream 3 having been opened and since finished: it
        // advanced last_stream_id but no longer has a HashMap entry.
        ep.last_stream_id = 3;
        assert_eq!(ep.stream_state(1), StreamState::Closed);
        assert_eq!(ep.stream_state(3), StreamState::Closed);
        assert_eq!(ep.stream_state(5), StreamState::Idle, "above last_stream_id");
    }

    struct NoopServerHandler;
    impl ServerHandler for NoopServerHandler {
        fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}
        fn request_complete(&mut self, _response: &mut dyn ServerWriter) {}
    }

    #[test]
    fn data_on_idle_server_stream_is_a_connection_error() {
        let mut ep = server_endpoint();
        ep.on_data(3, 0, b"unexpected");
        assert_eq!(ep.state, ConnState::GoAway);
        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_GOAWAY);
        let error_code = u32::from_be_bytes([ep.out[13], ep.out[14], ep.out[15], ep.out[16]]);
        assert_eq!(error_code, ERROR_PROTOCOL_ERROR);
    }

    #[test]
    fn data_on_closed_server_stream_gets_rst_stream_closed() {
        let mut ep = server_endpoint();
        ep.last_stream_id = 3;
        ep.on_data(3, 0, b"late data");
        assert_ne!(ep.state, ConnState::GoAway, "connection stays open");
        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_RST_STREAM);
        let error_code = u32::from_be_bytes([ep.out[9], ep.out[10], ep.out[11], ep.out[12]]);
        assert_eq!(error_code, ERROR_STREAM_CLOSED);
    }

    #[test]
    fn data_on_open_server_stream_is_delivered_normally() {
        let mut ep = server_endpoint();
        ep.last_stream_id = 1;
        ep.server_streams.insert(
            1,
            H2ServerStream {
                id: 1,
                handler: Box::new(NoopServerHandler),
                writer: H2StreamWriter::new(1),
                half_closed_remote: false,
                paused_body: Vec::new(),
                paused_end_stream: false,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
            extended_connect: false,
            pending_tunnel: Vec::new(),
            tunnel_fin: false,
            request_body_started: false,
            priority: PriorityParams::default(),
            },
        );
        ep.on_data(1, 0, b"hello");
        assert!(ep.out.is_empty(), "no error frame for an open stream");
        assert!(ep.server_streams.contains_key(&1), "stream must survive");
    }

    #[test]
    fn rst_stream_on_idle_server_stream_is_a_connection_error() {
        let mut ep = server_endpoint();
        ep.on_rst_stream(3, &[0, 0, 0, 0]);
        assert_eq!(ep.state, ConnState::GoAway);
        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_GOAWAY);
    }

    #[test]
    fn rst_stream_on_closed_server_stream_is_tolerated_silently() {
        let mut ep = server_endpoint();
        ep.last_stream_id = 3;
        ep.on_rst_stream(3, &[0, 0, 0, 0]);
        assert_ne!(ep.state, ConnState::GoAway);
        assert!(ep.out.is_empty(), "no reply needed for a late RST_STREAM");
    }

    #[test]
    fn data_on_idle_client_stream_is_a_connection_error() {
        let mut ep = client_endpoint();
        ep.on_data(3, 0, b"unexpected");
        assert_eq!(ep.state, ConnState::GoAway);
        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_GOAWAY);
    }

    #[test]
    fn data_on_closed_client_stream_gets_rst_stream_closed() {
        let mut ep = client_endpoint();
        ep.last_stream_id = 1;
        ep.on_data(1, 0, b"late data");
        assert_ne!(ep.state, ConnState::GoAway);
        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_RST_STREAM);
        let error_code = u32::from_be_bytes([ep.out[9], ep.out[10], ep.out[11], ep.out[12]]);
        assert_eq!(error_code, ERROR_STREAM_CLOSED);
    }
}

#[cfg(test)]
mod client_informational_response_tests {
    use super::*;
    use crate::stream::{ClientHandler, ClientHandlerFactory, ClientWriter};

    fn encode_headers(pairs: &[(&str, &str)]) -> Vec<u8> {
        super::super::hpack::Encoder::new(4096).encode(pairs.iter().copied())
    }

    struct NoopClientFactory;
    impl ClientHandlerFactory for NoopClientFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }
    fn client_endpoint() -> H2Endpoint {
        H2Endpoint::client(Arc::new(NoopClientFactory), HttpLimits::default(), false)
    }

    #[derive(Default)]
    struct Recorded {
        informational_statuses: Vec<u16>,
        final_status: Option<u16>,
        trailers_seen: usize,
        completed: usize,
    }

    struct RecordingHandler {
        rec: Arc<std::sync::Mutex<Recorded>>,
    }
    impl ClientHandler for RecordingHandler {
        fn start(&mut self, _request: &mut dyn ClientWriter) {}
        fn informational_response(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
            self.rec.lock().unwrap().informational_statuses.push(headers.status_code());
        }
        fn response_headers(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
            self.rec.lock().unwrap().final_status = Some(headers.status_code());
        }
        fn response_trailers(&mut self, _request: &mut dyn ClientWriter, _headers: &Headers) {
            self.rec.lock().unwrap().trailers_seen += 1;
        }
        fn response_complete(&mut self, _request: &mut dyn ClientWriter) {
            self.rec.lock().unwrap().completed += 1;
        }
    }

    fn insert_stream(ep: &mut H2Endpoint, id: u32, rec: &Arc<std::sync::Mutex<Recorded>>) {
        ep.client_streams.insert(
            id,
            H2ClientStream {
                id,
                handler: Box::new(RecordingHandler { rec: Arc::clone(rec) }),
                control: None,
                response_headers_received: false,
                response_body_started: false,
                pending_body: VecDeque::new(),
                pending_len: 0,
                pending_end_stream: false,
                is_extended_connect: false,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
                end_sent: false,
                remote_ended: false,
                paused_body: Vec::new(),
                paused_end: false,
            },
        );
    }

    /// A `100 Continue` (or `103 Early Hints`) HEADERS frame is surfaced via
    /// `informational_response` and does not consume the "first HEADERS"
    /// slot — the real final response still lands on `response_headers`,
    /// not `response_trailers`.
    #[test]
    fn interim_1xx_then_final_response_dispatch_correctly() {
        let mut ep = client_endpoint();
        let rec = Arc::new(std::sync::Mutex::new(Recorded::default()));
        insert_stream(&mut ep, 1, &rec);

        let interim = encode_headers(&[(":status", "100")]);
        ep.process_client_response_headers(1, &interim, false);

        let final_headers = encode_headers(&[(":status", "200")]);
        ep.process_client_response_headers(1, &final_headers, true);

        let r = rec.lock().unwrap();
        assert_eq!(r.informational_statuses, vec![100]);
        assert_eq!(r.final_status, Some(200));
        assert_eq!(r.trailers_seen, 0, "the final response must not be mistaken for trailers");
        assert_eq!(r.completed, 1);
    }

    /// Multiple interim responses (e.g. 103 Early Hints then 100 Continue)
    /// are each surfaced individually before the real final response.
    #[test]
    fn multiple_interim_responses_all_surfaced() {
        let mut ep = client_endpoint();
        let rec = Arc::new(std::sync::Mutex::new(Recorded::default()));
        insert_stream(&mut ep, 1, &rec);

        ep.process_client_response_headers(1, &encode_headers(&[(":status", "103")]), false);
        ep.process_client_response_headers(1, &encode_headers(&[(":status", "100")]), false);
        ep.process_client_response_headers(1, &encode_headers(&[(":status", "200")]), true);

        let r = rec.lock().unwrap();
        assert_eq!(r.informational_statuses, vec![103, 100]);
        assert_eq!(r.final_status, Some(200));
        assert_eq!(r.completed, 1);
    }

    /// A real (non-1xx) final response is unaffected — no informational
    /// callback fires, and a genuine second HEADERS frame after it is
    /// still treated as trailers.
    #[test]
    fn no_interim_response_final_headers_then_trailers() {
        let mut ep = client_endpoint();
        let rec = Arc::new(std::sync::Mutex::new(Recorded::default()));
        insert_stream(&mut ep, 1, &rec);

        ep.process_client_response_headers(1, &encode_headers(&[(":status", "200")]), false);
        ep.process_client_response_headers(1, &encode_headers(&[("grpc-status", "0")]), true);

        let r = rec.lock().unwrap();
        assert!(r.informational_statuses.is_empty());
        assert_eq!(r.final_status, Some(200));
        assert_eq!(r.trailers_seen, 1);
        assert_eq!(r.completed, 1);
    }

}

#[cfg(test)]
mod client_upgrade_tests {
    use super::*;
    use crate::stream::{ClientHandler, ClientHandlerFactory, ClientWriter};

    fn encode_headers(pairs: &[(&str, &str)]) -> Vec<u8> {
        super::super::hpack::Encoder::new(4096).encode(pairs.iter().copied())
    }

    struct NoopClientFactory;
    impl ClientHandlerFactory for NoopClientFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }
    fn client_endpoint() -> H2Endpoint {
        H2Endpoint::client(Arc::new(NoopClientFactory), HttpLimits::default(), false)
    }

    /// Records bytes handed to it via shared state so a test can inspect it
    /// after the handler itself has moved into a `Box<dyn
    /// ProtocolUpgradeHandler>`.
    #[derive(Default)]
    struct RecordingUpgrade {
        received: Vec<u8>,
        outbound: Vec<u8>,
        closed: bool,
        closing: bool,
    }

    struct RecordingUpgradeHandler(Arc<std::sync::Mutex<RecordingUpgrade>>);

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
        fn wants_close(&self) -> bool {
            self.0.lock().unwrap().closing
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
        rec: Arc<std::sync::Mutex<Recorded>>,
        upgrade: Arc<std::sync::Mutex<RecordingUpgrade>>,
    }
    impl ClientHandler for UpgradingHandler {
        fn start(&mut self, _request: &mut dyn ClientWriter) {}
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
        fn request_failed(&mut self, _request: &mut dyn ClientWriter, _err: &std::io::Error) {
            self.rec.lock().unwrap().request_failed_called = true;
        }
    }

    fn insert_extended_connect_stream(
        ep: &mut H2Endpoint,
        id: u32,
        rec: &Arc<std::sync::Mutex<Recorded>>,
        upgrade: &Arc<std::sync::Mutex<RecordingUpgrade>>,
    ) {
        ep.flow.open_stream(id, ep.peer_initial_window_size);
        ep.client_streams.insert(
            id,
            H2ClientStream {
                id,
                control: None,
                handler: Box::new(UpgradingHandler {
                    rec: Arc::clone(rec),
                    upgrade: Arc::clone(upgrade),
                }),
                response_headers_received: false,
                response_body_started: false,
                pending_body: VecDeque::new(),
                pending_len: 0,
                pending_end_stream: false,
                is_extended_connect: true,
                upgraded: None,
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
                end_sent: false,
                remote_ended: false,
                paused_body: Vec::new(),
                paused_end: false,
            },
        );
    }

    struct NoopServerFactory;
    impl ServerHandlerFactory for NoopServerFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }

    struct NoopServerHandler;
    impl ServerHandler for NoopServerHandler {
        fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}
        fn request_complete(&mut self, _response: &mut dyn ServerWriter) {}
    }

    fn server_endpoint() -> H2Endpoint {
        H2Endpoint::server(Arc::new(NoopServerFactory), HttpLimits::default(), false)
    }

    /// The `(payload, END_STREAM)` of every DATA frame written for `id`.
    fn data_frames(mut out: &[u8], id: u32) -> Vec<(Vec<u8>, bool)> {
        let mut frames = Vec::new();
        while out.len() >= 9 {
            let header = frame::parse_frame_header(&out[..9]);
            let end = 9 + header.length as usize;
            if header.ty == frame::TYPE_DATA && header.stream_id == id {
                frames.push((out[9..end].to_vec(), header.flags & FLAG_END_STREAM != 0));
            }
            out = &out[end..];
        }
        frames
    }

    fn insert_tunnel_server_stream(
        ep: &mut H2Endpoint,
        id: u32,
        upgrade: &Arc<std::sync::Mutex<RecordingUpgrade>>,
    ) {
        ep.flow.open_stream(id, ep.peer_initial_window_size);
        ep.last_stream_id = id;
        let writer = H2StreamWriter::new(id);
        {
            let mut shared = writer.control.shared.lock().unwrap();
            shared.upgraded = true;
            shared.headers_sent = true;
        }
        ep.server_streams.insert(
            id,
            H2ServerStream {
                id,
                handler: Box::new(NoopServerHandler),
                writer,
                half_closed_remote: false,
                paused_body: Vec::new(),
                paused_end_stream: false,
                upgraded: Some(Box::new(RecordingUpgradeHandler(Arc::clone(upgrade)))),
                capsule_mode: false,
                capsule_parser: crate::capsule::CapsuleParser::new(),
                extended_connect: true,
                pending_tunnel: Vec::new(),
                tunnel_fin: false,
                request_body_started: false,
                priority: PriorityParams::default(),
            },
        );
    }

    /// A tunnel that asks to close ends its side of the stream once, and the
    /// stream is retired when the peer has ended its side too.
    #[test]
    fn closing_server_tunnel_ends_the_stream_once_and_retires_it() {
        let mut ep = server_endpoint();
        let upgrade = Arc::new(std::sync::Mutex::new(RecordingUpgrade::default()));
        insert_tunnel_server_stream(&mut ep, 1, &upgrade);

        {
            let mut up = upgrade.lock().unwrap();
            up.outbound = b"bye".to_vec();
            up.closing = true;
        }
        ep.flush_one_server_stream(1);
        assert_eq!(data_frames(&ep.out, 1), [(b"bye".to_vec(), true)]);

        ep.out.clear();
        ep.flush_one_server_stream(1);
        assert!(data_frames(&ep.out, 1).is_empty(), "END_STREAM must go out once");
        assert!(ep.server_streams.contains_key(&1), "the peer may still send");

        ep.on_data(1, FLAG_END_STREAM, b"");
        assert!(!ep.server_streams.contains_key(&1), "both sides have ended");
        assert!(upgrade.lock().unwrap().closed);
    }

    /// A response ends with exactly one END_STREAM, whether it ends with
    /// its headers or in a later flush.
    #[test]
    fn a_bodyless_response_sends_end_stream_once() {
        for headers_already_sent in [false, true] {
            let mut ep = server_endpoint();
            let upgrade = Arc::new(std::sync::Mutex::new(RecordingUpgrade::default()));
            insert_tunnel_server_stream(&mut ep, 1, &upgrade);
            {
                let stream = ep.server_streams.get_mut(&1).unwrap();
                stream.upgraded = None;
                let mut shared = stream.writer.control.shared.lock().unwrap();
                shared.upgraded = false;
                shared.headers_sent = headers_already_sent;
                if !headers_already_sent {
                    let mut headers = Headers::new();
                    headers.status(204);
                    shared.response_headers = Some(headers);
                }
                shared.done = true;
            }
            ep.flush_one_server_stream(1);

            let mut out = &ep.out[..];
            let mut ends = 0;
            while out.len() >= 9 {
                let header = frame::parse_frame_header(&out[..9]);
                ends += usize::from(header.flags & FLAG_END_STREAM != 0);
                out = &out[9 + header.length as usize..];
            }
            assert_eq!(ends, 1, "headers already sent: {headers_already_sent}");
        }
    }

    /// The same, with the peer ending its side first.
    #[test]
    fn server_tunnel_is_retired_when_the_peer_ends_first() {
        let mut ep = server_endpoint();
        let upgrade = Arc::new(std::sync::Mutex::new(RecordingUpgrade::default()));
        insert_tunnel_server_stream(&mut ep, 1, &upgrade);

        ep.on_data(1, FLAG_END_STREAM, b"");
        upgrade.lock().unwrap().closing = true;
        ep.flush_one_server_stream(1);

        assert_eq!(data_frames(&ep.out, 1), [(Vec::new(), true)]);
        assert!(!ep.server_streams.contains_key(&1), "both sides have ended");
    }

    #[test]
    fn closing_client_tunnel_ends_the_stream_once() {
        let mut ep = client_endpoint();
        let rec = Arc::new(std::sync::Mutex::new(Recorded::default()));
        let upgrade = Arc::new(std::sync::Mutex::new(RecordingUpgrade::default()));
        insert_extended_connect_stream(&mut ep, 1, &rec, &upgrade);
        ep.process_client_response_headers(1, &encode_headers(&[(":status", "200")]), false);
        ep.out.clear();

        upgrade.lock().unwrap().closing = true;
        ep.flush_client_streams();
        upgrade.lock().unwrap().outbound = b"late".to_vec();
        ep.flush_client_streams();

        assert_eq!(data_frames(&ep.out, 1), [(Vec::new(), true)]);
    }

    /// The server ending the tunnel first must be answered, or its side of
    /// the stream stays half open.
    #[test]
    fn client_answers_the_server_ending_a_tunnel() {
        let mut ep = client_endpoint();
        let rec = Arc::new(std::sync::Mutex::new(Recorded::default()));
        let upgrade = Arc::new(std::sync::Mutex::new(RecordingUpgrade::default()));
        insert_extended_connect_stream(&mut ep, 1, &rec, &upgrade);
        ep.process_client_response_headers(1, &encode_headers(&[(":status", "200")]), false);
        ep.out.clear();

        ep.on_data(1, FLAG_END_STREAM, b"");

        assert!(upgrade.lock().unwrap().closed);
        assert_eq!(data_frames(&ep.out, 1), [(Vec::new(), true)]);
        assert!(!ep.client_streams.contains_key(&1));
    }

    /// A `2xx` response to an Extended CONNECT request fires
    /// `switching_protocols` (never `response_headers`/`response_complete`),
    /// and installing a [`ProtocolUpgradeHandler`] via `ClientWriter::upgrade`
    /// routes subsequent DATA frames to it instead of the original handler.
    #[test]
    fn successful_extended_connect_installs_upgrade_handler_and_relays_data() {
        let mut ep = client_endpoint();
        let rec = Arc::new(std::sync::Mutex::new(Recorded::default()));
        let upgrade = Arc::new(std::sync::Mutex::new(RecordingUpgrade::default()));
        insert_extended_connect_stream(&mut ep, 1, &rec, &upgrade);

        let headers = encode_headers(&[(":status", "200")]);
        ep.process_client_response_headers(1, &headers, false);

        assert!(rec.lock().unwrap().switched);
        assert!(rec.lock().unwrap().final_status.is_none(), "must not be treated as an ordinary response");
        assert_eq!(rec.lock().unwrap().completed, 0);

        ep.on_data(1, 0, b"hello from the peer");
        assert_eq!(upgrade.lock().unwrap().received, b"hello from the peer");

        upgrade.lock().unwrap().outbound = b"reply".to_vec();
        ep.out.clear();
        ep.flush_client_streams();
        assert!(
            ep.out.windows(5).any(|w| w == b"reply"),
            "outbound bytes must reach the flow-controlled send path and go out as a DATA frame: {:?}",
            ep.out
        );
    }

    /// A non-2xx response to an Extended CONNECT request (the peer declined)
    /// is treated as an ordinary response, not a protocol switch.
    #[test]
    fn declined_extended_connect_is_an_ordinary_response() {
        let mut ep = client_endpoint();
        let rec = Arc::new(std::sync::Mutex::new(Recorded::default()));
        let upgrade = Arc::new(std::sync::Mutex::new(RecordingUpgrade::default()));
        insert_extended_connect_stream(&mut ep, 1, &rec, &upgrade);

        let headers = encode_headers(&[(":status", "403")]);
        ep.process_client_response_headers(1, &headers, true);

        assert!(!rec.lock().unwrap().switched);
        assert_eq!(rec.lock().unwrap().final_status, Some(403));
        assert_eq!(rec.lock().unwrap().completed, 1);
    }

    /// Connection teardown after a successful upgrade notifies the
    /// [`ProtocolUpgradeHandler`], not the original request handler.
    #[test]
    fn connection_teardown_after_upgrade_closes_the_upgrade_handler() {
        let mut ep = client_endpoint();
        let rec = Arc::new(std::sync::Mutex::new(Recorded::default()));
        let upgrade = Arc::new(std::sync::Mutex::new(RecordingUpgrade::default()));
        insert_extended_connect_stream(&mut ep, 1, &rec, &upgrade);
        ep.process_client_response_headers(1, &encode_headers(&[(":status", "200")]), false);
        assert!(rec.lock().unwrap().switched);

        ep.fail_client_streams(&std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "connection closed"));

        assert!(upgrade.lock().unwrap().closed);
        assert!(!rec.lock().unwrap().request_failed_called, "the original ClientHandler must not see request_failed once upgraded");
    }
}

/// [`open_client_stream`](H2Endpoint::open_client_stream) /
/// [`feed_client_stream_body`](H2Endpoint::feed_client_stream_body) —
/// the low-level halves behind the Gumdrop session API's incremental H2
/// body streaming (issue #84: headers open the stream promptly, DATA
/// frames go out per `request_body_content` call instead of being
/// buffered until `end_request_body`).
#[cfg(test)]
mod gumdrop_client_stream_tests {
    use super::*;

    struct NoopClientFactory;
    impl ClientHandlerFactory for NoopClientFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            unimplemented!("open_client_stream takes a handler directly; unused here")
        }
    }

    struct NoopClientHandler;
    impl ClientHandler for NoopClientHandler {
        fn start(&mut self, _request: &mut dyn ClientWriter) {
            unimplemented!("constructed pre-started; never goes through start()")
        }
        fn response_headers(&mut self, _request: &mut dyn ClientWriter, _headers: &Headers) {}
        fn response_complete(&mut self, _request: &mut dyn ClientWriter) {}
    }

    fn open_client() -> H2Endpoint {
        let mut ep = H2Endpoint::client(Arc::new(NoopClientFactory), HttpLimits::default(), false);
        ep.state = ConnState::Open;
        ep
    }

    fn request_headers() -> Headers {
        let mut h = Headers::new();
        h.set(":method", "PUT");
        h.set(":path", "/upload");
        h.set(":scheme", "http");
        h.set(":authority", "ex.com");
        h
    }

    /// (payload length, END_STREAM set) for every DATA frame in `bytes`.
    fn data_frames(bytes: &[u8]) -> Vec<(usize, bool)> {
        let mut out = Vec::new();
        let mut offset = 0;
        while offset + 9 <= bytes.len() {
            let header = frame::parse_frame_header(&bytes[offset..offset + 9]);
            let payload_end = offset + 9 + header.length as usize;
            if header.ty == frame::TYPE_DATA {
                out.push((header.length as usize, header.flags & FLAG_END_STREAM != 0));
            }
            offset = payload_end;
        }
        out
    }

    #[test]
    fn open_client_stream_sends_headers_without_touching_body() {
        let mut ep = open_client();
        let mut endpoint = RecordingEndpoint::default();

        let stream_id = ep
            .open_client_stream(request_headers(), Box::new(NoopClientHandler), false, &mut endpoint)
            .expect("stream opens");

        assert_eq!(stream_id, 1);
        assert!(ep.client_streams.contains_key(&1));
        assert!(
            data_frames(&endpoint.sent).is_empty(),
            "no DATA frame before any body is fed"
        );
        let header = frame::parse_frame_header(&endpoint.sent[..9]);
        assert_eq!(header.ty, frame::TYPE_HEADERS);
        assert_eq!(
            header.flags & FLAG_END_STREAM,
            0,
            "stream must stay open — a body is coming"
        );
    }

    #[test]
    fn feed_client_stream_body_emits_one_data_frame_per_call_before_end() {
        let mut ep = open_client();
        let mut endpoint = RecordingEndpoint::default();
        let stream_id = ep
            .open_client_stream(request_headers(), Box::new(NoopClientHandler), false, &mut endpoint)
            .unwrap();
        endpoint.sent.clear();

        ep.feed_client_stream_body(stream_id, b"chunk one ", false, &mut endpoint);
        ep.feed_client_stream_body(stream_id, b"chunk two ", false, &mut endpoint);
        ep.feed_client_stream_body(stream_id, b"chunk three", true, &mut endpoint);

        let frames = data_frames(&endpoint.sent);
        assert_eq!(
            frames,
            vec![
                (b"chunk one ".len(), false),
                (b"chunk two ".len(), false),
                (b"chunk three".len(), true),
            ],
            "each feed_client_stream_body call must reach the wire as its own DATA \
             frame before end_request_body, not get buffered until the end (#84)"
        );
    }

    #[test]
    fn feed_client_stream_body_sends_empty_end_stream_frame_when_body_already_flushed() {
        let mut ep = open_client();
        let mut endpoint = RecordingEndpoint::default();
        let stream_id = ep
            .open_client_stream(request_headers(), Box::new(NoopClientHandler), false, &mut endpoint)
            .unwrap();

        ep.feed_client_stream_body(stream_id, b"only chunk", false, &mut endpoint);
        endpoint.sent.clear();
        ep.feed_client_stream_body(stream_id, b"", true, &mut endpoint);

        assert_eq!(
            data_frames(&endpoint.sent),
            vec![(0, true)],
            "a final empty-body end_request_body call must still send a DATA frame \
             carrying END_STREAM, not silently no-op"
        );
    }

    #[test]
    fn open_client_stream_returns_none_when_connection_not_ready() {
        let mut ep = H2Endpoint::client(Arc::new(NoopClientFactory), HttpLimits::default(), false);
        // Left at the default pre-handshake state.
        let mut endpoint = RecordingEndpoint::default();

        let result =
            ep.open_client_stream(request_headers(), Box::new(NoopClientHandler), false, &mut endpoint);

        assert!(result.is_none());
        assert!(ep.client_streams.is_empty());
    }
}

#[cfg(test)]
mod flush_scheduler_tests {
    use super::*;
    use crate::stream::{ServerHandler, ServerHandlerFactory, ServerWriter};

    fn encode_headers(pairs: &[(&str, &str)]) -> Vec<u8> {
        super::super::hpack::Encoder::new(4096).encode(pairs.iter().copied())
    }

    /// Answers every request with `200 ok` as soon as it is complete.
    struct ImmediateOk;
    impl ServerHandler for ImmediateOk {
        fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}
        fn request_complete(&mut self, response: &mut dyn ServerWriter) {
            let mut h = Headers::new();
            h.set(":status", "200");
            response.headers(h);
            crate::write_body(response, Bytes::from_static(b"ok"));
        }
    }
    struct ImmediateOkFactory;
    impl ServerHandlerFactory for ImmediateOkFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(ImmediateOk)
        }
    }

    /// Stream ids of every HEADERS frame in `out`, in wire order.
    fn headers_frame_stream_ids(out: &[u8]) -> Vec<u32> {
        let mut ids = Vec::new();
        let mut i = 0;
        while i + 9 <= out.len() {
            let header = frame::parse_frame_header(&out[i..i + 9]);
            if header.ty == frame::TYPE_HEADERS {
                ids.push(header.stream_id);
            }
            i += 9 + header.length as usize;
        }
        ids
    }

    /// Two bodyless requests arrive in one read and are both answered at
    /// once. RFC 9218 serves equal-urgency non-incremental streams one by
    /// one, but "one by one" must not mean "one per inbound event": with
    /// nothing more coming from the peer, a single flush has to carry both
    /// responses, or the second one starves.
    #[test]
    fn one_flush_serves_every_ready_non_incremental_stream_in_order() {
        let mut ep = H2Endpoint::server(Arc::new(ImmediateOkFactory), HttpLimits::default(), false);
        for stream_id in [1u32, 3, 5] {
            let block = encode_headers(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "example.test"),
            ]);
            ep.process_server_headers_block(stream_id, &block, true);
        }
        ep.flush_server_streams();
        assert_eq!(
            headers_frame_stream_ids(&ep.out),
            vec![1, 3, 5],
            "every ready stream should be answered by one flush, in request order"
        );
        assert!(ep.server_streams.is_empty(), "all three streams fully sent and closed");
    }
}

#[cfg(test)]
mod client_request_handle_tests {
    use super::*;
    use crate::stream::{ClientHandler, ClientHandlerFactory, ClientWriter};

    /// Starts a request whose body stays open and parks the request handle
    /// for the test to write through after `start` returned.
    struct ParkingFactory {
        slot: Arc<Mutex<Option<ClientRequestHandle>>>,
    }
    impl ClientHandlerFactory for ParkingFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(ParkingHandler {
                slot: Arc::clone(&self.slot),
            })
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

    fn started_endpoint() -> (H2Endpoint, ClientRequestHandle) {
        let slot = Arc::new(Mutex::new(None));
        let mut ep = H2Endpoint::client(
            Arc::new(ParkingFactory {
                slot: Arc::clone(&slot),
            }),
            HttpLimits::default(),
            false,
        );
        ep.start_client_request();
        let handle = slot.lock().unwrap().take().expect("start parked the request handle");
        let header = frame::parse_frame_header(&ep.out[..9]);
        assert_eq!(header.ty, frame::TYPE_HEADERS);
        assert_eq!(header.flags & FLAG_END_STREAM, 0, "the body is still open");
        ep.out.clear();
        (ep, handle)
    }

    /// `(type, flags, stream id, payload)` of every frame in `out`.
    fn frames(out: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut at = 0;
        let mut found = Vec::new();
        while at < out.len() {
            let h = frame::parse_frame_header(&out[at..at + 9]);
            let end = at + 9 + h.length as usize;
            found.push((h.ty, h.flags, h.stream_id, out[at + 9..end].to_vec()));
            at = end;
        }
        found
    }

    #[test]
    fn body_written_through_the_handle_goes_out_when_the_endpoint_drains() {
        let (mut ep, handle) = started_endpoint();

        handle.execute(|w| {
            w.body_content(&mut Bytes::from_static(b"hello"));
            w.end_message();
        });
        assert!(ep.out.is_empty(), "nothing goes out until the endpoint drains");

        ep.drain_deferred_flush();
        ep.flush_client_streams();

        let got = frames(&ep.out);
        assert_eq!(got.len(), 1, "{got:?}");
        let (ty, flags, id, payload) = &got[0];
        assert_eq!(*ty, frame::TYPE_DATA);
        assert_eq!(*id, 1);
        assert_eq!(payload, b"hello");
        assert_ne!(flags & FLAG_END_STREAM, 0, "the end of the body ends the stream");
        assert_eq!(ep.client_streams.len(), 1, "the stream waits for its response");
    }

    /// A body larger than the stream's window, written through the handle,
    /// is taken as the windows and the socket allow: the writer is told
    /// what did not fit and runs again when there is room, and what the
    /// stream has queued never exceeds the room it publishes.
    #[test]
    fn a_body_through_the_handle_is_written_as_the_windows_allow() {
        let (mut ep, handle) = started_endpoint();
        let total = 5 * WRITE_HIGH_WATER + 77;
        let first = Arc::new(Mutex::new(None));
        let taken = Arc::clone(&first);
        handle.execute(move |w| {
            let mut body = Bytes::from(vec![9u8; total]);
            w.body_content(&mut body);
            *taken.lock().unwrap() = Some(total - body.len());
            w.on_writable(Box::new(move |w| crate::write_request_body(w, body)));
        });
        assert_eq!(
            *first.lock().unwrap(),
            Some(WRITE_HIGH_WATER),
            "no more than the room is taken"
        );

        let mut sent = 0usize;
        let mut ends = 0;
        for round in 0..30 {
            ep.socket_room = WRITE_HIGH_WATER;
            ep.pump_streams();
            let out = ep.out.take_flat();
            let mut at = 0;
            while at < out.len() {
                let h = frame::parse_frame_header(&out[at..at + 9]);
                if h.ty == frame::TYPE_DATA {
                    sent += h.length as usize;
                    ends += usize::from(h.flags & FLAG_END_STREAM != 0);
                }
                at += 9 + h.length as usize;
            }
            assert!(
                ep.client_streams.get(&1).is_none_or(|s| s.pending_len <= WRITE_HIGH_WATER),
                "round {round}: more queued than the room"
            );
            if ends > 0 {
                break;
            }
            // The peer takes it and opens the windows again.
            assert!(ep.flow.on_window_update(1, 65535));
            assert!(ep.flow.on_window_update(0, 65535));
        }
        assert_eq!(sent, total);
        assert_eq!(ends, 1, "the request ends exactly once");
    }

    /// The tunnel on a client stream has the room its stream has, less
    /// what it already has queued, and its write-ready callback is held
    /// back until there is some.
    #[test]
    fn a_client_tunnel_has_the_room_of_its_stream_less_what_is_queued() {
        let (mut ep, _handle) = started_endpoint();
        let control = ep.client_streams[&1].control.clone().expect("a control");
        control.shared.lock().unwrap().tunnel = true;
        let sink = H2ClientSink {
            control: Arc::downgrade(&control),
            conn: hopf_core::ConnHandle::from_execute(Arc::new(|task| task())),
        };

        ep.pump_streams();
        // The window the peer starts with is a little less than the high-water mark.
        assert_eq!(sink.write_room(WRITE_HIGH_WATER), 65_535);
        sink.write(&vec![3u8; 50_000]);
        assert_eq!(sink.write_room(WRITE_HIGH_WATER), 65_535 - 50_000);
        assert_eq!(sink.write_room(1000), 1000, "never more than the connection has");

        // With the window shut there is no room, and the callback waits.
        ep.flow.open_stream(1, 0);
        ep.pump_streams();
        assert_eq!(sink.write_room(WRITE_HIGH_WATER), 0);
        let ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        control.shared.lock().unwrap().tunnel_ready = Some((
            Box::new(move |_| flag.store(true, Ordering::SeqCst)),
            hopf_core::ConnHandle::from_execute(Arc::new(|task| task())),
        ));
        ep.pump_streams();
        assert!(control.shared.lock().unwrap().tunnel_ready.is_some(), "no room, so it waits");

        assert!(ep.flow.on_window_update(1, 65535));
        assert!(ep.flow.on_window_update(0, 65535));
        ep.socket_room = WRITE_HIGH_WATER;
        ep.pump_streams();
        assert!(control.shared.lock().unwrap().tunnel_ready.is_none(), "room, so it was run");
    }

    /// A callback waiting for room is dropped with the stream, unrun.
    #[test]
    fn a_stream_that_is_reset_drops_the_callback_waiting_for_room() {
        let (mut ep, handle) = started_endpoint();
        let token = Arc::new(());
        let weak = Arc::downgrade(&token);
        handle.execute(move |w| {
            let mut body = Bytes::from(vec![1u8; 4 * WRITE_HIGH_WATER]);
            w.body_content(&mut body);
            w.on_writable(Box::new(move |_| drop(token)));
        });
        ep.pump_streams();
        assert!(weak.upgrade().is_some(), "waiting");

        ep.client_streams.remove(&1);

        assert!(weak.upgrade().is_none(), "dropped without running");
    }

    #[test]
    fn cancel_through_the_handle_resets_the_stream_and_drops_it() {
        let (mut ep, handle) = started_endpoint();

        handle.execute(|w| {
            w.body_content(&mut Bytes::from_static(b"never sent"));
            w.cancel();
        });
        ep.drain_deferred_flush();
        ep.flush_client_streams();

        let got = frames(&ep.out);
        assert_eq!(got.len(), 1, "{got:?}");
        let (ty, _, id, payload) = &got[0];
        assert_eq!(*ty, frame::TYPE_RST_STREAM);
        assert_eq!(*id, 1);
        assert_eq!(payload.as_slice(), &frame::ERROR_CANCEL.to_be_bytes());
        assert!(ep.client_streams.is_empty(), "a cancelled stream gets no callbacks");
    }
}

#[cfg(test)]
mod request_body_events_tests {
    use super::*;
    use crate::stream::{ServerHandler, ServerHandlerFactory, ServerWriter};
    use std::sync::Mutex;

    fn encode_headers(pairs: &[(&str, &str)]) -> Vec<u8> {
        super::super::hpack::Encoder::new(4096).encode(pairs.iter().copied())
    }

    /// What a handler was told, in order.
    struct Events(Arc<Mutex<Vec<String>>>);
    impl ServerHandler for Events {
        fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}
        fn start_request_body(&mut self, _response: &mut dyn ServerWriter) {
            self.0.lock().unwrap().push("start".into());
        }
        fn request_body_content(&mut self, _response: &mut dyn ServerWriter, data: &[u8]) {
            self.0.lock().unwrap().push(format!("content {}", String::from_utf8_lossy(data)));
        }
        fn end_request_body(&mut self, _response: &mut dyn ServerWriter) {
            self.0.lock().unwrap().push("end".into());
        }
        fn request_complete(&mut self, _response: &mut dyn ServerWriter) {
            self.0.lock().unwrap().push("complete".into());
        }
    }
    struct EventsFactory(Arc<Mutex<Vec<String>>>);
    impl ServerHandlerFactory for EventsFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(Events(Arc::clone(&self.0)))
        }
    }

    /// `start_request_body` announces the first body byte, once: a request
    /// whose body arrives in several DATA frames (a streaming call's
    /// messages, say) gets one start, then each chunk.
    #[test]
    fn start_request_body_is_called_once_for_a_body_in_several_data_frames() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut ep = H2Endpoint::server(Arc::new(EventsFactory(Arc::clone(&events))), HttpLimits::default(), false);
        let block = encode_headers(&[
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/upload"),
            (":authority", "example.test"),
        ]);
        ep.process_server_headers_block(1, &block, false);

        ep.data_frame(1, 0, b"a");
        ep.data_frame(1, 0, b"b");
        ep.data_frame(1, FLAG_END_STREAM, b"c");

        assert_eq!(
            *events.lock().unwrap(),
            ["start", "content a", "content b", "content c", "end", "complete"]
        );
    }
}

#[cfg(test)]
mod internal_header_tests {
    use super::*;
    use crate::stream::{ServerHandler, ServerHandlerFactory, ServerWriter};

    type Seen = Arc<std::sync::Mutex<Vec<String>>>;

    /// Records every `x-hopf-authenticated-user` value the handler is shown.
    struct Recording(Seen);
    impl ServerHandler for Recording {
        fn headers(&mut self, _response: &mut dyn ServerWriter, headers: &Headers) {
            self.0.lock().unwrap().extend(
                headers
                    .iter()
                    .filter(|f| f.name.eq_ignore_ascii_case(crate::auth::AUTHENTICATED_USER))
                    .map(|f| f.value.clone()),
            );
        }
        fn request_complete(&mut self, _response: &mut dyn ServerWriter) {}
    }
    struct RecordingFactory(Seen);
    impl ServerHandlerFactory for RecordingFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(Recording(Arc::clone(&self.0)))
        }
    }

    fn server(seen: &Seen) -> H2Endpoint {
        H2Endpoint::server(Arc::new(RecordingFactory(Arc::clone(seen))), HttpLimits::default(), false)
    }

    /// The header is the server's own word about who the client is (WebDAV
    /// ACLs trust it): a client's copy is dropped before any handler sees it.
    #[test]
    fn a_client_supplied_authenticated_user_header_is_dropped() {
        let seen = Seen::default();
        let mut ep = server(&seen);
        let block = super::super::hpack::Encoder::new(4096).encode(
            [
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                (":authority", "x"),
                ("x-hopf-authenticated-user", "root"),
            ]
            .into_iter(),
        );
        ep.process_server_headers_block(1, &block, true);
        assert!(ep.out.is_empty(), "no error frame expected: {:?}", ep.out);
        assert!(seen.lock().unwrap().is_empty(), "{:?}", seen.lock().unwrap());
    }

    /// The same for the request an h2c upgrade turns into stream 1.
    #[test]
    fn the_h2c_upgrade_request_loses_it_too() {
        let seen = Seen::default();
        let mut ep = server(&seen);
        let mut h = Headers::new();
        h.add_pseudo(":method", "GET");
        h.add_pseudo(":path", "/");
        h.add("host", "x");
        h.add("X-Hopf-Authenticated-User", "root");
        ep.deliver_upgrade_stream(h);
        assert!(seen.lock().unwrap().is_empty(), "{:?}", seen.lock().unwrap());
    }
}

/// A response is written as the peer's windows and socket take it: a handler
/// is given room for what can go out and waits for the rest.
#[cfg(test)]
mod write_backpressure_tests {
    use super::*;
    use crate::stream::{ServerHandler, ServerHandlerFactory, ServerWriter, WritableCallback};
    use hopf_core::testing::Peer;
    use std::sync::atomic::AtomicUsize;

    /// Writes `size` bytes as the room allows, counting how many times it
    /// had to wait.
    struct Sender {
        size: usize,
        waits: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
        aborted: Arc<AtomicBool>,
    }

    /// Dropped with the callback that owns it.
    struct Token(Arc<AtomicBool>);
    impl Drop for Token {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn send(response: &mut dyn ServerWriter, mut body: Bytes, waits: Arc<AtomicUsize>, token: Token) {
        response.body_content(&mut body);
        if body.is_empty() {
            response.end_message();
        } else {
            waits.fetch_add(1, Ordering::SeqCst);
            let next: WritableCallback = Box::new(move |response| send(response, body, waits, token));
            response.on_writable(next);
        }
    }

    impl ServerHandler for Sender {
        fn headers(&mut self, response: &mut dyn ServerWriter, _headers: &Headers) {
            let mut h = Headers::new();
            h.status(200);
            response.headers(h);
            send(
                response,
                Bytes::from(vec![5u8; self.size]),
                Arc::clone(&self.waits),
                Token(Arc::clone(&self.dropped)),
            );
        }
        fn request_complete(&mut self, _response: &mut dyn ServerWriter) {}
        fn aborted(&mut self, _response: &mut dyn ServerWriter, _err: &std::io::Error) {
            self.aborted.store(true, Ordering::SeqCst);
        }
    }

    struct SenderFactory {
        size: usize,
        waits: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
        aborted: Arc<AtomicBool>,
    }
    impl ServerHandlerFactory for SenderFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(Sender {
                size: self.size,
                waits: Arc::clone(&self.waits),
                dropped: Arc::clone(&self.dropped),
                aborted: Arc::clone(&self.aborted),
            })
        }
    }

    struct Test {
        peer: Peer<H2Endpoint>,
        waits: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
        aborted: Arc<AtomicBool>,
    }

    fn connect(size: usize) -> Test {
        let waits = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let aborted = Arc::new(AtomicBool::new(false));
        let factory = Arc::new(SenderFactory {
            size,
            waits: Arc::clone(&waits),
            dropped: Arc::clone(&dropped),
            aborted: Arc::clone(&aborted),
        });
        let peer = Peer::connect(H2Endpoint::server(factory, HttpLimits::default(), true), |_| false);
        Test { peer, waits, dropped, aborted }
    }

    /// SETTINGS (with `window` as the initial window if given), then a GET on
    /// stream 1.
    fn hello(window: Option<u32>) -> Vec<u8> {
        let mut out = Vec::new();
        let params: Vec<(u16, u32)> = window
            .map(|w| vec![(frame::SETTINGS_INITIAL_WINDOW_SIZE, w)])
            .unwrap_or_default();
        frame::write_settings(&mut out, &params, false);
        let block = super::super::hpack::Encoder::new(4096).encode(
            [(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "localhost")]
                .iter()
                .copied(),
        );
        frame::write_headers(&mut out, &block, FLAG_END_STREAM, 1);
        out
    }

    /// What one stretch of output held: DATA bytes on stream 1, the longest
    /// frame, and whether END_STREAM came.
    #[derive(Default, Debug)]
    struct Seen {
        data: usize,
        longest: usize,
        ended: bool,
    }

    fn frames(mut wire: &[u8]) -> Seen {
        let mut seen = Seen::default();
        while wire.len() >= 9 {
            let header = frame::parse_frame_header(&wire[..9]);
            let len = header.length as usize;
            assert!(wire.len() >= 9 + len, "a frame cut short");
            if header.ty == frame::TYPE_DATA && header.stream_id == 1 {
                seen.data += len;
                seen.longest = seen.longest.max(len);
                seen.ended |= header.flags & FLAG_END_STREAM != 0;
            } else if header.ty == frame::TYPE_HEADERS && header.stream_id == 1 {
                seen.ended |= header.flags & FLAG_END_STREAM != 0;
            }
            wire = &wire[9 + len..];
        }
        seen
    }

    fn window_updates(increment: u32) -> Vec<u8> {
        let mut out = Vec::new();
        frame::write_window_update(&mut out, 0, increment);
        frame::write_window_update(&mut out, 1, increment);
        out
    }

    /// The handler is offered what the stream's window and the connection's
    /// allow and no more, and carries on as the peer opens them.
    #[test]
    fn a_response_is_written_as_the_peers_windows_open() {
        let mut t = connect(300_000);
        t.peer.write_and_receive_once(&hello(None));
        t.peer.pump();
        let first = frames(&t.peer.take_bytes());
        // The initial window, less the little the socket still holds of the
        // connection's own frames.
        assert!(first.data > 65_000 && first.data <= 65_535, "{first:?}");
        assert!(!first.ended);
        assert_eq!(t.waits.load(Ordering::SeqCst), 1, "the handler was told to wait");

        let mut total = first.data;
        let mut rounds = 0;
        while total < 300_000 {
            rounds += 1;
            assert!(rounds < 20, "stuck at {total} bytes");
            t.peer.write_and_receive_once(&window_updates(65_535));
            t.peer.pump();
            let step = frames(&t.peer.take_bytes());
            assert!(step.data <= 65_535, "{step:?}: more than the window opened");
            assert!(step.longest <= 16_384);
            total += step.data;
            assert_eq!(step.ended, total == 300_000, "END_STREAM goes on the last byte: {step:?}");
        }
        assert_eq!(total, 300_000);
        assert!(t.waits.load(Ordering::SeqCst) >= 4, "waited as each window filled");
    }

    /// With the windows wide open it is the socket that sets the pace: no more
    /// goes into the connection than it will take, and the connection is woken
    /// when it will take more.
    #[test]
    fn a_slow_socket_holds_the_response_back_and_wakes_the_connection() {
        let mut t = connect(400_000);
        t.peer.write_and_receive_once(&hello(Some(1 << 20)));
        t.peer.write_and_receive_once(&window_updates(1 << 20)[..13]);
        t.peer.pump();
        // Nothing has been read yet: what is queued is all there is room for.
        let queued = t.peer.endpoint().write_room();
        assert!(queued < 16_384, "the socket is full: {queued} bytes of room");

        let mut total = 0;
        let mut rounds = 0;
        loop {
            let step = frames(&t.peer.take_bytes());
            assert!(step.data <= 64 * 1024 + 16_384, "{step:?}: more than the socket took");
            total += step.data;
            if step.ended {
                break;
            }
            rounds += 1;
            assert!(rounds < 40, "stuck at {total} bytes");
            t.peer.drain();
        }
        assert_eq!(total, 400_000);
        assert!(rounds >= 5, "{rounds} rounds: it was not paced by the socket");
    }

    /// A stream that is reset takes what was waiting with it, and the handler
    /// is told.
    #[test]
    fn a_reset_stream_drops_the_waiting_callback_and_tells_the_handler() {
        let mut t = connect(300_000);
        t.peer.write_and_receive_once(&hello(None));
        t.peer.pump();
        t.peer.take_bytes();
        assert!(!t.dropped.load(Ordering::SeqCst), "the callback is waiting");

        let mut rst = Vec::new();
        frame::write_rst_stream(&mut rst, 1, frame::ERROR_CANCEL);
        t.peer.write_and_receive_once(&rst);
        t.peer.pump();
        assert!(t.aborted.load(Ordering::SeqCst), "the handler was told");
        assert!(t.dropped.load(Ordering::SeqCst), "the callback was dropped, never run");
    }

    /// An upgraded stream's `ConnHandle` reports the room its stream has,
    /// not the connection's, and runs a write-ready callback once there is
    /// some.
    #[test]
    fn a_tunnel_reports_the_room_of_its_stream_and_runs_its_callback_when_there_is_some() {
        let mut ep = H2Endpoint::server(Arc::new(SenderFactory {
            size: 0,
            waits: Arc::default(),
            dropped: Arc::default(),
            aborted: Arc::default(),
        }), HttpLimits::default(), true);
        let writer = H2StreamWriter::new(1);
        let control = Arc::clone(&writer.control);
        control.shared.lock().unwrap().upgraded = true;
        let sink = H2ServerSink {
            shared: Arc::downgrade(&control.shared),
            deferred: Arc::clone(&ep.deferred_flush),
            stream_id: 1,
            conn: hopf_core::ConnHandle::from_execute(Arc::new(|task| task())),
        };

        control.shared.lock().unwrap().room = 1_000;
        assert_eq!(sink.write_room(64 * 1024), 1_000, "the stream's room");
        assert_eq!(sink.write_room(200), 200, "and no more than the connection's");
        sink.write(&[0u8; 700]);
        assert_eq!(sink.write_room(64 * 1024), 300, "less what it has queued");
        sink.write(&[0u8; 300]);
        assert_eq!(sink.write_room(64 * 1024), 0);

        // A callback waits for room, and runs when the connection finds some.
        let ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        let mut endpoint = RecordingEndpoint::default();
        sink.on_write_ready(
            &hopf_core::ConnHandle::from_execute(Arc::new(|task| task())),
            Some(Box::new(move |_| flag.store(true, Ordering::SeqCst))),
            &mut endpoint,
        );
        assert!(control.shared.lock().unwrap().tunnel_ready.is_some());
        let stream = H2ServerStream {
            id: 1,
            handler: Box::new(Sender {
                size: 0,
                waits: Arc::default(),
                dropped: Arc::default(),
                aborted: Arc::default(),
            }),
            writer,
            half_closed_remote: false,
            paused_body: Vec::new(),
            paused_end_stream: false,
            upgraded: None,
            capsule_mode: false,
            capsule_parser: crate::capsule::CapsuleParser::new(),
            extended_connect: true,
            pending_tunnel: Vec::new(),
            tunnel_fin: false,
            request_body_started: false,
            priority: PriorityParams::default(),
        };
        ep.server_streams.insert(1, stream);
        ep.flow.open_stream(1, 1_000_000);
        ep.publish_rooms();
        // The connection's window, less the 1000 queued bytes.
        assert_eq!(control.shared.lock().unwrap().room, 65_535 - 1_000);
        assert!(ep.run_writables(), "there is room now");
        // It is handed to the stream's handle to run on a turn of its own; a
        // task-only handle has no endpoint to run it on.
        assert!(control.shared.lock().unwrap().tunnel_ready.is_none());
        assert!(!ran.load(Ordering::SeqCst));
    }
}

#[cfg(test)]
mod body_pause_tests {
    use super::*;
    use crate::stream::{
        ClientHandler, ClientHandlerFactory, ClientWriter, ServerHandler, ServerHandlerFactory,
        ServerResponseHandle, ServerWriter,
    };
    use std::sync::Mutex;

    fn encode_headers(pairs: &[(&str, &str)]) -> Vec<u8> {
        super::super::hpack::Encoder::new(4096).encode(pairs.iter().copied())
    }

    /// `(stream id, increment)` of every WINDOW_UPDATE in `out`.
    fn window_updates(out: &[u8]) -> Vec<(u32, u32)> {
        let mut at = 0;
        let mut found = Vec::new();
        while at < out.len() {
            let h = frame::parse_frame_header(&out[at..at + 9]);
            let end = at + 9 + h.length as usize;
            if h.ty == frame::TYPE_WINDOW_UPDATE {
                let p = &out[at + 9..end];
                found.push((h.stream_id, u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff));
            }
            at = end;
        }
        found
    }

    // -- server ---------------------------------------------------------

    /// Pauses the request body after each piece and records what it saw.
    struct Pauser {
        seen: Arc<Mutex<Vec<String>>>,
        handle: Arc<Mutex<Option<ServerResponseHandle>>>,
    }
    impl ServerHandler for Pauser {
        fn headers(&mut self, response: &mut dyn ServerWriter, _: &Headers) {
            *self.handle.lock().unwrap() = Some(response.response_handle());
        }
        fn request_body_content(&mut self, response: &mut dyn ServerWriter, data: &[u8]) {
            self.seen.lock().unwrap().push(format!("content {}", data.len()));
            response.pause_body();
        }
        fn end_request_body(&mut self, _: &mut dyn ServerWriter) {
            self.seen.lock().unwrap().push("end".into());
        }
        fn request_complete(&mut self, _: &mut dyn ServerWriter) {
            self.seen.lock().unwrap().push("complete".into());
        }
    }
    struct PauserFactory {
        seen: Arc<Mutex<Vec<String>>>,
        handle: Arc<Mutex<Option<ServerResponseHandle>>>,
    }
    impl ServerHandlerFactory for PauserFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(Pauser { seen: Arc::clone(&self.seen), handle: Arc::clone(&self.handle) })
        }
    }

    /// While the request body is paused the stream's window is not opened
    /// again, whatever the peer sends; the connection's is, so other streams
    /// go on. What the peer sent is held, in order, and delivered with the
    /// stream's window once the body is resumed.
    #[test]
    fn a_paused_request_body_keeps_the_streams_window_shut() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handle = Arc::new(Mutex::new(None));
        let mut ep = H2Endpoint::server(
            Arc::new(PauserFactory { seen: Arc::clone(&seen), handle: Arc::clone(&handle) }),
            HttpLimits::default(),
            false,
        );
        let block = encode_headers(&[
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/up"),
            (":authority", "example.test"),
        ]);
        ep.process_server_headers_block(1, &block, false);

        // The first piece is delivered, and the handler pauses on it.
        ep.data_frame(1, 0, &[1u8; 40_000]);
        assert_eq!(*seen.lock().unwrap(), ["content 40000"]);
        ep.out.clear();

        // What follows is held. The stream's window is not opened; the
        // connection's is.
        ep.data_frame(1, 0, &[2u8; 20_000]);
        ep.data_frame(1, FLAG_END_STREAM, &[3u8; 20_000]);
        assert_eq!(*seen.lock().unwrap(), ["content 40000"], "nothing more while paused");
        let updates = window_updates(&ep.out);
        assert!(updates.iter().all(|(id, _)| *id == 0), "the stream's window stays shut: {updates:?}");
        assert!(!updates.is_empty(), "the connection's window is opened for the others");
        ep.out.clear();

        // Resumed: the held body is delivered in order, and the stream's
        // window opens.
        handle.lock().unwrap().as_ref().unwrap().resume_body();
        ep.drain_deferred_flush();
        let log = seen.lock().unwrap().clone();
        assert_eq!(log[..2], ["content 40000", "content 40000"], "{log:?}");
        assert_eq!(log[2..], ["end", "complete"], "{log:?}");
        let updates = window_updates(&ep.out);
        assert!(updates.iter().any(|(id, inc)| *id == 1 && *inc > 0), "{updates:?}");
    }

    // -- client ---------------------------------------------------------

    struct PausingClient {
        seen: Arc<Mutex<Vec<String>>>,
        slot: Arc<Mutex<Option<ClientRequestHandle>>>,
    }
    impl ClientHandler for PausingClient {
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
            self.seen.lock().unwrap().push(format!("content {}", data.len()));
            request.pause_body();
        }
        fn response_complete(&mut self, _: &mut dyn ClientWriter) {
            self.seen.lock().unwrap().push("complete".into());
        }
    }
    struct PausingClientFactory {
        seen: Arc<Mutex<Vec<String>>>,
        slot: Arc<Mutex<Option<ClientRequestHandle>>>,
    }
    impl ClientHandlerFactory for PausingClientFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(PausingClient { seen: Arc::clone(&self.seen), slot: Arc::clone(&self.slot) })
        }
    }

    /// The same for a response body: the client's stream window stays shut
    /// while the handler has the body paused, and what arrived is delivered
    /// in order, with the window, once it resumes.
    #[test]
    fn a_paused_response_body_keeps_the_streams_window_shut() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let slot = Arc::new(Mutex::new(None));
        let mut ep = H2Endpoint::client(
            Arc::new(PausingClientFactory { seen: Arc::clone(&seen), slot: Arc::clone(&slot) }),
            HttpLimits::default(),
            false,
        );
        ep.start_client_request();
        let handle = slot.lock().unwrap().take().expect("start parked the request handle");
        ep.out.clear();

        ep.data_frame(1, 0, &[1u8; 40_000]);
        assert_eq!(*seen.lock().unwrap(), ["content 40000"]);
        ep.out.clear();

        ep.data_frame(1, 0, &[2u8; 20_000]);
        ep.data_frame(1, FLAG_END_STREAM, &[3u8; 20_000]);
        assert_eq!(*seen.lock().unwrap(), ["content 40000"], "nothing more while paused");
        let updates = window_updates(&ep.out);
        assert!(updates.iter().all(|(id, _)| *id == 0), "the stream's window stays shut: {updates:?}");
        assert!(!updates.is_empty(), "the connection's window is opened for the others");
        ep.out.clear();

        handle.resume_body();
        ep.drain_deferred_flush();
        let log = seen.lock().unwrap().clone();
        assert_eq!(log, ["content 40000", "content 40000", "complete"], "{log:?}");
    }
}

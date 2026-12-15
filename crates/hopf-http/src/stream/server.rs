// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Server (receive-request / send-response) face of an [`super::HttpStream`].
//!
//! Peer of [`super::client`] — not a privileged product centre.

use std::sync::Arc;

use hopf_core::{Bytes, ConnHandle, PeerAddr, SecurityInfo};

use crate::headers::Headers;

/// Transport metadata for the current connection (Gumdrop
/// `HTTPResponseState.getRemoteAddress`/`getLocalAddress`/`getSecurityInfo`).
///
/// Captured once when the transport binds and constant for the connection's
/// lifetime — cheap to read on every [`ServerWriter`] call.
#[derive(Clone, Debug, Default)]
pub struct ConnectionInfo {
    pub(crate) remote_addr: Option<PeerAddr>,
    pub(crate) local_addr: Option<PeerAddr>,
    pub(crate) security_info: SecurityInfo,
}

impl ConnectionInfo {
    pub(crate) fn new(
        remote_addr: Option<PeerAddr>,
        local_addr: Option<PeerAddr>,
        security_info: SecurityInfo,
    ) -> Self {
        Self {
            remote_addr,
            local_addr,
            security_info,
        }
    }

    /// Peer address, when the transport is a socket (`None` for in-process
    /// tests) — TCP/IP or UNIX domain socket path.
    pub fn remote_addr(&self) -> Option<PeerAddr> {
        self.remote_addr.clone()
    }

    /// Local bound address, when the transport is a socket.
    pub fn local_addr(&self) -> Option<PeerAddr> {
        self.local_addr.clone()
    }

    /// Whether a TLS layer is active on this connection.
    pub fn is_secure(&self) -> bool {
        self.security_info.is_secure()
    }

    /// Negotiated TLS parameters (ALPN, protocol, cipher, SNI, mTLS
    /// fingerprint). Plaintext connections get [`SecurityInfo::plaintext`].
    pub fn security_info(&self) -> &SecurityInfo {
        &self.security_info
    }
}

/// Factory that creates a server handler per HTTP Stream.
///
/// Unlike Gumdrop's `HTTPRequestHandlerFactory.createHandler(state, headers)`,
/// this factory does not see the request — it cannot route by path or
/// short-circuit with an early 401/404 before a handler exists. Routing and
/// auth-gating are instead composed by *decoration*: wrap an inner
/// `ServerHandlerFactory`/`ServerHandler` in one that inspects headers in
/// [`ServerHandler::headers`] and either forwards to the inner handler or
/// answers directly (see [`crate::auth::BasicAuthFactory`] for the pattern).
/// This is a deliberate departure from Gumdrop, not a gap: composition over
/// a request-aware factory keeps handler construction side-effect-free and
/// lets multiple concerns (auth, routing, logging) stack independently.
pub trait ServerHandlerFactory: Send + Sync {
    /// Create a handler for the next inbound request Stream.
    fn create_handler(&self) -> Box<dyn ServerHandler>;
}

/// Receives one inbound HTTP request as incremental push events.
///
/// Sequence with a body: `headers` → `start_request_body` →
/// `request_body_content`* → `end_request_body` → `request_complete`.
/// Without a body: `headers` → `request_complete`.
pub trait ServerHandler: Send {
    /// Request headers are complete (pseudo-headers included).
    fn headers(&mut self, response: &mut dyn ServerWriter, headers: &Headers);

    /// First body byte is about to arrive.
    fn start_request_body(&mut self, _response: &mut dyn ServerWriter) {}

    /// Body chunk (zero-copy for the duration of the call).
    fn request_body_content(&mut self, _response: &mut dyn ServerWriter, _data: &[u8]) {}

    /// Request body finished.
    fn end_request_body(&mut self, _response: &mut dyn ServerWriter) {}

    /// Trailer headers after the request body (a second HEADERS frame on
    /// H2/H3). Default: ignore — most applications (e.g. gRPC) don't send
    /// or need request trailers.
    fn request_trailers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}

    /// Request fully received; response may already be in progress.
    fn request_complete(&mut self, response: &mut dyn ServerWriter);

    /// The peer ended the stream abruptly, or the connection went away,
    /// before the response was finished: a RST_STREAM or GOAWAY on HTTP/2,
    /// a stream reset or STOP_SENDING on HTTP/3, a connection close on
    /// HTTP/1.1. Fires at most once, and never after the response has
    /// completed; further writes through `response` go nowhere. Default:
    /// ignore. A handler that answers a finished request over time (a
    /// streaming body, server-sent events) uses this to stop its work.
    fn aborted(&mut self, _response: &mut dyn ServerWriter, _err: &std::io::Error) {}
}

/// A deferred-write task passed to [`ResponseControl::execute`].
pub(crate) type WriterTask = Box<dyn FnOnce(&mut dyn ServerWriter) + Send>;

/// What [`ServerWriter::on_writable`] runs once there is room: it owns
/// whatever it needs to carry on (a source, a read position) and is handed
/// the writer to carry on with.
pub type WritableCallback = Box<dyn FnOnce(&mut dyn ServerWriter) + Send>;

/// Writes `body` and ends the message, however long the peer takes.
///
/// For a body that is already in memory: it gives the writer what it has
/// room for, and carries on from [`ServerWriter::on_writable`] with the
/// rest. The body stays in the one buffer it started in.
pub fn write_body(writer: &mut dyn ServerWriter, mut body: Bytes) {
    writer.body_content(&mut body);
    if body.is_empty() {
        writer.end_message();
    } else {
        writer.on_writable(Box::new(move |writer| write_body(writer, body)));
    }
}

/// Transport-internal control plane for deferred response writes.
///
/// H1/H2/H3 each provide an implementation; application code uses only
/// [`ServerResponseHandle`].
pub(crate) trait ResponseControl: Send + Sync {
    fn conn_handle(&self) -> ConnHandle;
    fn execute(&self, f: WriterTask);
    fn pause_body(&self);
    fn resume_body(&self);
}

/// [`ResponseControl`] for a [`ServerResponseHandle::wrapped`] handle.
struct WrappedControl {
    inner: Arc<dyn ResponseControl>,
    around: Arc<dyn Fn(&mut dyn ServerWriter, WriterTask) + Send + Sync>,
}

impl ResponseControl for WrappedControl {
    fn conn_handle(&self) -> ConnHandle {
        self.inner.conn_handle()
    }

    fn execute(&self, f: WriterTask) {
        let around = Arc::clone(&self.around);
        self.inner.execute(Box::new(move |writer| around(writer, f)));
    }

    fn pause_body(&self) {
        self.inner.pause_body();
    }

    fn resume_body(&self) {
        self.inner.resume_body();
    }
}

/// [`ResponseControl`] for a [`ServerResponseHandle::detached`] handle.
struct DetachedControl {
    conn: ConnHandle,
}

impl ResponseControl for DetachedControl {
    fn conn_handle(&self) -> ConnHandle {
        self.conn.clone()
    }

    fn execute(&self, f: WriterTask) {
        let conn = self.conn.clone();
        self.conn.execute(Box::new(move || {
            let mut writer = DiscardingWriter { conn };
            f(&mut writer);
        }));
    }

    fn pause_body(&self) {}

    fn resume_body(&self) {}
}

/// A [`ServerWriter`] that accepts and discards everything: what a deferred
/// task writes into once its stream has gone away, and a stand-in for
/// tests.
pub struct DiscardingWriter {
    conn: ConnHandle,
}

impl DiscardingWriter {
    /// A discarding writer whose deferred tasks run on `conn`.
    pub fn new(conn: ConnHandle) -> Self {
        Self { conn }
    }
}

impl ServerWriter for DiscardingWriter {
    fn headers(&mut self, _headers: Headers) {}
    fn start_response_body(&mut self) {}
    fn body_content(&mut self, data: &mut Bytes) {
        data.clear();
    }
    fn on_writable(&mut self, _callback: WritableCallback) {}
    fn end_message(&mut self) {}
    fn conn_handle(&self) -> ConnHandle {
        self.conn.clone()
    }
    fn response_handle(&self) -> ServerResponseHandle {
        ServerResponseHandle::detached(self.conn.clone())
    }
    fn pause_body(&mut self) {}
    fn resume_body(&mut self) {}
}

/// Cloneable handle to finish this Stream's response after offload.
///
/// Obtain via [`ServerWriter::response_handle`]. Framing and flush stay inside
/// the transport's `ResponseControl` implementation.
#[derive(Clone)]
pub struct ServerResponseHandle {
    conn: ConnHandle,
    control: Arc<dyn ResponseControl>,
}

impl ServerResponseHandle {
    pub(crate) fn new(control: Arc<dyn ResponseControl>) -> Self {
        let conn = control.conn_handle();
        Self { conn, control }
    }

    /// A handle bound to no transport: deferred tasks run on `conn` against
    /// a [`DiscardingWriter`], and pausing has no effect. For a stream that
    /// has gone away, and for tests of code that holds a handle.
    pub fn detached(conn: ConnHandle) -> Self {
        Self::new(Arc::new(DetachedControl { conn }))
    }

    /// This handle, with every deferred task run by `around`, which is given
    /// the Stream's writer and the task. A [`ServerHandler`] that wraps
    /// another uses it to see or change what is written after its callbacks
    /// have returned: it returns this from its writer's
    /// [`response_handle`](ServerWriter::response_handle), and in `around`
    /// runs the task against its own writer over the one given.
    pub fn wrapped(
        &self,
        around: impl Fn(&mut dyn ServerWriter, Box<dyn FnOnce(&mut dyn ServerWriter) + Send>)
            + Send
            + Sync
            + 'static,
    ) -> Self {
        Self::new(Arc::new(WrappedControl {
            inner: Arc::clone(&self.control),
            around: Arc::new(around),
        }))
    }

    pub(crate) fn control(&self) -> &Arc<dyn ResponseControl> {
        &self.control
    }

    /// Connection handle for [`hopf_core::StorageExecutor`] / reactor hops.
    pub fn conn_handle(&self) -> &ConnHandle {
        &self.conn
    }

    /// Run `f` on the owning reactor with a live [`ServerWriter`] for this Stream.
    pub fn execute(&self, f: impl FnOnce(&mut dyn ServerWriter) + Send + 'static) {
        self.control.execute(Box::new(f));
    }

    /// Stop delivering the request body, from any thread: see
    /// [`ServerWriter::pause_body`].
    pub fn pause_body(&self) {
        self.control.pause_body();
    }

    /// Resume after [`pause_body`](Self::pause_body).
    pub fn resume_body(&self) {
        self.control.resume_body();
    }
}

/// Handler that takes over a connection (H1) or stream (H2/H3) after a
/// successful protocol upgrade / Extended CONNECT.
///
/// HTTP framing stops delivering request/response events for the upgraded
/// resource; subsequent bytes (raw on H1, DATA payloads on H2/H3) are passed
/// to [`receive`](Self::receive). Outbound bytes from [`take_outbound`](Self::take_outbound)
/// are written by the transport.
pub trait ProtocolUpgradeHandler: Send {
    /// Inbound application bytes after the upgrade.
    fn receive(&mut self, data: &[u8]);

    /// Drain bytes queued for the peer since the last flush.
    fn take_outbound(&mut self) -> Vec<u8>;

    /// What the transport can take now, in bytes, with the handler's chance
    /// to write it. The transport calls this before it delivers input or
    /// collects output, and again when there is room that
    /// [`wants_writable`](Self::wants_writable) asked for. A handler that
    /// has more to send than `room` keeps the rest and says so through
    /// `wants_writable`; it never queues it for the transport.
    ///
    /// The default ignores the room, for a handler that only answers what
    /// it receives.
    fn writable(&mut self, room: usize) {
        let _ = room;
    }

    /// Whether the handler has output waiting for room. While it does the
    /// transport calls [`writable`](Self::writable) as soon as there is
    /// some, even with no input.
    fn wants_writable(&self) -> bool {
        false
    }

    /// Peer closed the transport / stream.
    fn closed(&mut self) {}

    /// When `true`, the HTTP transport should tear down after flushing any
    /// remaining [`take_outbound`](Self::take_outbound) bytes (H1: close the
    /// connection; H2/H3: end the stream). Default: keep the transport open.
    fn wants_close(&self) -> bool {
        false
    }

    /// Whether this upgrade accepts HTTP Datagrams (RFC 9297) demuxed onto
    /// the request stream. Default: no — unknown datagrams abort the stream
    /// with `H3_DATAGRAM_ERROR`.
    fn wants_datagrams(&self) -> bool {
        false
    }

    /// An HTTP Datagram payload associated with this upgraded request
    /// (after quarter-stream-ID demux on H3, or a DATAGRAM capsule).
    /// Only called when [`wants_datagrams`](Self::wants_datagrams) is true.
    fn datagram_received(&mut self, _data: &[u8]) {}

    /// A Capsule Protocol capsule other than DATAGRAM (RFC 9297 §3.2).
    /// Unknown types should usually be ignored. Default: ignore.
    fn capsule_received(&mut self, _ty: u64, _value: &[u8]) {}
}

/// Outbound response writer for the current server Stream.
pub trait ServerWriter {
    /// Send a 1xx informational response.
    fn send_informational(&mut self, _code: u16, _headers: &Headers) {}

    /// Buffer response headers (flushed on `start_response_body` or `complete`).
    fn headers(&mut self, headers: Headers);

    /// Flush response headers and begin the body.
    fn start_response_body(&mut self);

    /// Takes as much of `data` as there is room for, which may be none, and
    /// splits it off the front: what is left is still the caller's. The
    /// writer never queues it. Chunking, framing and flow control are the
    /// writer's concern.
    ///
    /// Room is whatever the connection, and on HTTP/2 and HTTP/3 the
    /// stream, can take now. A body of up to 64 KiB offered to a response
    /// with nothing yet written is taken whole, unless an earlier response
    /// on the same HTTP/1.1 connection is still waiting to go out.
    fn body_content(&mut self, data: &mut Bytes);

    /// Calls `callback` once, on the connection's thread, when there is
    /// room. A second registration replaces the first. It never runs from
    /// inside the call that registers it: if there is room already it runs
    /// on the next turn of the loop. If the response fails the callback is
    /// dropped and the handler is told through
    /// [`ServerHandler::aborted`].
    fn on_writable(&mut self, callback: WritableCallback);

    /// Ends the message: flushes the headers if no body was ever written,
    /// finishes a chunked body, and sends any trailers. Knows nothing of
    /// what [`body_content`](Self::body_content) did not take.
    fn end_message(&mut self);

    /// Buffer trailer headers sent after the response body (H2/H3).
    ///
    /// On HTTP/2 this becomes a second HEADERS frame with `END_STREAM`.
    /// On HTTP/3 this is a second HEADERS frame before stream FIN.
    /// HTTP/1.1 ignores trailers. Call after the body and before
    /// [`end_message`](Self::end_message).
    fn trailers(&mut self, _headers: Headers) {}

    /// Switch this connection (H1) or stream (H2/H3) to an upgraded byte protocol.
    ///
    /// For HTTP/1.1 WebSocket this typically sends a **101** response then hands
    /// subsequent connection bytes to `handler`. For HTTP/2 and HTTP/3 Extended
    /// CONNECT it sends **200** and routes stream DATA payloads to `handler`.
    ///
    /// The call may be made later than [`ServerHandler::headers`], from a
    /// deferred task via [`ServerResponseHandle::execute`] (after an
    /// offloaded authentication step, say): on HTTP/2 and HTTP/3, tunnel
    /// DATA that arrives on an Extended CONNECT stream before the upgrade is
    /// installed is held and handed to `handler` once it is, as long as no
    /// other response has started.
    ///
    /// Returns `false` if the transport cannot upgrade (already responded, wrong
    /// version, etc.).
    fn upgrade(&mut self, _headers: Headers, _handler: Box<dyn ProtocolUpgradeHandler>) -> bool {
        false
    }

    /// W3C `traceparent` for the active request span, when tracing is enabled.
    ///
    /// Pass to an outbound HTTP client (for example
    /// `hopf_otel::with_traceparent`) so the distributed trace continues.
    /// Default: none.
    fn traceparent(&self) -> Option<&str> {
        None
    }

    /// Connection handle for storage / reactor hops (never transport-typed).
    fn conn_handle(&self) -> ConnHandle;

    /// Remote/local addresses and TLS metadata for the current connection
    /// (Gumdrop `getRemoteAddress`/`getLocalAddress`/`isSecure`/`getSecurityInfo`).
    /// Default: unknown/plaintext — transports that don't track this yet fall
    /// back rather than panic.
    fn connection_info(&self) -> ConnectionInfo {
        ConnectionInfo::default()
    }

    /// Cloneable handle to finish this Stream's response after offload.
    fn response_handle(&self) -> ServerResponseHandle;

    /// Stop delivering the request body, and hold the client back.
    ///
    /// The client is held back by flow control, not by buffering here: on
    /// HTTP/1.1 the connection stops being read, on HTTP/2 the stream's
    /// window is not opened again, and on HTTP/3 the QUIC stream stops being
    /// read. What was already in flight, at most a window's worth, is kept
    /// and delivered on [`resume_body`](Self::resume_body). Once the
    /// response is over there is nothing to resume it for, and the body flows
    /// again.
    fn pause_body(&mut self);

    /// Deliver what was held back, and let the client send more.
    fn resume_body(&mut self);
}

impl ServerHandler for Box<dyn ServerHandler> {
    fn headers(&mut self, response: &mut dyn ServerWriter, headers: &Headers) {
        (**self).headers(response, headers);
    }

    fn start_request_body(&mut self, response: &mut dyn ServerWriter) {
        (**self).start_request_body(response);
    }

    fn request_body_content(&mut self, response: &mut dyn ServerWriter, data: &[u8]) {
        (**self).request_body_content(response, data);
    }

    fn end_request_body(&mut self, response: &mut dyn ServerWriter) {
        (**self).end_request_body(response);
    }

    fn request_trailers(&mut self, response: &mut dyn ServerWriter, headers: &Headers) {
        (**self).request_trailers(response, headers);
    }

    fn request_complete(&mut self, response: &mut dyn ServerWriter) {
        (**self).request_complete(response);
    }

    fn aborted(&mut self, response: &mut dyn ServerWriter, err: &std::io::Error) {
        (**self).aborted(response, err);
    }
}

#[cfg(test)]
mod wrapped_handle_tests {
    use super::*;
    use std::sync::Mutex;

    /// The wrapper's `around` runs each deferred task, against a writer of
    /// its choosing.
    #[test]
    fn a_wrapped_handle_runs_tasks_through_the_wrapper() {
        let seen: Arc<Mutex<Vec<&'static str>>> = Arc::default();
        let around_saw = Arc::clone(&seen);
        let conn = ConnHandle::from_execute(Arc::new(|task| task()));
        let handle = ServerResponseHandle::detached(conn).wrapped(move |writer, task| {
            around_saw.lock().unwrap().push("before");
            task(writer);
            around_saw.lock().unwrap().push("after");
        });

        let task_saw = Arc::clone(&seen);
        handle.execute(move |_| task_saw.lock().unwrap().push("task"));

        assert_eq!(*seen.lock().unwrap(), ["before", "task", "after"]);
    }
}

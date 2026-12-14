// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Transport-agnostic endpoint trait (Gumdrop `Endpoint`).

use std::io;
use std::time::Duration;

use bytes::Bytes;

use crate::error::StartTlsError;
use crate::handle::{ConnHandle, Task};
use crate::peer_addr::PeerAddr;
use crate::proxy_protocol::ProxyTlv;
use crate::security::SecurityInfo;

/// Cancels a scheduled timer callback.
pub struct TimerHandle {
    cancel: Box<dyn Fn() + Send + Sync>,
}

impl TimerHandle {
    /// Create a handle that runs `cancel` when [`cancel`](Self::cancel) is called.
    pub fn from_cancel(cancel: impl Fn() + Send + Sync + 'static) -> Self {
        Self::new(cancel)
    }

    pub(crate) fn new(cancel: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            cancel: Box::new(cancel),
        }
    }

    /// Cancel the timer. Idempotent; the callback will not run after this returns
    /// (unless it already started on the reactor thread).
    pub fn cancel(&self) {
        (self.cancel)();
    }
}

/// How much may be waiting to be written before [`Endpoint::write_room`]
/// reports none.
pub const WRITE_HIGH_WATER: usize = 64 * 1024;

/// Plaintext bidirectional channel (TCP today; UDP/QUIC stream seams later).
///
/// All I/O methods except where noted run on the endpoint's owning reactor
/// thread when invoked via [`crate::ProtocolHandler`] callbacks.
///
/// # Writing without running ahead of the peer
///
/// Nothing here blocks: what is sent is queued, and goes as fast as the peer
/// takes it. A sender of more than a little keeps the queue small with three
/// methods: ask [`write_room`](Self::write_room), give what there is room for
/// to [`send_bytes`](Self::send_bytes), and when there is no room register
/// [`on_write_ready`](Self::on_write_ready) and carry on from there.
///
/// ```
/// use hopf_core::{Bytes, Endpoint};
///
/// fn pump(endpoint: &mut dyn Endpoint, mut body: Bytes) {
///     while !body.is_empty() && endpoint.write_room() > 0 {
///         let block = body.split_to(body.len().min(16 * 1024));
///         endpoint.send_bytes(block);
///     }
///     if !body.is_empty() {
///         endpoint.on_write_ready(Some(Box::new(move |endpoint| pump(endpoint, body))));
///     }
/// }
/// ```
pub trait Endpoint: Send {
    /// Queue plaintext application data for sending, copying it.
    ///
    /// For protocol control data: replies, headers, framing. It is accepted
    /// whatever the room, up to the connection's outbound limit, beyond which
    /// the connection is closed.
    fn send(&mut self, data: &[u8]);

    /// Queue plaintext application data for sending, by reference where the
    /// transport can: a plaintext connection copies none of it, and TLS only
    /// into the records it seals.
    ///
    /// The whole of `data` is taken. Give it no more than
    /// [`write_room`](Self::write_room) calls for: one block beyond it is
    /// harmless, but a sender that goes on with no room meets the connection's
    /// outbound limit.
    fn send_bytes(&mut self, data: Bytes) {
        self.send(&data);
    }

    /// How many bytes may be sent now without queueing more than
    /// [`WRITE_HIGH_WATER`] (or the connection's own limit, if that is less).
    /// Zero once the connection is closing.
    fn write_room(&self) -> usize;

    /// Whether the endpoint can still perform I/O.
    fn is_open(&self) -> bool;

    /// Whether [`close`](Self::close) has been requested but not yet finished.
    fn is_closing(&self) -> bool;

    /// Graceful close after flushing outbound data.
    fn close(&mut self);

    /// Local address — TCP/IP or a UNIX domain socket path.
    ///
    /// On a listener with PROXY protocol enabled this is the destination
    /// address the PROXY header reports (the relay or load-balancer
    /// address the client actually connected to), when the header carries
    /// one; otherwise it is the socket's own local address.
    fn local_addr(&self) -> io::Result<PeerAddr>;

    /// Remote address — TCP/IP or a UNIX domain socket path.
    ///
    /// On a listener with PROXY protocol enabled this is the source
    /// address the PROXY header reports, when the header carries one.
    fn remote_addr(&self) -> io::Result<PeerAddr>;

    /// The TLVs from a PROXY protocol v2 header, in wire order.
    ///
    /// Empty unless the connection arrived on a PROXY protocol listener
    /// and the header carried TLVs. See [`ProxyTlv`] for the helpers that
    /// look up common ones.
    fn proxy_tlvs(&self) -> &[ProxyTlv] {
        &[]
    }

    /// Whether a security layer is active.
    fn is_secure(&self) -> bool {
        self.security_info().is_secure()
    }

    /// Security metadata (never fails; plaintext returns a null object).
    fn security_info(&self) -> &SecurityInfo;

    /// Initiate STARTTLS. Stub until Tranche 3 / unsupported on QUIC.
    fn start_tls(&mut self) -> Result<(), StartTlsError>;

    /// Initiate client-side STARTTLS upgrade on a plaintext connection.
    ///
    /// Stores the TLS connector; the handshake runs asynchronously and
    /// `ProtocolHandler::security_established` fires once it completes.
    fn start_client_tls(
        &mut self,
        connector: crate::tls::SharedTlsConnector,
        server_name: &str,
    ) -> Result<(), StartTlsError> {
        let _ = (connector, server_name);
        Err(StartTlsError::Unsupported)
    }

    /// Stop delivering inbound data (`OP_READ` off) — TCP backpressure.
    ///
    /// The reactor stops reading the socket at once, even part-way through
    /// draining it: what is in the ring stays there (the handler leaves it
    /// unconsumed), and what the peer sends beyond it waits in the socket's
    /// buffers, where TCP holds the peer back. Nothing is lost and nothing
    /// fails, however long the pause. [`resume_read`](Self::resume_read) and
    /// [`poke_handler`](Self::poke_handler) continue from there.
    fn pause_read(&mut self);

    /// Resume inbound delivery after [`pause_read`](Self::pause_read).
    fn resume_read(&mut self);

    /// Run `callback` once, when there is [room](Self::write_room) to write.
    ///
    /// It runs on the connection's thread, never from inside this call: if
    /// there is room already, on the next turn of the event loop. It is then
    /// forgotten, so a sender with more to write registers again (from inside
    /// the callback if need be). Register only when there is something to
    /// write: a callback that writes nothing and registers again runs again at
    /// once.
    ///
    /// Replaces any previously registered callback. Pass `None` to clear. A
    /// callback still waiting when the connection closes is dropped unrun.
    fn on_write_ready(&mut self, callback: Option<WriteReadyCallback>);

    /// Run `task` on this endpoint's reactor thread.
    ///
    /// If already on that thread, runs immediately; otherwise enqueued + wakeup.
    fn execute(&self, task: Task);

    /// Schedule `callback` on the reactor thread after `delay`.
    fn schedule_timer(&self, delay: Duration, callback: Task) -> TimerHandle;

    /// Cloneable handle for hopping work back to this connection from other threads.
    fn handle(&self) -> ConnHandle;

    /// Deliver `err` to the protocol handler and force-close the connection.
    ///
    /// Used by stage-timeout timers and other cross-thread failure paths that
    /// already hold a [`ConnHandle`] but need to surface an error to the app.
    fn fail(&mut self, err: io::Error) {
        let _ = err;
    }

    /// Re-invoke the protocol handler's `receive` without waiting for new
    /// inbound data (redelivering any buffered residual first).
    ///
    /// Storage-offload completion callbacks (via [`ConnHandle::with_endpoint`])
    /// use this after `resume_read` so handlers that defer reply emission /
    /// queued-command dispatch to their `receive` path make progress even when
    /// the peer is waiting for a reply and sends nothing further. No-op when
    /// called re-entrantly from inside `receive`. Default is a no-op (mocks).
    fn poke_handler(&mut self) {}

    /// Abruptly abort this stream with an application-level error code
    /// (e.g. QUIC RESET_STREAM + STOP_SENDING, RFC 9000 §3.5/§3.6) instead
    /// of a graceful [`close`](Self::close). Intended for protocol-level
    /// stream errors (e.g. HTTP/3's `H3_MESSAGE_ERROR`) where the peer
    /// should be told immediately rather than waiting for a clean FIN.
    ///
    /// Default falls back to [`close`](Self::close) for transports with no
    /// native abrupt-abort primitive, or where "this stream" and "the
    /// connection" are the same thing (e.g. plain TCP).
    fn abort(&mut self, error_code: u32) {
        let _ = error_code;
        self.close();
    }

    /// Abruptly close the entire underlying connection — not just this
    /// stream — with an application-level error code (e.g. a QUIC
    /// CONNECTION_CLOSE frame, RFC 9000 §10.2). Intended for
    /// connection-level protocol errors (e.g. HTTP/3's
    /// `H3_GENERAL_PROTOCOL_ERROR`) that corrupt shared connection state
    /// (QPACK, the control stream) rather than just one request.
    ///
    /// Default falls back to [`abort`](Self::abort) — for single-stream
    /// transports like TCP, "this stream" and "the connection" are the
    /// same thing, so there is nothing more to close.
    fn close_connection(&mut self, error_code: u32) {
        self.abort(error_code);
    }

    /// Queue an unreliable QUIC DATAGRAM frame (RFC 9221) on the underlying
    /// connection. `payload` is the DATAGRAM frame's application data (for
    /// HTTP/3 Datagrams this already includes the quarter-stream-ID prefix,
    /// RFC 9297 §2.1).
    ///
    /// Default: not supported (`ErrorKind::Unsupported`).
    fn send_datagram(&mut self, _payload: &[u8]) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "datagrams not supported on this endpoint",
        ))
    }

    /// Set this stream's send priority on the underlying QUIC connection
    /// (higher = sooner). Used for RFC 9218 urgency. Default: ignore.
    fn set_stream_priority(&mut self, _priority: i32) {}
}

/// Callback type for [`Endpoint::on_write_ready`].
pub type WriteReadyCallback = Box<dyn FnOnce(&mut dyn Endpoint) + Send>;

// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Shared H1 response session for in-callback and deferred writes.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use hopf_core::{Bytes, ConnHandle, Endpoint, WRITE_HIGH_WATER};

use crate::headers::Headers;
use crate::status::reason_phrase;
use crate::stream::{
    ConnectionInfo, ProtocolUpgradeHandler, ResponseControl, ServerResponseHandle, ServerWriter,
    WritableCallback,
};
use crate::utils::http_date_now;
use crate::version::HttpVersion;

/// A piece of body no larger than this is copied in among the framing
/// around it, rather than queued as a part of its own.
const COPY_BELOW: usize = 512;

/// What has been written and not yet handed to the endpoint: small writes
/// (the head, chunk framing) gathered into one buffer, and body given by
/// reference as it came, in order.
#[derive(Default)]
pub(crate) struct OutQueue {
    parts: VecDeque<Bytes>,
    head: Vec<u8>,
    len: usize,
}

impl OutQueue {
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn push_small(&mut self, bytes: &[u8]) {
        self.head.extend_from_slice(bytes);
        self.len += bytes.len();
    }

    pub(crate) fn push_bytes(&mut self, bytes: Bytes) {
        if bytes.len() <= COPY_BELOW {
            self.push_small(&bytes);
            return;
        }
        self.seal();
        self.len += bytes.len();
        self.parts.push_back(bytes);
    }

    fn seal(&mut self) {
        if !self.head.is_empty() {
            self.parts.push_back(Bytes::from(std::mem::take(&mut self.head)));
        }
    }

    pub(crate) fn take_parts(&mut self) -> Vec<Bytes> {
        self.seal();
        self.len = 0;
        self.parts.drain(..).collect()
    }
}

/// Framing + outbound queue shared by the codec driver and deferred
/// [`ServerResponseHandle::execute`](ServerResponseHandle::execute).
pub(crate) struct H1ResponseShared {
    pub out: OutQueue,
    /// How much may be queued in `out` before the next flush: what the
    /// endpoint could take at the last one.
    pub room: usize,
    /// Run once there is room to write more body.
    pub writable: Option<WritableCallback>,
    /// A write-ready callback is registered with the endpoint for it.
    pub writable_armed: bool,
    pub close_connection: bool,
    pub response_headers: Option<Headers>,
    pub response_headers_sent: bool,
    pub response_chunked: bool,
    pub response_ended: bool,
    pub method: String,
    pub version: HttpVersion,
    /// When true, [`H1Endpoint`](super::endpoint::H1Endpoint) should `pause_read`.
    pub pause_request_body: bool,
    /// Set when execute wrote bytes but `with_endpoint` could not flush.
    pub needs_flush: bool,
    /// Pending protocol upgrade handler (WebSocket, etc.).
    pub upgrade_handler: Option<Box<dyn ProtocolUpgradeHandler>>,
}

impl H1ResponseShared {
    fn new() -> Self {
        Self {
            out: OutQueue::default(),
            room: WRITE_HIGH_WATER,
            writable: None,
            writable_armed: false,
            close_connection: false,
            response_headers: None,
            response_headers_sent: false,
            response_chunked: false,
            response_ended: false,
            method: String::new(),
            version: HttpVersion::Http11,
            pause_request_body: false,
            needs_flush: false,
            upgrade_handler: None,
        }
    }

    fn reset_message(&mut self) {
        self.response_headers = None;
        self.response_headers_sent = false;
        self.response_chunked = false;
        self.response_ended = false;
        self.writable = None;
        self.method.clear();
        self.pause_request_body = false;
        // Keep `close_connection` across messages when Connection: close / HTTP/1.0.
        // Keep upgrade_handler — connection leaves HTTP after upgrade.
    }
}

/// H1 session: ConnHandle + shared framing + optional flush callback.
pub(crate) struct H1ResponseControl {
    conn: Mutex<ConnHandle>,
    connection_info: Mutex<ConnectionInfo>,
    /// Invoked after deferred writes when `with_endpoint` is unavailable.
    flush: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    shared: Arc<Mutex<H1ResponseShared>>,
}

impl H1ResponseControl {
    /// Whether the application has completed the current response.
    pub(crate) fn response_ended(&self) -> bool {
        self.shared.lock().unwrap().response_ended
    }

    pub(crate) fn new() -> Arc<Self> {
        // Default: run tasks inline (codec unit tests / before TCP bind).
        let conn = ConnHandle::from_execute(Arc::new(|task| task()));
        Arc::new(Self {
            conn: Mutex::new(conn),
            connection_info: Mutex::new(ConnectionInfo::default()),
            flush: Mutex::new(None),
            shared: Arc::new(Mutex::new(H1ResponseShared::new())),
        })
    }

    pub(crate) fn bind_conn(&self, conn: ConnHandle) {
        *self.conn.lock().unwrap() = conn;
    }

    /// Snapshot remote/local address and TLS metadata (call from the
    /// endpoint once transport binding is known — cheap, cached reads).
    pub(crate) fn bind_connection_info(&self, endpoint: &dyn Endpoint) {
        *self.connection_info.lock().unwrap() = ConnectionInfo::new(
            endpoint.remote_addr().ok(),
            endpoint.local_addr().ok(),
            endpoint.security_info().clone(),
        );
    }

    pub(crate) fn connection_info(&self) -> ConnectionInfo {
        self.connection_info.lock().unwrap().clone()
    }

    /// Optional flush hook for `from_execute`-only handles (no `with_endpoint`).
    #[allow(dead_code)]
    pub(crate) fn set_flush(&self, flush: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.flush.lock().unwrap() = flush;
    }

    pub(crate) fn conn_handle(&self) -> ConnHandle {
        self.conn.lock().unwrap().clone()
    }

    /// Everything queued, as one buffer, for a caller with no endpoint to
    /// hand it to (the codec's own tests): it is taken at once, so there is
    /// room again.
    pub(crate) fn take_outbound(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for part in self.take_outbound_parts() {
            out.extend_from_slice(&part);
        }
        self.shared.lock().unwrap().room = WRITE_HIGH_WATER;
        out
    }

    /// Everything queued, as the pieces it was written in.
    pub(crate) fn take_outbound_parts(&self) -> Vec<Bytes> {
        let mut s = self.shared.lock().unwrap();
        s.needs_flush = false;
        s.out.take_parts()
    }

    /// The response failed or the connection is going: nothing more will be
    /// written, so nothing is waiting for room.
    pub(crate) fn drop_writable(&self) {
        self.shared.lock().unwrap().writable = None;
    }

    /// Take a pending protocol-upgrade handler, if any.
    pub(crate) fn take_upgrade(&self) -> Option<Box<dyn ProtocolUpgradeHandler>> {
        self.shared.lock().unwrap().upgrade_handler.take()
    }

    pub(crate) fn wants_close(&self) -> bool {
        let s = self.shared.lock().unwrap();
        // Do not close until the response has finished — deferred
        // `ServerResponseHandle::execute` may still need to write.
        s.close_connection && s.response_ended
    }

    pub(crate) fn pause_request_body_flag(&self) -> bool {
        self.shared.lock().unwrap().pause_request_body
    }

    pub(crate) fn needs_flush(&self) -> bool {
        self.shared.lock().unwrap().needs_flush
    }

    /// The request has been received in full: its body is no longer
    /// being held back. The response may still be going out, so its own
    /// state is left alone until the next request begins.
    pub(crate) fn end_request(&self) {
        self.shared.lock().unwrap().pause_request_body = false;
    }

    /// A new request has begun: if the last response has ended, start the
    /// next one from a clean slate. A response still going out is carried
    /// on.
    pub(crate) fn begin_request(&self) {
        let mut s = self.shared.lock().unwrap();
        if s.response_ended {
            s.reset_message();
        }
    }

    pub(crate) fn set_version(&self, version: HttpVersion) {
        self.shared.lock().unwrap().version = version;
    }

    pub(crate) fn set_close_connection(&self, close: bool) {
        self.shared.lock().unwrap().close_connection = close;
    }

    pub(crate) fn set_method(&self, method: &str) {
        self.shared.lock().unwrap().method = method.to_string();
    }

    pub(crate) fn writer(self: &Arc<Self>) -> H1SessionWriter {
        H1SessionWriter {
            control: Arc::clone(self),
        }
    }

    pub(crate) fn write_error_response(&self, status: u16) {
        let mut s = self.shared.lock().unwrap();
        if status == 0 || s.response_headers_sent {
            return;
        }
        let reason = reason_phrase(status);
        let ver = s.version.as_str();
        let body = format!("{status} {reason}");
        let msg = format!(
            "{ver} {status} {reason}\r\n\
             Connection: close\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Length: {}\r\n\
             \r\n\
             {body}",
            body.len()
        );
        s.out.push_small(msg.as_bytes());
        s.response_headers_sent = true;
        s.response_ended = true;
        s.close_connection = true;
        s.writable = None;
    }

    pub(crate) fn extend_out(&self, bytes: &[u8]) {
        self.shared.lock().unwrap().out.push_small(bytes);
    }

    /// Queue `bytes` after what is already written, without copying them.
    pub(crate) fn extend_out_bytes(&self, bytes: Bytes) {
        self.shared.lock().unwrap().out.push_bytes(bytes);
    }

    fn apply_pause_to_endpoint(ep: &mut dyn Endpoint, pause: bool) {
        if pause {
            ep.pause_read();
        } else {
            ep.resume_read();
        }
    }

    /// Hand everything queued to `ep` without copying it, say how much it
    /// can take now, and see that a writer waiting for room is told.
    pub(crate) fn flush_to_endpoint(self: &Arc<Self>, ep: &mut dyn Endpoint) {
        for part in self.take_outbound_parts() {
            ep.send_bytes(part);
        }
        Self::apply_pause_to_endpoint(ep, self.pause_request_body_flag());
        self.arm_writable(ep);
        // A response that finished later than the request, from a deferred
        // write or a wait for room, still ends a `Connection: close`.
        if self.wants_close() {
            ep.close();
        }
    }

    /// Publish the endpoint's room, and if a writer is waiting for more,
    /// ask to be told when there is some: on the next turn of the loop if
    /// there is already.
    fn arm_writable(self: &Arc<Self>, ep: &mut dyn Endpoint) {
        let mut s = self.shared.lock().unwrap();
        s.room = ep.write_room();
        if s.writable.is_none() || s.writable_armed {
            return;
        }
        s.writable_armed = true;
        drop(s);
        let this = Arc::clone(self);
        ep.on_write_ready(Some(Box::new(move |ep| {
            {
                // The room there is now, not what there was when it was asked for.
                let mut s = this.shared.lock().unwrap();
                s.writable_armed = false;
                s.room = ep.write_room();
            }
            this.run_writable();
            this.flush_to_endpoint(ep);
        })));
    }

    /// Run the callback waiting for room, if there still is one.
    fn run_writable(self: &Arc<Self>) {
        let callback = self.shared.lock().unwrap().writable.take();
        if let Some(callback) = callback {
            let mut writer = self.writer();
            callback(&mut writer);
        }
    }

    fn try_flush_after_execute(self: &Arc<Self>) {
        let conn = self.conn_handle();
        let this = Arc::clone(self);
        // TCP ConnHandle: re-enter endpoint and send. Tasks-only: no-op.
        conn.with_endpoint(move |ep| {
            this.flush_to_endpoint(ep);
        });
        // from_execute path: leave bytes in the shared buffer for take_outbound /
        // the next H1Endpoint::receive, and optionally run a flush callback.
        if let Some(cb) = self.flush.lock().unwrap().clone() {
            cb();
        } else {
            self.shared.lock().unwrap().needs_flush = true;
        }
    }

    fn pause_request_body(&self) {
        self.shared.lock().unwrap().pause_request_body = true;
        let conn = self.conn_handle();
        conn.with_endpoint(|ep| ep.pause_read());
    }

    fn resume_request_body(&self) {
        self.shared.lock().unwrap().pause_request_body = false;
        let conn = self.conn_handle();
        conn.with_endpoint(|ep| ep.resume_read());
    }
}

/// Arc-aware [`ResponseControl`] so `execute` can clone into reactor tasks.
pub(crate) struct ArcH1ResponseControl {
    inner: Arc<H1ResponseControl>,
}

impl ArcH1ResponseControl {
    pub(crate) fn new(inner: Arc<H1ResponseControl>) -> Arc<Self> {
        Arc::new(Self { inner })
    }
}

impl ResponseControl for ArcH1ResponseControl {
    fn conn_handle(&self) -> ConnHandle {
        self.inner.conn_handle()
    }

    fn execute(&self, f: Box<dyn FnOnce(&mut dyn ServerWriter) + Send>) {
        let control = Arc::clone(&self.inner);
        let conn = control.conn_handle();
        conn.execute(Box::new(move || {
            let mut writer = control.writer();
            f(&mut writer);
            control.try_flush_after_execute();
        }));
    }

    fn pause_request_body(&self) {
        self.inner.pause_request_body();
    }

    fn resume_request_body(&self) {
        self.inner.resume_request_body();
    }
}

/// [`ServerWriter`] over the shared H1 response session.
pub(crate) struct H1SessionWriter {
    control: Arc<H1ResponseControl>,
}

impl H1SessionWriter {
    fn with_shared<R>(&mut self, f: impl FnOnce(&mut H1ResponseShared) -> R) -> R {
        let mut s = self.control.shared.lock().unwrap();
        f(&mut s)
    }

    fn flush_response_headers(s: &mut H1ResponseShared) {
        if s.response_headers_sent {
            return;
        }
        let mut headers = s.response_headers.take().unwrap_or_default();
        if !headers.contains(":status") {
            headers.status(200);
        }
        let status = headers.status_code();
        if !headers.contains("server") {
            headers.set("Server", "hopf");
        }
        if !headers.contains("date") {
            headers.set("Date", http_date_now());
        }
        let auto_chunk = s.version == HttpVersion::Http11
            && status >= 200
            && status != 204
            && status != 304
            && s.method != "HEAD"
            && !headers.contains("content-length")
            && !headers.contains("transfer-encoding");
        if auto_chunk {
            headers.set("Transfer-Encoding", "chunked");
            s.response_chunked = true;
        }
        let reason = reason_phrase(status);
        let mut msg = format!("{} {status} {reason}\r\n", s.version.as_str());
        for h in headers.iter() {
            if h.name.starts_with(':') {
                continue;
            }
            msg.push_str(&format!("{}: {}\r\n", h.name, h.value));
        }
        msg.push_str("\r\n");
        s.out.push_small(msg.as_bytes());
        s.response_headers_sent = true;
    }
}

impl ServerWriter for H1SessionWriter {
    fn send_informational(&mut self, code: u16, headers: &Headers) {
        self.with_shared(|s| {
            if s.response_headers_sent || !(100..=199).contains(&code) {
                return;
            }
            let reason = reason_phrase(code);
            let mut msg = format!("{} {code} {reason}\r\n", s.version.as_str());
            for h in headers.iter() {
                if h.name.starts_with(':') {
                    continue;
                }
                msg.push_str(&format!("{}: {}\r\n", h.name, h.value));
            }
            msg.push_str("\r\n");
            s.out.push_small(msg.as_bytes());
        });
    }

    fn headers(&mut self, mut headers: Headers) {
        self.with_shared(|s| {
            if s.response_headers_sent {
                return;
            }
            if s.close_connection && !headers.contains("connection") {
                headers.set("Connection", "close");
            }
            s.response_headers = Some(headers);
        });
    }

    fn start_response_body(&mut self) {
        self.with_shared(Self::flush_response_headers);
    }

    fn body_content(&mut self, data: &mut Bytes) {
        self.with_shared(|s| {
            if data.is_empty() {
                return;
            }
            if !s.response_headers_sent {
                Self::flush_response_headers(s);
            }
            if s.method == "HEAD" || s.response_ended {
                // No body goes out: there is nothing to wait for.
                data.clear();
                return;
            }
            let room = s.room.saturating_sub(s.out.len());
            let n = data.len().min(room);
            if n == 0 {
                return;
            }
            let piece = data.split_to(n);
            if s.response_chunked {
                s.out.push_small(format!("{n:x}\r\n").as_bytes());
                s.out.push_bytes(piece);
                s.out.push_small(b"\r\n");
            } else {
                s.out.push_bytes(piece);
            }
        });
    }

    fn on_writable(&mut self, callback: WritableCallback) {
        self.with_shared(|s| {
            if !s.response_ended {
                s.writable = Some(callback);
            }
        });
    }

    fn end_message(&mut self) {
        self.with_shared(|s| {
            if !s.response_headers_sent {
                Self::flush_response_headers(s);
            }
            if s.response_chunked && !s.response_ended && s.method != "HEAD" {
                s.out.push_small(b"0\r\n\r\n");
            }
            s.response_ended = true;
            s.writable = None;
        });
    }

    fn upgrade(
        &mut self,
        headers: Headers,
        handler: Box<dyn ProtocolUpgradeHandler>,
    ) -> bool {
        let mut s = self.control.shared.lock().unwrap();
        if s.response_headers_sent || s.upgrade_handler.is_some() {
            return false;
        }
        s.response_headers = Some(headers);
        s.response_chunked = false;
        Self::flush_response_headers(&mut s);
        s.response_ended = true;
        s.writable = None;
        s.upgrade_handler = Some(handler);
        true
    }

    fn conn_handle(&self) -> ConnHandle {
        self.control.conn_handle()
    }

    fn connection_info(&self) -> ConnectionInfo {
        self.control.connection_info()
    }

    fn response_handle(&self) -> ServerResponseHandle {
        ServerResponseHandle::new(ArcH1ResponseControl::new(Arc::clone(&self.control)))
    }

    fn pause_request_body(&mut self) {
        self.control.shared.lock().unwrap().pause_request_body = true;
    }

    fn resume_request_body(&mut self) {
        self.control.shared.lock().unwrap().pause_request_body = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_info_round_trips_through_writer() {
        let control = H1ResponseControl::new();
        let remote: std::net::SocketAddr = "203.0.113.5:9000".parse().unwrap();
        let local: std::net::SocketAddr = "198.51.100.7:443".parse().unwrap();
        let info = ConnectionInfo::new(
            Some(hopf_core::PeerAddr::Inet(remote)),
            Some(hopf_core::PeerAddr::Inet(local)),
            hopf_core::SecurityInfo::secure(
                Some(hopf_core::Bytes::from_static(b"http/1.1")),
                Some("TLSv1.3".into()),
                None,
            ),
        );
        *control.connection_info.lock().unwrap() = info;

        let w = control.writer();
        let got = ServerWriter::connection_info(&w);
        assert_eq!(got.remote_addr(), Some(hopf_core::PeerAddr::Inet(remote)));
        assert_eq!(got.local_addr(), Some(hopf_core::PeerAddr::Inet(local)));
        assert!(got.is_secure());
        assert_eq!(got.security_info().alpn(), Some(&b"http/1.1"[..]));
    }
}

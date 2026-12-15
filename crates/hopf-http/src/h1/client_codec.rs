// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! HTTP/1.x client codec (outbound request / inbound response).
//!
//! Response parsing is driven by [`super::parse::H1Scanner`] in
//! [`FirstLineKind::Status`] mode; see `h1::parse` for the streaming
//! contract (every byte consumed, partial tokens owned by the scanner).

use std::sync::{Arc, Mutex};

use hopf_core::{Bytes, ConnHandle, Endpoint, WRITE_HIGH_WATER};

use crate::capsule::{self, CapsuleParser, CAPSULE_DATAGRAM};
use crate::error::{HttpError, HttpResult};
use crate::h1::parse::{parse_version, FirstLineKind, H1Events, H1Scanner, Next};
use crate::headers::Headers;
use crate::limits::HttpLimits;
use crate::h1::response::OutQueue;
use crate::stream::{
    ClientHandler, ClientRequestHandle, ClientWritableCallback, ClientWriter, ClientWriterTask,
    ProtocolUpgradeHandler,
};
use crate::utils::{is_chunked_te, is_invalid_te, method_implies_no_body, parse_content_length};
use crate::version::HttpVersion;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseState {
    /// Waiting to send the request (after `on_connected`).
    Idle,
    StatusLine,
    Header,
    Body,
    BodyChunkedSize,
    BodyChunkedTrailer,
    BodyUntilClose,
    Done,
    /// Connection has switched protocols (WebSocket, CONNECT-UDP, etc.).
    Upgraded,
}

/// Incremental HTTP/1.x client codec for one Stream on an H1 Endpoint.
pub struct H1ClientCodec<H: ClientHandler> {
    scanner: H1Scanner,
    driver: Driver<H>,
    /// What the connection can take now, as the endpoint last said, for an
    /// upgraded handler.
    room: usize,
}

impl<H: ClientHandler> H1ClientCodec<H> {
    /// Create a codec. `secure` sets `:scheme` default when the handler omits it.
    pub fn new(handler: H, limits: HttpLimits, secure: bool) -> Self {
        let max_line = limits.max_line_length;
        Self {
            scanner: H1Scanner::new(FirstLineKind::Status, max_line),
            driver: Driver::new(handler, limits, secure),
            room: 0,
        }
    }

    /// Say how much the connection can take now, for a handler that took
    /// the connection over.
    pub fn set_write_room(&mut self, room: usize) {
        self.room = room;
    }

    /// Assign stream id (for logging / future multiplex).
    pub fn set_stream_id(&mut self, id: u64) {
        self.driver.stream_id = id;
    }

    /// Bind the real [`ConnHandle`] once the transport is connected —
    /// see [`ClientWriter::conn_handle`]. Before this is called,
    /// `UaView::conn_handle` answers with a synchronous no-op handle.
    pub fn bind_conn_handle(&mut self, conn: ConnHandle) {
        self.driver.control.bind_conn(conn);
    }

    /// Endpoint connected — start the outbound request.
    pub fn on_connected(&mut self) {
        self.driver.kickoff();
    }

    /// Feed inbound response bytes. Consumes everything given, unless the
    /// connection has switched protocols (a genuine [`ProtocolUpgradeHandler`]
    /// installed via [`ClientWriter::upgrade`]) — see [`Self::take_handler`]
    /// for the older, h2c-Upgrade-specific handoff that instead reclaims the
    /// [`ClientHandler`] itself.
    pub fn receive_bytes(&mut self, data: &mut &[u8]) -> HttpResult<()> {
        if let Some(err) = self.driver.fatal.clone() {
            *data = &[];
            return Err(err);
        }
        if self.driver.state == ParseState::Upgraded {
            self.feed_upgraded(data);
            return Ok(());
        }
        if matches!(self.driver.state, ParseState::Idle | ParseState::Done) {
            *data = &[];
            return Ok(());
        }
        let consumed = self.scanner.push(data, &mut self.driver);
        *data = &data[consumed..];
        if self.take_upgrade() {
            self.feed_upgraded(data);
            return self.driver.take_error();
        }
        if self.driver.fatal.is_some() || self.driver.state == ParseState::Done {
            *data = &[];
        }
        self.driver.take_error()
    }

    /// Install a pending upgrade handler, if the app installed one from
    /// within [`ClientHandler::switching_protocols`] during the last
    /// [`Self::receive`] call.
    fn take_upgrade(&mut self) -> bool {
        if let Some(up) = self.driver.pending_upgrade.take() {
            self.driver.upgraded = Some(up);
            self.driver.state = ParseState::Upgraded;
            true
        } else {
            false
        }
    }

    fn feed_upgraded(&mut self, data: &mut &[u8]) {
        if self.driver.capsule_mode {
            if !data.is_empty() {
                match self.driver.capsule_parser.push(data) {
                    Ok(capsules) => {
                        if let Some(up) = self.driver.upgraded.as_mut() {
                            for c in capsules {
                                if c.ty == CAPSULE_DATAGRAM {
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
                        self.driver
                            .fail(HttpError::new(0, "malformed Capsule Protocol"));
                    }
                }
            } else if let Some(up) = self.driver.upgraded.as_mut() {
                up.writable(self.room);
                up.receive(data);
            }
        } else if let Some(up) = self.driver.upgraded.as_mut() {
            up.writable(self.room);
            up.receive(data);
        }
        *data = &[];
    }

    /// Connection EOF.
    pub fn close(&mut self) -> HttpResult<()> {
        if let Some(up) = self.driver.upgraded.as_mut() {
            up.closed();
            return Ok(());
        }
        if self.driver.state == ParseState::BodyUntilClose {
            self.driver.finish_response();
        } else if !matches!(self.driver.state, ParseState::Idle | ParseState::Done) {
            self.driver.report_failure(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed before the response completed".to_string(),
            );
            self.driver.fail(HttpError::new(0, "incomplete HTTP response"));
        }
        self.driver.take_error()
    }

    /// The transport failed: the handler is told, once, and what it was
    /// waiting to write is dropped.
    pub fn fail_transport(&mut self, err: &std::io::Error) {
        self.driver.report_failure(err.kind(), err.to_string());
        self.driver.close_connection = true;
        if self.driver.fatal.is_none() {
            self.driver.fatal = Some(HttpError::new(0, "transport failed"));
        }
    }

    /// Bytes queued for the peer, as one buffer, for a caller with no
    /// endpoint to hand them to: they are taken at once, so there is room
    /// again.
    pub fn take_outbound(&mut self) -> Vec<u8> {
        let mut out = self.driver.control.take_flat();
        if let Some(up) = self.driver.upgraded.as_mut() {
            out.extend(up.take_outbound());
        }
        out
    }

    /// Hand everything queued to `endpoint` without copying it, say how much
    /// it can take now, and see that a writer waiting for room is told.
    pub fn flush(&mut self, endpoint: &mut dyn Endpoint) {
        let mut waiting = false;
        if let Some(up) = self.driver.upgraded.as_mut() {
            up.writable(endpoint.write_room());
            let out = up.take_outbound();
            if !out.is_empty() {
                self.driver.control.push_small(&out);
            }
            waiting = up.wants_writable();
        }
        self.driver.control.flush_to_endpoint(endpoint);
        if waiting {
            // Woken as soon as the connection has room, to run the handler again.
            endpoint.on_write_ready(Some(Box::new(|endpoint| endpoint.poke_handler())));
        }
    }

    /// Reclaim the handler after a `101 Switching Protocols` response halted
    /// this codec (see [`crate::stream::ClientHandler::switching_protocols`]).
    /// The caller now owns the raw transport and any bytes this codec left
    /// unconsumed in the last `Self::receive` call.
    ///
    /// For h2c Upgrade only — a genuine [`ProtocolUpgradeHandler`] installed
    /// via [`ClientWriter::upgrade`] is instead driven internally by this
    /// codec (see `Self::receive`/[`Self::take_outbound`]) and needs no
    /// handoff at all.
    ///
    /// Panics if called twice, or before the handler has been installed —
    /// callers only ever call this once, right after observing the upgrade.
    pub fn take_handler(&mut self) -> H {
        self.driver.app.take().expect("handler already taken")
    }

    /// Whether the peer should be closed after flush.
    pub fn wants_close(&self) -> bool {
        self.driver.close_connection || self.driver.fatal.is_some()
    }
}

struct Driver<H: ClientHandler> {
    app: Option<H>,
    #[allow(dead_code)]
    limits: HttpLimits,
    secure: bool,
    state: ParseState,
    #[allow(dead_code)]
    stream_id: u64,
    version: HttpVersion,
    response_headers: Headers,
    /// Field name awaiting its value.
    pending_name: Option<String>,
    content_length: Option<u64>,
    body_received: u64,
    chunked: bool,
    body_started: bool,
    close_connection: bool,
    /// The handler has been told how the request ended: it is told once.
    settled: bool,
    /// The request side: what is queued for the peer and the room to queue
    /// more, shared with deferred writes.
    control: Arc<H1RequestControl>,
    fatal: Option<HttpError>,
    /// Set by [`ClientWriter::upgrade`] from within
    /// [`ClientHandler::switching_protocols`]; picked up by
    /// [`H1ClientCodec::take_upgrade`] right afterward.
    pending_upgrade: Option<Box<dyn ProtocolUpgradeHandler>>,
    /// Installed once an upgrade has been taken — the connection now
    /// belongs to it instead of ordinary HTTP/1.1 response framing.
    upgraded: Option<Box<dyn ProtocolUpgradeHandler>>,
    /// Whether the upgraded connection carries Capsule Protocol framing
    /// (`Capsule-Protocol: ?1` on the response, RFC 9297 §3.4) rather than
    /// a raw byte stream.
    capsule_mode: bool,
    capsule_parser: CapsuleParser,
}

impl<H: ClientHandler> Driver<H> {
    fn new(handler: H, limits: HttpLimits, secure: bool) -> Self {
        Self {
            app: Some(handler),
            limits,
            secure,
            state: ParseState::Idle,
            stream_id: 1,
            version: HttpVersion::Http11,
            response_headers: Headers::new(),
            pending_name: None,
            content_length: None,
            body_received: 0,
            chunked: false,
            body_started: false,
            close_connection: false,
            settled: false,
            control: H1RequestControl::new(),
            fatal: None,
            pending_upgrade: None,
            upgraded: None,
            capsule_mode: false,
            capsule_parser: CapsuleParser::new(),
        }
    }

    fn take_error(&mut self) -> HttpResult<()> {
        match self.fatal.clone() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn fail(&mut self, err: HttpError) {
        if self.fatal.is_some() {
            return;
        }
        self.close_connection = true;
        self.report_failure(std::io::ErrorKind::InvalidData, err.to_string());
        self.fatal = Some(err);
    }

    /// Tell the handler the request failed, unless it already knows how the
    /// request ended or has not begun. What it was waiting to write is
    /// dropped with the request.
    fn report_failure(&mut self, kind: std::io::ErrorKind, message: String) {
        self.control.drop_writable();
        if self.settled || self.state == ParseState::Idle || self.app.is_none() {
            return;
        }
        self.settled = true;
        let err = std::io::Error::new(kind, message);
        self.with_app(|app, req| app.request_failed(req, &err));
    }

    fn fail_stop(&mut self, err: HttpError) -> Next {
        self.fail(err);
        Next::Stop
    }

    fn kickoff(&mut self) {
        if self.state != ParseState::Idle {
            return;
        }
        let mut app = self.app.take().expect("handler");
        {
            let mut view = UaView {
                control: &self.control,
                secure: self.secure,
                pending_upgrade: &mut self.pending_upgrade,
            };
            app.start(&mut view);
        }
        self.app = Some(app);
        self.state = ParseState::StatusLine;
    }

    fn with_app<R>(&mut self, f: impl FnOnce(&mut H, &mut UaView<'_>) -> R) -> R {
        let mut app = self.app.take().expect("handler");
        let mut view = UaView {
            control: &self.control,
            secure: self.secure,
            pending_upgrade: &mut self.pending_upgrade,
        };
        let r = f(&mut app, &mut view);
        self.app = Some(app);
        r
    }

    fn ensure_body_started(&mut self) {
        if !self.body_started {
            self.body_started = true;
            self.with_app(|app, req| app.start_response_body(req));
        }
    }

    fn finish_response(&mut self) {
        if self.state == ParseState::Done {
            return;
        }
        if self.body_started {
            self.with_app(|app, req| {
                app.end_response_body(req);
                app.response_complete(req);
            });
        } else {
            self.with_app(|app, req| app.response_complete(req));
        }
        self.state = ParseState::Done;
        self.settled = true;
        // The response is over: whatever was holding it back is too.
        self.control.hold_body(false, false);
    }

    /// Validate the completed response header block and decide what follows.
    fn end_response_headers(&mut self) -> Next {
        if let Some(conn) = self.response_headers.get("connection") {
            if conn
                .split(',')
                .any(|p| p.trim().eq_ignore_ascii_case("close"))
            {
                self.close_connection = true;
            }
        }

        let status = self.response_headers.status_code();
        if status == 101 {
            // Switching Protocols (RFC 9110 §15.2.2): unlike other 1xx
            // statuses, this ends HTTP/1.1 framing on the connection —
            // whatever follows belongs to the new protocol, not another
            // status line. Surface it and halt; the caller (which owns the
            // raw transport) takes it from here with whatever bytes this
            // scanner didn't consume. If the app installs a
            // `ProtocolUpgradeHandler` via `ClientWriter::upgrade`, this
            // codec keeps driving the connection itself (see
            // `H1ClientCodec::take_upgrade`) rather than handing off to the
            // caller the way the h2c-Upgrade-specific `switching_protocols`
            // observer does.
            let hdrs = self.response_headers.clone();
            self.capsule_mode = capsule::capsule_protocol_enabled(&hdrs);
            self.with_app(|app, req| app.switching_protocols(req, &hdrs));
            return Next::Stop;
        }
        if (100..200).contains(&status) {
            // Informational — never terminal. Surface it, discard it, and
            // keep reading on this same connection for the real final
            // status line (RFC 9110 §15.2: a 1xx MUST be followed by a
            // final response to the same request).
            let hdrs = self.response_headers.clone();
            self.with_app(|app, req| app.informational_response(req, &hdrs));
            if self.fatal.is_some() {
                return Next::Stop;
            }
            self.response_headers = Headers::new();
            self.state = ParseState::StatusLine;
            return Next::FirstLine;
        }

        self.chunked = false;
        self.content_length = None;
        if let Some(te) = self.response_headers.get("transfer-encoding") {
            if is_invalid_te(te) {
                return self.fail_stop(HttpError::new(0, "invalid Transfer-Encoding"));
            }
            if is_chunked_te(te) {
                self.chunked = true;
            }
        } else {
            // Same duplicate-Content-Length handling as the server side
            // (RFC 9112 §6.3): differing values are a framing error.
            let cl_parsed: Vec<Option<u64>> = self
                .response_headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("content-length"))
                .map(|h| parse_content_length(&h.value))
                .collect();
            if let Some(&first) = cl_parsed.first() {
                let Some(n) = first else {
                    return self.fail_stop(HttpError::new(0, "invalid Content-Length"));
                };
                if cl_parsed.iter().any(|&v| v != Some(n)) {
                    return self.fail_stop(HttpError::new(0, "conflicting Content-Length"));
                }
                self.content_length = Some(n);
            }
        }

        if status == 204 || status == 304 {
            self.content_length = Some(0);
            self.chunked = false;
        } else if self.control.method_is_head() {
            // Only HEAD suppresses a *response* body; `method_implies_no_body`
            // concerns request bodies and must not be used here.
            self.content_length = Some(0);
            self.chunked = false;
        }

        let hdrs = self.response_headers.clone();
        self.with_app(|app, req| app.response_headers(req, &hdrs));

        if self.fatal.is_some() {
            return Next::Stop;
        }

        if self.chunked {
            self.state = ParseState::BodyChunkedSize;
            return Next::ChunkSize;
        }
        match self.content_length {
            Some(0) => {
                self.finish_response();
                Next::Stop
            }
            Some(n) => {
                self.state = ParseState::Body;
                self.body_received = 0;
                Next::Body(n)
            }
            None => {
                self.state = ParseState::BodyUntilClose;
                Next::UntilClose
            }
        }
    }
}

impl<H: ClientHandler> H1Events for Driver<H> {
    fn method(&mut self, _value: &[u8]) -> Next {
        self.fail_stop(HttpError::new(0, "request-line on a client"))
    }

    fn request_target(&mut self, _value: &[u8]) -> Next {
        self.fail_stop(HttpError::new(0, "request-line on a client"))
    }

    fn http_version(&mut self, value: &[u8]) -> Next {
        let Some(v) = parse_version(value) else {
            return self.fail_stop(HttpError::new(0, "bad response version"));
        };
        self.version = v;
        self.control.set_version(v);
        Next::Continue
    }

    fn status_code(&mut self, value: &[u8]) -> Next {
        let s = std::str::from_utf8(value).unwrap_or("");
        let Ok(code) = s.parse::<u16>() else {
            return self.fail_stop(HttpError::new(0, "bad status code"));
        };
        self.response_headers.status(code);
        Next::Continue
    }

    fn reason_phrase(&mut self, _value: &[u8]) -> Next {
        Next::Continue
    }

    fn first_line_end(&mut self) -> Next {
        self.state = ParseState::Header;
        Next::Fields
    }

    fn header_name(&mut self, value: &[u8]) -> Next {
        let name: String = value.iter().map(|&b| b as char).collect();
        self.pending_name = Some(name);
        Next::Continue
    }

    fn header_value(&mut self, value: &[u8]) -> Next {
        let Some(name) = self.pending_name.take() else {
            return self.fail_stop(HttpError::new(0, "value without field name"));
        };
        // Trailers are accepted but not merged into the response header set.
        if self.state == ParseState::BodyChunkedTrailer {
            return Next::Continue;
        }
        let v: String = value.iter().map(|&b| b as char).collect();
        self.response_headers.add(name, v);
        Next::Continue
    }

    fn headers_end(&mut self) -> Next {
        if self.state == ParseState::BodyChunkedTrailer {
            self.finish_response();
            return Next::Stop;
        }
        self.end_response_headers()
    }

    fn chunk_size_line(&mut self, value: &[u8]) -> Next {
        let line: String = value.iter().map(|&b| b as char).collect();
        let semi = line.find(';');
        let size_str = semi.map(|i| &line[..i]).unwrap_or(&line).trim();
        let Ok(chunk_size) = usize::from_str_radix(size_str, 16) else {
            return self.fail_stop(HttpError::new(0, "bad chunk size"));
        };
        if chunk_size == 0 {
            self.state = ParseState::BodyChunkedTrailer;
            self.pending_name = None;
            return Next::Fields;
        }
        Next::ChunkBody(chunk_size as u64)
    }

    fn body_data(&mut self, value: &[u8]) -> Next {
        self.ensure_body_started();
        self.with_app(|app, req| app.response_body_content(req, value));
        self.body_received += value.len() as u64;
        Next::Continue
    }

    fn body_end(&mut self) -> Next {
        self.finish_response();
        Next::Stop
    }

    fn chunk_end(&mut self) -> Next {
        self.state = ParseState::BodyChunkedSize;
        Next::ChunkSize
    }

    fn too_long(&mut self) -> Next {
        self.fail_stop(HttpError::new(0, "response token too long"))
    }

    fn bad_syntax(&mut self, _what: &'static str) -> Next {
        self.fail_stop(HttpError::new(0, "malformed HTTP response"))
    }
}

/// The request side of one HTTP/1.x client message: what has been written
/// and not yet handed to the endpoint, how much more may be written, and
/// the writer waiting for room. Shared by the callbacks the codec makes and
/// by deferred writes through a [`ClientRequestHandle`].
pub(crate) struct H1RequestControl {
    conn: Mutex<ConnHandle>,
    shared: Mutex<H1RequestShared>,
}

struct H1RequestShared {
    out: OutQueue,
    /// How much may be queued in `out` before the next flush: what the
    /// endpoint could take at the last one.
    room: usize,
    /// Run once there is room to write more body.
    writable: Option<ClientWritableCallback>,
    /// A write-ready callback is registered with the endpoint for it.
    writable_armed: bool,
    headers: Option<Headers>,
    headers_sent: bool,
    chunked: bool,
    ended: bool,
    /// The handler has asked for the response body to be held back: the
    /// connection is not read until it asks for it again.
    body_paused: bool,
    method: String,
    version: HttpVersion,
}

impl H1RequestControl {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            // Runs tasks inline until the transport binds the real handle.
            conn: Mutex::new(ConnHandle::from_execute(Arc::new(|task| task()))),
            shared: Mutex::new(H1RequestShared {
                out: OutQueue::default(),
                room: WRITE_HIGH_WATER,
                writable: None,
                writable_armed: false,
                headers: None,
                headers_sent: false,
                chunked: false,
                ended: false,
                body_paused: false,
                method: String::new(),
                version: HttpVersion::Http11,
            }),
        })
    }

    fn bind_conn(&self, conn: ConnHandle) {
        *self.conn.lock().unwrap() = conn;
    }

    fn conn_handle(&self) -> ConnHandle {
        self.conn.lock().unwrap().clone()
    }

    fn set_version(&self, version: HttpVersion) {
        self.shared.lock().unwrap().version = version;
    }

    fn version(&self) -> HttpVersion {
        self.shared.lock().unwrap().version
    }

    fn method_is_head(&self) -> bool {
        self.shared.lock().unwrap().method.eq_ignore_ascii_case("HEAD")
    }

    fn push_small(&self, bytes: &[u8]) {
        self.shared.lock().unwrap().out.push_small(bytes);
    }

    /// Nothing more will be written, so nothing is waiting for room.
    fn drop_writable(&self) {
        self.shared.lock().unwrap().writable = None;
    }

    /// Everything queued, as one buffer, for a caller with no endpoint to
    /// hand it to: it is taken at once, so there is room again.
    fn take_flat(&self) -> Vec<u8> {
        let mut s = self.shared.lock().unwrap();
        let mut out = Vec::with_capacity(s.out.len());
        for part in s.out.take_parts() {
            out.extend_from_slice(&part);
        }
        s.room = WRITE_HIGH_WATER;
        out
    }

    fn set_headers(&self, mut headers: Headers, secure: bool) {
        let mut s = self.shared.lock().unwrap();
        if s.headers_sent {
            return;
        }
        if let Some(m) = headers.method() {
            s.method = m.to_string();
        }
        if !headers.contains(":scheme") {
            headers.add(":scheme", if secure { "https" } else { "http" });
        }
        s.chunked = headers
            .get("transfer-encoding")
            .map(is_chunked_te)
            .unwrap_or(false);
        s.headers = Some(headers);
    }

    fn start_body(&self) {
        Self::flush_request_headers(&mut self.shared.lock().unwrap());
    }

    fn body_content(&self, data: &mut Bytes) {
        let mut s = self.shared.lock().unwrap();
        if data.is_empty() {
            return;
        }
        if s.ended {
            // The request is over: nothing goes out and nothing waits.
            data.clear();
            return;
        }
        Self::flush_request_headers(&mut s);
        let room = s.room.saturating_sub(s.out.len());
        let n = data.len().min(room);
        if n == 0 {
            return;
        }
        let piece = data.split_to(n);
        if s.chunked {
            s.out.push_small(format!("{n:x}\r\n").as_bytes());
            s.out.push_bytes(piece);
            s.out.push_small(b"\r\n");
        } else {
            s.out.push_bytes(piece);
        }
    }

    fn on_writable(&self, callback: ClientWritableCallback) {
        self.shared.lock().unwrap().writable = Some(callback);
    }

    fn end_message(&self) {
        let mut s = self.shared.lock().unwrap();
        if s.ended {
            return;
        }
        Self::flush_request_headers(&mut s);
        if s.chunked {
            s.out.push_small(b"0\r\n\r\n");
            s.chunked = false;
        }
        s.ended = true;
        s.writable = None;
    }

    fn flush_request_headers(s: &mut H1RequestShared) {
        if s.headers_sent {
            return;
        }
        let headers = s.headers.take().unwrap_or_default();
        let method = headers.method().unwrap_or("GET");
        s.method = method.to_string();
        let path = headers.path().unwrap_or("/");
        let ver = s.version.as_str();
        let mut msg = format!("{method} {path} {ver}\r\n");

        let host = headers
            .get("host")
            .or_else(|| headers.get(":authority"))
            .unwrap_or("localhost");
        if !headers.contains("host") {
            msg.push_str(&format!("Host: {host}\r\n"));
        }
        for h in headers.iter() {
            if h.name.starts_with(':') {
                continue;
            }
            msg.push_str(&format!("{}: {}\r\n", h.name, h.value));
        }
        let has_cl = headers.contains("content-length");
        let has_te = headers.contains("transfer-encoding");
        if !has_cl && !has_te && !method_implies_no_body(method)
            && matches!(method, "POST" | "PUT" | "PATCH") {
                msg.push_str("Content-Length: 0\r\n");
            }
        msg.push_str("\r\n");
        s.out.push_small(msg.as_bytes());
        s.headers_sent = true;
    }

    /// Hand everything queued to `ep` without copying it, say how much it
    /// can take now, and see that a writer waiting for room is told.
    pub(crate) fn flush_to_endpoint(self: &Arc<Self>, ep: &mut dyn Endpoint) {
        let parts = {
            let mut s = self.shared.lock().unwrap();
            s.out.take_parts()
        };
        for part in parts {
            ep.send_bytes(part);
        }
        if self.shared.lock().unwrap().body_paused {
            ep.pause_read();
        } else {
            ep.resume_read();
        }
        self.arm_writable(ep);
    }

    /// Hold back the response body, or let it come again. The connection
    /// applies it when it next flushes; `now` applies it at once, for a
    /// caller that is not inside one of the connection's callbacks.
    fn hold_body(&self, paused: bool, now: bool) {
        self.shared.lock().unwrap().body_paused = paused;
        if now {
            self.conn_handle().with_endpoint(move |ep| {
                if paused {
                    ep.pause_read();
                } else {
                    ep.resume_read();
                }
            });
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
            let mut writer = DeferredRequestWriter { control: Arc::clone(self) };
            callback(&mut writer);
        }
    }

    /// The handle a handler uses to write after `start` returned, from any
    /// thread: the task runs on the connection's thread.
    fn handle(self: &Arc<Self>) -> ClientRequestHandle {
        let control = Arc::clone(self);
        ClientRequestHandle::from_runner(
            self.conn_handle(),
            Arc::new(move |task: ClientWriterTask| {
                let control = Arc::clone(&control);
                let conn = control.conn_handle();
                conn.execute(Box::new(move || {
                    let mut writer = DeferredRequestWriter { control: Arc::clone(&control) };
                    task(&mut writer);
                    let flush = Arc::clone(&control);
                    control.conn_handle().with_endpoint(move |ep| flush.flush_to_endpoint(ep));
                }));
            }),
        )
        .with_body_hold({
            let control = Arc::clone(self);
            Arc::new(move |paused| control.hold_body(paused, true))
        })
    }
}

/// The writer a deferred request task gets: it feeds the shared request
/// state, and the connection flushes it once the task returns.
struct DeferredRequestWriter {
    control: Arc<H1RequestControl>,
}

impl ClientWriter for DeferredRequestWriter {
    fn headers(&mut self, _headers: Headers) {}

    fn start_request_body(&mut self) {}

    fn body_content(&mut self, data: &mut Bytes) {
        self.control.body_content(data);
    }

    fn on_writable(&mut self, callback: ClientWritableCallback) {
        self.control.on_writable(callback);
    }

    fn end_message(&mut self) {
        self.control.end_message();
    }

    fn pause_body(&mut self) {
        self.control.hold_body(true, false);
    }

    fn resume_body(&mut self) {
        self.control.hold_body(false, false);
    }

    fn version(&self) -> HttpVersion {
        self.control.version()
    }

    fn conn_handle(&self) -> ConnHandle {
        self.control.conn_handle()
    }

    fn request_handle(&self) -> ClientRequestHandle {
        self.control.handle()
    }
}

struct UaView<'a> {
    control: &'a Arc<H1RequestControl>,
    secure: bool,
    pending_upgrade: &'a mut Option<Box<dyn ProtocolUpgradeHandler>>,
}

impl ClientWriter for UaView<'_> {
    fn headers(&mut self, headers: Headers) {
        self.control.set_headers(headers, self.secure);
    }

    fn start_request_body(&mut self) {
        self.control.start_body();
    }

    fn body_content(&mut self, data: &mut Bytes) {
        self.control.body_content(data);
    }

    fn on_writable(&mut self, callback: ClientWritableCallback) {
        self.control.on_writable(callback);
    }

    fn end_message(&mut self) {
        self.control.end_message();
    }

    fn upgrade(&mut self, handler: Box<dyn ProtocolUpgradeHandler>) -> bool {
        if self.pending_upgrade.is_some() {
            return false;
        }
        *self.pending_upgrade = Some(handler);
        true
    }

    fn pause_body(&mut self) {
        self.control.hold_body(true, false);
    }

    fn resume_body(&mut self) {
        self.control.hold_body(false, false);
    }

    fn version(&self) -> HttpVersion {
        self.control.version()
    }

    fn conn_handle(&self) -> ConnHandle {
        self.control.conn_handle()
    }

    fn request_handle(&self) -> ClientRequestHandle {
        self.control.handle()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Rec {
        status: u16,
        body: Vec<u8>,
        done: bool,
        informational: Vec<u16>,
    }

    struct GetHello {
        host: String,
        rec: Arc<Mutex<Rec>>,
    }

    impl ClientHandler for GetHello {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "GET");
            h.set(":path", "/");
            h.set("host", &self.host);
            request.headers(h);
            request.end_message();
        }

        fn informational_response(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
            self.rec
                .lock()
                .unwrap()
                .informational
                .push(headers.status_code());
        }

        fn response_headers(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
            self.rec.lock().unwrap().status = headers.status_code();
        }

        fn response_body_content(&mut self, _request: &mut dyn ClientWriter, data: &[u8]) {
            self.rec.lock().unwrap().body.extend_from_slice(data);
        }

        fn response_complete(&mut self, _request: &mut dyn ClientWriter) {
            self.rec.lock().unwrap().done = true;
        }
    }

    #[test]
    fn get_response_with_content_length() {
        let rec = Arc::new(Mutex::new(Rec::default()));
        let mut c = H1ClientCodec::new(
            GetHello {
                host: "ex.com".into(),
                rec: Arc::clone(&rec),
            },
            HttpLimits::default(),
            false,
        );
        c.on_connected();
        let req = String::from_utf8(c.take_outbound()).unwrap();
        assert!(req.starts_with("GET / HTTP/1.1\r\n"));
        assert!(
            req.to_ascii_lowercase().contains("host: ex.com\r\n"),
            "request was {req:?}"
        );

        let mut data: &[u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        c.receive_bytes(&mut data).unwrap();
        assert!(data.is_empty());
        let g = rec.lock().unwrap();
        assert_eq!(g.status, 200);
        assert_eq!(g.body, b"hello");
        assert!(g.done);
    }

    #[test]
    fn duplicate_conflicting_content_length_in_response_rejected() {
        let rec = Arc::new(Mutex::new(Rec::default()));
        let mut c = H1ClientCodec::new(
            GetHello {
                host: "ex.com".into(),
                rec: Arc::clone(&rec),
            },
            HttpLimits::default(),
            false,
        );
        c.on_connected();
        let _ = c.take_outbound();

        let mut data: &[u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!";
        assert!(c.receive_bytes(&mut data).is_err());
    }

    /// A `100 Continue` sent before the real response must not be delivered
    /// as the terminal response — the client keeps reading on the same
    /// connection for the actual final status line (RFC 9110 §15.2).
    #[test]
    fn informational_1xx_response_is_not_terminal() {
        let rec = Arc::new(Mutex::new(Rec::default()));
        let mut c = H1ClientCodec::new(
            GetHello {
                host: "ex.com".into(),
                rec: Arc::clone(&rec),
            },
            HttpLimits::default(),
            false,
        );
        c.on_connected();
        let _ = c.take_outbound();

        let mut data: &[u8] =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        c.receive_bytes(&mut data).unwrap();
        assert!(data.is_empty());

        let g = rec.lock().unwrap();
        assert_eq!(g.informational, vec![100]);
        assert_eq!(g.status, 200);
        assert_eq!(g.body, b"hello");
        assert!(g.done);
    }

    /// Same, but the 1xx and the real response arrive in separate `receive`
    /// calls — the discard-and-keep-reading state must survive that split.
    #[test]
    fn informational_1xx_split_across_receive_calls() {
        let rec = Arc::new(Mutex::new(Rec::default()));
        let mut c = H1ClientCodec::new(
            GetHello {
                host: "ex.com".into(),
                rec: Arc::clone(&rec),
            },
            HttpLimits::default(),
            false,
        );
        c.on_connected();
        let _ = c.take_outbound();

        let mut first: &[u8] = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
        c.receive_bytes(&mut first).unwrap();
        assert!(first.is_empty());
        assert_eq!(rec.lock().unwrap().informational, vec![103]);
        assert_eq!(rec.lock().unwrap().status, 0, "no terminal response yet");

        let mut second: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        c.receive_bytes(&mut second).unwrap();
        assert!(second.is_empty());

        let g = rec.lock().unwrap();
        assert_eq!(g.status, 200);
        assert_eq!(g.body, b"ok");
        assert!(g.done);
    }

    /// Records bytes handed to it via shared state so a test can inspect it
    /// after the handler itself has been moved into a `Box<dyn
    /// ProtocolUpgradeHandler>` and handed off to the codec.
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
    }

    struct UpgradingHandler {
        host: String,
        rec: Arc<Mutex<Rec>>,
        upgrade: Arc<Mutex<RecordingUpgrade>>,
    }

    impl ClientHandler for UpgradingHandler {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "GET");
            h.set(":path", "/chat");
            h.set("host", &self.host);
            h.set("upgrade", "example");
            h.set("connection", "Upgrade");
            request.headers(h);
            request.end_message();
        }

        fn switching_protocols(&mut self, request: &mut dyn ClientWriter, _headers: &Headers) {
            assert!(request.upgrade(Box::new(RecordingUpgradeHandler(Arc::clone(&self.upgrade)))));
        }

        fn response_headers(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
            self.rec.lock().unwrap().status = headers.status_code();
        }

        fn response_body_content(&mut self, _request: &mut dyn ClientWriter, data: &[u8]) {
            self.rec.lock().unwrap().body.extend_from_slice(data);
        }

        fn response_complete(&mut self, _request: &mut dyn ClientWriter) {
            self.rec.lock().unwrap().done = true;
        }
    }

    /// End-to-end through [`H1ClientCodec`]: a `101` response whose handler
    /// calls `ClientWriter::upgrade` hands subsequent connection bytes to
    /// the installed [`ProtocolUpgradeHandler`] instead of parsing them as
    /// more HTTP/1.1 — and that handler's own outbound bytes come back out
    /// through [`H1ClientCodec::take_outbound`].
    #[test]
    fn switching_protocols_installs_upgrade_handler_and_relays_bytes() {
        let rec = Arc::new(Mutex::new(Rec::default()));
        let upgrade = Arc::new(Mutex::new(RecordingUpgrade {
            outbound: b"pong".to_vec(),
            ..Default::default()
        }));
        let mut c = H1ClientCodec::new(
            UpgradingHandler {
                host: "ex.com".into(),
                rec: Arc::clone(&rec),
                upgrade: Arc::clone(&upgrade),
            },
            HttpLimits::default(),
            false,
        );
        c.on_connected();
        let _ = c.take_outbound();

        let mut response: &[u8] =
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: example\r\nConnection: Upgrade\r\n\r\nextra";
        c.receive_bytes(&mut response).unwrap();
        assert!(response.is_empty(), "the whole response head, plus the trailing extra bytes, must be consumed");
        assert_eq!(upgrade.lock().unwrap().received, b"extra", "bytes left over after the 101 head belong to the upgrade handler");

        // The app-level `ClientHandler` never sees a terminal response for
        // this request — only `switching_protocols` fired.
        assert_eq!(rec.lock().unwrap().status, 0);
        assert!(!rec.lock().unwrap().done);

        // Bytes queued by the upgrade handler must be flushed through the
        // codec's own `take_outbound`.
        assert_eq!(c.take_outbound(), b"pong");

        let mut more: &[u8] = b" more bytes belong to the upgraded protocol";
        c.receive_bytes(&mut more).unwrap();
        assert!(more.is_empty());
        assert_eq!(upgrade.lock().unwrap().received, b"extra more bytes belong to the upgraded protocol");

        assert!(!upgrade.lock().unwrap().closed);
        c.close().unwrap();
        assert!(upgrade.lock().unwrap().closed, "connection EOF must reach the upgrade handler, not be treated as an incomplete HTTP response");
    }
}

// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! H1 [`ProtocolHandler`](hopf_core::ProtocolHandler) on one TCP/TLS Endpoint.

use std::sync::Arc;

use hopf_core::{Endpoint, LoopBuf, ProtocolHandler};

use crate::limits::HttpLimits;
use crate::stream::{
    ClientHandler, ClientHandlerFactory, HttpRole, ServerHandler, ServerHandlerFactory,
};

use super::client_codec::H1ClientCodec;
use super::over_ring;
use super::server_codec::H1ServerCodec;
use super::session_client_codec::H1SessionClientCodec;

/// HTTP/1.x engine for one transport Endpoint (listen or dial).
///
/// Serializes [`crate::stream::HttpStream`]s on the pipe. Role selects which
/// codec face is active. Server and client are peers — neither is the product centre.
pub struct H1Endpoint {
    role: HttpRole,
    server: Option<H1ServerCodec<Box<dyn ServerHandler>>>,
    client: Option<H1ClientCodec<Box<dyn ClientHandler>>>,
    session: Option<H1SessionClientCodec>,
    #[allow(dead_code)] // keep-alive / next Stream (H2-shaped) later
    server_factory: Option<Arc<dyn ServerHandlerFactory>>,
    #[allow(dead_code)]
    client_factory: Option<Arc<dyn ClientHandlerFactory>>,
    #[allow(dead_code)]
    limits: HttpLimits,
    secure: bool,
    /// Next stream id (odd for client-initiated, matching H2/H3 habit).
    #[allow(dead_code)]
    next_stream_id: u64,
}

impl H1Endpoint {
    /// Server role on a bound (or dialed) Endpoint — receives requests.
    pub fn server(
        factory: Arc<dyn ServerHandlerFactory>,
        limits: HttpLimits,
        secure: bool,
    ) -> Self {
        let handler = factory.create_handler();
        Self {
            role: HttpRole::Server,
            server: Some(H1ServerCodec::new(handler, limits, secure)),
            client: None,
            session: None,
            server_factory: Some(factory),
            client_factory: None,
            limits,
            secure,
            next_stream_id: 1,
        }
    }

    /// Client role on a dialed (or bound) Endpoint — sends requests.
    pub fn client(
        factory: Arc<dyn ClientHandlerFactory>,
        limits: HttpLimits,
        secure: bool,
    ) -> Self {
        let handler = factory.create_handler();
        let mut codec = H1ClientCodec::new(handler, limits, secure);
        codec.set_stream_id(1);
        Self {
            role: HttpRole::Client,
            server: None,
            client: Some(codec),
            session: None,
            server_factory: None,
            client_factory: Some(factory),
            limits,
            secure,
            next_stream_id: 1,
        }
    }

    fn bind_server_handle(&mut self, endpoint: &dyn Endpoint) {
        if let Some(codec) = self.server.as_mut() {
            codec.bind_conn_handle(endpoint.handle());
            codec.bind_connection_info(endpoint);
        }
    }

    fn bind_client_handle(&mut self, endpoint: &dyn Endpoint) {
        if let Some(codec) = self.client.as_mut() {
            codec.bind_conn_handle(endpoint.handle());
        }
    }

    fn flush_server(&mut self, endpoint: &mut dyn Endpoint) {
        if let Some(codec) = self.server.as_mut() {
            codec.flush(endpoint);
            if codec.wants_close() {
                endpoint.close();
            }
        }
    }

    /// Client role using the Gumdrop-shaped [`HttpRequest`](crate::HttpRequest) session API.
    pub(crate) fn client_session(codec: H1SessionClientCodec, limits: HttpLimits, secure: bool) -> Self {
        Self {
            role: HttpRole::Client,
            server: None,
            client: None,
            session: Some(codec),
            server_factory: None,
            client_factory: None,
            limits,
            secure,
            next_stream_id: 1,
        }
    }

    fn flush_client(&mut self, endpoint: &mut dyn Endpoint) {
        if let Some(codec) = self.client.as_mut() {
            codec.flush(endpoint);
            if codec.wants_close() {
                endpoint.close();
            }
        }
        if let Some(codec) = self.session.as_mut() {
            let out = codec.take_outbound();
            if !out.is_empty() {
                endpoint.send(&out);
            }
            // Renew on outbound progress (request bytes just went out) and
            // on inbound progress (this flush follows a `receive()` that
            // fed the parser) alike — `touch_stage_timer` itself is a no-op
            // when no request is in flight.
            codec.arm_writable(endpoint);
            codec.touch_stage_timer(endpoint);
            if codec.wants_close() {
                endpoint.close();
            }
        }
    }

    fn kickoff_client(&mut self, endpoint: &mut dyn Endpoint) {
        if let Some(codec) = self.client.as_mut() {
            codec.on_connected();
            codec.flush(endpoint);
        }
        if let Some(codec) = self.session.as_mut() {
            codec.on_connected(endpoint.handle());
            let out = codec.take_outbound();
            if !out.is_empty() {
                endpoint.send(&out);
            }
            codec.arm_writable(endpoint);
            codec.touch_stage_timer(endpoint);
        }
    }
}

impl ProtocolHandler for H1Endpoint {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        self.bind_server_handle(endpoint);
        self.bind_client_handle(endpoint);
        // Plaintext dial: send the request now. TLS dial waits for
        // `security_established` so application data is not queued mid-handshake.
        if self.role == HttpRole::Client && !self.secure {
            self.kickoff_client(endpoint);
        }
    }

    fn security_established(
        &mut self,
        endpoint: &mut dyn Endpoint,
        info: &hopf_core::SecurityInfo,
    ) {
        self.bind_server_handle(endpoint);
        self.bind_client_handle(endpoint);
        if self.role == HttpRole::Client && self.secure {
            if let Some(codec) = self.session.as_mut() {
                codec.notify_security_established(info);
            }
            self.kickoff_client(endpoint);
        }
    }

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut LoopBuf) {
        self.bind_server_handle(endpoint);
        match self.role {
            HttpRole::Server => {
                if let Some(codec) = self.server.as_mut() {
                    codec.set_write_room(endpoint.write_room());
                    let _ = over_ring(buf, |data| codec.receive_bytes(data));
                }
                self.flush_server(endpoint);
            }
            HttpRole::Client => {
                if let Some(codec) = self.client.as_mut() {
                    codec.set_write_room(endpoint.write_room());
                    let _ = over_ring(buf, |data| codec.receive_bytes(data));
                }
                if let Some(codec) = self.session.as_mut() {
                    let _ = over_ring(buf, |data| codec.receive_bytes(data));
                }
                self.flush_client(endpoint);
            }
        }
    }

    fn disconnected(&mut self, endpoint: &mut dyn Endpoint) {
        match self.role {
            HttpRole::Server => {
                if let Some(codec) = self.server.as_mut() {
                    let _ = codec.close();
                }
                self.flush_server(endpoint);
            }
            HttpRole::Client => {
                if let Some(codec) = self.client.as_mut() {
                    let _ = codec.close();
                }
                if let Some(codec) = self.session.as_mut() {
                    let _ = codec.close();
                }
                self.flush_client(endpoint);
            }
        }
    }

    fn error(&mut self, endpoint: &mut dyn Endpoint, err: &std::io::Error) {
        if let Some(codec) = self.client.as_mut() {
            codec.fail_transport(err);
        }
        if let Some(codec) = self.session.as_mut() {
            codec.fail_transport(std::io::Error::new(err.kind(), err.to_string()));
        }
        endpoint.close();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use hopf_core::testing::Peer;

    use super::*;
    use crate::client::api::{
        HttpClientSessionHandle, HttpConnectionHandler, HttpRequest, HttpResponseHandler,
    };
    use crate::h1::session_client_codec::H1SessionConfig;

    struct Ignore;

    impl HttpResponseHandler for Ignore {
        fn ok(&mut self, _status: u16) {}
        fn error(&mut self, _status: u16) {}
        fn header(&mut self, _name: &str, _value: &str) {}
        fn response_body_content(&mut self, _data: &[u8]) {}
        fn close(&mut self) {}
        fn failed(&mut self, _err: std::io::Error) {}
    }

    /// Opens an upload and keeps hold of the request and the connection handle.
    struct Upload(Arc<Mutex<Option<(HttpRequest, hopf_core::ConnHandle)>>>);

    impl HttpConnectionHandler for Upload {
        fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
            let mut req = session.post("/upload");
            req.start_request_body(Box::new(Ignore)).unwrap();
            *self.0.lock().unwrap() = Some((req, session.conn_handle().unwrap()));
        }
    }

    /// A body writer that is told to carry on has to be told when the
    /// connection has taken what it wrote, not when the bytes are merely
    /// handed to the connection's buffer. Otherwise a writer that goes again
    /// on every callback outruns a slow peer and overflows that buffer.
    #[test]
    fn body_writable_fires_when_the_output_is_drained_not_when_it_is_handed_over() {
        let slot = Arc::new(Mutex::new(None));
        let config = Arc::new(H1SessionConfig {
            host: "ex.com".into(),
            port: 80,
            limits: HttpLimits::default(),
            secure: false,
            handler: Mutex::new(Some(Box::new(Upload(Arc::clone(&slot))))),
            stage: Duration::ZERO,
        });
        let codec = H1SessionClientCodec::new(config);
        let mut peer = Peer::connect(H1Endpoint::client_session(codec, HttpLimits::default(), false), |_| false);
        let (mut req, handle) = slot.lock().unwrap().take().expect("connected");

        let body = vec![b'x'; 300 * 1024];
        let accepted = req.request_body_content(&body).unwrap();
        assert!(accepted > 0 && accepted < body.len(), "a short write, got {accepted}");
        let writable = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&writable);
        req.on_body_writable(Box::new(move || flag.store(true, Ordering::SeqCst))).unwrap();

        handle.poke();
        let sent = peer.run("");
        assert!(sent.len() >= accepted, "the body went out");
        assert!(!writable.load(Ordering::SeqCst), "handed over, not yet drained");

        peer.drain();
        assert!(writable.load(Ordering::SeqCst), "told once the output drained");
        assert_eq!(req.request_body_content(&body[accepted..]).unwrap().min(1), 1, "room again");
    }

    // -- server response backpressure ------------------------------------

    use hopf_core::{Bytes, WRITE_HIGH_WATER};

    use crate::stream::{ServerHandler, ServerHandlerFactory, ServerWriter};
    use crate::Headers;

    /// What a [`Responder`] does with the request it is given.
    #[derive(Clone)]
    enum Reply {
        /// A body of this many bytes, through `write_body`.
        Body(usize),
        /// The first block of a body, then a wait for room that sets the flag.
        WaitsForRoom(Arc<AtomicBool>, Arc<Mutex<Option<std::sync::Weak<()>>>>),
        /// An empty write, then a short chunked body.
        EmptyThenShort,
    }

    struct Responder {
        reply: Reply,
        method: String,
        aborted: Arc<AtomicBool>,
        taken: Arc<Mutex<Option<usize>>>,
    }

    impl ServerHandler for Responder {
        fn headers(&mut self, response: &mut dyn ServerWriter, headers: &Headers) {
            self.method = headers.method().unwrap_or("GET").to_string();
            let mut h = Headers::new();
            h.status(200);
            match &self.reply {
                Reply::Body(len) => {
                    if self.method != "HEAD" {
                        h.set("content-length", len.to_string());
                    }
                    response.headers(h);
                    let body: Vec<u8> = (0..*len).map(|i| (i % 251) as u8).collect();
                    let mut body = Bytes::from(body);
                    if self.method == "HEAD" {
                        response.body_content(&mut body);
                        *self.taken.lock().unwrap() = Some(body.len());
                        response.end_message();
                    } else {
                        crate::write_body(response, body);
                    }
                }
                Reply::WaitsForRoom(flag, owned) => {
                    h.set("content-length", "1000000");
                    response.headers(h);
                    let mut block = Bytes::from(vec![1u8; 100_000]);
                    response.body_content(&mut block);
                    assert!(!block.is_empty(), "only part of it fits");
                    let flag = Arc::clone(flag);
                    // Only the callback owns this.
                    let token = Arc::new(());
                    *owned.lock().unwrap() = Some(Arc::downgrade(&token));
                    response.on_writable(Box::new(move |_| {
                        let _held = &token;
                        flag.store(true, Ordering::SeqCst);
                    }));
                    assert!(!self.reply_flag_set(), "not from inside the call that registers it");
                }
                Reply::EmptyThenShort => {
                    response.headers(h);
                    response.body_content(&mut Bytes::new());
                    response.body_content(&mut Bytes::from_static(b"hello"));
                    response.end_message();
                }
            }
        }

        fn request_complete(&mut self, _response: &mut dyn ServerWriter) {}

        fn aborted(&mut self, _response: &mut dyn ServerWriter, _err: &std::io::Error) {
            self.aborted.store(true, Ordering::SeqCst);
        }
    }

    impl Responder {
        fn reply_flag_set(&self) -> bool {
            match &self.reply {
                Reply::WaitsForRoom(flag, _) => flag.load(Ordering::SeqCst),
                _ => false,
            }
        }
    }

    struct Replies {
        reply: Reply,
        aborted: Arc<AtomicBool>,
        taken: Arc<Mutex<Option<usize>>>,
    }

    impl ServerHandlerFactory for Replies {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(Responder {
                reply: self.reply.clone(),
                method: String::new(),
                aborted: Arc::clone(&self.aborted),
                taken: Arc::clone(&self.taken),
            })
        }
    }

    fn responder(reply: Reply) -> (Peer<H1Endpoint>, Arc<AtomicBool>, Arc<Mutex<Option<usize>>>) {
        let aborted = Arc::new(AtomicBool::new(false));
        let taken = Arc::new(Mutex::new(None));
        let factory = Arc::new(Replies {
            reply,
            aborted: Arc::clone(&aborted),
            taken: Arc::clone(&taken),
        });
        let peer = Peer::connect(H1Endpoint::server(factory, HttpLimits::default(), false), |_| false);
        (peer, aborted, taken)
    }

    const GET: &str = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

    /// A response bigger than the connection will hold goes out a part at a
    /// time, as the peer takes what it was sent: nothing is queued beyond
    /// the room, and nothing is lost.
    #[test]
    fn a_response_larger_than_the_room_goes_out_as_the_peer_takes_it() {
        const LEN: usize = 300_000;
        let (mut peer, _, _) = responder(Reply::Body(LEN));
        peer.write_and_receive_once(GET.as_bytes());
        let mut wire = peer.take_bytes();
        assert!(
            wire.len() <= WRITE_HIGH_WATER,
            "{} bytes queued with room for {WRITE_HIGH_WATER}",
            wire.len()
        );
        let mut turns = 0;
        loop {
            let head_end = wire.windows(4).position(|w| w == b"\r\n\r\n");
            if head_end.is_some_and(|at| wire.len() >= at + 4 + LEN) {
                break;
            }
            turns += 1;
            assert!(turns < 100, "the response stopped at {} bytes", wire.len());
            peer.drain();
            let more = peer.take_bytes();
            assert!(more.len() <= WRITE_HIGH_WATER, "{} bytes in one turn", more.len());
            wire.extend_from_slice(&more);
        }
        let at = wire.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(wire.len() - at, LEN);
        assert!(wire[at..].iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
        assert!(turns > 3, "went out in {turns} turns");
    }

    /// The callback does not run from inside the call that registers it, nor
    /// before the peer has taken what was sent, and runs once after.
    #[test]
    fn a_writable_callback_waits_for_room_and_runs_once() {
        let flag = Arc::new(AtomicBool::new(false));
        let (mut peer, _, _) = responder(Reply::WaitsForRoom(Arc::clone(&flag), Arc::default()));
        peer.write_and_receive_once(GET.as_bytes());
        assert!(!flag.load(Ordering::SeqCst), "waits until the output has drained");
        peer.drain();
        assert!(flag.load(Ordering::SeqCst), "told once there is room");
    }

    /// When the connection goes, a callback still waiting is dropped, so
    /// whatever it owns is released, and the handler is told.
    #[test]
    fn a_connection_that_closes_drops_the_writable_callback_and_tells_the_handler() {
        let flag = Arc::new(AtomicBool::new(false));
        let owned = Arc::new(Mutex::new(None));
        let (mut peer, aborted, _) = responder(Reply::WaitsForRoom(Arc::clone(&flag), Arc::clone(&owned)));
        peer.write_and_receive_once(GET.as_bytes());
        let token = owned.lock().unwrap().clone().expect("registered");
        assert!(token.upgrade().is_some(), "the callback holds it");
        peer.disconnect();
        assert!(aborted.load(Ordering::SeqCst), "the handler was told");
        assert!(token.upgrade().is_none(), "the callback was dropped");
        assert!(!flag.load(Ordering::SeqCst), "and never run");
    }

    /// An empty write is nothing: in particular it is not the zero-length
    /// chunk that ends a chunked body.
    #[test]
    fn an_empty_write_is_not_the_end_of_a_chunked_body() {
        let (mut peer, _, _) = responder(Reply::EmptyThenShort);
        let wire = peer.run(GET);
        let body = &wire[wire.find("\r\n\r\n").unwrap() + 4..];
        assert_eq!(body, "5\r\nhello\r\n0\r\n\r\n");
    }

    /// A response to HEAD has no body, and what the handler offers is
    /// consumed so that it is not left waiting for room.
    #[test]
    fn a_head_response_consumes_the_body_it_is_offered() {
        let (mut peer, _, taken) = responder(Reply::Body(1000));
        let wire = peer.run("HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(wire.ends_with("\r\n\r\n"), "{wire:?}");
        assert_eq!(*taken.lock().unwrap(), Some(0));
    }

    // -- client request backpressure -------------------------------------

    use crate::stream::{write_request_body, ClientHandler, ClientHandlerFactory, ClientWriter};

    /// What a [`Uploader`] saw of its request.
    #[derive(Default)]
    struct Fate {
        failed: Vec<std::io::ErrorKind>,
        completed: u32,
        /// Dropped when the callback waiting for room is.
        token: Option<std::sync::Weak<()>>,
    }

    /// Writes `len` bytes of body, all handed over at once, with the length
    /// in `Content-Length`.
    struct Uploader {
        len: usize,
        fate: Arc<Mutex<Fate>>,
    }

    impl ClientHandler for Uploader {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "POST");
            h.set(":path", "/up");
            h.set("host", "localhost");
            h.set("content-length", self.len.to_string());
            request.headers(h);
            request.start_request_body();
            let token = Arc::new(());
            self.fate.lock().unwrap().token = Some(Arc::downgrade(&token));
            let mut body = Bytes::from(vec![b'u'; self.len]);
            request.body_content(&mut body);
            if body.is_empty() {
                request.end_message();
            } else {
                request.on_writable(Box::new(move |request| {
                    let _held = token;
                    write_request_body(request, body);
                }));
            }
        }
        fn response_headers(&mut self, _: &mut dyn ClientWriter, _: &Headers) {}
        fn response_complete(&mut self, _: &mut dyn ClientWriter) {
            self.fate.lock().unwrap().completed += 1;
        }
        fn request_failed(&mut self, _: &mut dyn ClientWriter, err: &std::io::Error) {
            self.fate.lock().unwrap().failed.push(err.kind());
        }
    }

    struct UploaderFactory {
        len: usize,
        fate: Arc<Mutex<Fate>>,
    }

    impl ClientHandlerFactory for UploaderFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(Uploader { len: self.len, fate: Arc::clone(&self.fate) })
        }
    }

    fn uploader(len: usize) -> (Peer<H1Endpoint>, Arc<Mutex<Fate>>) {
        let fate = Arc::new(Mutex::new(Fate::default()));
        let factory = Arc::new(UploaderFactory { len, fate: Arc::clone(&fate) });
        let peer = Peer::connect(H1Endpoint::client(factory, HttpLimits::default(), false), |_| false);
        (peer, fate)
    }

    /// A body larger than the connection will take is written as it takes
    /// it, in pieces no larger than its room, and arrives whole.
    #[test]
    fn a_request_body_is_written_as_the_connection_takes_it() {
        let len = 5 * WRITE_HIGH_WATER + 123;
        let (mut peer, fate) = uploader(len);

        let mut wire = peer.take_bytes();
        let head_end = wire.windows(4).position(|w| w == b"\r\n\r\n").expect("headers") + 4;
        let mut rounds = 1;
        assert!(wire.len() <= WRITE_HIGH_WATER, "more than the room: {}", wire.len());
        while wire.len() < head_end + len {
            peer.drain();
            let more = peer.take_bytes();
            assert!(!more.is_empty(), "no progress after {} bytes", wire.len());
            assert!(more.len() <= WRITE_HIGH_WATER, "more than the room: {}", more.len());
            wire.extend(more);
            rounds += 1;
        }
        assert!(rounds >= 5, "{rounds} rounds");
        assert_eq!(wire.len(), head_end + len);
        assert!(wire[head_end..].iter().all(|&b| b == b'u'));
        assert!(fate.lock().unwrap().failed.is_empty());
    }

    /// A request that fails while it waits for room is reported once, and
    /// what it was waiting to run is dropped without running.
    #[test]
    fn a_request_that_fails_waiting_for_room_drops_its_callback_and_is_reported() {
        let (mut peer, fate) = uploader(4 * WRITE_HIGH_WATER);
        let token = fate.lock().unwrap().token.clone().expect("the handler started");
        assert!(token.upgrade().is_some(), "the callback holds it");

        peer.fail(&std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset"));

        assert_eq!(fate.lock().unwrap().failed, [std::io::ErrorKind::ConnectionReset]);
        assert!(token.upgrade().is_none(), "the callback was dropped");
    }

    /// The same when the peer closes the connection under it.
    #[test]
    fn a_request_cut_off_by_the_peer_closing_is_reported_once() {
        let (mut peer, fate) = uploader(4 * WRITE_HIGH_WATER);
        peer.disconnect();
        assert_eq!(fate.lock().unwrap().failed, [std::io::ErrorKind::UnexpectedEof]);
        assert_eq!(fate.lock().unwrap().completed, 0);
    }

    /// Pauses the response body on each piece and records what it saw.
    struct PausingResponse {
        seen: Arc<Mutex<Vec<String>>>,
        slot: Arc<Mutex<Option<crate::stream::ClientRequestHandle>>>,
    }

    impl ClientHandler for PausingResponse {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "GET");
            h.set(":path", "/");
            h.set("host", "localhost");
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
        slot: Arc<Mutex<Option<crate::stream::ClientRequestHandle>>>,
    }

    impl ClientHandlerFactory for PausingResponseFactory {
        fn create_handler(&self) -> Box<dyn ClientHandler> {
            Box::new(PausingResponse { seen: Arc::clone(&self.seen), slot: Arc::clone(&self.slot) })
        }
    }

    /// A paused response body stops the connection being read, which is what
    /// holds the server back through TCP's own window; what it sends meanwhile
    /// waits, and is delivered once the body is resumed.
    #[test]
    fn a_paused_response_body_stops_the_connection_being_read() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let slot = Arc::new(Mutex::new(None));
        let factory = Arc::new(PausingResponseFactory { seen: Arc::clone(&seen), slot: Arc::clone(&slot) });
        let mut peer = Peer::connect(H1Endpoint::client(factory, HttpLimits::default(), false), |_| false);
        let handle = slot.lock().unwrap().take().expect("start parked the request handle");

        peer.run("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabc");
        assert_eq!(*seen.lock().unwrap(), ["abc"]);
        assert!(peer.is_read_paused(), "the connection is not read while paused");

        peer.run("def");
        assert_eq!(*seen.lock().unwrap(), ["abc"], "what follows waits to be read");

        handle.resume_body();
        peer.pump();
        assert_eq!(*seen.lock().unwrap(), ["abc", "def", "complete"]);
        assert!(!peer.is_read_paused(), "reading starts again once the response is over");
    }
}

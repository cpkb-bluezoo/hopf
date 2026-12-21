// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! HTTP/3 server connection and request-stream adapters.

use crate::fasthash::FastMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use hopf_core::{Bytes, ConnHandle, Endpoint, LoopBuf, ProtocolHandler};
use hopf_quic::{
    listen_quic_hooks, DatagramDecode, QuicConnApi, QuicConnection, QuicDriverHandle,
    QuicListenHooksConfig, QuicServerConfig, StreamId, StreamKey,
};

use crate::priority::PriorityParams;
use crate::stream::{
    ProtocolUpgradeHandler, ServerHandler, ServerHandlerFactory, ServerResponseHandle, ServerWriter,
    WritableCallback,
};
use crate::tunnel::stream_handle;
use crate::{Headers, HttpLimits};

use super::response::{ArcH3ResponseControl, H3ResponseControl, H3ServerSink, H3SessionWriter};
use super::{datagram, frame, message_body, qpack, stream_phase, H3FrameHandler, H3Parser};

/// HTTP/3 connection state installed in the QUIC hooks driver.
pub struct H3ServerConnection {
    factory: Arc<dyn ServerHandlerFactory>,
    limits: HttpLimits,
    peer_state: Arc<Mutex<H3PeerState>>,
    /// The control stream's `QuicConnApi` key, saved from `connected()` so
    /// `disconnecting()` can write a final GOAWAY on the same stream.
    control_stream_key: Option<StreamKey>,
    /// The real QUIC stream id of the most recently accepted
    /// client-initiated bidirectional stream — `accept_bi`'s `stream_id`
    /// parameter, saved for `disconnecting`'s GOAWAY.
    last_accepted_bi_stream: Arc<AtomicU64>,
    /// Whether any client-initiated bidirectional stream has been accepted
    /// yet — `last_accepted_bi_stream` reads 0 both before the first
    /// accept and after accepting the (legitimate) first stream id 0, so
    /// this disambiguates "nothing accepted" from "accepted stream 0".
    has_accepted_bi_stream: Arc<AtomicBool>,
    qpack: Arc<qpack::H3Qpack>,
    qpack_encoder_stream_key: Option<StreamKey>,
    qpack_decoder_stream_key: Option<StreamKey>,
}

impl H3ServerConnection {
    /// Create an HTTP/3 server connection.
    pub fn new(factory: Arc<dyn ServerHandlerFactory>, limits: HttpLimits) -> Self {
        Self {
            factory,
            limits,
            peer_state: Arc::new(Mutex::new(H3PeerState::default())),
            control_stream_key: None,
            last_accepted_bi_stream: Arc::new(AtomicU64::new(0)),
            has_accepted_bi_stream: Arc::new(AtomicBool::new(false)),
            qpack: Arc::new(qpack::H3Qpack::new()),
            qpack_encoder_stream_key: None,
            qpack_decoder_stream_key: None,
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

impl QuicConnection for H3ServerConnection {
    fn connected(&mut self, api: &mut dyn QuicConnApi) {
        if let Some(stream) = api.open_uni() {
            let mut bytes = vec![0x00]; // control stream type
            frame::write_settings(
                &mut bytes,
                qpack::MAX_TABLE_CAPACITY as u64,
                0, // SETTINGS_QPACK_BLOCKED_STREAMS — non-blocking encoder
                frame::DEFAULT_MAX_FIELD_SECTION_SIZE,
            );
            api.write(stream, &bytes);
            self.control_stream_key = Some(stream);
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
    }

    fn accept_bi(&mut self, stream_id: StreamId) -> Box<dyn ProtocolHandler> {
        self.last_accepted_bi_stream
            .store(stream_id.as_u64(), Ordering::SeqCst);
        self.has_accepted_bi_stream.store(true, Ordering::SeqCst);
        Box::new(H3RequestStream::new(
            Arc::clone(&self.factory),
            self.limits,
            stream_id.as_u64(),
            Arc::clone(&self.qpack),
            Arc::clone(&self.peer_state),
        ))
    }

    /// Send a final GOAWAY on the control stream, announcing the last
    /// client-initiated stream this connection will have processed (RFC
    /// 9114 §5.2), before the driver tears everything down. Not a true
    /// graceful drain — in-flight streams are still abandoned — but tells
    /// the peer not to expect responses to anything opened after this.
    fn disconnecting(&mut self, api: &mut dyn QuicConnApi) {
        let Some(key) = self.control_stream_key else {
            return;
        };
        if !self.has_accepted_bi_stream.load(Ordering::SeqCst) {
            return; // nothing accepted yet; no meaningful last-stream-id to announce
        }
        let last_stream_id = self.last_accepted_bi_stream.load(Ordering::SeqCst);
        let mut bytes = Vec::new();
        frame::write_goaway(&mut bytes, last_stream_id);
        api.write(key, &bytes);
    }

    fn accept_uni(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
        Box::new(H3UniStream::new(
            Arc::clone(&self.peer_state),
            Arc::clone(&self.qpack),
            false,
        ))
    }

    fn drive(&mut self, api: &mut dyn QuicConnApi) {
        self.flush_qpack(api);
    }

    fn decode_datagram(&mut self, data: &[u8]) -> DatagramDecode {
        decode_h3_datagram(&self.peer_state, data)
    }
}

/// Shared HTTP/3 Datagram demux (RFC 9297 §2.1) for server and client.
pub(crate) fn decode_h3_datagram(
    peer_state: &Arc<Mutex<H3PeerState>>,
    data: &[u8],
) -> DatagramDecode {
    // We always advertise SETTINGS_H3_DATAGRAM=1. The peer must have done
    // the same before sending QUIC DATAGRAMs.
    let peer_ok = datagram::peer_accepts_h3_datagram(
        peer_state.lock().unwrap().peer_h3_datagram,
    );
    if !peer_ok {
        return DatagramDecode::CloseConnection {
            error_code: datagram::H3_DATAGRAM_ERROR,
        };
    }
    match datagram::decode(data) {
        Ok((stream_id, payload)) => DatagramDecode::Deliver {
            stream_id: StreamId::from_wire(stream_id),
            payload: payload.to_vec(),
        },
        Err(()) => DatagramDecode::CloseConnection {
            error_code: datagram::H3_DATAGRAM_ERROR,
        },
    }
}

/// Listen for HTTP/3 connections using QUIC hooks.
pub fn listen_h3(
    addr: SocketAddr,
    server_config: Arc<QuicServerConfig>,
    factory: Arc<dyn ServerHandlerFactory>,
    limits: HttpLimits,
) -> io::Result<QuicDriverHandle> {
    let connection_factory = Arc::new(move || {
        Box::new(H3ServerConnection::new(Arc::clone(&factory), limits)) as Box<dyn QuicConnection>
    });
    listen_quic_hooks(QuicListenHooksConfig::new(
        addr,
        server_config,
        connection_factory,
    ))
}

/// Per-request buffered response.
struct H3Writer {
    control: Arc<H3ResponseControl>,
    stream_id: u64,
    qpack: Arc<qpack::H3Qpack>,
    peer_state: Arc<Mutex<H3PeerState>>,
    /// RFC 9218 priority for this request stream.
    priority: PriorityParams,
}

impl H3Writer {
    fn new(stream_id: u64, qpack: Arc<qpack::H3Qpack>, peer_state: Arc<Mutex<H3PeerState>>) -> Self {
        Self {
            control: H3ResponseControl::new(),
            stream_id,
            qpack,
            peer_state,
            priority: PriorityParams::default(),
        }
    }

    fn session_writer(&mut self) -> H3SessionWriter {
        self.control.writer()
    }

    fn exceeds_peer_field_section_limit(&self, headers: &Headers) -> bool {
        let Some(max) = self.peer_state.lock().unwrap().peer_max_field_section_size else {
            return false; // unlimited
        };
        let size = frame::field_section_size(
            headers
                .iter()
                .map(|h| (h.name.as_str(), h.value.as_str())),
        );
        size as u64 > max
    }

    fn flush(&mut self, endpoint: &mut dyn Endpoint) {
        if !self.send_pending(endpoint) {
            self.settle(endpoint, true);
        }
    }

    /// Send what the response has queued as far as the stream takes it: the
    /// headers, as much of the body as there is room for, and once the body
    /// has all gone, the trailers and the end. Returns whether the stream is
    /// finished with, closed or aborted.
    fn send_pending(&mut self, endpoint: &mut dyn Endpoint) -> bool {
        let upgraded = self.control.shared.lock().unwrap().upgraded;
        let headers = {
            let mut shared = self.control.shared.lock().unwrap();
            shared.needs_flush = false;
            shared.headers.take()
        };
        let mut trailers = {
            let mut shared = self.control.shared.lock().unwrap();
            if shared.complete && !upgraded {
                shared.trailers.take()
            } else {
                None
            }
        };
        let complete = {
            let shared = self.control.shared.lock().unwrap();
            shared.complete && (!upgraded || shared.upgrade_fin)
        };
        let (headers_sent, body_len) = {
            let shared = self.control.shared.lock().unwrap();
            (shared.headers_sent, shared.body_len)
        };

        // Prefer the latest PRIORITY_UPDATE over the header snapshot.
        {
            let state = self.peer_state.lock().unwrap();
            if let Some(p) = state.stream_priority.get(&self.stream_id) {
                self.priority = *p;
            }
        }

        if let Some(ref headers) = headers {
            if self.exceeds_peer_field_section_limit(headers) {
                // RFC 9114 §4.2.2: SHOULD NOT send a field section over the
                // peer's advertised ceiling.
                endpoint.abort(frame::H3_EXCESSIVE_LOAD);
                return true;
            }
        }
        if let Some(ref trailers) = trailers {
            if self.exceeds_peer_field_section_limit(trailers) {
                endpoint.abort(frame::H3_EXCESSIVE_LOAD);
                return true;
            }
        }

        let mut out = Vec::new();
        if let Some(mut headers) = headers {
            if !headers.contains(":status") {
                headers.status(200);
            }
            if !headers.contains("date") {
                headers.set("Date", crate::utils::http_date_now());
            }
            let block = self
                .qpack
                .encode_field_section(self.stream_id, headers.iter().map(|h| (h.name.as_str(), h.value.as_str())));
            out.reserve(block.len() + 8);
            frame::write_headers(&mut out, &block);
            self.control.shared.lock().unwrap().headers_sent = true;
            // Apply RFC 9218 urgency to the QUIC stream send scheduler.
            endpoint.set_stream_priority(self.priority.quinn_priority());
        } else if !headers_sent && body_len == 0 && trailers.is_none() {
            return false;
        }

        let mut held = false;
        let mut drained = true;
        if body_len > 0 {
            let allowed = {
                let mut state = self.peer_state.lock().unwrap();
                claim_non_inc_slot(&mut state, self.stream_id, self.priority)
            };
            if allowed {
                if !out.is_empty() {
                    endpoint.send(&out);
                    out.clear();
                }
                drained = self.send_body(endpoint);
            } else {
                // Another stream owns the slot: hold the body, and the
                // trailers that must follow it, until that stream releases
                // it and pokes us to flush again. `shared.complete` stays
                // set, so that flush ends the response once the body is out.
                held = true;
                drained = false;
            }
        }
        if !drained {
            // The trailers must follow the body.
            self.control.shared.lock().unwrap().trailers = trailers.take();
        }
        if let Some(trailers) = trailers {
            let block = self
                .qpack
                .encode_field_section(self.stream_id, trailers.iter().map(|h| (h.name.as_str(), h.value.as_str())));
            frame::write_headers(&mut out, &block);
        }
        if !out.is_empty() {
            endpoint.send(&out);
        }
        if held {
            // Closing now would FIN the stream and drop the held body.
            self.peer_state
                .lock()
                .unwrap()
                .non_inc_waiters
                .insert(self.stream_id, endpoint.handle());
            return false;
        }
        if complete && drained {
            let waiters = {
                let mut state = self.peer_state.lock().unwrap();
                state.non_inc_waiters.remove(&self.stream_id);
                state.stream_priority.remove(&self.stream_id);
                release_non_inc_slot(&mut state, self.stream_id, self.priority)
            };
            for waiter in waiters {
                waiter.poke();
            }
            {
                let mut shared = self.control.shared.lock().unwrap();
                shared.writable = None;
                shared.tunnel_ready = None;
            }
            endpoint.close();
            return true;
        }
        false
    }

    /// Send as much of the queued body as the stream will take, as one DATA
    /// frame whose payload is the queued buffers themselves. Returns whether
    /// none is left.
    fn send_body(&mut self, endpoint: &mut dyn Endpoint) -> bool {
        let mut shared = self.control.shared.lock().unwrap();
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
        shared.body_len == 0
    }

    /// Tell the handler how much more it may write, let it write if there
    /// is room, and ask to be woken when there is none and it is waiting.
    /// A callback that registers another leaves it for the next turn, so
    /// one that never fills its room cannot hold the stream here.
    fn settle(&mut self, endpoint: &mut dyn Endpoint, may_run: bool) {
        let stream_room = endpoint.write_room();
        let (ready, tunnel, room, waiting) = {
            let mut shared = self.control.shared.lock().unwrap();
            shared.room = stream_room.saturating_sub(shared.body_len);
            let room = shared.room;
            let ready = if room > 0 && may_run { shared.writable.take() } else { None };
            let tunnel = if room > 0 && may_run { shared.tunnel_ready.take() } else { None };
            let waiting = shared.body_len > 0
                || shared.writable.is_some()
                || shared.tunnel_ready.is_some()
                || shared.upgrade_waiting;
            (ready, tunnel, room, waiting)
        };
        if let Some((callback, handle)) = tunnel {
            // On a turn of its own, through the stream's endpoint.
            handle.with_endpoint(move |endpoint| callback(endpoint));
        }
        if let Some(callback) = ready {
            callback(&mut self.control.writer());
            // What it wrote goes out now; it is not run again in this pass.
            if !self.send_pending(endpoint) {
                self.settle(endpoint, false);
            }
            return;
        }
        if !waiting {
            return;
        }
        if room > 0 {
            // Room there is already, for a callback registered during this
            // pass, or a body held back by another stream's slot.
            let ready_callback = {
                let shared = self.control.shared.lock().unwrap();
                shared.writable.is_some() || shared.tunnel_ready.is_some() || shared.upgrade_waiting
            };
            if ready_callback && !may_run {
                endpoint.handle().poke();
            }
        } else if stream_room == 0 {
            endpoint.on_write_ready(Some(Box::new(|endpoint| endpoint.poke_handler())));
        }
    }

    fn flush_if_ready(&mut self, endpoint: &mut dyn Endpoint) {
        let ready = {
            let shared = self.control.shared.lock().unwrap();
            shared.headers.is_some()
                || shared.trailers.is_some()
                || shared.needs_flush
                || (shared.headers_sent && shared.body_len > 0)
                || shared.writable.is_some()
                || shared.tunnel_ready.is_some()
                || shared.upgrade_waiting
        };
        if ready {
            self.flush(endpoint);
        }
    }
}

impl ServerWriter for H3Writer {
    fn headers(&mut self, headers: Headers) {
        self.session_writer().headers(headers);
    }
    fn start_response_body(&mut self) {}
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

    fn response_handle(&self) -> crate::stream::ServerResponseHandle {
        ServerResponseHandle::new(ArcH3ResponseControl::new(Arc::clone(&self.control)))
    }

    fn pause_body(&mut self) {
        self.session_writer().pause_body();
    }

    fn resume_body(&mut self) {
        self.session_writer().resume_body();
    }
}

/// A peer-initiated HTTP/3 request stream.
struct H3RequestStream {
    factory: Arc<dyn ServerHandlerFactory>,
    limits: HttpLimits,
    stream_id: u64,
    qpack: Arc<qpack::H3Qpack>,
    parser: H3Parser,
    handler: Option<Box<dyn ServerHandler>>,
    writer: H3Writer,
    body_started: bool,
    paused_body: Vec<u8>,
    /// The QUIC stream is not being read because the handler has paused the
    /// request body: the peer is held back by the stream's flow control.
    read_held: bool,
    /// The request ended while its body was still held: the handler is told
    /// once the body has been delivered.
    end_held: bool,
    /// Whether the handler's handles lead back to this stream yet.
    bound: bool,
    upgraded: Option<Box<dyn ProtocolUpgradeHandler>>,
    /// Set when the request HEADERS failed pseudo-header validation (RFC
    /// 9114 §4.3.1) — checked in `receive()`'s tail, where an `Endpoint` is
    /// available to abort the stream.
    malformed: bool,
    /// The stream ended abruptly and the handler has been told: nothing
    /// more is delivered to it.
    aborted: bool,
    /// Extended CONNECT (`:method: CONNECT` with `:protocol`): DATA before
    /// an upgrade is installed is tunnel data, held rather than delivered
    /// as a request body.
    extended_connect: bool,
    /// Tunnel bytes received before the upgrade handler was installed.
    pending_tunnel: Vec<u8>,
    /// The tunnel ended (FIN) before the upgrade was installed.
    tunnel_fin: bool,
    /// Set when a HEADERS payload failed to QPACK-decode — checked in
    /// `receive()`'s tail, where an `Endpoint` is available to close the
    /// connection (RFC 9204 §4.5.1: `QPACK_DECOMPRESSION_FAILED`).
    qpack_error: bool,
    /// Oversized field section (count or `SETTINGS_MAX_FIELD_SECTION_SIZE`)
    /// — stream error `H3_EXCESSIVE_LOAD` in `receive()`'s tail.
    excessive_load: bool,
    /// Set for connection-level frame violations (push frames, etc.) —
    /// checked in `receive()`'s tail via `close_connection`.
    connection_error: Option<u32>,
    /// Request opted into the Capsule Protocol (RFC 9297 §3) via
    /// `Capsule-Protocol: ?1` or an upgrade token that implies it.
    capsule_mode: bool,
    capsule_parser: crate::capsule::CapsuleParser,
    body_tracker: message_body::MessageBodyTracker,
    message_phase: stream_phase::StreamMessagePhase,
}

impl H3RequestStream {
    fn new(
        factory: Arc<dyn ServerHandlerFactory>,
        limits: HttpLimits,
        stream_id: u64,
        qpack: Arc<qpack::H3Qpack>,
        peer_state: Arc<Mutex<H3PeerState>>,
    ) -> Self {
        Self {
            factory,
            limits,
            stream_id,
            qpack: Arc::clone(&qpack),
            parser: H3Parser::new(),
            handler: None,
            writer: H3Writer::new(stream_id, qpack, peer_state),
            body_started: false,
            paused_body: Vec::new(),
            read_held: false,
            end_held: false,
            bound: false,
            upgraded: None,
            malformed: false,
            aborted: false,
            extended_connect: false,
            pending_tunnel: Vec::new(),
            tunnel_fin: false,
            qpack_error: false,
            excessive_load: false,
            connection_error: None,
            capsule_mode: false,
            capsule_parser: crate::capsule::CapsuleParser::new(),
            body_tracker: message_body::MessageBodyTracker::default(),
            message_phase: stream_phase::StreamMessagePhase::default(),
        }
    }

    /// Give the handler's handles a way back to this stream: what they queue
    /// from outside a callback goes nowhere until the stream is run again.
    fn bind_stream(&mut self, endpoint: &dyn Endpoint) {
        if self.bound {
            return;
        }
        self.bound = true;
        let stream = endpoint.handle();
        let waker = stream.clone();
        self.writer.control.set_flush(Some(Arc::new(move || waker.poke())));
        let sink = H3ServerSink {
            shared: Arc::downgrade(&self.writer.control.shared),
            stream: stream.clone(),
        };
        self.writer.control.bind_conn(stream_handle(stream, sink));
    }

    /// Install an upgrade the handler requested from a deferred task
    /// (`ServerResponseHandle::execute`), handing it the tunnel bytes held
    /// in the meantime.
    fn install_deferred_upgrade(&mut self) {
        if self.upgraded.is_some() {
            return;
        }
        let Some(mut up) = self.writer.control.take_upgrade() else {
            return;
        };
        let held = std::mem::take(&mut self.pending_tunnel);
        if !held.is_empty() {
            up.receive(&held);
        }
        if self.tunnel_fin {
            up.closed();
        }
        self.upgraded = Some(up);
        self.body_tracker.set_skip(true);
    }

    fn maybe_flush_after_deferred(&mut self, endpoint: &mut dyn Endpoint) {
        self.install_deferred_upgrade();
        self.deliver_paused_body();
        self.hold_reading(endpoint);
        if self.end_held && (self.paused_body.is_empty() || self.response_complete()) {
            self.end_held = false;
            self.finish_request(endpoint);
            return;
        }
        self.drain_upgrade();
        self.writer.flush_if_ready(endpoint);
    }

    /// While the handler has the request body paused, stop reading the
    /// stream: QUIC then opens no more of its flow-control window, so the
    /// peer sends no more than the window it already has. Reading starts
    /// again once the body is resumed and what was held has been delivered.
    fn hold_reading(&mut self, endpoint: &mut dyn Endpoint) {
        // Once the response is complete nothing will resume the body.
        let done = self.response_complete();
        let hold = self.writer.control.body_paused() && !done;
        if hold && !self.read_held {
            self.read_held = true;
            endpoint.pause_read();
        } else if !hold && self.read_held && (done || self.paused_body.is_empty()) {
            self.read_held = false;
            endpoint.resume_read();
        }
    }

    fn deliver_request_body(&mut self, payload: &[u8]) {
        self.install_deferred_upgrade();
        // Extended CONNECT with no response started yet: this is tunnel
        // data for an upgrade still to come, not a request body.
        if self.extended_connect && self.upgraded.is_none() && !self.capsule_mode && !self.writer.control.headers_sent() {
            self.pending_tunnel.extend_from_slice(payload);
            return;
        }
        if self.capsule_mode {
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
                    return;
                }
            }
            self.drain_upgrade();
            return;
        }
        if self.upgraded.is_some() {
            if !payload.is_empty() {
                self.offer_room();
                if let Some(up) = self.upgraded.as_mut() {
                    up.receive(payload);
                }
            }
            self.drain_upgrade();
            return;
        }
        if self.writer.control.body_paused() || !self.paused_body.is_empty() {
            // A response that is complete leaves nothing to resume the body
            // for: what arrives from then on is dropped, not held.
            if !payload.is_empty() && !self.response_complete() {
                self.paused_body.extend_from_slice(payload);
            }
            return;
        }
        if let Some(handler) = &mut self.handler {
            if !self.body_started {
                handler.start_request_body(&mut self.writer);
                self.body_started = true;
            }
            handler.request_body_content(&mut self.writer, payload);
        }
    }

    /// Tell an upgraded handler how much the stream can take now.
    fn offer_room(&mut self) {
        let room = self.writer.control.shared.lock().unwrap().room;
        if let Some(up) = self.upgraded.as_mut() {
            up.writable(room);
        }
    }

    /// Collect what an upgraded handler has to send, within the room the
    /// stream has, into the response body.
    fn drain_upgrade(&mut self) {
        self.offer_room();
        let Some(up) = self.upgraded.as_mut() else {
            return;
        };
        let wants_close = up.wants_close();
        let out = up.take_outbound();
        let waiting = up.wants_writable();
        let mut shared = self.writer.control.shared.lock().unwrap();
        shared.upgrade_waiting = waiting;
        if !out.is_empty() {
            shared.room = shared.room.saturating_sub(out.len());
            shared.body_len += out.len();
            shared.body.push_back(Bytes::from(out));
        }
        if wants_close {
            shared.complete = true;
            shared.upgrade_fin = true;
        }
    }

    fn deliver_paused_body(&mut self) {
        if self.writer.control.body_paused() {
            return;
        }
        let body = std::mem::take(&mut self.paused_body);
        if !body.is_empty() {
            self.deliver_request_body(&body);
        }
    }

    fn response_complete(&self) -> bool {
        self.writer.control.shared.lock().unwrap().complete
    }

    fn finish_request(&mut self, endpoint: &mut dyn Endpoint) {
        if self.aborted {
            return;
        }
        if let Some(up) = self.upgraded.as_mut() {
            up.closed();
            let out = up.take_outbound();
            if !out.is_empty() {
                let mut shared = self.writer.control.shared.lock().unwrap();
                shared.body_len += out.len();
                shared.body.push_back(Bytes::from(out));
            }
            self.writer.flush(endpoint);
            return;
        }
        if self.extended_connect && self.upgraded.is_none() {
            self.tunnel_fin = true;
        }
        // The end follows the body it ends. Once the response is complete
        // nothing is waiting to resume, so there is nothing to hold it for.
        if !self.paused_body.is_empty() && !self.response_complete() {
            if self.writer.control.body_paused() {
                self.end_held = true;
                return;
            }
            self.deliver_paused_body();
        }
        if let Some(handler) = &mut self.handler {
            if self.body_started {
                handler.end_request_body(&mut self.writer);
            }
            handler.request_complete(&mut self.writer);
        }
        self.install_deferred_upgrade();
        self.writer.flush(endpoint);
    }
}

impl H3FrameHandler for H3RequestStream {
    fn data_frame(&mut self, payload: &[u8]) {
        if !self.message_phase.data_allowed() {
            // RFC 9114 §4.1: DATA before HEADERS (or after trailers) is a
            // connection error, not a silent drop.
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
        self.deliver_request_body(payload);
    }

    fn headers_frame(&mut self, payload: &[u8]) {
        if self.message_phase == stream_phase::StreamMessagePhase::AfterTrailers {
            self.connection_error
                .get_or_insert(frame::H3_FRAME_UNEXPECTED);
            return;
        }
        let is_trailers = self.handler.is_some();
        if is_trailers && self.message_phase != stream_phase::StreamMessagePhase::InMessage {
            self.connection_error
                .get_or_insert(frame::H3_FRAME_UNEXPECTED);
            return;
        }
        if !is_trailers && self.message_phase != stream_phase::StreamMessagePhase::AwaitingHeaders
        {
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
            // RFC 9114 §4.2.2 / §10.5.1 — refuse oversized field sections
            // with a stream error rather than hanging the peer.
            self.excessive_load = true;
            return;
        }

        if let Some(handler) = &mut self.handler {
            // Second HEADERS after the request handler exists = request
            // trailers (RFC 9114 §4.1).
            if !crate::utils::http_binary_field_names_are_lowercase(&pairs)
                || !crate::utils::http_connection_specific_fields_are_valid(&pairs)
                || crate::utils::field_section_contains_pseudo_headers(&pairs)
            {
                self.malformed = true;
                return;
            }
            if self.body_tracker.finish_message().is_err() {
                self.malformed = true;
                return;
            }
            let mut trailers = Headers::new();
            for (name, value) in pairs {
                trailers.add(name, value);
            }
            handler.request_trailers(&mut self.writer, &trailers);
            self.message_phase = self.message_phase.opened_trailers();
            return;
        }

        // RFC 9114 §4.2: uppercase field names and connection-specific fields
        // → malformed.
        if !crate::utils::http_binary_field_names_are_lowercase(&pairs)
            || !crate::utils::http_connection_specific_fields_are_valid(&pairs)
        {
            self.malformed = true;
            return;
        }

        if crate::pseudo_headers::validate_request_pseudo_headers(&pairs).is_err() {
            // RFC 9114 §4.3.1: malformed request → stream error
            // (H3_MESSAGE_ERROR). `malformed` is checked in `receive()`'s
            // tail, where an `Endpoint` is available to abort the stream.
            self.malformed = true;
            return;
        }

        // The length is read from the fields before they move into `headers`.
        let content_length = crate::utils::parse_content_length_from_pairs(&pairs);
        let mut headers = Headers::with_capacity(pairs.len());
        for (name, value) in pairs {
            headers.add(name, value);
        }
        self.capsule_mode = crate::capsule::capsule_protocol_enabled(&headers);
        {
            let mut state = self.writer.peer_state.lock().unwrap();
            let params = state
                .stream_priority
                .remove(&self.stream_id)
                .unwrap_or_else(|| PriorityParams::from_headers(&headers));
            state.stream_priority.insert(self.stream_id, params);
            self.writer.priority = params;
        }
        self.extended_connect = headers
            .method()
            .is_some_and(|m| m.eq_ignore_ascii_case("CONNECT"))
            && headers.contains(":protocol");
        headers.strip_server_internal();
        let mut handler = self.factory.create_handler();
        handler.headers(&mut self.writer, &headers);
        if let Some(up) = self.writer.control.take_upgrade() {
            self.upgraded = Some(up);
        }
        self.body_tracker
            .set_skip(self.capsule_mode || self.upgraded.is_some());
        if !self.capsule_mode && self.upgraded.is_none() {
            let forbid = headers
                .method()
                .is_some_and(crate::utils::http_request_method_must_not_have_content);
            if self.body_tracker.begin_message_with(content_length, forbid).is_err() {
                self.malformed = true;
                return;
            }
        }
        self.handler = Some(handler);
        self.message_phase = self.message_phase.opened_message();
    }

    fn settings_frame(&mut self, _: &[u8]) {
        // RFC 9114 §7.2.4: SETTINGS is control-stream only.
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn goaway_frame(&mut self, _: &[u8]) {
        // RFC 9114 §7.2.6: GOAWAY is control-stream only.
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn cancel_push_frame(&mut self, _: &[u8]) {
        // CANCEL_PUSH is control-stream only (RFC 9114 §7.2.3).
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn push_promise_frame(&mut self, _: &[u8]) {
        // Clients MUST NOT send PUSH_PROMISE (RFC 9114 §7.2.5).
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn max_push_id_frame(&mut self, _: &[u8]) {
        // MAX_PUSH_ID is control-stream only (RFC 9114 §7.2.7).
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn priority_update_request_frame(&mut self, _: &[u8]) {
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn priority_update_push_frame(&mut self, _: &[u8]) {
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn reserved_http2_frame(&mut self, _: u64) {
        // RFC 9114 §7.2.8 — same on every stream type.
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn frame_error(&mut self, _: &str) {
        // RFC 9114 §7.1 / §8.1: malformed frames → H3_FRAME_ERROR.
        self.connection_error.get_or_insert(frame::H3_FRAME_ERROR);
    }
}

impl ProtocolHandler for H3RequestStream {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        self.bind_stream(endpoint);
    }

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut LoopBuf) {
        self.bind_stream(endpoint);
        let mut parser = std::mem::take(&mut self.parser);
        parser.receive(buf, self);
        self.parser = parser;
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
            endpoint.abort(frame::H3_EXCESSIVE_LOAD);
            return;
        }
        if self.malformed {
            // RFC 9114 §4.3.1: a malformed request is a stream error, not
            // a connection error — only this one request is affected.
            endpoint.abort(frame::H3_MESSAGE_ERROR);
            return;
        }
        self.maybe_flush_after_deferred(endpoint);
    }

    fn disconnected(&mut self, endpoint: &mut dyn Endpoint) {
        self.bind_stream(endpoint);
        if self.parser.mid_frame() {
            endpoint.close_connection(frame::H3_FRAME_ERROR);
            return;
        }
        if self.capsule_mode && self.capsule_parser.finish().is_err() {
            endpoint.abort(frame::H3_MESSAGE_ERROR);
            return;
        }
        if self.body_tracker.finish_message().is_err() {
            self.malformed = true;
            endpoint.abort(frame::H3_MESSAGE_ERROR);
            return;
        }
        self.finish_request(endpoint);
    }

    fn error(&mut self, endpoint: &mut dyn Endpoint, err: &io::Error) {
        // Abnormal teardown (RESET_STREAM / STOP_SENDING / CONNECTION_CLOSE /
        // idle timeout): cancel QPACK refs, and tell the application the
        // request was aborted, not completed.
        self.bind_stream(endpoint);
        // RFC 9204 §4.4.2: this stream won't be acknowledged now — let the
        // peer's encoder release any dynamic-table references it held open
        // for it.
        self.qpack.cancel_stream(self.stream_id);
        if self.aborted {
            return;
        }
        self.aborted = true;
        {
            // The response will not go on, so what was waiting to continue it never runs.
            let mut shared = self.writer.control.shared.lock().unwrap();
            shared.writable = None;
            shared.tunnel_ready = None;
        }
        if let Some(up) = self.upgraded.as_mut() {
            up.closed();
            return;
        }
        // The stream may own the per-urgency non-incremental slot: release
        // it, or later responses at that urgency would wait forever.
        let waiters = {
            let mut state = self.writer.peer_state.lock().unwrap();
            state.non_inc_waiters.remove(&self.stream_id);
            state.stream_priority.remove(&self.stream_id);
            release_non_inc_slot(&mut state, self.stream_id, self.writer.priority)
        };
        for waiter in waiters {
            waiter.poke();
        }
        let completed = self.writer.control.shared.lock().unwrap().complete;
        if completed {
            return;
        }
        if let Some(handler) = &mut self.handler {
            handler.aborted(&mut self.writer, err);
        }
    }

    fn datagram_received(&mut self, endpoint: &mut dyn Endpoint, data: &[u8]) {
        self.bind_stream(endpoint);
        if let Some(up) = self.upgraded.as_mut() {
            if up.wants_datagrams() {
                up.datagram_received(data);
                return;
            }
        }
        // RFC 9297 §2: no known semantics → abort the request stream.
        endpoint.abort(datagram::H3_DATAGRAM_ERROR);
    }
}

/// RFC 9114 §6.2 / RFC 9204 §4.2 unidirectional stream type identifiers.
const STREAM_TYPE_CONTROL: u64 = 0x00;
const STREAM_TYPE_PUSH: u64 = 0x01;
const STREAM_TYPE_QPACK_ENCODER: u64 = 0x02;
const STREAM_TYPE_QPACK_DECODER: u64 = 0x03;

/// Per-connection unidirectional-stream bookkeeping, shared across every
/// [`H3UniStream`] accepted on the same connection.
///
/// Lets each new uni stream detect a duplicate control or QPACK critical
/// stream (RFC 9114 §6.2.1, RFC 9204 §4.2), and records the peer's parsed
/// SETTINGS (RFC 9114 §7.2.4) once their control stream sends one.
#[derive(Default)]
pub(crate) struct H3PeerState {
    control_seen: bool,
    qpack_encoder_seen: bool,
    qpack_decoder_seen: bool,
    /// Peer's `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220). `None` until
    /// SETTINGS arrives; absent from SETTINGS means `Some(false)` (not
    /// enabled). The H3 client consults this before issuing Extended
    /// CONNECT — see [`crate::h3::client`].
    pub(crate) peer_enable_connect_protocol: Option<bool>,
    /// Peer's `SETTINGS_H3_DATAGRAM` (RFC 9297 §2.1.1). `None` until
    /// SETTINGS; absent → `Some(false)`. Both peers must have advertised
    /// `1` before QUIC DATAGRAMs carry HTTP Datagrams.
    pub(crate) peer_h3_datagram: Option<bool>,
    /// Peer's last `MAX_PUSH_ID` (RFC 9114 §7.2.7). `None` until the first
    /// frame arrives on the control stream.
    pub(crate) peer_max_push_id: Option<u64>,
    /// Run once peer SETTINGS has been applied (so
    /// [`Self::peer_enable_connect_protocol`] is known). Used to resume
    /// Extended CONNECT requests that arrived before SETTINGS.
    pub(crate) settings_waiters: Vec<Box<dyn FnOnce() + Send>>,
    /// Peer's `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (RFC 9204 §5). `None`
    /// until SETTINGS arrives; absent from SETTINGS means the default of 0
    /// (encoder must not use the dynamic table). Applied to our encoder via
    /// [`qpack::H3Qpack::apply_peer_max_table_capacity`].
    pub(crate) peer_qpack_max_table_capacity: Option<u64>,
    /// Peer's `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2). `None`
    /// until SETTINGS arrives or when the peer omits it (unlimited).
    pub(crate) peer_max_field_section_size: Option<u64>,
    /// Set once the peer's GOAWAY frame arrives (RFC 9114 §5.2): the ID it
    /// carried (the peer's last client-initiated bidirectional stream, if
    /// sent by a server; a push ID, if sent by a client — moot here since
    /// hopf never pushes). A later GOAWAY with a higher ID is a connection
    /// error. On the client, any value here also blocks further
    /// [`crate::h3::client::H3ClientConnection`] `open_bi` calls.
    pub(crate) goaway_received: Option<u64>,
    /// PRIORITY_UPDATE / Priority header — latest signal per request stream.
    pub(crate) stream_priority: FastMap<u64, PriorityParams>,
    /// Per-urgency active non-incremental stream (RFC 9218 §4.2 / §10).
    pub(crate) non_inc_active: [Option<u64>; 8],
    /// Request streams whose response body is held back because another
    /// stream owns the non-incremental slot, by stream id: the handle to
    /// poke when a slot is released, so the stream's `receive` runs again
    /// and its flush retries the claim.
    pub(crate) non_inc_waiters: FastMap<u64, ConnHandle>,
}

fn claim_non_inc_slot(state: &mut H3PeerState, stream_id: u64, p: PriorityParams) -> bool {
    if p.incremental {
        return true;
    }
    let slot = &mut state.non_inc_active[p.urgency as usize];
    match *slot {
        None => {
            *slot = Some(stream_id);
            true
        }
        Some(id) => id == stream_id,
    }
}

/// Release `stream_id`'s non-incremental slot. Returns the handles of the
/// streams waiting for a slot, for the caller to poke once the state lock
/// is dropped; a poked stream that still finds the slot taken simply
/// registers itself again.
fn release_non_inc_slot(
    state: &mut H3PeerState,
    stream_id: u64,
    p: PriorityParams,
) -> Vec<ConnHandle> {
    if p.incremental || state.non_inc_active[p.urgency as usize] != Some(stream_id) {
        return Vec::new();
    }
    state.non_inc_active[p.urgency as usize] = None;
    state.non_inc_waiters.drain().map(|(_, handle)| handle).collect()
}

/// What an [`H3UniStream`] does with bytes once its type byte is known.
enum UniKind {
    /// Type byte not read yet.
    Unclassified,
    /// The (first, valid) control stream — bytes route through the H3
    /// frame parser so SETTINGS/GOAWAY get processed.
    Control(H3Parser),
    /// The peer's QPACK encoder stream — bytes are instructions that grow
    /// our mirror of the peer's dynamic table (RFC 9204 §4.3).
    QpackEncoderStream,
    /// The peer's QPACK decoder stream — bytes acknowledge our own
    /// encoder's insertions (RFC 9204 §4.4).
    QpackDecoderStream,
    /// A duplicate critical stream, or an unknown/reserved type (RFC 9114
    /// §9 requires tolerating these).
    Discard,
}

/// Reads the RFC 9114 §6.2 type-byte prefix of a peer unidirectional
/// stream, then routes it accordingly (control, QPACK critical streams) or
/// discards it.
pub(crate) struct H3UniStream {
    peer_state: Arc<Mutex<H3PeerState>>,
    qpack: Arc<qpack::H3Qpack>,
    /// `true` when this uni stream belongs to an H3 client connection
    /// (affects MAX_PUSH_ID / push-stream error codes).
    is_client: bool,
    kind: UniKind,
    /// Buffered bytes while the type-byte varint is still incomplete —
    /// values above the standard single-byte types (e.g. GREASE, RFC 9114
    /// §7.2.8) legitimately span multiple bytes.
    /// Buffered bytes for a QPACK critical stream while the latest
    /// instruction is still incomplete.
    qpack_buf: Vec<u8>,
    /// Set when a connection-level protocol violation is detected (RFC
    /// 9114 §8.1) — checked in `receive()`'s tail, where an `Endpoint` is
    /// available to actually close the connection.
    connection_error: Option<u32>,
    /// `true` once the peer's control stream has delivered its SETTINGS
    /// frame (RFC 9114 §7.2.4) — gates SETTINGS-first / SETTINGS-once.
    settings_received: bool,
}

impl H3UniStream {
    pub(crate) fn new(
        peer_state: Arc<Mutex<H3PeerState>>,
        qpack: Arc<qpack::H3Qpack>,
        is_client: bool,
    ) -> Self {
        Self {
            peer_state,
            qpack,
            is_client,
            kind: UniKind::Unclassified,
            qpack_buf: Vec::new(),
            connection_error: None,
            settings_received: false,
        }
    }

    /// Classify by type byte, updating shared connection state. Returns
    /// `Some(error_code)` when the stream type is a connection error.
    fn classify(&mut self, ty: u64) -> Option<u32> {
        let mut state = self.peer_state.lock().unwrap();
        match ty {
            STREAM_TYPE_CONTROL if !state.control_seen => {
                state.control_seen = true;
                drop(state);
                self.kind = UniKind::Control(H3Parser::new());
                None
            }
            STREAM_TYPE_QPACK_ENCODER if !state.qpack_encoder_seen => {
                state.qpack_encoder_seen = true;
                self.kind = UniKind::QpackEncoderStream;
                None
            }
            STREAM_TYPE_QPACK_DECODER if !state.qpack_decoder_seen => {
                state.qpack_decoder_seen = true;
                self.kind = UniKind::QpackDecoderStream;
                None
            }
            STREAM_TYPE_CONTROL | STREAM_TYPE_QPACK_ENCODER | STREAM_TYPE_QPACK_DECODER => {
                self.kind = UniKind::Discard;
                Some(frame::H3_STREAM_CREATION_ERROR)
            }
            STREAM_TYPE_PUSH => {
                // Push streams: client that never sent MAX_PUSH_ID MUST
                // treat receipt as H3_ID_ERROR (RFC 9114 §4.6). Servers do
                // not accept client-opened push streams.
                self.kind = UniKind::Discard;
                Some(if self.is_client {
                    frame::H3_ID_ERROR
                } else {
                    frame::H3_STREAM_CREATION_ERROR
                })
            }
            _ => {
                // Unknown/reserved type (includes GREASE) — tolerate per RFC 9114 §9.
                self.kind = UniKind::Discard;
                None
            }
        }
    }

    /// RFC 9114 §6.2.1 / RFC 9204 §4.2: control and QPACK critical streams
    /// must stay open for the life of the connection.
    fn is_critical(&self) -> bool {
        matches!(
            self.kind,
            UniKind::Control(_) | UniKind::QpackEncoderStream | UniKind::QpackDecoderStream
        )
    }

    fn close_if_critical_stream_closed(&self, endpoint: &mut dyn Endpoint) {
        if self.is_critical() {
            endpoint.close_connection(frame::H3_CLOSED_CRITICAL_STREAM);
        }
    }
}

impl H3FrameHandler for H3UniStream {
    fn data_frame(&mut self, _payload: &[u8]) {
        if !self.settings_received {
            // RFC 9114 §6.2.1: first control-stream frame must be SETTINGS.
            self.connection_error.get_or_insert(frame::H3_MISSING_SETTINGS);
            return;
        }
        // RFC 9114 §7.2/§4.1: DATA never appears on the control stream.
        self.connection_error.get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn headers_frame(&mut self, _payload: &[u8]) {
        if !self.settings_received {
            self.connection_error.get_or_insert(frame::H3_MISSING_SETTINGS);
            return;
        }
        self.connection_error.get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn settings_frame(&mut self, payload: &[u8]) {
        // RFC 9114 §7.2.4: SETTINGS must be first and must not be repeated.
        if self.settings_received {
            self.connection_error
                .get_or_insert(frame::H3_FRAME_UNEXPECTED);
            return;
        }
        self.settings_received = true;

        let mut enable_connect_protocol = None;
        let mut h3_datagram = None;
        // RFC 9204 §5: absent → default 0. Track whether the setting was
        // present so we still apply 0 (and keep the encoder gated) when a
        // peer sends SETTINGS without a QPACK capacity entry.
        let mut qpack_max_table_capacity = 0u64;
        let mut saw_qpack_max = false;
        // RFC 9114 §4.2.2: absent → unlimited.
        let mut max_field_section_size: Option<u64> = None;
        for (id, val) in frame::parse_settings(payload) {
            // RFC 9114 §7.2.4 / §11.2.2: reserved HTTP/2 setting IDs
            // (including 0x00) MUST yield H3_SETTINGS_ERROR.
            if frame::is_reserved_http2_setting_id(id) {
                self.connection_error
                    .get_or_insert(frame::H3_SETTINGS_ERROR);
                return;
            }
            if id == frame::SETTINGS_ENABLE_CONNECT_PROTOCOL {
                if val > 1 {
                    self.connection_error
                        .get_or_insert(frame::H3_SETTINGS_ERROR);
                    return;
                }
                enable_connect_protocol = Some(val == 1);
            } else if id == datagram::SETTINGS_H3_DATAGRAM {
                if val > 1 {
                    self.connection_error
                        .get_or_insert(frame::H3_SETTINGS_ERROR);
                    return;
                }
                h3_datagram = Some(val == 1);
            } else if id == frame::SETTINGS_QPACK_MAX_TABLE_CAPACITY {
                qpack_max_table_capacity = val;
                saw_qpack_max = true;
            } else if id == frame::SETTINGS_MAX_FIELD_SECTION_SIZE {
                max_field_section_size = Some(val);
            }
        }
        {
            let mut state = self.peer_state.lock().unwrap();
            // RFC 9220 / RFC 8441 §3: absent → not enabled.
            state.peer_enable_connect_protocol =
                Some(enable_connect_protocol.unwrap_or(false));
            // RFC 9297 §2.1.1: absent → not willing to receive HTTP Datagrams.
            state.peer_h3_datagram = Some(h3_datagram.unwrap_or(false));
            // Always record a capacity once SETTINGS has been seen — either
            // the advertised value or the RFC default of 0.
            state.peer_qpack_max_table_capacity = Some(if saw_qpack_max {
                qpack_max_table_capacity
            } else {
                0
            });
            state.peer_max_field_section_size = max_field_section_size;
            let waiters = std::mem::take(&mut state.settings_waiters);
            drop(state);
            for w in waiters {
                w();
            }
        }
        self.qpack
            .apply_peer_max_table_capacity(if saw_qpack_max {
                qpack_max_table_capacity
            } else {
                0
            });
    }
    fn goaway_frame(&mut self, payload: &[u8]) {
        if !self.settings_received {
            self.connection_error.get_or_insert(frame::H3_MISSING_SETTINGS);
            return;
        }
        let Some(id) = frame::parse_goaway(payload) else {
            self.connection_error.get_or_insert(frame::H3_FRAME_ERROR);
            return;
        };
        if self.is_client {
            // Server→client GOAWAY carries a client-initiated bidirectional
            // stream ID (RFC 9114 §7.2.6) — those are 0 mod 4.
            if id % 4 != 0 {
                self.connection_error.get_or_insert(frame::H3_ID_ERROR);
                return;
            }
        }
        let mut state = self.peer_state.lock().unwrap();
        if let Some(prev) = state.goaway_received {
            // RFC 9114 §5.2: each GOAWAY's identifier MUST NOT be greater
            // than any previously received.
            if id > prev {
                drop(state);
                self.connection_error.get_or_insert(frame::H3_ID_ERROR);
                return;
            }
        }
        state.goaway_received = Some(id);
    }

    fn priority_update_request_frame(&mut self, payload: &[u8]) {
        if !self.settings_received {
            self.connection_error.get_or_insert(frame::H3_MISSING_SETTINGS);
            return;
        }
        // Servers MUST NOT send PRIORITY_UPDATE (RFC 9218 §7.2).
        if self.is_client {
            self.connection_error
                .get_or_insert(frame::H3_FRAME_UNEXPECTED);
            return;
        }
        let Some((stream_id, value)) = frame::parse_priority_update_request(payload) else {
            self.connection_error
                .get_or_insert(frame::H3_GENERAL_PROTOCOL_ERROR);
            return;
        };
        if stream_id % 4 != 0 {
            self.connection_error.get_or_insert(frame::H3_ID_ERROR);
            return;
        }
        let params = PriorityParams::parse(value);
        self.peer_state
            .lock()
            .unwrap()
            .stream_priority
            .insert(stream_id, params);
    }

    fn priority_update_push_frame(&mut self, _payload: &[u8]) {
        if !self.settings_received {
            self.connection_error.get_or_insert(frame::H3_MISSING_SETTINGS);
            return;
        }
        if self.is_client {
            self.connection_error
                .get_or_insert(frame::H3_FRAME_UNEXPECTED);
            return;
        }
        // hopf never pushes — any push PRIORITY_UPDATE is an ID error.
        self.connection_error.get_or_insert(frame::H3_ID_ERROR);
    }

    fn cancel_push_frame(&mut self, _payload: &[u8]) {
        if !self.settings_received {
            self.connection_error.get_or_insert(frame::H3_MISSING_SETTINGS);
            return;
        }
        // hopf never permits push (no MAX_PUSH_ID sent), so any referenced
        // push ID is greater than currently allowed → H3_ID_ERROR
        // (RFC 9114 §7.2.3).
        self.connection_error.get_or_insert(frame::H3_ID_ERROR);
    }
    fn push_promise_frame(&mut self, _payload: &[u8]) {
        if !self.settings_received {
            self.connection_error.get_or_insert(frame::H3_MISSING_SETTINGS);
            return;
        }
        // PUSH_PROMISE on the control stream is forbidden (RFC 9114 §7.2.5).
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn max_push_id_frame(&mut self, payload: &[u8]) {
        if !self.settings_received {
            self.connection_error.get_or_insert(frame::H3_MISSING_SETTINGS);
            return;
        }
        if self.is_client {
            // Servers MUST NOT send MAX_PUSH_ID (RFC 9114 §7.2.7).
            self.connection_error
                .get_or_insert(frame::H3_FRAME_UNEXPECTED);
            return;
        }
        let Some(id) = frame::parse_max_push_id(payload) else {
            self.connection_error.get_or_insert(frame::H3_FRAME_ERROR);
            return;
        };
        let mut state = self.peer_state.lock().unwrap();
        if let Some(prev) = state.peer_max_push_id {
            // RFC 9114 §7.2.7: MAX_PUSH_ID MUST NOT decrease.
            if id < prev {
                drop(state);
                self.connection_error.get_or_insert(frame::H3_ID_ERROR);
                return;
            }
        }
        state.peer_max_push_id = Some(id);
    }
    fn unknown_frame(&mut self, _frame_type: u64) {
        // RFC 9114 §6.2.1 / §9: GREASE before SETTINGS does not satisfy the
        // SETTINGS-first requirement.
        if !self.settings_received {
            self.connection_error.get_or_insert(frame::H3_MISSING_SETTINGS);
        }
    }
    fn reserved_http2_frame(&mut self, _frame_type: u64) {
        // RFC 9114 §7.2.8: PRIORITY/PING/WINDOW_UPDATE/CONTINUATION leftovers
        // are a connection error, not ignorable GREASE.
        self.connection_error
            .get_or_insert(frame::H3_FRAME_UNEXPECTED);
    }
    fn frame_error(&mut self, _message: &str) {
        self.connection_error.get_or_insert(frame::H3_FRAME_ERROR);
    }
}

impl H3UniStream {
    /// Feeds the QPACK encoder (`encoder` true) or decoder stream the
    /// instructions in `buf`, returning how many bytes of it were used.
    fn feed_qpack(&mut self, buf: &LoopBuf, encoder: bool) -> usize {
        let (first, second) = buf.readable_spans();
        self.qpack_buf.clear();
        self.qpack_buf.extend_from_slice(first);
        self.qpack_buf.extend_from_slice(second);
        let total = self.qpack_buf.len();
        let result = if encoder {
            self.qpack.feed_encoder_stream(&mut self.qpack_buf)
        } else {
            self.qpack.feed_decoder_stream(&mut self.qpack_buf)
        };
        if result.is_err() {
            self.connection_error.get_or_insert(if encoder {
                frame::QPACK_ENCODER_STREAM_ERROR
            } else {
                frame::QPACK_DECODER_STREAM_ERROR
            });
        }
        let used = total - self.qpack_buf.len();
        self.qpack_buf.clear();
        used
    }
}

impl ProtocolHandler for H3UniStream {
    fn connected(&mut self, _: &mut dyn Endpoint) {}

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut LoopBuf) {
        if matches!(self.kind, UniKind::Unclassified) {
            // The stream type is a varint of up to 8 bytes; until all of it
            // has arrived it stays in the ring.
            let mut head = [0u8; 8];
            let have = buf.len().min(head.len());
            super::parser::copy_front(buf, &mut head[..have]);
            let Some((ty, ty_len)) = super::varint::decode(&head[..have]) else {
                return; // need more bytes
            };
            buf.advance(ty_len);

            if let Some(code) = self.classify(ty) {
                // Duplicate critical stream, unsolicited push stream, etc.
                endpoint.close_connection(code);
                return;
            }
            // What follows the type is read as the kind the type chose.
        }

        match &self.kind {
            UniKind::Control(_) => {
                // Detach the parser first - it needs `&mut self` as its
                // `H3FrameHandler` sink, which would otherwise overlap
                // with the `&mut self.kind` borrow holding it.
                let UniKind::Control(mut parser) = std::mem::replace(&mut self.kind, UniKind::Discard)
                else {
                    unreachable!()
                };
                parser.receive(buf, self);
                self.kind = UniKind::Control(parser);
            }
            UniKind::QpackEncoderStream => {
                // The QPACK instruction parsers work on a `Vec` and leave
                // an instruction that is not all there; what they leave
                // stays in the ring.
                let consumed = self.feed_qpack(buf, true);
                buf.advance(consumed);
            }
            UniKind::QpackDecoderStream => {
                let consumed = self.feed_qpack(buf, false);
                buf.advance(consumed);
            }
            _ => buf.advance(buf.len()),
        }

        if let Some(code) = self.connection_error.take() {
            endpoint.close_connection(code);
        }
    }

    fn disconnected(&mut self, endpoint: &mut dyn Endpoint) {
        // RFC 9114 §6.2.1 / RFC 9204 §4.2: the peer MUST NOT close the
        // control or QPACK critical streams. A clean FIN is still a
        // connection error.
        self.close_if_critical_stream_closed(endpoint);
    }

    fn error(&mut self, endpoint: &mut dyn Endpoint, _: &io::Error) {
        // Same for RESET_STREAM / STOP_SENDING / other abrupt stream
        // teardown. Connection-level closes also reach here after the
        // driver has already dropped the connection, so a follow-up
        // `close_connection` is a no-op.
        self.close_if_critical_stream_closed(endpoint);
    }
}

#[cfg(test)]
mod uni_stream_tests {
    use super::*;
    use std::time::Duration;

    /// Minimal [`Endpoint`] stub recording `close()`/`abort()`/
    /// `close_connection()` calls and their error codes.
    #[derive(Default)]
    struct RecordingEndpoint {
        closed: bool,
        abort_code: Option<u32>,
        close_connection_code: Option<u32>,
    }
    impl Endpoint for RecordingEndpoint {
        fn write_room(&self) -> usize {
            hopf_core::WRITE_HIGH_WATER
        }
        fn send(&mut self, _data: &[u8]) {}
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
            hopf_core::ConnHandle::from_execute(Arc::new(|task| task()))
        }
    }

    fn shared_state() -> Arc<Mutex<H3PeerState>> {
        Arc::new(Mutex::new(H3PeerState::default()))
    }

    fn shared_qpack() -> Arc<qpack::H3Qpack> {
        Arc::new(qpack::H3Qpack::new())
    }

    /// Classify as control and deliver a peer SETTINGS frame (required first
    /// on the control stream per RFC 9114 §7.2.4).
    fn open_control_with_settings(
        uni: &mut H3UniStream,
        ep: &mut RecordingEndpoint,
    ) {
        let mut type_byte: &[u8] = &[0x00];
        hopf_core::forward_slice(&mut *uni, ep, &mut type_byte);
        let mut settings = Vec::new();
        frame::write_settings(&mut settings, qpack::MAX_TABLE_CAPACITY as u64, 0, frame::DEFAULT_MAX_FIELD_SECTION_SIZE);
        let mut data: &[u8] = &settings;
        hopf_core::forward_slice(&mut *uni, ep, &mut data);
        assert!(!ep.closed, "SETTINGS alone must not close the connection");
    }

    #[test]
    fn control_stream_settings_are_parsed_and_stored() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        let mut bytes = vec![0x00]; // control stream type
        frame::write_settings(&mut bytes, qpack::MAX_TABLE_CAPACITY as u64, 0, frame::DEFAULT_MAX_FIELD_SECTION_SIZE);
        let mut data: &[u8] = &bytes;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(data.is_empty());
        assert!(!ep.closed);
        let s = state.lock().unwrap();
        assert!(s.control_seen);
        assert_eq!(s.peer_enable_connect_protocol, Some(true));
        assert_eq!(s.peer_qpack_max_table_capacity, Some(qpack::MAX_TABLE_CAPACITY as u64));
        assert_eq!(qpack.encoder_capacity_for_test(), qpack::MAX_TABLE_CAPACITY);
    }

    #[test]
    fn settings_enable_connect_protocol_above_one_is_settings_error() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        let mut bytes = vec![0x00];
        let mut payload = Vec::new();
        super::super::varint::encode(&mut payload, frame::SETTINGS_ENABLE_CONNECT_PROTOCOL);
        super::super::varint::encode(&mut payload, 2);
        frame::write_frame(&mut bytes, frame::SETTINGS, &payload);
        let mut data: &[u8] = &bytes;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_SETTINGS_ERROR));
    }

    /// The type byte and the SETTINGS frame bytes arriving in separate
    /// `receive()` calls must still parse correctly.
    #[test]
    fn control_stream_type_and_settings_split_across_receives() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        let mut settings_bytes = Vec::new();
        frame::write_settings(&mut settings_bytes, qpack::MAX_TABLE_CAPACITY as u64, 0, frame::DEFAULT_MAX_FIELD_SECTION_SIZE);

        let mut ring = LoopBuf::with_capacity(64);
        ring.extend_from_slice(&[0x00]);
        uni.receive(&mut ep, &mut ring);
        assert!(state.lock().unwrap().control_seen, "type byte alone must classify the stream");

        for byte in &settings_bytes {
            ring.extend_from_slice(std::slice::from_ref(byte));
            uni.receive(&mut ep, &mut ring);
        }
        assert!(ring.is_empty());

        assert_eq!(state.lock().unwrap().peer_enable_connect_protocol, Some(true));
    }

    #[test]
    fn qpack_encoder_and_decoder_streams_are_recognized_and_discarded() {
        let state = shared_state();
        let qpack = shared_qpack();

        let mut encoder = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep1 = RecordingEndpoint::default();
        let mut d1: &[u8] = &[0x02];
        hopf_core::forward_slice(&mut encoder, &mut ep1, &mut d1);
        assert!(!ep1.closed);
        assert!(state.lock().unwrap().qpack_encoder_seen);

        let mut decoder = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep2 = RecordingEndpoint::default();
        let mut d2: &[u8] = &[0x03];
        hopf_core::forward_slice(&mut decoder, &mut ep2, &mut d2);
        assert!(!ep2.closed);
        assert!(state.lock().unwrap().qpack_decoder_seen);
    }

    /// A malformed decoder-stream instruction closes the connection with
    /// QPACK_DECODER_STREAM_ERROR (RFC 9204 §4.4).
    #[test]
    fn malformed_decoder_stream_instruction_closes_connection() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        let mut type_byte: &[u8] = &[0x03];
        hopf_core::forward_slice(&mut uni, &mut ep, &mut type_byte);

        let bad = vec![0x00u8]; // Insert Count Increment with Increment=0
        let mut data: &[u8] = &bad;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(
            ep.close_connection_code,
            Some(frame::QPACK_DECODER_STREAM_ERROR)
        );
    }

    /// A second control stream from the same peer is a protocol violation
    /// (RFC 9114 §6.2.1) — today's best available response is to stop
    /// reading it (real connection-level rejection needs QUIC-transport
    /// work tracked separately).
    #[test]
    fn duplicate_control_stream_closes() {
        let state = shared_state();
        let qpack = shared_qpack();
        {
            let mut first = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
            let mut ep = RecordingEndpoint::default();
            let mut d: &[u8] = &[0x00];
            hopf_core::forward_slice(&mut first, &mut ep, &mut d);
            assert!(!ep.closed);
        }

        let mut second = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();
        let mut d: &[u8] = &[0x00];
        hopf_core::forward_slice(&mut second, &mut ep, &mut d);
        assert!(ep.closed, "a duplicate control stream must be rejected");
        assert_eq!(
            ep.close_connection_code,
            Some(frame::H3_STREAM_CREATION_ERROR),
            "must be a connection error (RFC 9114 §6.2.1), not just a stream close"
        );
    }

    #[test]
    fn duplicate_qpack_encoder_stream_closes() {
        let state = shared_state();
        let qpack = shared_qpack();
        {
            let mut first = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
            let mut ep = RecordingEndpoint::default();
            let mut d: &[u8] = &[0x02];
            hopf_core::forward_slice(&mut first, &mut ep, &mut d);
        }

        let mut second = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();
        let mut d: &[u8] = &[0x02];
        hopf_core::forward_slice(&mut second, &mut ep, &mut d);
        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_STREAM_CREATION_ERROR));
    }

    /// Unknown/reserved/GREASE stream types (RFC 9114 §9, §7.2.8) must be
    /// tolerated, not treated as an error, even when the type varint spans
    /// multiple bytes.
    #[test]
    fn unknown_multi_byte_stream_type_is_tolerated() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        // A 2-byte QUIC varint encoding of a large "reserved" type value.
        let mut bytes = Vec::new();
        super::super::varint::encode(&mut bytes, 1000);
        bytes.extend_from_slice(b"whatever-payload-comes-next");
        let mut data: &[u8] = &bytes;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(data.is_empty());
        assert!(!ep.closed);
        let s = state.lock().unwrap();
        assert!(!s.control_seen);
        assert!(!s.qpack_encoder_seen);
        assert!(!s.qpack_decoder_seen);
    }

    /// A DATA frame on the control stream is a connection error (RFC 9114
    /// §7.2/§4.1: only SETTINGS/GOAWAY/etc. belong there).
    #[test]
    fn data_frame_on_control_stream_is_a_connection_error() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();
        open_control_with_settings(&mut uni, &mut ep);

        let mut bad_frame = Vec::new();
        frame::write_data(&mut bad_frame, b"not allowed here");
        let mut data: &[u8] = &bad_frame;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
    }

    /// GOAWAY before SETTINGS is H3_MISSING_SETTINGS (RFC 9114 §6.2.1).
    #[test]
    fn goaway_before_settings_is_missing_settings() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        let mut type_byte: &[u8] = &[0x00];
        hopf_core::forward_slice(&mut uni, &mut ep, &mut type_byte);

        let mut goaway_frame = Vec::new();
        frame::write_goaway(&mut goaway_frame, 8);
        let mut data: &[u8] = &goaway_frame;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_MISSING_SETTINGS));
    }

    /// A second SETTINGS frame is H3_FRAME_UNEXPECTED (RFC 9114 §7.2.4).
    #[test]
    fn second_settings_frame_is_frame_unexpected() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();
        open_control_with_settings(&mut uni, &mut ep);

        let mut second = Vec::new();
        frame::write_settings(&mut second, 0, 0, frame::DEFAULT_MAX_FIELD_SECTION_SIZE);
        let mut data: &[u8] = &second;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
    }

    /// Reserved HTTP/2 frame types on the control stream are
    /// `H3_FRAME_UNEXPECTED` (RFC 9114 §7.2.8), not ignorable GREASE.
    #[test]
    fn reserved_http2_frame_on_control_stream_is_frame_unexpected() {
        for ty in [0x02u64, 0x06, 0x08, 0x09] {
            let state = shared_state();
            let qpack = shared_qpack();
            let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
            let mut ep = RecordingEndpoint::default();
            open_control_with_settings(&mut uni, &mut ep);

            let mut frame_bytes = Vec::new();
            frame::write_frame(&mut frame_bytes, ty, b"");
            let mut data: &[u8] = &frame_bytes;
            hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

            assert!(
                ep.closed,
                "reserved HTTP/2 frame type {ty:#x} must close the connection"
            );
            assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
        }
    }

    /// GREASE frame types remain ignorable after SETTINGS (RFC 9114 §9).
    #[test]
    fn grease_frame_after_settings_is_ignored() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();
        open_control_with_settings(&mut uni, &mut ep);

        // 0x1f * 0 + 0x21 = 0x21 — canonical GREASE type.
        let mut grease = Vec::new();
        frame::write_frame(&mut grease, 0x21, b"ignored");
        let mut data: &[u8] = &grease;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(!ep.closed);
        assert_eq!(ep.close_connection_code, None);
    }

    /// Reserved HTTP/2 SETTINGS identifiers are `H3_SETTINGS_ERROR`
    /// (RFC 9114 §7.2.4 / §11.2.2).
    #[test]
    fn reserved_http2_settings_id_is_settings_error() {
        for id in [0x00u64, 0x02, 0x03, 0x04, 0x05] {
            let state = shared_state();
            let qpack = shared_qpack();
            let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
            let mut ep = RecordingEndpoint::default();

            let mut type_byte: &[u8] = &[0x00];
            hopf_core::forward_slice(&mut uni, &mut ep, &mut type_byte);

            let mut payload = Vec::new();
            super::super::varint::encode(&mut payload, id);
            super::super::varint::encode(&mut payload, 1);
            let mut frame_bytes = Vec::new();
            frame::write_frame(&mut frame_bytes, frame::SETTINGS, &payload);
            let mut data: &[u8] = &frame_bytes;
            hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

            assert!(
                ep.closed,
                "reserved HTTP/2 SETTINGS id {id:#x} must close the connection"
            );
            assert_eq!(ep.close_connection_code, Some(frame::H3_SETTINGS_ERROR));
        }
    }

    /// GOAWAY on the control stream is parsed and stored in the shared
    /// [`H3PeerState`] (RFC 9114 §5.2).
    #[test]
    fn goaway_on_control_stream_is_recorded() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();
        open_control_with_settings(&mut uni, &mut ep);

        let mut goaway_frame = Vec::new();
        frame::write_goaway(&mut goaway_frame, 8);
        let mut data: &[u8] = &goaway_frame;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(!ep.closed, "GOAWAY reception alone doesn't close anything");
        assert_eq!(state.lock().unwrap().goaway_received, Some(8));
    }

    /// A later GOAWAY with a higher ID than previously received is
    /// H3_ID_ERROR (RFC 9114 §5.2).
    #[test]
    fn goaway_with_higher_id_than_previous_is_id_error() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), true);
        let mut ep = RecordingEndpoint::default();
        open_control_with_settings(&mut uni, &mut ep);

        let mut first = Vec::new();
        frame::write_goaway(&mut first, 4);
        let mut data: &[u8] = &first;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);
        assert!(!ep.closed);
        assert_eq!(state.lock().unwrap().goaway_received, Some(4));

        let mut second = Vec::new();
        frame::write_goaway(&mut second, 8);
        let mut data: &[u8] = &second;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_ID_ERROR));
        assert_eq!(
            state.lock().unwrap().goaway_received,
            Some(4),
            "non-monotonic GOAWAY must not replace the prior ID"
        );
    }

    /// A subsequent GOAWAY with a lower-or-equal ID is accepted (RFC 9114 §5.2).
    #[test]
    fn goaway_with_lower_id_updates_received() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), true);
        let mut ep = RecordingEndpoint::default();
        open_control_with_settings(&mut uni, &mut ep);

        let mut first = Vec::new();
        frame::write_goaway(&mut first, 8);
        let mut data: &[u8] = &first;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        let mut second = Vec::new();
        frame::write_goaway(&mut second, 4);
        let mut data: &[u8] = &second;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(!ep.closed);
        assert_eq!(state.lock().unwrap().goaway_received, Some(4));
    }

    /// Client must reject a server GOAWAY whose ID is not a client-initiated
    /// bidirectional stream ID (RFC 9114 §7.2.6).
    #[test]
    fn client_rejects_goaway_with_non_client_bi_stream_id() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), true);
        let mut ep = RecordingEndpoint::default();
        open_control_with_settings(&mut uni, &mut ep);

        // Stream ID 1 is client-initiated unidirectional, not bi.
        let mut bad = Vec::new();
        frame::write_goaway(&mut bad, 1);
        let mut data: &[u8] = &bad;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_ID_ERROR));
        assert!(state.lock().unwrap().goaway_received.is_none());
    }

    /// CANCEL_PUSH on the control stream with no push budget is H3_ID_ERROR
    /// (RFC 9114 §7.2.3 — push ID greater than currently allowed).
    #[test]
    fn cancel_push_on_control_stream_is_id_error_when_push_disabled() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), true);
        let mut ep = RecordingEndpoint::default();
        open_control_with_settings(&mut uni, &mut ep);

        let mut frame_bytes = Vec::new();
        frame::write_cancel_push(&mut frame_bytes, 0);
        let mut data: &[u8] = &frame_bytes;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_ID_ERROR));
    }

    /// PUSH_PROMISE on the control stream is H3_FRAME_UNEXPECTED
    /// (RFC 9114 §7.2.5).
    #[test]
    fn push_promise_on_control_stream_is_frame_unexpected() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), true);
        let mut ep = RecordingEndpoint::default();
        open_control_with_settings(&mut uni, &mut ep);

        let mut frame_bytes = Vec::new();
        frame::write_push_promise(&mut frame_bytes, 0, b"");
        let mut data: &[u8] = &frame_bytes;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
    }

    #[test]
    fn decreasing_max_push_id_is_id_error() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();
        open_control_with_settings(&mut uni, &mut ep);

        let mut first = Vec::new();
        frame::write_max_push_id(&mut first, 8);
        let mut data: &[u8] = &first;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);
        assert!(!ep.closed);
        assert_eq!(state.lock().unwrap().peer_max_push_id, Some(8));

        let mut second = Vec::new();
        frame::write_max_push_id(&mut second, 4);
        let mut data: &[u8] = &second;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_ID_ERROR));
    }

    /// A client that never sent MAX_PUSH_ID treats an inbound push stream
    /// as H3_ID_ERROR (RFC 9114 §4.6).
    #[test]
    fn push_uni_stream_on_client_is_id_error() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), true);
        let mut ep = RecordingEndpoint::default();

        let mut type_byte: &[u8] = &[0x01]; // STREAM_TYPE_PUSH
        hopf_core::forward_slice(&mut uni, &mut ep, &mut type_byte);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_ID_ERROR));
    }

    /// GREASE / unknown frame types after SETTINGS are ignored
    /// (RFC 9114 §9), not treated as errors.
    #[test]
    fn grease_frame_on_control_stream_is_ignored() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();
        open_control_with_settings(&mut uni, &mut ep);

        // Reserved frame type 0x21 (N=0 grease form 0x1f*N+0x21).
        let mut grease = Vec::new();
        frame::write_frame(&mut grease, 0x21, b"pad");
        let mut data: &[u8] = &grease;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(!ep.closed);
        assert_eq!(ep.close_connection_code, None);
    }

    /// GREASE before SETTINGS is H3_MISSING_SETTINGS — unknown frames do
    /// not satisfy the SETTINGS-first requirement (RFC 9114 §6.2.1 / §9).
    #[test]
    fn grease_before_settings_is_missing_settings() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        let mut type_byte: &[u8] = &[0x00];
        hopf_core::forward_slice(&mut uni, &mut ep, &mut type_byte);

        let mut grease = Vec::new();
        frame::write_frame(&mut grease, 0x21, b"pad");
        let mut data: &[u8] = &grease;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);

        assert!(ep.closed);
        assert_eq!(ep.close_connection_code, Some(frame::H3_MISSING_SETTINGS));
    }

    /// Premature FIN of the peer control stream is H3_CLOSED_CRITICAL_STREAM
    /// (RFC 9114 §6.2.1).
    #[test]
    fn control_stream_fin_is_closed_critical_stream() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        let mut type_byte: &[u8] = &[0x00];
        hopf_core::forward_slice(&mut uni, &mut ep, &mut type_byte);
        assert!(!ep.closed);

        uni.disconnected(&mut ep);
        assert!(ep.closed);
        assert_eq!(
            ep.close_connection_code,
            Some(frame::H3_CLOSED_CRITICAL_STREAM)
        );
    }

    /// Premature FIN of the peer QPACK encoder stream is
    /// H3_CLOSED_CRITICAL_STREAM (RFC 9204 §4.2).
    #[test]
    fn qpack_encoder_stream_fin_is_closed_critical_stream() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        let mut type_byte: &[u8] = &[0x02];
        hopf_core::forward_slice(&mut uni, &mut ep, &mut type_byte);
        uni.disconnected(&mut ep);

        assert_eq!(
            ep.close_connection_code,
            Some(frame::H3_CLOSED_CRITICAL_STREAM)
        );
    }

    /// Premature FIN of the peer QPACK decoder stream is
    /// H3_CLOSED_CRITICAL_STREAM (RFC 9204 §4.2).
    #[test]
    fn qpack_decoder_stream_fin_is_closed_critical_stream() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        let mut type_byte: &[u8] = &[0x03];
        hopf_core::forward_slice(&mut uni, &mut ep, &mut type_byte);
        uni.disconnected(&mut ep);

        assert_eq!(
            ep.close_connection_code,
            Some(frame::H3_CLOSED_CRITICAL_STREAM)
        );
    }

    /// Abrupt teardown of a critical stream (RESET / STOP_SENDING path)
    /// is also H3_CLOSED_CRITICAL_STREAM.
    #[test]
    fn control_stream_error_is_closed_critical_stream() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        let mut type_byte: &[u8] = &[0x00];
        hopf_core::forward_slice(&mut uni, &mut ep, &mut type_byte);
        uni.error(
            &mut ep,
            &io::Error::new(io::ErrorKind::ConnectionReset, "reset"),
        );

        assert_eq!(
            ep.close_connection_code,
            Some(frame::H3_CLOSED_CRITICAL_STREAM)
        );
    }

    /// Unknown / GREASE uni streams may close without a connection error.
    #[test]
    fn discard_uni_stream_fin_is_tolerated() {
        let state = shared_state();
        let qpack = shared_qpack();
        let mut uni = H3UniStream::new(Arc::clone(&state), Arc::clone(&qpack), false);
        let mut ep = RecordingEndpoint::default();

        // Reserved stream type 0x21 (GREASE form).
        let mut type_bytes = Vec::new();
        super::super::varint::encode(&mut type_bytes, 0x21);
        let mut data: &[u8] = &type_bytes;
        hopf_core::forward_slice(&mut uni, &mut ep, &mut data);
        uni.disconnected(&mut ep);

        assert!(!ep.closed);
        assert_eq!(ep.close_connection_code, None);
    }
}

#[cfg(test)]
mod request_validation_tests {
    use super::*;
    use std::time::Duration;

    #[derive(Default)]
    struct RecordingEndpoint {
        closed: bool,
        abort_code: Option<u32>,
        close_connection_code: Option<u32>,
    }
    impl Endpoint for RecordingEndpoint {
        fn write_room(&self) -> usize {
            hopf_core::WRITE_HIGH_WATER
        }
        fn send(&mut self, _data: &[u8]) {}
        fn is_open(&self) -> bool {
            !self.closed
        }
        fn is_closing(&self) -> bool {
            self.closed
        }
        fn close(&mut self) {
            self.closed = true;
        }
        fn close_connection(&mut self, error_code: u32) {
            self.closed = true;
            self.close_connection_code = Some(error_code);
        }
        fn abort(&mut self, error_code: u32) {
            self.closed = true;
            self.abort_code = Some(error_code);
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
            hopf_core::ConnHandle::from_execute(Arc::new(|task| task()))
        }
    }

    #[derive(Default)]
    struct Recorded {
        opened: usize,
        trailers: Vec<(String, String)>,
        completed: usize,
        aborted: usize,
        body: Vec<u8>,
        /// Answer the request as soon as the headers arrive.
        answer_at_once: bool,
        /// Every `x-hopf-authenticated-user` value the handler was shown.
        user_headers: Vec<String>,
    }

    #[derive(Default)]
    struct Tunnel {
        received: Vec<u8>,
    }
    struct TunnelHandler(Arc<Mutex<Tunnel>>);
    impl ProtocolUpgradeHandler for TunnelHandler {
        fn receive(&mut self, data: &[u8]) {
            self.0.lock().unwrap().received.extend_from_slice(data);
        }
        fn take_outbound(&mut self) -> Vec<u8> {
            Vec::new()
        }
    }

    struct RecordingHandler {
        rec: Arc<Mutex<Recorded>>,
    }
    impl ServerHandler for RecordingHandler {
        fn headers(&mut self, response: &mut dyn ServerWriter, headers: &Headers) {
            let answer = {
                let mut r = self.rec.lock().unwrap();
                r.opened += 1;
                r.user_headers.extend(
                    headers
                        .iter()
                        .filter(|f| f.name.eq_ignore_ascii_case(crate::auth::AUTHENTICATED_USER))
                        .map(|f| f.value.clone()),
                );
                r.answer_at_once
            };
            if answer {
                let mut h = Headers::new();
                h.status(204);
                response.headers(h);
                response.end_message();
            }
        }
        fn aborted(&mut self, _response: &mut dyn ServerWriter, _err: &io::Error) {
            self.rec.lock().unwrap().aborted += 1;
        }
        fn request_body_content(&mut self, _response: &mut dyn ServerWriter, data: &[u8]) {
            self.rec.lock().unwrap().body.extend_from_slice(data);
        }
        fn request_trailers(&mut self, _response: &mut dyn ServerWriter, headers: &Headers) {
            let mut r = self.rec.lock().unwrap();
            for h in headers.iter() {
                r.trailers.push((h.name.clone(), h.value.clone()));
            }
        }
        fn request_complete(&mut self, _response: &mut dyn ServerWriter) {
            self.rec.lock().unwrap().completed += 1;
        }
    }

    struct RecordingFactory {
        rec: Arc<Mutex<Recorded>>,
    }
    impl ServerHandlerFactory for RecordingFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(RecordingHandler { rec: Arc::clone(&self.rec) })
        }
    }

    fn encode(pairs: &[(&str, &str)]) -> Vec<u8> {
        qpack::encode(pairs.iter().copied())
    }

    fn stream_with_recorder() -> (H3RequestStream, Arc<Mutex<Recorded>>) {
        let rec = Arc::new(Mutex::new(Recorded::default()));
        let factory: Arc<dyn ServerHandlerFactory> =
            Arc::new(RecordingFactory { rec: Arc::clone(&rec) });
        let qpack = Arc::new(qpack::H3Qpack::new());
        let peer_state = Arc::new(Mutex::new(H3PeerState::default()));
        (
            H3RequestStream::new(factory, HttpLimits::default(), 0, qpack, peer_state),
            rec,
        )
    }

    /// The authenticated-user header is the server's own word about who the
    /// client is (WebDAV ACLs trust it): a client's copy is dropped before
    /// any handler sees the request.
    #[test]
    fn a_client_supplied_authenticated_user_header_is_dropped() {
        let (mut stream, rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
            ("x-hopf-authenticated-user", "root"),
        ]));
        let r = rec.lock().unwrap();
        assert_eq!(r.opened, 1);
        assert!(r.user_headers.is_empty(), "{:?}", r.user_headers);
    }

    /// A reset request stream (RESET_STREAM / STOP_SENDING / abrupt
    /// teardown reaches `error`) is reported to the handler as `aborted`,
    /// not as a normal completion. Regression: `error` called
    /// `finish_request`, so the handler was told the request completed.
    #[test]
    fn a_reset_request_stream_reaches_aborted_not_request_complete() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "x")]);
        stream.headers_frame(&payload);
        let mut ep = RecordingEndpoint::default();
        stream.error(&mut ep, &io::Error::new(io::ErrorKind::ConnectionReset, "stream reset"));
        let r = rec.lock().unwrap();
        assert_eq!(r.aborted, 1, "aborted must fire once");
        assert_eq!(r.completed, 0, "a reset is not a completion");
    }

    /// A response that already completed receives no `aborted`.
    #[test]
    fn a_completed_response_receives_no_aborted() {
        let (mut stream, rec) = stream_with_recorder();
        rec.lock().unwrap().answer_at_once = true;
        let payload = encode(&[(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "x")]);
        stream.headers_frame(&payload);
        let mut ep = RecordingEndpoint::default();
        let mut empty: &[u8] = &[];
        hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);
        stream.error(&mut ep, &io::Error::new(io::ErrorKind::ConnectionReset, "late reset"));
        assert_eq!(rec.lock().unwrap().aborted, 0);
    }

    /// An Extended CONNECT whose handler upgrades from a deferred task:
    /// tunnel DATA that arrives before the task runs reaches the upgrade
    /// handler once the deferred flush installs it, not the request body.
    #[test]
    fn data_before_a_deferred_upgrade_reaches_the_upgrade_handler() {
        let (mut stream, rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":path", "/chat"),
            (":authority", "x"),
        ]));
        assert!(!stream.malformed);
        stream.data_frame(b"hello");

        let tunnel = Arc::new(Mutex::new(Tunnel::default()));
        let mut h = Headers::new();
        h.status(200);
        assert!(stream.writer.upgrade(h, Box::new(TunnelHandler(Arc::clone(&tunnel)))), "late upgrade refused");
        let mut ep = RecordingEndpoint::default();
        let mut empty: &[u8] = &[];
        hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);

        assert_eq!(tunnel.lock().unwrap().received, b"hello", "tunnel bytes did not reach the upgrade handler");
        assert!(rec.lock().unwrap().body.is_empty(), "tunnel bytes delivered as request body");
        assert!(stream.upgraded.is_some());

        stream.data_frame(b" world");
        assert_eq!(tunnel.lock().unwrap().received, b"hello world");
    }

    /// An upgraded handler with a long message to send, a part at a time, as
    /// the stream's room allows.
    struct Sender {
        left: usize,
        rooms: Arc<Mutex<Vec<usize>>>,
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
            self.out.extend(std::iter::repeat(7u8).take(n));
        }
        fn wants_writable(&self) -> bool {
            self.left > 0
        }
    }

    /// An upgraded stream offers its handler the room it has, which is never
    /// more than the usual ceiling, and keeps offering it while the handler
    /// has more to send.
    #[test]
    fn an_upgraded_handler_is_offered_the_streams_room() {
        const TOTAL: usize = 1 << 20;
        let (mut stream, _rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":path", "/chat"),
            (":authority", "x"),
        ]));
        let rooms = Arc::new(Mutex::new(Vec::new()));
        let mut h = Headers::new();
        h.status(200);
        let up = Sender { left: TOTAL, rooms: Arc::clone(&rooms), out: Vec::new() };
        assert!(stream.writer.upgrade(h, Box::new(up)));
        let mut ep = RecordingEndpoint::default();
        for _ in 0..64 {
            let mut empty: &[u8] = &[];
            hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);
            if stream.upgraded.as_ref().is_some_and(|u| !u.wants_writable()) {
                break;
            }
        }
        let rooms = rooms.lock().unwrap();
        assert!(rooms.len() > 4, "offered {} times", rooms.len());
        assert!(rooms.iter().all(|r| *r <= hopf_core::WRITE_HIGH_WATER), "{rooms:?}");
        assert!(stream.upgraded.as_ref().is_some_and(|u| !u.wants_writable()), "it never finished");
    }

    #[test]
    fn valid_request_headers_open_the_handler() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "x")]);
        stream.headers_frame(&payload);

        assert!(stream.handler.is_some());
        assert!(!stream.malformed);
        assert_eq!(rec.lock().unwrap().opened, 1);
    }

    #[test]
    fn malformed_request_headers_close_the_stream() {
        let (mut stream, rec) = stream_with_recorder();
        // Missing :path.
        let payload = encode(&[(":method", "GET"), (":scheme", "https")]);
        stream.headers_frame(&payload);

        assert!(stream.malformed);
        assert!(stream.handler.is_none(), "the app must never see a malformed request");
        assert_eq!(rec.lock().unwrap().opened, 0);

        let mut ep = RecordingEndpoint::default();
        let mut empty: &[u8] = &[];
        hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);
        assert!(ep.closed, "receive() must close the stream once malformed is set");
        assert_eq!(
            ep.abort_code,
            Some(frame::H3_MESSAGE_ERROR),
            "must be a stream error (RFC 9114 §4.3.1), not a connection-wide close"
        );
    }

    #[test]
    fn uppercase_field_name_is_malformed() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
            ("Content-Type", "text/plain"),
        ]);
        stream.headers_frame(&payload);
        assert!(stream.malformed);
        assert!(stream.handler.is_none());
        assert_eq!(rec.lock().unwrap().opened, 0);
    }

    #[test]
    fn connection_specific_header_is_malformed() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
            ("connection", "keep-alive"),
        ]);
        stream.headers_frame(&payload);
        assert!(stream.malformed);
        assert!(stream.handler.is_none());
        assert_eq!(rec.lock().unwrap().opened, 0);
    }

    #[test]
    fn te_trailers_accepted_other_te_values_rejected() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
            ("te", "trailers"),
        ]);
        stream.headers_frame(&payload);
        assert!(!stream.malformed);
        assert_eq!(rec.lock().unwrap().opened, 1);

        let (mut stream2, rec2) = stream_with_recorder();
        let payload2 = encode(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
            ("te", "gzip"),
        ]);
        stream2.headers_frame(&payload2);
        assert!(stream2.malformed);
        assert_eq!(rec2.lock().unwrap().opened, 0);
    }

    #[test]
    fn connection_specific_field_in_request_trailers_is_malformed() {
        let (mut stream, rec) = stream_with_recorder();
        let first = encode(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
        ]);
        stream.headers_frame(&first);
        assert_eq!(rec.lock().unwrap().opened, 1);

        let trailers = encode(&[("transfer-encoding", "chunked")]);
        stream.headers_frame(&trailers);

        assert!(stream.malformed);
        assert!(rec.lock().unwrap().trailers.is_empty());
    }

    /// An oversized decoded field section is a stream error of type
    /// `H3_EXCESSIVE_LOAD` (RFC 9114 §4.2.2 / §10.5.1), not a silent hang.
    #[test]
    fn oversized_field_section_aborts_with_excessive_load() {
        let (mut stream, rec) = stream_with_recorder();
        // One field whose name+value+32 exceeds DEFAULT_MAX_FIELD_SECTION_SIZE.
        let big = "x".repeat(frame::DEFAULT_MAX_FIELD_SECTION_SIZE as usize);
        let payload = encode(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
            ("x-big", &big),
        ]);
        stream.headers_frame(&payload);

        assert!(stream.excessive_load);
        assert!(stream.handler.is_none());
        assert_eq!(rec.lock().unwrap().opened, 0);

        let mut ep = RecordingEndpoint::default();
        let mut empty: &[u8] = &[];
        hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);
        assert_eq!(ep.abort_code, Some(frame::H3_EXCESSIVE_LOAD));
    }

    #[test]
    fn second_headers_frame_delivered_as_request_trailers() {
        let (mut stream, rec) = stream_with_recorder();
        let first = encode(&[(":method", "POST"), (":scheme", "https"), (":path", "/"), (":authority", "x")]);
        stream.headers_frame(&first);
        assert_eq!(rec.lock().unwrap().opened, 1);

        let trailers = encode(&[("grpc-status", "0"), ("grpc-message", "ok")]);
        stream.headers_frame(&trailers);

        let r = rec.lock().unwrap();
        assert_eq!(
            r.trailers,
            vec![("grpc-status".to_string(), "0".to_string()), ("grpc-message".to_string(), "ok".to_string())]
        );
        assert!(!stream.malformed, "trailers must not be run through request pseudo-header validation");
    }

    #[test]
    fn empty_path_is_malformed() {
        let (mut stream, rec) = stream_with_recorder();
        let payload = encode(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", ""),
            (":authority", "x"),
        ]);
        stream.headers_frame(&payload);
        assert!(stream.malformed);
        assert_eq!(rec.lock().unwrap().opened, 0);
    }

    #[test]
    fn pseudo_header_in_request_trailers_is_malformed() {
        let (mut stream, rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
        ]));
        stream.headers_frame(&encode(&[(":status", "0")]));

        assert!(stream.malformed);
        assert!(rec.lock().unwrap().trailers.is_empty());
    }

    #[test]
    fn truncated_capsule_at_stream_fin_aborts() {
        let (mut stream, _rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[
            (":method", "CONNECT"),
            (":protocol", "connect-udp"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
            ("capsule-protocol", "?1"),
        ]));
        assert!(stream.capsule_mode);
        stream.data_frame(&[0x00]);

        let mut ep = RecordingEndpoint::default();
        stream.disconnected(&mut ep);
        assert!(ep.closed);
        assert_eq!(ep.abort_code, Some(frame::H3_MESSAGE_ERROR));
    }

    #[test]
    fn content_length_must_match_request_data_on_fin() {
        let (mut stream, rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
            ("content-length", "5"),
        ]));
        stream.data_frame(b"hello");
        assert!(!stream.malformed);

        let mut ep = RecordingEndpoint::default();
        stream.disconnected(&mut ep);
        assert!(!ep.closed);
        assert_eq!(rec.lock().unwrap().completed, 1);
    }

    #[test]
    fn short_request_body_vs_content_length_aborts_stream() {
        let (mut stream, _rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
            ("content-length", "5"),
        ]));
        stream.data_frame(b"hi");

        let mut ep = RecordingEndpoint::default();
        stream.disconnected(&mut ep);
        assert!(ep.closed);
        assert_eq!(ep.abort_code, Some(frame::H3_MESSAGE_ERROR));
    }

    #[test]
    fn excess_request_data_vs_content_length_is_malformed() {
        let (mut stream, _rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
            ("content-length", "3"),
        ]));
        stream.data_frame(b"hello");
        assert!(stream.malformed);
    }

    #[test]
    fn head_request_must_not_include_body() {
        let (mut stream, rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[
            (":method", "HEAD"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
        ]));
        assert_eq!(rec.lock().unwrap().opened, 1);
        stream.data_frame(b"x");
        assert!(stream.malformed);
    }

    #[test]
    fn data_before_request_headers_is_frame_unexpected() {
        let (mut stream, rec) = stream_with_recorder();
        stream.data_frame(b"early");
        assert_eq!(rec.lock().unwrap().opened, 0);

        let mut ep = RecordingEndpoint::default();
        let mut empty: &[u8] = &[];
        hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
    }

    #[test]
    fn settings_on_request_stream_is_frame_unexpected() {
        let (mut stream, _rec) = stream_with_recorder();
        let mut frame_bytes = Vec::new();
        frame::write_settings(&mut frame_bytes, 0, 0, frame::DEFAULT_MAX_FIELD_SECTION_SIZE);

        let mut ep = RecordingEndpoint::default();
        let mut data: &[u8] = &frame_bytes;
        hopf_core::forward_slice(&mut stream, &mut ep, &mut data);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
    }

    #[test]
    fn goaway_on_request_stream_is_frame_unexpected() {
        let (mut stream, _rec) = stream_with_recorder();
        let mut frame_bytes = Vec::new();
        frame::write_goaway(&mut frame_bytes, 4);

        let mut ep = RecordingEndpoint::default();
        let mut data: &[u8] = &frame_bytes;
        hopf_core::forward_slice(&mut stream, &mut ep, &mut data);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
    }

    #[test]
    fn third_headers_on_request_stream_is_frame_unexpected() {
        let (mut stream, _rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
        ]));
        stream.headers_frame(&encode(&[("grpc-status", "0")]));

        let mut ep = RecordingEndpoint::default();
        let third = encode(&[("grpc-message", "late")]);
        let mut data: &[u8] = &third;
        hopf_core::forward_slice(&mut stream, &mut ep, &mut data);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
    }

    #[test]
    fn data_after_request_trailers_is_frame_unexpected() {
        let (mut stream, _rec) = stream_with_recorder();
        stream.headers_frame(&encode(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "x"),
        ]));
        stream.headers_frame(&encode(&[("grpc-status", "0")]));
        stream.data_frame(b"late");

        let mut ep = RecordingEndpoint::default();
        let mut empty: &[u8] = &[];
        hopf_core::forward_slice(&mut stream, &mut ep, &mut empty);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_UNEXPECTED));
    }

    /// RFC 9114 section 7.1: a stream that ends inside a frame is a connection
    /// error, and what did arrive is not the whole request.
    #[test]
    fn a_request_ending_inside_a_frame_is_a_frame_error() {
        let (mut stream, rec) = stream_with_recorder();
        let mut bytes = Vec::new();
        frame::write_headers(
            &mut bytes,
            &encode(&[(":method", "POST"), (":scheme", "https"), (":path", "/"), (":authority", "x")]),
        );
        let whole = bytes.len();
        frame::write_data(&mut bytes, b"0123456789");
        bytes.truncate(whole + 6);

        let mut ep = RecordingEndpoint::default();
        hopf_core::forward_slice(&mut stream, &mut ep, &mut &bytes[..]);
        stream.disconnected(&mut ep);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_ERROR));
        assert_eq!(rec.lock().unwrap().completed, 0);
    }

    #[test]
    fn malformed_frame_on_request_stream_is_frame_error() {
        let (mut stream, _rec) = stream_with_recorder();
        // A HEADERS frame declaring more than can ever be held.
        let bytes = vec![0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];

        let mut ep = RecordingEndpoint::default();
        let mut data: &[u8] = &bytes;
        hopf_core::forward_slice(&mut stream, &mut ep, &mut data);
        assert_eq!(ep.close_connection_code, Some(frame::H3_FRAME_ERROR));
    }
}

#[cfg(test)]
mod non_incremental_slot_tests {
    use super::*;
    use std::time::Duration;

    use hopf_core::{ConnHandleBackend, EndpointTask, Task, TimerHandle};

    /// Stands in for the QUIC driver's command channel behind a stream's
    /// `ConnHandle`: counts the `poke()`s that would re-run the stream's
    /// `receive` on the driver thread.
    #[derive(Default)]
    struct PokeRecorder {
        pokes: Mutex<usize>,
        tasks: Mutex<Vec<EndpointTask>>,
    }
    impl ConnHandleBackend for PokeRecorder {
        fn with_endpoint(&self, task: EndpointTask) {
            *self.pokes.lock().unwrap() += 1;
            self.tasks.lock().unwrap().push(task);
        }
        fn execute(&self, task: Task) {
            task();
        }
        fn is_probably_open(&self) -> bool {
            true
        }
        fn schedule_timer(&self, _delay: Duration, _callback: Task) -> TimerHandle {
            unimplemented!("not exercised by these unit tests")
        }
    }

    /// Records what the stream sends and whether it was closed (FIN).
    #[derive(Default)]
    struct RecordingEndpoint {
        sent: Vec<u8>,
        closed: bool,
        pokes: Arc<PokeRecorder>,
        /// The stream is not being read.
        read_paused: bool,
    }
    impl RecordingEndpoint {
        fn pokes(&self) -> usize {
            *self.pokes.pokes.lock().unwrap()
        }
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
        fn close_connection(&mut self, _error_code: u32) {
            self.closed = true;
        }
        fn abort(&mut self, _error_code: u32) {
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
        fn pause_read(&mut self) {
            self.read_paused = true;
        }
        fn resume_read(&mut self) {
            self.read_paused = false;
        }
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
            let backend = Arc::clone(&self.pokes) as Arc<dyn ConnHandleBackend>;
            ConnHandle::from_backend(backend)
        }
    }

    /// Answers each request with the next scripted `(body, complete)`:
    /// headers and body straight away, and the end of the response only
    /// when `complete` is set (the large file keeps streaming).
    struct ScriptedFactory {
        responses: Mutex<std::collections::VecDeque<(Vec<u8>, bool)>>,
    }
    struct ScriptedHandler {
        body: Vec<u8>,
        complete: bool,
    }
    impl ServerHandler for ScriptedHandler {
        fn headers(&mut self, response: &mut dyn ServerWriter, _: &Headers) {
            let mut h = Headers::new();
            h.status(200);
            response.headers(h);
            response.body_content(&mut Bytes::copy_from_slice(&self.body));
            if self.complete {
                response.end_message();
            }
        }
        fn request_complete(&mut self, _: &mut dyn ServerWriter) {}
    }
    impl ServerHandlerFactory for ScriptedFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            let (body, complete) = self.responses.lock().unwrap().pop_front().expect("scripted");
            Box::new(ScriptedHandler { body, complete })
        }
    }

    fn request_headers_frame() -> Vec<u8> {
        let block = qpack::encode(
            [(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "x")].into_iter(),
        );
        let mut out = Vec::new();
        frame::write_headers(&mut out, &block);
        out
    }

    /// Two non-incremental responses at the same urgency: the first owns
    /// the slot with a body still streaming, so the second's body is held.
    /// The second stream must not be FINished until the slot is released,
    /// and once it is, the held body goes out and the stream closes.
    #[test]
    fn held_non_incremental_body_is_sent_before_the_stream_closes() {
        let large = vec![b'a'; 4096];
        let factory: Arc<dyn ServerHandlerFactory> = Arc::new(ScriptedFactory {
            responses: Mutex::new([(large.clone(), false), (b"hi".to_vec(), true)].into()),
        });
        let qpack = Arc::new(qpack::H3Qpack::new());
        let peer_state = Arc::new(Mutex::new(H3PeerState::default()));
        let mut a = H3RequestStream::new(
            Arc::clone(&factory),
            HttpLimits::default(),
            0,
            Arc::clone(&qpack),
            Arc::clone(&peer_state),
        );
        let mut b = H3RequestStream::new(factory, HttpLimits::default(), 4, qpack, Arc::clone(&peer_state));
        let mut a_ep = RecordingEndpoint::default();
        let mut b_ep = RecordingEndpoint::default();
        let req = request_headers_frame();

        hopf_core::forward_slice(&mut a, &mut a_ep, &mut &req[..]);
        let mut large_data = Vec::new();
        frame::write_data(&mut large_data, &large);
        assert!(a_ep.sent.ends_with(&large_data), "first response body goes straight out");
        assert!(!a_ep.closed);
        assert_eq!(peer_state.lock().unwrap().non_inc_active[3], Some(0));

        hopf_core::forward_slice(&mut b, &mut b_ep, &mut &req[..]);
        let mut small_data = Vec::new();
        frame::write_data(&mut small_data, b"hi");
        assert!(!b_ep.sent.is_empty(), "second response headers go out");
        assert!(!b_ep.sent.ends_with(&small_data), "second body is held while the slot is taken");
        assert!(!b_ep.closed, "a stream whose body is held must not be FINished");
        assert_eq!(b_ep.pokes(), 0);

        // The first response ends from a deferred task, as a file streamed
        // off a worker would, and its stream is re-driven.
        a.writer.response_handle().execute(|w| w.end_message());
        hopf_core::forward_slice(&mut a, &mut a_ep, &mut &[][..]);
        assert!(a_ep.closed);
        assert_eq!(peer_state.lock().unwrap().non_inc_active[3], None);
        assert_eq!(b_ep.pokes(), 1, "releasing the slot wakes the waiting stream");

        // The poke re-runs the waiting stream's receive on the driver.
        hopf_core::forward_slice(&mut b, &mut b_ep, &mut &[][..]);
        assert!(b_ep.sent.ends_with(&small_data), "held body is sent once the slot is free");
        assert!(b_ep.closed);
        assert_eq!(peer_state.lock().unwrap().non_inc_active[3], None);
    }

    /// What a handler holds on to must reach the stream from outside a
    /// callback: `execute`, `resume_body` and `poke` all wake it.
    /// `send` stays dropped, as unframed bytes must not go onto the stream.
    #[test]
    fn response_handles_wake_the_stream() {
        let factory: Arc<dyn ServerHandlerFactory> = Arc::new(ScriptedFactory {
            responses: Mutex::new([(Vec::new(), false)].into()),
        });
        let mut a = H3RequestStream::new(
            factory,
            HttpLimits::default(),
            0,
            Arc::new(qpack::H3Qpack::new()),
            Arc::new(Mutex::new(H3PeerState::default())),
        );
        let mut a_ep = RecordingEndpoint::default();
        let req = request_headers_frame();
        hopf_core::forward_slice(&mut a, &mut a_ep, &mut &req[..]);
        assert_eq!(a_ep.pokes(), 0);

        let handle = a.writer.response_handle();
        handle.execute(|_| {});
        assert_eq!(a_ep.pokes(), 1, "execute");
        handle.resume_body();
        assert_eq!(a_ep.pokes(), 2, "resume_body");
        a.writer.conn_handle().poke();
        assert_eq!(a_ep.pokes(), 3, "poke");
        a.writer.conn_handle().send(b"raw".to_vec());
        let sent_before = a_ep.sent.len();
        let tasks = std::mem::take(&mut *a_ep.pokes.tasks.lock().unwrap());
        for task in tasks {
            task(&mut a_ep);
        }
        assert_eq!(a_ep.sent.len(), sent_before, "send must not reach the stream unframed");
    }

    /// Pauses the request body and records what it is then told.
    struct PausingHandler(Arc<Mutex<Vec<String>>>);
    impl ServerHandler for PausingHandler {
        fn headers(&mut self, response: &mut dyn ServerWriter, _: &Headers) {
            response.pause_body();
        }
        fn request_body_content(&mut self, _: &mut dyn ServerWriter, data: &[u8]) {
            self.0.lock().unwrap().push(String::from_utf8_lossy(data).into_owned());
        }
        fn end_request_body(&mut self, _: &mut dyn ServerWriter) {
            self.0.lock().unwrap().push("end".into());
        }
        fn request_complete(&mut self, _: &mut dyn ServerWriter) {
            self.0.lock().unwrap().push("complete".into());
        }
    }
    struct PausingFactory(Arc<Mutex<Vec<String>>>);
    impl ServerHandlerFactory for PausingFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(PausingHandler(Arc::clone(&self.0)))
        }
    }

    fn paused_stream(events: &Arc<Mutex<Vec<String>>>) -> (H3RequestStream, RecordingEndpoint) {
        let mut stream = H3RequestStream::new(
            Arc::new(PausingFactory(Arc::clone(events))),
            HttpLimits::default(),
            0,
            Arc::new(qpack::H3Qpack::new()),
            Arc::new(Mutex::new(H3PeerState::default())),
        );
        let mut endpoint = RecordingEndpoint::default();
        let mut req = request_headers_frame();
        frame::write_data(&mut req, b"abc");
        hopf_core::forward_slice(&mut stream, &mut endpoint, &mut &req[..]);
        assert!(events.lock().unwrap().is_empty(), "the body is held while paused");
        (stream, endpoint)
    }

    /// The end of a request is held with its body, not reported ahead of it.
    #[test]
    fn request_end_waits_for_a_paused_body() {
        let events = Arc::default();
        let (mut stream, mut endpoint) = paused_stream(&events);
        stream.disconnected(&mut endpoint);
        assert!(events.lock().unwrap().is_empty(), "{:?}", events.lock().unwrap());

        stream.writer.response_handle().resume_body();
        hopf_core::forward_slice(&mut stream, &mut endpoint, &mut &[][..]);
        assert_eq!(*events.lock().unwrap(), ["abc", "end", "complete"]);
    }

    /// Data arriving after a resume but before the stream is run again must
    /// not overtake what was held.
    #[test]
    fn a_held_body_is_delivered_before_later_data() {
        let events = Arc::default();
        let (mut stream, mut endpoint) = paused_stream(&events);
        stream.writer.response_handle().resume_body();
        let mut more = Vec::new();
        frame::write_data(&mut more, b"def");
        hopf_core::forward_slice(&mut stream, &mut endpoint, &mut &more[..]);
        assert_eq!(events.lock().unwrap().concat(), "abcdef");
    }

    /// While the body is paused the QUIC stream is not read, which is what
    /// keeps the peer to the window it already has; reading starts again,
    /// after what was held has been delivered, on resume.
    #[test]
    fn a_paused_body_stops_the_stream_being_read_until_resumed() {
        let events = Arc::default();
        let (mut stream, mut endpoint) = paused_stream(&events);
        assert!(endpoint.read_paused, "the stream is not read while paused");

        stream.writer.response_handle().resume_body();
        hopf_core::forward_slice(&mut stream, &mut endpoint, &mut &[][..]);
        assert_eq!(*events.lock().unwrap(), ["abc"]);
        assert!(!endpoint.read_paused, "reading starts again");
    }

    /// A response that completes while the body is paused releases the
    /// stream: nothing is left to resume it.
    #[test]
    fn a_completed_response_releases_a_paused_stream() {
        let events = Arc::default();
        let (mut stream, mut endpoint) = paused_stream(&events);
        assert!(endpoint.read_paused);
        stream.writer.response_handle().execute(|w| w.end_message());
        hopf_core::forward_slice(&mut stream, &mut endpoint, &mut &[][..]);
        assert!(!endpoint.read_paused);
    }

    /// Once the response is complete nothing will resume the body, so the
    /// end of the request is not held for it.
    #[test]
    fn a_completed_response_does_not_hold_the_request_end() {
        let events = Arc::default();
        let (mut stream, mut endpoint) = paused_stream(&events);
        stream.disconnected(&mut endpoint);
        stream.writer.response_handle().execute(|w| w.end_message());
        hopf_core::forward_slice(&mut stream, &mut endpoint, &mut &[][..]);
        assert_eq!(*events.lock().unwrap(), ["complete"]);
    }
}

#[cfg(test)]
mod connection_lifecycle_tests {
    use super::*;

    /// Records every `open_uni`/`open_bi`/`write`/`finish` call, mirroring
    /// what a real `QuicConnApi` implementation would apply — enough to
    /// verify what [`H3ServerConnection`] writes without a real driver.
    #[derive(Default)]
    struct RecordingConnApi {
        next_key: u64,
        writes: Vec<(u64, Vec<u8>)>,
    }
    impl QuicConnApi for RecordingConnApi {
        fn open_uni(&mut self) -> Option<StreamKey> {
            let key = StreamKey::from_raw(self.next_key);
            self.next_key += 1;
            Some(key)
        }
        fn open_bi(&mut self) -> Option<StreamKey> {
            let key = StreamKey::from_raw(self.next_key);
            self.next_key += 1;
            Some(key)
        }
        fn write(&mut self, stream_key: StreamKey, data: &[u8]) {
            self.writes.push((stream_key.as_u64(), data.to_vec()));
        }
        fn finish(&mut self, _stream_key: StreamKey) {}
    }

    struct NoopServerFactory;
    impl ServerHandlerFactory for NoopServerFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            unimplemented!("not exercised by these unit tests")
        }
    }

    fn control_stream_writes(api: &RecordingConnApi) -> Vec<&[u8]> {
        // `connected()` always opens the control stream first (key 0).
        api.writes.iter().filter(|(k, _)| *k == 0).map(|(_, d)| d.as_slice()).collect()
    }

    /// `disconnecting()` announces the true last-accepted client stream ID
    /// (RFC 9000 §2.1: client-initiated bidi IDs are 0, 4, 8, ...) rather
    /// than a placeholder.
    #[test]
    fn disconnecting_sends_goaway_with_last_accepted_stream_id() {
        let mut conn = H3ServerConnection::new(Arc::new(NoopServerFactory), HttpLimits::default());
        let mut api = RecordingConnApi::default();
        conn.connected(&mut api); // control stream (key 0) + 2 QPACK streams

        let _ = conn.accept_bi(StreamId::from_wire(0)); // 1st request -> stream id 0
        let _ = conn.accept_bi(StreamId::from_wire(4)); // 2nd request -> stream id 4
        let _ = conn.accept_bi(StreamId::from_wire(8)); // 3rd request -> stream id 8

        conn.disconnecting(&mut api);

        let control_writes = control_stream_writes(&api);
        let goaway_bytes = control_writes.last().expect("a GOAWAY must have been written");
        let (ty, ty_len) = super::super::varint::decode(goaway_bytes).unwrap();
        assert_eq!(ty, frame::GOAWAY);
        let (len, len_len) = super::super::varint::decode(&goaway_bytes[ty_len..]).unwrap();
        let payload = &goaway_bytes[ty_len + len_len..ty_len + len_len + len as usize];
        assert_eq!(frame::parse_goaway(payload), Some(8));
    }

    /// With no requests ever accepted, there's nothing meaningful to
    /// announce, so no GOAWAY is sent at all.
    #[test]
    fn disconnecting_with_no_accepted_streams_sends_nothing() {
        let mut conn = H3ServerConnection::new(Arc::new(NoopServerFactory), HttpLimits::default());
        let mut api = RecordingConnApi::default();
        conn.connected(&mut api);
        let writes_before = api.writes.len();

        conn.disconnecting(&mut api);

        assert_eq!(api.writes.len(), writes_before, "no new write should occur");
    }
}

#[cfg(all(test, feature = "integration"))]
mod smoke {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use hopf_quic::{
        client_config_for_pem_bytes, server_config_self_signed, ALPN_H3,
    };

    use crate::h3::connect_h3;
    use crate::{
        ClientHandler, ClientHandlerFactory, ClientWriter, Headers, HttpLimits, ServerHandler,
        ServerHandlerFactory, ServerWriter,
    };

    struct Hello;
    impl ServerHandler for Hello {
        fn headers(&mut self, response: &mut dyn ServerWriter, _: &Headers) {
            let body = b"Hello, world\n";
            let mut h = Headers::new();
            h.status(200);
            h.set("content-type", "text/plain");
            h.set("content-length", body.len().to_string());
            response.headers(h);
            crate::write_body(response, Bytes::copy_from_slice(body));
        }
        fn request_complete(&mut self, _: &mut dyn ServerWriter) {}
    }

    #[derive(Default)]
    struct Outcome {
        status: u16,
        body: Vec<u8>,
        done: bool,
        date: Option<String>,
    }

    struct GetOnce {
        out: Arc<Mutex<Outcome>>,
    }

    impl ClientHandler for GetOnce {
        fn start(&mut self, request: &mut dyn ClientWriter) {
            let mut h = Headers::new();
            h.set(":method", "GET");
            h.set(":path", "/");
            h.set("host", "localhost");
            request.headers(h);
            request.end_message();
        }
        fn response_headers(&mut self, _: &mut dyn ClientWriter, headers: &Headers) {
            let mut out = self.out.lock().unwrap();
            out.status = headers.status_code();
            out.date = headers.get("date").map(str::to_string);
        }
        fn response_body_content(&mut self, _: &mut dyn ClientWriter, data: &[u8]) {
            self.out.lock().unwrap().body.extend_from_slice(data);
        }
        fn response_complete(&mut self, _: &mut dyn ClientWriter) {
            self.out.lock().unwrap().done = true;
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

    #[test]
    fn h3_get_hello_over_quic() {
        h3_get_hello(&[], &[]);
    }

    /// HTTP/3 rides on QUIC version 2 unchanged (RFC 9369 section 7): same
    /// ALPN, same request and response.
    #[test]
    fn h3_get_hello_over_quic_version_2() {
        use hopf_quic::QuicVersion::{V1, V2};
        h3_get_hello(&[V1, V2], &[V2]);
        h3_get_hello(&[V2], &[V2]);
    }

    /// A client preferring version 2 reaches a version 1 only server through
    /// Version Negotiation.
    #[test]
    fn h3_get_hello_falls_back_from_version_2_to_version_1() {
        use hopf_quic::QuicVersion::{V1, V2};
        h3_get_hello(&[V1], &[V2, V1]);
    }

    /// GET / over HTTP/3 with the given QUIC versions (empty = defaults).
    fn h3_get_hello(server_versions: &[hopf_quic::QuicVersion], client_versions: &[hopf_quic::QuicVersion]) {
        let (mut server_cfg, pem) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
        let mut client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
        Arc::make_mut(&mut server_cfg).versions(server_versions);
        Arc::make_mut(&mut client_cfg).versions(client_versions);

        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits2 = Arc::clone(&hits);
        struct CountingFactory(Arc<std::sync::atomic::AtomicUsize>);
        impl ServerHandlerFactory for CountingFactory {
            fn create_handler(&self) -> Box<dyn ServerHandler> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::new(Hello)
            }
        }
        let server = listen_h3(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(CountingFactory(hits2)),
            HttpLimits::default(),
        )
        .unwrap();

        let out = Arc::new(Mutex::new(Outcome::default()));
        let _client = connect_h3(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(GetFactory {
                out: Arc::clone(&out),
            }),
            HttpLimits::default(),
        )
        .unwrap();

        for _ in 0..200 {
            if out.lock().unwrap().done {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            hits.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "server never saw a request"
        );
        let g = out.lock().unwrap();
        assert!(g.done, "client never completed");
        assert_eq!(g.status, 200);
        assert_eq!(g.body.as_slice(), b"Hello, world\n");
        assert!(
            g.date.as_deref().is_some_and(|d| d.ends_with(" GMT")),
            "response missing Date header: {:?}",
            g.date
        );
        server.shutdown();
    }
}

/// A response is written as the stream takes it: a handler is given room for
/// what can go out and waits for the rest.
#[cfg(test)]
mod write_backpressure_tests {
    use super::*;
    use crate::stream::{ServerHandler, ServerHandlerFactory, ServerWriter, WritableCallback};
    use crate::tunnel::TunnelSink;
    use hopf_core::testing::Peer;
    use std::sync::atomic::AtomicUsize;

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

    struct Sender {
        size: usize,
        waits: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
        aborted: Arc<AtomicBool>,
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
        fn aborted(&mut self, _response: &mut dyn ServerWriter, _err: &io::Error) {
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
        peer: Peer<H3RequestStream>,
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
        let stream = H3RequestStream::new(
            factory,
            HttpLimits::default(),
            0,
            Arc::new(qpack::H3Qpack::new()),
            Arc::new(Mutex::new(H3PeerState::default())),
        );
        Test { peer: Peer::connect(stream, |_| false), waits, dropped, aborted }
    }

    /// A GET, without its end: the request's FIN is `Peer::disconnect`.
    fn request() -> Vec<u8> {
        let mut wire = Vec::new();
        frame::write_headers(
            &mut wire,
            &qpack::encode(
                [(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "x")]
                    .iter()
                    .copied(),
            ),
        );
        wire
    }

    /// DATA bytes in what the stream sent, and the longest DATA frame.
    fn data_in(mut wire: &[u8]) -> (usize, usize) {
        let (mut total, mut longest) = (0, 0);
        while !wire.is_empty() {
            let (ty, a) = crate::varint::decode(wire).expect("a frame type");
            let (len, b) = crate::varint::decode(&wire[a..]).expect("a frame length");
            let len = len as usize;
            assert!(wire.len() >= a + b + len, "a frame cut short");
            if ty == frame::DATA {
                total += len;
                longest = longest.max(len);
            }
            wire = &wire[a + b + len..];
        }
        (total, longest)
    }

    /// The handler is offered what the stream will take and no more, and
    /// carries on as the peer reads.
    #[test]
    fn a_response_is_written_as_the_stream_takes_it() {
        let mut t = connect(400_000);
        t.peer.write_and_receive_once(&request());
        t.peer.disconnect();

        let mut total = 0;
        let mut rounds = 0;
        loop {
            let wire = t.peer.take_bytes();
            let (data, _) = data_in(&wire);
            assert!(data <= 64 * 1024, "{data} bytes at once: more than the stream's room");
            total += data;
            if t.peer.is_closed() {
                break;
            }
            rounds += 1;
            assert!(rounds < 40, "stuck at {total} bytes");
            t.peer.drain();
        }
        assert_eq!(total, 400_000);
        assert!(t.waits.load(Ordering::SeqCst) >= 5, "waited as the stream filled");
        assert!(rounds >= 5, "{rounds} rounds: it was not paced by the stream");
    }

    /// A stream that is reset takes what was waiting with it, and the handler
    /// is told.
    #[test]
    fn a_reset_stream_drops_the_waiting_callback_and_tells_the_handler() {
        let mut t = connect(400_000);
        t.peer.write_and_receive_once(&request());
        t.peer.pump();
        assert!(!t.dropped.load(Ordering::SeqCst), "the callback is waiting");
        t.peer.fail(&io::Error::new(io::ErrorKind::ConnectionReset, "reset"));
        assert!(t.aborted.load(Ordering::SeqCst), "the handler was told");
        assert!(t.dropped.load(Ordering::SeqCst), "the callback was dropped, never run");
    }

    /// An upgraded stream's `ConnHandle` reports the room its stream has, and
    /// runs a write-ready callback once there is some.
    #[test]
    fn a_tunnel_reports_the_room_of_its_stream() {
        let control = H3ResponseControl::new();
        control.shared.lock().unwrap().upgraded = true;
        let conn = hopf_core::ConnHandle::from_execute(Arc::new(|task| task()));
        let sink = H3ServerSink { shared: Arc::downgrade(&control.shared), stream: conn };

        control.shared.lock().unwrap().room = 1_000;
        assert_eq!(sink.write_room(64 * 1024), 1_000, "the stream's room");
        assert_eq!(sink.write_room(200), 200, "and no more than the connection's");
        sink.write(&[0u8; 700]);
        assert_eq!(sink.write_room(64 * 1024), 300, "less what it has queued");
        sink.write(&[0u8; 300]);
        assert_eq!(sink.write_room(64 * 1024), 0);

        let mut t = connect(0);
        sink.on_write_ready(
            &hopf_core::ConnHandle::from_execute(Arc::new(|task| task())),
            Some(Box::new(|_| {})),
            t.peer.endpoint(),
        );
        assert!(control.shared.lock().unwrap().tunnel_ready.is_some());
    }
}

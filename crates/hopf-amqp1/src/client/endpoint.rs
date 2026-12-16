// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! `Amqp1ClientEndpoint` — the AMQP 1.0 client connection as a [`ProtocolHandler`].
//!
//! Drives, in order: the SASL sub-protocol (protocol header, mechanism
//! choice, challenge/response), the AMQP protocol header re-exchange, the
//! `open` performative, then dispatches `begin`/`attach`/`flow`/`transfer`/
//! `disposition`/`detach`/`end`/`close` to the right [`SessionState`] /
//! [`LinkState`] and [`Amqp1ClientDriver`] callback.

use std::io;
use std::time::Duration;

use hopf_auth::{create_client, SaslClient, SaslClientStep, SaslMechanism};
use hopf_core::{Bytes, Endpoint, ProtocolHandler, SecurityInfo, TimerHandle};

use crate::codec::message::{data_section_header, MessageHandler, MessageHeader, MessageProperties};
use crate::codec::{
    Amqp1CompositeError as CodecError, Amqp1Error, Amqp1FrameHandler, Amqp1FrameParser, Attach,
    Begin, Close, DeliveryState, Detach, Disposition, End, Flow, FrameOutcome, Open, Performative,
    SaslBody, Source, Target, Transfer, Value, DEFAULT_MAX_FRAME_SIZE, FRAME_TYPE_AMQP,
    FRAME_TYPE_SASL, PROTOCOL_ID_AMQP, PROTOCOL_ID_SASL,
};
use crate::codec::serial::{serial_add, serial_diff};
use crate::codec::performative::decode_performative;

use super::error::Amqp1ClientError;
use super::handlers::{Amqp1ClientControl, Amqp1ClientDriver, Amqp1ClientHandlerFactory};
use super::outgoing::{self, abandon, Delivery, Outgoing};
use super::session::SessionState;

/// Connection-wide configuration, cloned into each dialed
/// [`Amqp1ClientEndpoint`].
#[derive(Clone)]
pub struct Amqp1ClientParams {
    /// `open.container-id`.
    pub container_id: String,
    /// `open.hostname` / SASL `sasl-init.hostname` (virtual hosting).
    pub hostname: Option<String>,
    /// SASL PLAIN username; `None` uses ANONYMOUS.
    pub username: Option<String>,
    /// SASL PLAIN password.
    pub password: Option<String>,
    /// Max frame size this side accepts.
    pub max_frame_size: u32,
    /// Max channel number this side accepts.
    pub channel_max: u16,
    /// Handshake (SASL + open) timeout.
    pub handshake_timeout: Duration,
    /// The connection is TLS from the start (amqps), so nothing is sent until
    /// it is secure.
    pub implicit_tls: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnState {
    AwaitingSaslMechanisms,
    AwaitingSaslOutcome,
    AwaitingOpen,
    Open,
    Closed,
}

/// The AMQP 1.0 client connection.
pub struct Amqp1ClientEndpoint {
    parser: Amqp1FrameParser,
    driver: Option<Box<dyn Amqp1ClientDriver>>,
    params: Amqp1ClientParams,
    state: ConnState,
    sasl_client: Option<Box<dyn SaslClient>>,
    sessions: std::collections::HashMap<u16, SessionState>,
    remote_channel_to_local: std::collections::HashMap<u16, u16>,
    next_local_channel: u16,
    next_local_handle: u32,
    outgoing: Outgoing,
    peer_max_frame_size: u32,
    handshake_timer: Option<TimerHandle>,
    open_sent: bool,
    open_received: bool,
    /// Implicit TLS whose handshake has not finished, so nothing may be sent.
    implicit_tls_pending: bool,
}

impl Amqp1ClientEndpoint {
    /// Create a new connection endpoint from a driver factory and connection params.
    pub fn new(factory: &dyn Amqp1ClientHandlerFactory, params: Amqp1ClientParams) -> Self {
        Self {
            implicit_tls_pending: params.implicit_tls,
            parser: Amqp1FrameParser::new(params.max_frame_size),
            driver: Some(factory.create()),
            params,
            state: ConnState::AwaitingSaslMechanisms,
            sasl_client: None,
            sessions: std::collections::HashMap::new(),
            remote_channel_to_local: std::collections::HashMap::new(),
            next_local_channel: 0,
            next_local_handle: 0,
            outgoing: Outgoing::default(),
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            handshake_timer: None,
            open_sent: false,
            open_received: false,
        }
    }

    fn with_driver_control<R>(
        &mut self,
        io: &mut dyn Endpoint,
        f: impl FnOnce(&mut dyn Amqp1ClientDriver, &mut dyn Amqp1ClientControl) -> R,
    ) -> Option<R> {
        let mut driver = self.driver.take()?;
        let mut ctrl = EndpointControl { ep: self, io };
        let r = f(driver.as_mut(), &mut ctrl);
        self.driver = Some(driver);
        Some(r)
    }

    fn with_driver(&mut self, f: impl FnOnce(&mut dyn Amqp1ClientDriver)) {
        if let Some(d) = self.driver.as_mut() {
            f(d.as_mut());
        }
    }

    fn fail_io(&mut self, io: &mut dyn Endpoint, msg: impl Into<String>) {
        self.state = ConnState::Closed;
        io.fail(io::Error::other(msg.into()));
    }

    fn clear_handshake_timer(&mut self) {
        if let Some(t) = self.handshake_timer.take() {
            t.cancel();
        }
    }

    fn arm_handshake_timeout(&mut self, io: &mut dyn Endpoint) {
        let handle = io.handle();
        self.handshake_timer = Some(io.schedule_timer(
            self.params.handshake_timeout,
            Box::new(move || {
                handle.with_endpoint(|ep| {
                    ep.fail(io::Error::new(io::ErrorKind::TimedOut, "amqp1 handshake timeout"));
                });
            }),
        ));
    }

    fn send_frame(&mut self, io: &mut dyn Endpoint, frame_type: u8, channel: u16, body: &[u8]) {
        outgoing::send_frame(io, frame_type, channel, body);
    }

    fn send_performative(&mut self, io: &mut dyn Endpoint, channel: u16, performative: &Performative) {
        let body = performative.encode();
        self.send_frame(io, FRAME_TYPE_AMQP, channel, &body);
    }

    fn choose_mechanism(&self, advertised: &[String]) -> Result<String, Amqp1ClientError> {
        let has = |name: &str| advertised.iter().any(|m| m.eq_ignore_ascii_case(name));
        if self.params.username.is_some() && has("PLAIN") {
            Ok("PLAIN".to_string())
        } else if has("ANONYMOUS") {
            Ok("ANONYMOUS".to_string())
        } else if self.params.username.is_some() && has("PLAIN") {
            Ok("PLAIN".to_string())
        } else {
            Err(Amqp1ClientError::Config(format!(
                "no supported SASL mechanism among peer's advertised {advertised:?}"
            )))
        }
    }

    fn send_sasl_init(&mut self, io: &mut dyn Endpoint, mechanism: String) {
        let initial_response = if mechanism.eq_ignore_ascii_case("PLAIN") {
            let user = self.params.username.clone().unwrap_or_default();
            let pass = self.params.password.clone().unwrap_or_default();
            let mut client = create_client(SaslMechanism::Plain, &user, &pass, None);
            let resp = match client.evaluate(None) {
                SaslClientStep::Response(r) | SaslClientStep::Complete(r) => r,
                SaslClientStep::Failure => Vec::new(),
            };
            self.sasl_client = Some(client);
            Some(resp)
        } else {
            None
        };
        let body = SaslBody::Init {
            mechanism,
            initial_response,
            hostname: self.params.hostname.clone(),
        }
        .encode();
        self.send_frame(io, FRAME_TYPE_SASL, 0, &body);
        self.state = ConnState::AwaitingSaslOutcome;
    }

    fn send_amqp_header_and_open(&mut self, io: &mut dyn Endpoint) {
        io.send(&protocol_header_bytes(PROTOCOL_ID_AMQP));
        let open = Open {
            container_id: self.params.container_id.clone(),
            hostname: self.params.hostname.clone(),
            max_frame_size: self.params.max_frame_size,
            channel_max: self.params.channel_max,
            idle_time_out: None,
            ..Default::default()
        };
        self.send_performative(io, 0, &Performative::Open(open));
        self.open_sent = true;
        self.state = ConnState::AwaitingOpen;
    }

    fn maybe_complete_open(&mut self, io: &mut dyn Endpoint) {
        if self.open_sent && self.open_received && self.state != ConnState::Open {
            self.clear_handshake_timer();
            self.state = ConnState::Open;
            self.with_driver_control(io, |d, c| d.on_connection_open(c));
        }
    }

    // -----------------------------------------------------------------
    // AMQP-layer performative handling.
    // -----------------------------------------------------------------

    fn handle_open(&mut self, io: &mut dyn Endpoint, open: Open) {
        // What the peer will accept. What it may send is limited by what we
        // said in our own `open`, which the frame parser already has.
        self.peer_max_frame_size = open.max_frame_size;
        self.open_received = true;
        self.maybe_complete_open(io);
    }

    fn handle_begin(&mut self, io: &mut dyn Endpoint, frame_channel: u16, begin: Begin) {
        let Some(local_channel) = begin.remote_channel else {
            self.fail_io(io, "peer-initiated sessions are not supported by this client");
            return;
        };
        let Some(session) = self.sessions.get_mut(&local_channel) else {
            self.fail_io(io, "begin.remote-channel does not match a session this side began");
            return;
        };
        session.remote_channel = Some(frame_channel);
        session.next_incoming_id = begin.next_outgoing_id;
        // Nothing has been sent on the session, so all of it is free.
        session.remote_incoming_window = begin.incoming_window;
        session.active = true;
        self.remote_channel_to_local.insert(frame_channel, local_channel);
        self.with_driver_control(io, |d, c| d.on_session_begin(c, local_channel));
    }

    fn handle_end(&mut self, io: &mut dyn Endpoint, frame_channel: u16, end: End) {
        let Some(&local_channel) = self.remote_channel_to_local.get(&frame_channel) else {
            return;
        };
        if let Some(ours) = self.sessions.remove(&local_channel).and_then(|s| s.end) {
            // What was to go first has nowhere to go now.
            outgoing::send_end(io, local_channel, ours);
        }
        self.remote_channel_to_local.remove(&frame_channel);
        let error = end.error;
        self.with_driver(|d| d.on_session_end(local_channel, error.as_ref()));
    }

    fn handle_attach(&mut self, io: &mut dyn Endpoint, frame_channel: u16, attach: Attach) {
        let Some(&local_channel) = self.remote_channel_to_local.get(&frame_channel) else {
            return;
        };
        let Some(session) = self.sessions.get_mut(&local_channel) else { return };
        let is_receiver = !attach.role_receiver; // peer's role is the opposite of ours
        let Some(&local_handle) = session.links_by_name.get(&link_key(&attach.name, is_receiver)) else {
            return; // peer-initiated attach: not supported by this client
        };
        let Some(link) = session.links.get_mut(&local_handle) else { return };
        if link.is_receiver {
            // Our delivery-count, as receiver, starts synced to the sender's.
            link.delivery_count = attach.initial_delivery_count.unwrap_or(0);
        }
        session.links_by_remote_handle.insert(attach.handle, local_handle);
        self.with_driver_control(io, |d, c| d.on_link_attached(c, local_handle, is_receiver));
    }

    fn handle_detach(&mut self, io: &mut dyn Endpoint, frame_channel: u16, detach: Detach) {
        let Some(&local_channel) = self.remote_channel_to_local.get(&frame_channel) else {
            return;
        };
        let Some(session) = self.sessions.get_mut(&local_channel) else { return };
        let Some(&local_handle) = session.links_by_remote_handle.get(&detach.handle) else { return };
        if let Some(link) = session.links.remove(&local_handle) {
            session.links_by_remote_handle.remove(&detach.handle);
            session.links_by_name.remove(&link_key(&link.name, link.is_receiver));
            if let Some(ours) = link.detach {
                outgoing::send_detach(io, local_channel, ours);
            }
        }
        let error = detach.error;
        let closed = detach.closed;
        self.with_driver(|d| d.on_link_detached(local_handle, error.as_ref(), closed));
    }

    fn handle_flow(&mut self, io: &mut dyn Endpoint, frame_channel: u16, flow: Flow) {
        let Some(&local_channel) = self.remote_channel_to_local.get(&frame_channel) else {
            return;
        };
        let Some(session) = self.sessions.get_mut(&local_channel) else { return };
        // The window is counted from what the peer has seen, so the frames it
        // has not yet seen come out of it. It may be any size up to 2^32 - 1.
        let next_incoming = flow.next_incoming_id.unwrap_or(0);
        let in_flight = session.next_outgoing_id.wrapping_sub(next_incoming);
        session.remote_incoming_window = flow.incoming_window.saturating_sub(in_flight);

        let Some(remote_handle) = flow.handle else {
            if flow.echo {
                self.send_session_flow(io, local_channel);
            }
            return;
        };
        let Some(&local_handle) = session.links_by_remote_handle.get(&remote_handle) else { return };
        let Some(link) = session.links.get_mut(&local_handle) else { return };
        if !link.is_receiver {
            let peer_delivery_count = flow.delivery_count.unwrap_or(link.delivery_count);
            let credit = flow.link_credit.unwrap_or(0);
            link.link_credit = serial_diff(serial_add(peer_delivery_count, credit), link.delivery_count).max(0) as u32;
            if link.link_credit > 0 {
                // What this flow lets go goes first, so that the driver finds
                // the room there is after it.
                self.outgoing.send_waiting(io, &mut self.sessions, self.peer_max_frame_size);
                self.with_driver_control(io, |d, c| d.on_credit(c, local_handle));
            }
        }
        if flow.echo {
            self.send_session_flow(io, local_channel);
        }
    }

    fn send_session_flow(&mut self, io: &mut dyn Endpoint, local_channel: u16) {
        let Some(session) = self.sessions.get(&local_channel) else { return };
        let flow = Flow {
            next_incoming_id: Some(session.next_incoming_id),
            incoming_window: session.incoming_window,
            next_outgoing_id: session.next_outgoing_id,
            outgoing_window: session.outgoing_window,
            ..Default::default()
        };
        self.send_performative(io, local_channel, &Performative::Flow(flow));
    }

    fn handle_transfer(&mut self, io: &mut dyn Endpoint, frame_channel: u16, transfer: Transfer, payload: &[u8]) {
        let Some(&local_channel) = self.remote_channel_to_local.get(&frame_channel) else {
            return;
        };

        let Some(local_handle) = ({
            let Some(session) = self.sessions.get_mut(&local_channel) else { return };
            session.next_incoming_id = serial_add(session.next_incoming_id, 1);
            session.incoming_window = session.incoming_window.saturating_sub(1);
            session.links_by_remote_handle.get(&transfer.handle).copied()
        }) else {
            return;
        };

        if let Some(delivery_id) = transfer.delivery_id {
            let tag = transfer.delivery_tag.clone().unwrap_or_default();
            {
                let session = self.sessions.get_mut(&local_channel).unwrap();
                let link = session.links.get_mut(&local_handle).unwrap();
                link.current_delivery = Some((delivery_id, tag.clone()));
                link.link_credit = link.link_credit.saturating_sub(1);
                link.delivery_count = serial_add(link.delivery_count, 1);
            }
            self.with_driver(|d| d.on_delivery_start(local_handle, delivery_id, &tag));
        }

        let current = {
            let session = self.sessions.get_mut(&local_channel).unwrap();
            let link = session.links.get_mut(&local_handle).unwrap();
            link.current_delivery.clone()
        };
        let Some((delivery_id, _tag)) = current else {
            self.fail_io(io, "transfer continuation with no delivery in progress");
            return;
        };

        {
            let mut mh = DriverMessageHandler { driver: self.driver.as_deref_mut(), handle: local_handle };
            let session = self.sessions.get_mut(&local_channel).unwrap();
            let link = session.links.get_mut(&local_handle).unwrap();
            link.parser.feed(payload, &mut mh);
            if !transfer.more {
                link.parser.end_message(&mut mh);
                link.current_delivery = None;
            }
        }

        let needs_reflow = {
            let session = self.sessions.get(&local_channel).unwrap();
            session.incoming_window <= session.initial_incoming_window / 2
        };
        if needs_reflow {
            if let Some(session) = self.sessions.get_mut(&local_channel) {
                session.incoming_window = session.initial_incoming_window;
            }
            self.send_session_flow(io, local_channel);
        }
        if !transfer.more {
            self.with_driver_control(io, |d, c| d.on_delivery_complete(c, local_handle, delivery_id));
        }
    }

    fn handle_disposition(&mut self, io: &mut dyn Endpoint, frame_channel: u16, disposition: Disposition) {
        let Some(&local_channel) = self.remote_channel_to_local.get(&frame_channel) else {
            return;
        };
        if !disposition.role_receiver {
            return; // peer reporting as sender about its own deliveries: not tracked by this client
        }
        let Some(session) = self.sessions.get_mut(&local_channel) else { return };
        let mut outcomes = Vec::new();
        for id in unsettled_between(&session.unsettled_sent, disposition.first, disposition.last) {
            if let Some((link_handle, tag)) = session.unsettled_sent.get(&id).cloned() {
                if disposition.settled {
                    session.unsettled_sent.remove(&id);
                }
                if let Some(state) = disposition.state.clone() {
                    outcomes.push((link_handle, tag, state, disposition.settled));
                }
            }
        }
        for (handle, tag, state, settled) in outcomes {
            self.with_driver(|d| d.on_delivery_outcome(handle, &tag, &state, settled));
        }
        let _ = io;
    }

    fn handle_close(&mut self, io: &mut dyn Endpoint, close: Close) {
        self.state = ConnState::Closed;
        self.outgoing.clear();
        let error = close.error;
        self.with_driver(|d| d.on_connection_close(error.as_ref()));
        io.close();
    }
}

/// The delivery-ids from `first` to `last` that may be unsettled, in that
/// order. The peer chooses the range, which may be nearly 2^32 wide, so what
/// this costs is bounded by the number of deliveries awaiting an outcome.
fn unsettled_between<T>(unsettled: &std::collections::HashMap<u32, T>, first: u32, last: u32) -> Vec<u32> {
    let span = last.wrapping_sub(first);
    if (span as usize) < unsettled.len() {
        return (0..=span).map(|offset| serial_add(first, offset)).collect();
    }
    let mut ids: Vec<u32> = unsettled.keys().copied().filter(|id| id.wrapping_sub(first) <= span).collect();
    ids.sort_unstable_by_key(|id| id.wrapping_sub(first));
    ids
}

fn link_key(name: &str, is_receiver: bool) -> String {
    if is_receiver {
        format!("r:{name}")
    } else {
        format!("s:{name}")
    }
}

fn protocol_header_bytes(protocol_id: u8) -> Vec<u8> {
    let mut v = b"AMQP".to_vec();
    v.push(protocol_id);
    v.extend_from_slice(&[1, 0, 0]);
    v
}

/// Forwards [`crate::codec::message::MessageHandler`] callbacks from one
/// link's [`crate::codec::message::MessageParser`] to the application driver.
struct DriverMessageHandler<'a> {
    driver: Option<&'a mut (dyn Amqp1ClientDriver + 'static)>,
    handle: u32,
}

impl MessageHandler for DriverMessageHandler<'_> {
    fn header(&mut self, header: MessageHeader) {
        if let Some(d) = self.driver.as_mut() {
            d.on_message_header(self.handle, &header);
        }
    }
    fn properties(&mut self, properties: MessageProperties) {
        if let Some(d) = self.driver.as_mut() {
            d.on_message_properties(self.handle, &properties);
        }
    }
    fn application_properties(&mut self, properties: Vec<(String, Value)>) {
        if let Some(d) = self.driver.as_mut() {
            d.on_message_application_properties(self.handle, &properties);
        }
    }
    fn data_chunk(&mut self, data: &[u8]) {
        if let Some(d) = self.driver.as_mut() {
            d.on_message_data(self.handle, data);
        }
    }
    fn error(&mut self, _err: Amqp1Error) {
        // Surfaced to the application via the connection-level `on_error`
        // path when the caller next observes the transport failing; a
        // malformed message body alone doesn't need a separate signal here.
    }
}

/// Bridges [`Amqp1FrameParser`] callbacks back into [`Amqp1ClientEndpoint`]
/// methods, avoiding a `&mut self` / `&mut self.parser` aliasing conflict
/// (the parser is temporarily moved out of `self` for the duration of one
/// [`ProtocolHandler::receive`] call — see that impl below).
struct ReceiveHandler<'a> {
    ep: &'a mut Amqp1ClientEndpoint,
    io: &'a mut dyn Endpoint,
}

impl Amqp1FrameHandler for ReceiveHandler<'_> {
    fn protocol_header(&mut self, protocol_id: u8, _major: u8, _minor: u8, _revision: u8) {
        match self.ep.state {
            ConnState::AwaitingSaslMechanisms | ConnState::AwaitingSaslOutcome => {
                if protocol_id != PROTOCOL_ID_SASL {
                    self.ep.fail_io(self.io, "expected SASL protocol header");
                }
            }
            ConnState::AwaitingOpen => {
                if protocol_id != PROTOCOL_ID_AMQP {
                    self.ep.fail_io(self.io, "expected AMQP protocol header");
                } else {
                    self.ep.state = ConnState::AwaitingOpen;
                }
            }
            _ => {}
        }
    }

    fn frame(&mut self, frame_type: u8, channel: u16, body: &[u8]) -> FrameOutcome {
        if frame_type == crate::codec::FRAME_TYPE_SASL {
            self.handle_sasl_body(body)
        } else {
            self.handle_amqp_body(channel, body)
        }
    }

    fn empty_frame(&mut self, _frame_type: u8, _channel: u16) -> FrameOutcome {
        // Heartbeat / keep-alive: no action needed (this client doesn't yet
        // enforce peer idle timeouts — see crate README).
        FrameOutcome::NONE
    }

    fn error(&mut self, err: Amqp1Error) {
        self.ep.fail_io(self.io, err.to_string());
    }
}

impl ReceiveHandler<'_> {
    fn handle_sasl_body(&mut self, body: &[u8]) -> FrameOutcome {
        let sasl = match SaslBody::decode(body) {
            Ok(s) => s,
            Err(e) => {
                self.ep.fail_io(self.io, e.to_string());
                return FrameOutcome::NONE;
            }
        };
        match sasl {
            SaslBody::Mechanisms(mechs) => {
                match self.ep.choose_mechanism(&mechs) {
                    Ok(m) => self.ep.send_sasl_init(self.io, m),
                    Err(e) => self.ep.fail_io(self.io, e.to_string()),
                }
                FrameOutcome::NONE
            }
            SaslBody::Challenge(challenge) => {
                let Some(mut client) = self.ep.sasl_client.take() else {
                    self.ep.fail_io(self.io, "unexpected SASL challenge (no exchange in progress)");
                    return FrameOutcome::NONE;
                };
                match client.evaluate(Some(&challenge)) {
                    SaslClientStep::Response(r) | SaslClientStep::Complete(r) => {
                        self.ep.sasl_client = Some(client);
                        let body = SaslBody::Response(r).encode();
                        self.ep.send_frame(self.io, FRAME_TYPE_SASL, 0, &body);
                    }
                    SaslClientStep::Failure => {
                        self.ep.fail_io(self.io, "SASL mechanism rejected broker challenge");
                    }
                }
                FrameOutcome::NONE
            }
            SaslBody::Outcome { code, .. } => {
                self.ep.sasl_client = None;
                if code == crate::codec::sasl::outcome_code::OK {
                    self.ep.send_amqp_header_and_open(self.io);
                    FrameOutcome { expect_protocol_header: true, ..FrameOutcome::NONE }
                } else {
                    self.ep.fail_io(self.io, format!("SASL authentication failed (outcome code {code})"));
                    FrameOutcome::NONE
                }
            }
            SaslBody::Init { .. } | SaslBody::Response(_) => {
                // Client-only: this side never receives its own request types.
                FrameOutcome::NONE
            }
        }
    }

    fn handle_amqp_body(&mut self, channel: u16, body: &[u8]) -> FrameOutcome {
        let (performative, consumed) = match decode_performative(body) {
            Ok(v) => v,
            Err(e) => {
                self.ep.fail_io(self.io, e.to_string());
                return FrameOutcome::NONE;
            }
        };
        match performative {
            Performative::Open(open) => self.ep.handle_open(self.io, open),
            Performative::Begin(begin) => self.ep.handle_begin(self.io, channel, begin),
            Performative::Attach(attach) => self.ep.handle_attach(self.io, channel, attach),
            Performative::Flow(flow) => self.ep.handle_flow(self.io, channel, flow),
            Performative::Transfer(transfer) => {
                self.ep.handle_transfer(self.io, channel, transfer, &body[consumed..])
            }
            Performative::Disposition(disposition) => self.ep.handle_disposition(self.io, channel, disposition),
            Performative::Detach(detach) => self.ep.handle_detach(self.io, channel, detach),
            Performative::End(end) => self.ep.handle_end(self.io, channel, end),
            Performative::Close(close) => self.ep.handle_close(self.io, close),
        }
        FrameOutcome::NONE
    }
}

impl ProtocolHandler for Amqp1ClientEndpoint {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        // Under implicit TLS what is sent now would not arrive: the header
        // follows in `security_established`.
        if !self.implicit_tls_pending {
            endpoint.send(&protocol_header_bytes(PROTOCOL_ID_SASL));
        }
        self.arm_handshake_timeout(endpoint);
    }

    fn security_established(&mut self, endpoint: &mut dyn Endpoint, _info: &SecurityInfo) {
        if std::mem::take(&mut self.implicit_tls_pending) {
            endpoint.send(&protocol_header_bytes(PROTOCOL_ID_SASL));
        }
    }

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            let mut parser = std::mem::replace(&mut self.parser, Amqp1FrameParser::new(0));
            {
                let mut rh = ReceiveHandler { ep: self, io: endpoint };
                parser.feed(data, &mut rh);
            }
            self.parser = parser;
            *data = &[];
        });
        // Entered with nothing new when the connection has room again, and
        // what has just arrived may have opened the peer's window.
        self.service_outgoing(endpoint);
    }

    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {
        self.clear_handshake_timer();
        self.sessions.clear();
        self.outgoing.clear();
        self.with_driver(|d| d.on_disconnected());
    }

    fn error(&mut self, _endpoint: &mut dyn Endpoint, err: &io::Error) {
        self.with_driver(|d| d.on_error(err));
    }
}

/// [`Amqp1ClientControl`] implementation, borrowing the endpoint and wire
/// connection for the duration of one driver callback (see
/// [`Amqp1ClientEndpoint::with_driver_control`]).
struct EndpointControl<'a> {
    ep: &'a mut Amqp1ClientEndpoint,
    io: &'a mut dyn Endpoint,
}

impl Amqp1ClientControl for EndpointControl<'_> {
    fn begin_session(&mut self) -> u16 {
        let local_channel = self.ep.next_local_channel;
        self.ep.next_local_channel += 1;
        let session = SessionState::new(local_channel);
        let begin = Begin {
            remote_channel: None,
            next_outgoing_id: session.next_outgoing_id,
            incoming_window: session.incoming_window,
            outgoing_window: session.outgoing_window,
            ..unset_begin_defaults()
        };
        self.ep.sessions.insert(local_channel, session);
        self.ep.send_performative(self.io, local_channel, &Performative::Begin(begin));
        local_channel
    }

    fn attach_sender(&mut self, channel: u16, name: &str, target: Target) -> u32 {
        let handle = self.ep.next_local_handle;
        let Some(session) = self.ep.sessions.get_mut(&channel) else { return 0 };
        session.add_link(handle, name.to_string(), false);
        self.ep.next_local_handle += 1;
        let attach = Attach {
            name: name.to_string(),
            handle,
            role_receiver: false,
            snd_settle_mode: 2,
            rcv_settle_mode: 0,
            source: Some(Source::default()),
            target: Some(target),
            unsettled: vec![],
            incomplete_unsettled: false,
            initial_delivery_count: Some(0),
            max_message_size: None,
            offered_capabilities: vec![],
            desired_capabilities: vec![],
            properties: vec![],
        };
        self.ep.send_performative(self.io, channel, &Performative::Attach(attach));
        handle
    }

    fn attach_receiver(&mut self, channel: u16, name: &str, source: Source) -> u32 {
        let handle = self.ep.next_local_handle;
        let Some(session) = self.ep.sessions.get_mut(&channel) else { return 0 };
        session.add_link(handle, name.to_string(), true);
        self.ep.next_local_handle += 1;
        let attach = Attach {
            name: name.to_string(),
            handle,
            role_receiver: true,
            snd_settle_mode: 2,
            rcv_settle_mode: 0,
            source: Some(source),
            target: Some(Target::default()),
            unsettled: vec![],
            incomplete_unsettled: false,
            initial_delivery_count: None,
            max_message_size: None,
            offered_capabilities: vec![],
            desired_capabilities: vec![],
            properties: vec![],
        };
        self.ep.send_performative(self.io, channel, &Performative::Attach(attach));
        handle
    }

    fn send(
        &mut self,
        handle: u32,
        delivery_tag: &[u8],
        header: Option<&MessageHeader>,
        properties: Option<&MessageProperties>,
        application_properties: &[(String, Value)],
        body: Bytes,
        settled: bool,
    ) -> Result<(), Amqp1ClientError> {
        let head = message_head(header, properties, application_properties, body.len() as u64)?;
        self.queue(handle, Delivery::held(delivery_tag.to_vec(), settled, head, body))
    }

    fn send_start(
        &mut self,
        handle: u32,
        delivery_tag: &[u8],
        header: Option<&MessageHeader>,
        properties: Option<&MessageProperties>,
        application_properties: &[(String, Value)],
        body_len: u64,
        settled: bool,
    ) -> Result<(), Amqp1ClientError> {
        let head = message_head(header, properties, application_properties, body_len)?;
        self.queue(handle, Delivery::streamed(delivery_tag.to_vec(), settled, head, body_len))
    }

    fn send_body(&mut self, handle: u32, data: &mut Bytes) {
        let max_frame_size = self.ep.peer_max_frame_size;
        self.ep.outgoing.feed(self.io, &mut self.ep.sessions, handle, data, max_frame_size);
        self.ep.outgoing.arm(self.io, &self.ep.sessions);
    }

    fn write_room(&self, handle: u32) -> usize {
        self.ep.outgoing.write_room(self.io.write_room(), &self.ep.sessions, handle)
    }

    fn on_writable(&mut self, handle: u32) {
        self.ep.outgoing.want(handle);
        self.ep.outgoing.arm(self.io, &self.ep.sessions);
    }

    fn add_credit(&mut self, handle: u32, credit: u32) {
        let Some(channel) = self.ep.find_link_channel(handle) else { return };
        let Some(session) = self.ep.sessions.get_mut(&channel) else { return };
        let Some(link) = session.links.get_mut(&handle) else { return };
        link.link_credit += credit;
        let flow = Flow {
            next_incoming_id: Some(session.next_incoming_id),
            incoming_window: session.incoming_window,
            next_outgoing_id: session.next_outgoing_id,
            outgoing_window: session.outgoing_window,
            handle: Some(handle),
            delivery_count: Some(link.delivery_count),
            link_credit: Some(link.link_credit),
            ..Default::default()
        };
        self.ep.send_performative(self.io, channel, &Performative::Flow(flow));
    }

    fn accept(&mut self, handle: u32, delivery_id: u32) {
        self.settle(handle, delivery_id, DeliveryState::Accepted);
    }

    fn reject(&mut self, handle: u32, delivery_id: u32, error: Option<CodecError>) {
        self.settle(handle, delivery_id, DeliveryState::Rejected(error));
    }

    fn release(&mut self, handle: u32, delivery_id: u32) {
        self.settle(handle, delivery_id, DeliveryState::Released);
    }

    fn modify(&mut self, handle: u32, delivery_id: u32, delivery_failed: bool, undeliverable_here: bool) {
        self.settle(
            handle,
            delivery_id,
            DeliveryState::Modified { delivery_failed, undeliverable_here, message_annotations: vec![] },
        );
    }

    fn detach_link(&mut self, handle: u32, closed: bool, error: Option<CodecError>) {
        let Some(channel) = self.ep.find_link_channel(handle) else { return };
        let Some(link) = self.ep.sessions.get_mut(&channel).and_then(|s| s.links.get_mut(&handle)) else {
            return;
        };
        if std::mem::replace(&mut link.detaching, true) {
            return;
        }
        abandon(link);
        link.detach = Some(Detach { handle, closed, error });
        self.ep.outgoing.finish(self.io, &mut self.ep.sessions);
    }

    fn end_session(&mut self, channel: u16, error: Option<CodecError>) {
        let Some(session) = self.ep.sessions.get_mut(&channel) else { return };
        if std::mem::replace(&mut session.end_sent, true) {
            return;
        }
        session.links.values_mut().for_each(abandon);
        session.end = Some(End { error });
        self.ep.outgoing.finish(self.io, &mut self.ep.sessions);
    }

    fn close(&mut self, error: Option<CodecError>) {
        if std::mem::replace(&mut self.ep.outgoing.closing, true) {
            return;
        }
        for session in self.ep.sessions.values_mut() {
            session.links.values_mut().for_each(abandon);
        }
        self.ep.outgoing.close = Some(Close { error });
        self.ep.outgoing.finish(self.io, &mut self.ep.sessions);
    }
}

impl EndpointControl<'_> {
    /// Put `delivery` on the sending link `handle`, using one of its credits,
    /// and send what can be sent.
    fn queue(&mut self, handle: u32, delivery: Delivery) -> Result<(), Amqp1ClientError> {
        let closing = self.ep.outgoing.closing;
        let Some(channel) = self.ep.find_link_channel(handle) else {
            return Err(Amqp1ClientError::Config("unknown link handle".into()));
        };
        let session = self.ep.sessions.get_mut(&channel).expect("session exists for attached link handle");
        let ending = session.end_sent;
        let link = session.links.get_mut(&handle).expect("link exists for attached link handle");
        if link.is_receiver {
            return Err(Amqp1ClientError::Config("cannot send on a receiving link".into()));
        }
        if closing || ending || link.detaching {
            return Err(Amqp1ClientError::Config("the link is closing".into()));
        }
        if link.link_credit == 0 {
            return Err(Amqp1ClientError::NoLinkCredit);
        }
        link.link_credit -= 1;
        link.delivery_count = serial_add(link.delivery_count, 1);
        link.outgoing.push_back(delivery);
        let max_frame_size = self.ep.peer_max_frame_size;
        self.ep.outgoing.send_waiting(self.io, &mut self.ep.sessions, max_frame_size);
        self.ep.outgoing.arm(self.io, &self.ep.sessions);
        Ok(())
    }

    fn settle(&mut self, handle: u32, delivery_id: u32, state: DeliveryState) {
        let Some(channel) = self.ep.find_link_channel(handle) else { return };
        let disposition = Disposition {
            role_receiver: true,
            first: delivery_id,
            last: delivery_id,
            settled: true,
            state: Some(state),
            batchable: false,
        };
        self.ep.send_performative(self.io, channel, &Performative::Disposition(disposition));
    }
}

/// The sections of a message before its body, for a body of `body_len` bytes.
fn message_head(
    header: Option<&MessageHeader>,
    properties: Option<&MessageProperties>,
    application_properties: &[(String, Value)],
    body_len: u64,
) -> Result<Bytes, Amqp1ClientError> {
    let body_len = u32::try_from(body_len)
        .map_err(|_| Amqp1ClientError::Config("a message body is at most 4 GiB - 1 bytes".into()))?;
    let mut enc = crate::codec::Encoder::new();
    if let Some(h) = header {
        enc.value(&h.encode());
    }
    if let Some(p) = properties {
        enc.value(&p.encode());
    }
    if !application_properties.is_empty() {
        enc.value(&crate::codec::message::encode_application_properties(application_properties));
    }
    let mut head = enc.into_bytes();
    head.extend_from_slice(&data_section_header(body_len));
    Ok(Bytes::from(head))
}

impl Amqp1ClientEndpoint {
    /// Carry on sending, tell the driver of the room there is, and send what
    /// was waiting for messages to go.
    fn service_outgoing(&mut self, io: &mut dyn Endpoint) {
        self.outgoing.woken();
        self.outgoing.send_waiting(io, &mut self.sessions, self.peer_max_frame_size);
        for handle in self.outgoing.take_writable(io.write_room(), &self.sessions) {
            self.with_driver_control(io, |d, c| d.on_writable(c, handle));
        }
        self.outgoing.finish(io, &mut self.sessions);
        self.outgoing.arm(io, &self.sessions);
    }

    fn find_link_channel(&self, handle: u32) -> Option<u16> {
        self.sessions
            .values()
            .find(|session| session.links.contains_key(&handle))
            .map(|session| session.local_channel)
    }
}

fn unset_begin_defaults() -> Begin {
    Begin {
        remote_channel: None,
        next_outgoing_id: 0,
        incoming_window: 0,
        outgoing_window: 0,
        handle_max: u32::MAX,
        offered_capabilities: vec![],
        desired_capabilities: vec![],
        properties: vec![],
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use hopf_core::testing::Peer;

    use super::*;

    struct Quiet;

    impl Amqp1ClientDriver for Quiet {
        fn on_error(&mut self, _: &io::Error) {}
        fn on_disconnected(&mut self) {}
    }

    impl Amqp1ClientHandlerFactory for Quiet {
        fn create(&self) -> Box<dyn Amqp1ClientDriver> {
            Box::new(Quiet)
        }
    }

    fn params(implicit_tls: bool) -> Amqp1ClientParams {
        Amqp1ClientParams {
            container_id: "test".into(),
            hostname: None,
            username: None,
            password: None,
            max_frame_size: 65536,
            channel_max: 16,
            handshake_timeout: Duration::from_secs(10),
            implicit_tls,
        }
    }

    #[test]
    fn a_plaintext_connection_opens_with_the_protocol_header() {
        let mut peer = Peer::connect(Amqp1ClientEndpoint::new(&Quiet, params(false)), |_| false);
        assert_eq!(peer.take_bytes(), protocol_header_bytes(PROTOCOL_ID_SASL));
    }

    /// What is sent before the TLS handshake has finished never arrives.
    #[test]
    fn over_implicit_tls_the_protocol_header_waits_for_the_handshake() {
        let mut peer = Peer::connect(Amqp1ClientEndpoint::new(&Quiet, params(true)), |_| false);
        assert!(peer.take_bytes().is_empty(), "sent before the connection was secure");
        peer.secure(&hopf_core::SecurityInfo::plaintext());
        assert_eq!(peer.take_bytes(), protocol_header_bytes(PROTOCOL_ID_SASL));
    }
}

#[cfg(test)]
#[path = "pacing_tests.rs"]
mod pacing_tests;

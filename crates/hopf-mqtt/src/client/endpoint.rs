// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! `MqttClientEndpoint` — async MQTT client as a [`ProtocolHandler`].
//!
//! Reuses [`MqttFrameParser`] / [`MqttFrameHandler`] directly — unlike the
//! POP3 / IMAP clients, MQTT's wire format is identical in both directions,
//! so there's no need for a separate client-side codec.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hopf_core::{Bytes, Endpoint, LoopBuf, ProtocolHandler, SecurityInfo, SharedTlsConnector, TimerHandle};

use crate::codec::packet::{reason, ConnectPacket, PublishHeader, QoS, SubscribeFilter, Will};
use crate::codec::parser::{MqttFrameHandler, MqttFrameParser};
use crate::codec::properties::property;
use crate::codec::{encode, varint, MqttError, Properties, ProtocolVersion};

use super::error::{MqttClientError, MqttClientResult};
use super::handlers::{MqttClientControl, MqttClientDriver, MqttClientHandlerFactory};
use super::outgoing::Outgoing;

/// The client's keep-alive: a timer that sends a PINGREQ every keep-alive
/// interval, and a deadline for the PINGRESP that answers each one.
///
/// The timers reach the connection only through its [`ConnHandle`], never
/// through [`Endpoint::fail`] for a routine tick: `fail` force-closes the
/// connection, so it is kept for the PINGRESP deadline, which is a real
/// failure. Each tick schedules the next, so stopping has to end the whole
/// chain, not just the timer that was first scheduled: `stopped` is checked
/// before every send, and `timers` holds the pending ones so they are
/// cancelled too rather than left to fire into nothing.
///
/// [`ConnHandle`]: hopf_core::ConnHandle
struct KeepAlive {
    interval: Duration,
    pingresp_timeout: Duration,
    stopped: AtomicBool,
    /// A PINGREQ is to be sent. The handler sends it, which alone knows
    /// whether a PUBLISH is part way out.
    due: AtomicBool,
    timers: Mutex<KeepAliveTimers>,
}

#[derive(Default)]
struct KeepAliveTimers {
    ping: Option<TimerHandle>,
    pingresp: Option<TimerHandle>,
}

impl KeepAlive {
    /// Start pinging on `ep`'s connection, the first PINGREQ `interval` from
    /// now.
    fn start(ep: &dyn Endpoint, interval: Duration, pingresp_timeout: Duration) -> Arc<Self> {
        let keep_alive = Arc::new(Self {
            interval,
            pingresp_timeout,
            stopped: AtomicBool::new(false),
            due: AtomicBool::new(false),
            timers: Mutex::default(),
        });
        Self::schedule_ping(&keep_alive, ep);
        keep_alive
    }

    fn schedule_ping(this: &Arc<Self>, ep: &dyn Endpoint) {
        if this.stopped.load(Ordering::Acquire) {
            return;
        }
        let handle = ep.handle();
        let next = Arc::clone(this);
        let timer = ep.schedule_timer(
            this.interval,
            Box::new(move || {
                if next.stopped.load(Ordering::Acquire) {
                    return;
                }
                handle.with_endpoint(move |ep| {
                    if next.stopped.load(Ordering::Acquire) || !ep.is_open() || ep.is_closing() {
                        return;
                    }
                    next.due.store(true, Ordering::Release);
                    ep.poke_handler();
                    Self::schedule_ping(&next, ep);
                });
            }),
        );
        this.store(timer, |t| &mut t.ping);
    }

    fn schedule_pingresp(this: &Arc<Self>, ep: &dyn Endpoint) {
        if this.pingresp_timeout.is_zero() || this.stopped.load(Ordering::Acquire) {
            return;
        }
        let handle = ep.handle();
        let timer = ep.schedule_timer(
            this.pingresp_timeout,
            Box::new(move || {
                handle.with_endpoint(|ep| {
                    ep.fail(io::Error::new(io::ErrorKind::TimedOut, "MQTT PINGRESP timed out"));
                });
            }),
        );
        this.store(timer, |t| &mut t.pingresp);
    }

    /// Keep `timer` in the slot `slot` picks, cancelling the one it replaces.
    fn store(&self, timer: TimerHandle, slot: fn(&mut KeepAliveTimers) -> &mut Option<TimerHandle>) {
        let mut timers = self.timers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = slot(&mut timers).replace(timer) {
            old.cancel();
        }
        // `stop` may have run on another thread since the caller checked; if
        // so, it found nothing to cancel.
        if self.stopped.load(Ordering::Acquire) {
            Self::cancel(&mut timers);
        }
    }

    /// Whether a PINGREQ has fallen due since last asked.
    fn take_due(&self) -> bool {
        self.due.swap(false, Ordering::AcqRel)
    }

    /// The PINGRESP has arrived: its deadline no longer applies.
    fn pingresp_received(&self) {
        let pending = self.timers.lock().unwrap_or_else(|e| e.into_inner()).pingresp.take();
        if let Some(t) = pending {
            t.cancel();
        }
    }

    #[cfg(test)]
    fn pingresp_pending(&self) -> bool {
        self.timers.lock().unwrap_or_else(|e| e.into_inner()).pingresp.is_some()
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        Self::cancel(&mut self.timers.lock().unwrap_or_else(|e| e.into_inner()));
    }

    fn cancel(timers: &mut KeepAliveTimers) {
        for t in [timers.ping.take(), timers.pingresp.take()].into_iter().flatten() {
            t.cancel();
        }
    }
}

/// Builder input bundled by [`super::facade::MqttClient`] — one call site,
/// avoids an eleven-plus-argument constructor. `Clone` because the
/// connector factory closure captures one and may run more than once.
#[derive(Clone)]
pub struct MqttClientParams {
    /// Protocol version to CONNECT with.
    pub version: ProtocolVersion,
    /// Client Identifier.
    pub client_id: String,
    /// Clean Session (3.1.1) / Clean Start (5.0).
    pub clean_start: bool,
    /// Keep Alive interval (0 disables keepalive).
    pub keep_alive: Duration,
    /// MQTT 5.0 Session Expiry Interval in seconds (0 = none).
    pub session_expiry_secs: u32,
    /// MQTT 5.0 Receive Maximum to advertise (`None` omits the property).
    pub receive_maximum: Option<u16>,
    /// CONNECT username.
    pub username: Option<String>,
    /// CONNECT password.
    pub password: Option<Vec<u8>>,
    /// Will Message.
    pub will: Option<Will>,
    /// TLS connector, only used for implicit TLS (MQTTS) — MQTT has no
    /// STARTTLS-style upgrade path.
    pub tls_connector: Option<SharedTlsConnector>,
    /// TLS server name (SNI / certificate verification).
    pub tls_server_name: Option<String>,
    /// Whether TLS starts immediately (MQTTS).
    pub implicit_tls: bool,
    /// How long to wait for CONNACK.
    pub connack_timeout: Duration,
    /// How long to wait for PINGRESP after a keepalive PINGREQ.
    pub pingresp_timeout: Duration,
}

/// Async MQTT client [`ProtocolHandler`]. Created by
/// [`super::facade::MqttClient::connect`].
pub struct MqttClientEndpoint {
    driver: Option<Box<dyn MqttClientDriver>>,
    parser: MqttFrameParser,
    version: ProtocolVersion,
    client_id: String,
    clean_start: bool,
    keep_alive: Duration,
    session_expiry_secs: u32,
    receive_maximum: Option<u16>,
    username: Option<String>,
    password: Option<Vec<u8>>,
    will: Option<Will>,
    implicit_tls_pending: bool,
    connack_timeout: Duration,
    connack_timer: Option<TimerHandle>,
    pingresp_timeout: Duration,
    /// Running from CONNACK until the connection ends; `None` before that
    /// and when the keep-alive is zero.
    keepalive: Option<Arc<KeepAlive>>,
    outgoing: Outgoing,
    next_packet_id: u16,
    pending_publish_header: Option<PublishHeader>,
    /// AUTH challenge received while the driver was taken (re-delivered on
    /// the next opportunity).
    pending_auth: Option<(u8, Properties)>,
    closed: bool,
}

impl MqttClientEndpoint {
    /// Create a new endpoint from a factory and connection parameters.
    pub fn new(factory: &dyn MqttClientHandlerFactory, params: MqttClientParams) -> Self {
        Self {
            driver: Some(factory.create()),
            parser: MqttFrameParser::new(params.version),
            version: params.version,
            client_id: params.client_id,
            clean_start: params.clean_start,
            keep_alive: params.keep_alive,
            session_expiry_secs: params.session_expiry_secs,
            receive_maximum: params.receive_maximum,
            username: params.username,
            password: params.password,
            will: params.will,
            implicit_tls_pending: params.implicit_tls,
            connack_timeout: params.connack_timeout,
            connack_timer: None,
            pingresp_timeout: params.pingresp_timeout,
            keepalive: None,
            outgoing: Outgoing::default(),
            next_packet_id: 1,
            pending_publish_header: None,
            pending_auth: None,
            closed: false,
        }
    }

    fn next_packet_id(&mut self) -> u16 {
        let id = self.next_packet_id;
        self.next_packet_id = if id == u16::MAX { 1 } else { id + 1 };
        id
    }

    fn send_connect(&mut self, ep: &mut dyn Endpoint) {
        let mut properties = Properties::new();
        if self.version.is_v5() {
            if let Some(rm) = self.receive_maximum {
                properties.set_u16(property::RECEIVE_MAXIMUM, rm);
            }
            if self.session_expiry_secs != 0 {
                properties.set_u32(property::SESSION_EXPIRY_INTERVAL, self.session_expiry_secs);
            }
        }
        let packet = ConnectPacket {
            version: self.version,
            clean_session: self.clean_start,
            keep_alive: self.keep_alive.as_secs().min(u16::MAX as u64) as u16,
            properties,
            client_id: self.client_id.clone(),
            will: self.will.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
        };
        ep.send(&encode::encode_connect(&packet));
        self.arm_connack_timer(ep);
    }

    fn arm_connack_timer(&mut self, ep: &mut dyn Endpoint) {
        if self.connack_timeout.is_zero() {
            return;
        }
        let handle = ep.handle();
        self.connack_timer = Some(ep.schedule_timer(
            self.connack_timeout,
            Box::new(move || {
                handle.with_endpoint(|ep2| {
                    ep2.fail(io::Error::new(io::ErrorKind::TimedOut, "MQTT CONNACK timed out"));
                });
            }),
        ));
    }

    fn start_keepalive(&mut self, ep: &dyn Endpoint) {
        if self.keep_alive.is_zero() {
            return;
        }
        if let Some(old) = self.keepalive.take() {
            old.stop();
        }
        self.keepalive = Some(KeepAlive::start(ep, self.keep_alive, self.pingresp_timeout));
    }

    /// Carry on sending, send the PINGREQ that is due, tell the driver of the
    /// room there is, and close if DISCONNECT has gone.
    fn service_outgoing(&mut self, ep: &mut dyn Endpoint) {
        self.outgoing.woken();
        self.outgoing.drain(ep);
        if self.keepalive.as_ref().is_some_and(|k| k.take_due()) {
            self.outgoing.ping(ep);
        }
        if let Some(err) = self.outgoing.take_failure() {
            if let Some(mut driver) = self.driver.take() {
                driver.on_error(&err);
                self.driver = Some(driver);
            }
            self.cancel_all_timers();
            self.outgoing.clear();
            ep.fail(err);
            return;
        }
        if self.outgoing.take_writable(ep.write_room()) {
            if let Some(mut driver) = self.driver.take() {
                driver.on_writable(&mut ClientCtx { handler: self, endpoint: ep });
                self.driver = Some(driver);
            }
        }
        // The answer is timed from when the PINGREQ goes, which may be a while
        // after it fell due.
        if self.outgoing.take_pinged() {
            if let Some(k) = &self.keepalive {
                KeepAlive::schedule_pingresp(k, ep);
            }
        }
        self.outgoing.close_if_sent(ep);
        self.outgoing.arm(ep);
    }

    fn cancel_all_timers(&mut self) {
        if let Some(t) = self.connack_timer.take() {
            t.cancel();
        }
        if let Some(k) = self.keepalive.take() {
            k.stop();
        }
    }
}

impl ProtocolHandler for MqttClientEndpoint {
    fn connected(&mut self, ep: &mut dyn Endpoint) {
        if self.implicit_tls_pending {
            return; // wait for security_established before sending CONNECT
        }
        self.send_connect(ep);
    }

    fn receive(&mut self, ep: &mut dyn Endpoint, buf: &mut LoopBuf) {
        // `parser.push` calls back into `self` (it implements
        // `MqttFrameHandler` directly below) — take it out of `self` first
        // so that isn't a simultaneous double borrow of the same field.
        let mut parser = std::mem::replace(&mut self.parser, MqttFrameParser::new(self.version));
        let mut ctx = ClientCtx { handler: self, endpoint: ep };
        parser.receive(buf, &mut ctx);
        self.parser = parser;
        // Entered with nothing new when the connection has room again, or a
        // PINGREQ is due.
        self.service_outgoing(ep);
    }

    fn security_established(&mut self, ep: &mut dyn Endpoint, _info: &SecurityInfo) {
        if self.implicit_tls_pending {
            self.implicit_tls_pending = false;
            self.send_connect(ep);
        }
    }

    fn disconnected(&mut self, _ep: &mut dyn Endpoint) {
        self.cancel_all_timers();
        self.outgoing.clear();
        if self.closed {
            return;
        }
        self.closed = true;
        if let Some(mut driver) = self.driver.take() {
            driver.on_disconnected();
            self.driver = Some(driver);
        }
    }

    fn error(&mut self, _ep: &mut dyn Endpoint, err: &io::Error) {
        self.cancel_all_timers();
        self.outgoing.clear();
        self.closed = true;
        if let Some(mut driver) = self.driver.take() {
            driver.on_error(err);
            self.driver = Some(driver);
        }
    }
}

/// Ephemeral adapter binding an in-progress `receive()` call's `Endpoint`
/// to the connection's persistent handler state (same pattern as the
/// server's `MqttControlHandler` `Ctx`). Implements both
/// [`MqttFrameHandler`] (wire callbacks from the parser) and
/// [`MqttClientControl`] (actions the driver can take from within its own
/// callbacks) — both need `handler` and `endpoint` together, and bundling
/// them here means callers of the driver just pass `&mut *self`.
struct ClientCtx<'h, 'e> {
    handler: &'h mut MqttClientEndpoint,
    endpoint: &'e mut dyn Endpoint,
}

impl ClientCtx<'_, '_> {
    /// The header of a PUBLISH with a payload of `payload_len` bytes, and its
    /// packet id.
    fn publish_header(
        &mut self,
        topic: &str,
        payload_len: u64,
        qos: QoS,
        retain: bool,
        properties: &Properties,
    ) -> MqttClientResult<(u16, Vec<u8>)> {
        if self.handler.outgoing.is_closing() {
            return Err(MqttClientError::Config("publish after disconnect".into()));
        }
        // What the packet's remaining length has to count.
        let mut remaining = 2 + topic.len() as u64;
        if qos != QoS::AtMostOnce {
            remaining += 2;
        }
        if self.handler.version.is_v5() {
            let len = properties.encoded_len();
            remaining += (varint::encoded_len(len as u32) + len) as u64;
        }
        if topic.len() > usize::from(u16::MAX) || payload_len > u64::from(varint::MAX_VALUE).saturating_sub(remaining) {
            return Err(MqttClientError::Config("message too large for an MQTT packet".into()));
        }
        let packet_id = if qos == QoS::AtMostOnce { 0 } else { self.handler.next_packet_id() };
        let fields = encode::PublishFields {
            topic,
            qos,
            dup: false,
            retain,
            packet_id,
            props: properties,
            version: self.handler.version,
        };
        Ok((packet_id, encode::encode_publish_header(&fields, payload_len)))
    }

    /// Tell the driver how the broker answered one of our publishes: a
    /// reason code of 0x80 or more is a refusal (MQTT 5.0 section 2.4).
    fn publish_answered(&mut self, packet_id: u16, reason_code: u8, properties: &Properties) {
        if let Some(mut driver) = self.handler.driver.take() {
            if reason_code >= reason::UNSPECIFIED_ERROR {
                driver.on_publish_failed(self, packet_id, reason_code, properties);
            } else {
                driver.on_publish_acked(self, packet_id);
            }
            self.handler.driver = Some(driver);
        }
    }
}

impl MqttClientControl for ClientCtx<'_, '_> {
    fn publish(&mut self, topic: &str, payload: Bytes, qos: QoS, retain: bool, properties: &Properties) -> MqttClientResult<u16> {
        let (packet_id, header) = self.publish_header(topic, payload.len() as u64, qos, retain, properties)?;
        self.handler.outgoing.publish(self.endpoint, header, payload);
        self.handler.outgoing.arm(self.endpoint);
        Ok(packet_id)
    }

    fn publish_start(&mut self, topic: &str, payload_len: u64, qos: QoS, retain: bool, properties: &Properties) -> MqttClientResult<u16> {
        let (packet_id, header) = self.publish_header(topic, payload_len, qos, retain, properties)?;
        self.handler.outgoing.publish_streamed(self.endpoint, header, payload_len);
        self.handler.outgoing.arm(self.endpoint);
        Ok(packet_id)
    }

    fn publish_body(&mut self, data: &mut Bytes) {
        self.handler.outgoing.feed(self.endpoint, data);
        self.handler.outgoing.arm(self.endpoint);
    }

    fn write_room(&self) -> usize {
        self.handler.outgoing.write_room(self.endpoint.write_room())
    }

    fn on_writable(&mut self) {
        self.handler.outgoing.want();
        self.handler.outgoing.arm(self.endpoint);
    }

    fn subscribe(&mut self, filters: &[SubscribeFilter]) -> u16 {
        let packet_id = self.handler.next_packet_id();
        let wire = encode::encode_subscribe(packet_id, filters, &Properties::new(), self.handler.version);
        self.handler.outgoing.packet(self.endpoint, wire);
        packet_id
    }

    fn unsubscribe(&mut self, topic_filters: &[String]) -> u16 {
        let packet_id = self.handler.next_packet_id();
        let wire = encode::encode_unsubscribe(packet_id, topic_filters, &Properties::new(), self.handler.version);
        self.handler.outgoing.packet(self.endpoint, wire);
        packet_id
    }

    fn auth(&mut self, reason_code: u8, properties: &Properties) {
        let wire = encode::encode_auth(reason_code, properties);
        self.handler.outgoing.packet(self.endpoint, wire);
    }

    fn disconnect(&mut self, reason_code: u8) {
        // Always sent: without it a 3.1.1 broker sees an abnormal close and
        // publishes the Will (the encoder drops the reason code for 3.1.1).
        let wire = encode::encode_disconnect(reason_code, &Properties::new(), self.handler.version);
        self.handler.outgoing.disconnect(self.endpoint, wire);
        self.handler.outgoing.arm(self.endpoint);
    }
}

impl MqttFrameHandler for ClientCtx<'_, '_> {
    fn connect(&mut self, _packet: ConnectPacket) {
        self.endpoint.close(); // clients don't receive CONNECT
    }

    fn connack(&mut self, session_present: bool, reason_code: u8, properties: Properties) {
        if let Some(t) = self.handler.connack_timer.take() {
            t.cancel();
        }
        self.handler.start_keepalive(self.endpoint);
        if let Some(mut driver) = self.handler.driver.take() {
            driver.on_connack(self, session_present, reason_code, &properties);
            self.handler.driver = Some(driver);
        }
        if reason_code != reason::SUCCESS {
            self.endpoint.close();
        }
    }

    fn start_publish(&mut self, header: PublishHeader) {
        if let Some(mut driver) = self.handler.driver.take() {
            driver.on_message_start(&header.topic, header.qos, header.retain, header.packet_id, &header.properties, header.payload_len);
            self.handler.driver = Some(driver);
        }
        self.handler.pending_publish_header = Some(header);
    }

    fn publish_data(&mut self, data: &[u8]) {
        if let Some(mut driver) = self.handler.driver.take() {
            driver.on_message_data(data);
            self.handler.driver = Some(driver);
        }
    }

    fn end_publish(&mut self) {
        let Some(header) = self.handler.pending_publish_header.take() else {
            return;
        };
        match header.qos {
            QoS::AtMostOnce => {}
            QoS::AtLeastOnce => {
                let wire = encode::encode_puback(header.packet_id, reason::SUCCESS, &Properties::new(), self.handler.version);
                self.handler.outgoing.urgent(self.endpoint, wire);
            }
            QoS::ExactlyOnce => {
                let wire = encode::encode_pubrec(header.packet_id, reason::SUCCESS, &Properties::new(), self.handler.version);
                self.handler.outgoing.urgent(self.endpoint, wire);
            }
        }
        if let Some(mut driver) = self.handler.driver.take() {
            driver.on_message_complete(self);
            self.handler.driver = Some(driver);
        }
    }

    fn puback(&mut self, packet_id: u16, reason_code: u8, properties: Properties) {
        self.publish_answered(packet_id, reason_code, &properties);
    }

    fn pubrec(&mut self, packet_id: u16, reason_code: u8, properties: Properties) {
        // A refusal (0x80 and up) ends the exchange: no PUBREL follows.
        if reason_code >= reason::UNSPECIFIED_ERROR {
            self.publish_answered(packet_id, reason_code, &properties);
            return;
        }
        // Our own outbound QoS 2 publish: broker acked receipt, complete
        // the handshake by releasing it.
        let wire = encode::encode_pubrel(packet_id, reason::SUCCESS, &Properties::new(), self.handler.version);
        self.handler.outgoing.urgent(self.endpoint, wire);
    }

    fn pubrel(&mut self, packet_id: u16, _reason_code: u8, _properties: Properties) {
        // Broker completing its own QoS 2 publish to us; we already
        // PUBREC'd and told the driver in `end_publish`.
        let wire = encode::encode_pubcomp(packet_id, reason::SUCCESS, &Properties::new(), self.handler.version);
        self.handler.outgoing.urgent(self.endpoint, wire);
    }

    fn pubcomp(&mut self, packet_id: u16, reason_code: u8, properties: Properties) {
        self.publish_answered(packet_id, reason_code, &properties);
    }

    fn subscribe(&mut self, _packet_id: u16, _properties: Properties, _filters: Vec<SubscribeFilter>) {
        self.endpoint.close(); // clients don't receive SUBSCRIBE
    }

    fn suback(&mut self, packet_id: u16, _properties: Properties, reason_codes: Vec<u8>) {
        if let Some(mut driver) = self.handler.driver.take() {
            driver.on_suback(self, packet_id, &reason_codes);
            self.handler.driver = Some(driver);
        }
    }

    fn unsubscribe(&mut self, _packet_id: u16, _properties: Properties, _topic_filters: Vec<String>) {
        self.endpoint.close(); // clients don't receive UNSUBSCRIBE
    }

    fn unsuback(&mut self, packet_id: u16, _properties: Properties, reason_codes: Vec<u8>) {
        if let Some(mut driver) = self.handler.driver.take() {
            driver.on_unsuback(self, packet_id, &reason_codes);
            self.handler.driver = Some(driver);
        }
    }

    fn ping_req(&mut self) {
        self.endpoint.close(); // clients don't receive PINGREQ
    }

    fn ping_resp(&mut self) {
        if let Some(k) = &self.handler.keepalive {
            k.pingresp_received();
        }
        if let Some(mut driver) = self.handler.driver.take() {
            driver.on_ping_resp(self);
            self.handler.driver = Some(driver);
        }
    }

    fn disconnect(&mut self, reason_code: u8, properties: Properties) {
        if let Some(mut driver) = self.handler.driver.take() {
            driver.on_server_disconnect(reason_code, &properties);
            self.handler.driver = Some(driver);
        }
        self.endpoint.close();
    }

    fn auth(&mut self, reason_code: u8, properties: Properties) {
        if let Some(mut driver) = self.handler.driver.take() {
            driver.on_auth(self, reason_code, &properties);
            self.handler.driver = Some(driver);
            if let Some((code, props)) = self.handler.pending_auth.take() {
                if let Some(mut driver) = self.handler.driver.take() {
                    driver.on_auth(self, code, &props);
                    self.handler.driver = Some(driver);
                }
            }
        } else {
            self.handler.pending_auth = Some((reason_code, properties));
        }
    }

    fn parse_error(&mut self, err: MqttError) {
        let io_err = io::Error::new(io::ErrorKind::InvalidData, err.to_string());
        if let Some(mut driver) = self.handler.driver.take() {
            driver.on_error(&io_err);
            self.handler.driver = Some(driver);
        }
        self.endpoint.close();
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod session_tests;

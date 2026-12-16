// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Sending at the pace the connection and the peer's session window allow,
//! against a broker scripted over an in-memory connection.

use std::io;
use std::sync::{Arc, Mutex};

use hopf_core::testing::Peer;

use super::*;
use crate::codec::{Attach, Begin, DeliveryState, Disposition, Flow, Open};

/// What the application does when told it may send on a link.
type Producer = Box<dyn FnMut(&mut dyn Amqp1ClientControl, u32) + Send>;

#[derive(Clone)]
struct App {
    sessions: u16,
    /// Link handles, in the order they were attached.
    handles: Arc<Mutex<Vec<u32>>>,
    /// The tags of the deliveries whose outcome arrived.
    outcomes: Arc<Mutex<Vec<Vec<u8>>>>,
    producer: Arc<Mutex<Producer>>,
}

impl App {
    fn new(sessions: u16) -> Self {
        Self {
            sessions,
            handles: Arc::default(),
            outcomes: Arc::default(),
            producer: Arc::new(Mutex::new(Box::new(|_, _| {}))),
        }
    }

    fn on_send(&self, f: impl FnMut(&mut dyn Amqp1ClientControl, u32) + Send + 'static) {
        *self.producer.lock().unwrap() = Box::new(f);
    }

    fn produce(&self, control: &mut dyn Amqp1ClientControl, handle: u32) {
        (self.producer.lock().unwrap())(control, handle);
    }
}

impl Amqp1ClientDriver for App {
    fn on_connection_open(&mut self, control: &mut dyn Amqp1ClientControl) {
        for _ in 0..self.sessions {
            control.begin_session();
        }
    }
    fn on_session_begin(&mut self, control: &mut dyn Amqp1ClientControl, channel: u16) {
        let handle = control.attach_sender(channel, &format!("s{channel}"), Target::with_address("q"));
        self.handles.lock().unwrap().push(handle);
    }
    fn on_credit(&mut self, control: &mut dyn Amqp1ClientControl, handle: u32) {
        self.produce(control, handle);
    }
    fn on_writable(&mut self, control: &mut dyn Amqp1ClientControl, handle: u32) {
        self.produce(control, handle);
    }
    fn on_delivery_outcome(&mut self, _: u32, tag: &[u8], _: &DeliveryState, _: bool) {
        self.outcomes.lock().unwrap().push(tag.to_vec());
    }
    fn on_error(&mut self, _: &io::Error) {}
    fn on_disconnected(&mut self) {}
}

impl Amqp1ClientHandlerFactory for App {
    fn create(&self) -> Box<dyn Amqp1ClientDriver> {
        Box::new(self.clone())
    }
}

fn frame(frame_type: u8, channel: u16, body: &[u8]) -> Vec<u8> {
    let mut v = ((8 + body.len()) as u32).to_be_bytes().to_vec();
    v.extend_from_slice(&[2, frame_type]);
    v.extend_from_slice(&channel.to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn amqp(channel: u16, performative: Performative) -> Vec<u8> {
    frame(FRAME_TYPE_AMQP, channel, &performative.encode())
}

/// A frame the client sent after the handshake.
struct Sent {
    performative: Performative,
    payload: Vec<u8>,
    size: usize,
}

struct Broker {
    peer: Peer<Amqp1ClientEndpoint>,
    app: App,
    unread: Vec<u8>,
}

struct Terms {
    max_frame_size: u32,
    incoming_window: u32,
    next_outgoing_id: u32,
}

impl Default for Terms {
    fn default() -> Self {
        Self { max_frame_size: 65536, incoming_window: 100_000, next_outgoing_id: 0 }
    }
}

impl Broker {
    /// Connect the client and take it as far as each sender being attached.
    fn attached(sessions: u16, terms: Terms) -> Self {
        let app = App::new(sessions);
        let params = Amqp1ClientParams {
            container_id: "test".into(),
            hostname: None,
            username: None,
            password: None,
            max_frame_size: 65536,
            channel_max: 16,
            handshake_timeout: Duration::from_secs(10),
            implicit_tls: false,
        };
        let mut peer = Peer::connect(Amqp1ClientEndpoint::new(&app, params), |_| false);
        peer.take_bytes();

        let mut sasl = protocol_header_bytes(PROTOCOL_ID_SASL);
        sasl.extend(frame(FRAME_TYPE_SASL, 0, &SaslBody::Mechanisms(vec!["ANONYMOUS".into()]).encode()));
        peer.run_bytes(&sasl);
        let outcome = SaslBody::Outcome { code: crate::codec::sasl::outcome_code::OK, additional_data: None };
        peer.run_bytes(&frame(FRAME_TYPE_SASL, 0, &outcome.encode()));
        let mut open = protocol_header_bytes(PROTOCOL_ID_AMQP);
        open.extend(amqp(0, Performative::Open(Open {
            container_id: "broker".into(),
            max_frame_size: terms.max_frame_size,
            ..Default::default()
        })));
        peer.run_bytes(&open);
        for channel in 0..sessions {
            peer.run_bytes(&amqp(channel, Performative::Begin(Begin {
                remote_channel: Some(channel),
                next_outgoing_id: terms.next_outgoing_id,
                incoming_window: terms.incoming_window,
                outgoing_window: 2048,
                handle_max: u32::MAX,
                offered_capabilities: vec![],
                desired_capabilities: vec![],
                properties: vec![],
            })));
        }
        let mut broker = Self { peer, app, unread: Vec::new() };
        let handles = broker.app.handles.lock().unwrap().clone();
        for (channel, &handle) in handles.iter().enumerate() {
            broker.peer.run_bytes(&amqp(channel as u16, Performative::Attach(Attach {
                name: format!("s{channel}"),
                handle,
                role_receiver: true,
                snd_settle_mode: 2,
                rcv_settle_mode: 0,
                source: Some(Source::default()),
                target: Some(Target::default()),
                unsettled: vec![],
                incomplete_unsettled: false,
                initial_delivery_count: None,
                max_message_size: None,
                offered_capabilities: vec![],
                desired_capabilities: vec![],
                properties: vec![],
            })));
        }
        broker
    }

    fn feed(&mut self, bytes: &[u8]) -> Vec<Sent> {
        let out = self.peer.run_bytes(bytes);
        self.read(out)
    }

    /// What the client has sent since last asked.
    fn sent(&mut self) -> Vec<Sent> {
        let out = self.peer.take_bytes();
        self.read(out)
    }

    fn read(&mut self, out: Vec<u8>) -> Vec<Sent> {
        self.unread.extend(out);
        let mut frames = Vec::new();
        while self.unread.len() >= 8 {
            let size = u32::from_be_bytes(self.unread[..4].try_into().unwrap()) as usize;
            assert!(size >= 8, "not a frame");
            if self.unread.len() < size {
                break;
            }
            let bytes: Vec<u8> = self.unread.drain(..size).collect();
            let (performative, used) = decode_performative(&bytes[8..]).expect("a performative");
            frames.push(Sent { performative, payload: bytes[8 + used..].to_vec(), size });
        }
        frames
    }

    /// Give the first link credit, which tells the application to send.
    fn credit(&mut self, credit: u32, incoming_window: u32, next_incoming_id: u32) -> Vec<Sent> {
        self.credit_link(0, credit, incoming_window, next_incoming_id)
    }

    fn credit_link(&mut self, link: u16, credit: u32, incoming_window: u32, next_incoming_id: u32) -> Vec<Sent> {
        let handle = self.app.handles.lock().unwrap()[link as usize];
        self.feed(&amqp(link, Performative::Flow(Flow {
            next_incoming_id: Some(next_incoming_id),
            incoming_window,
            next_outgoing_id: 0,
            outgoing_window: 2048,
            handle: Some(handle),
            delivery_count: Some(0),
            link_credit: Some(credit),
            ..Default::default()
        })))
    }

    /// Let the connection take what is queued, until nothing more comes.
    fn drain(&mut self) -> Vec<Sent> {
        let mut all = Vec::new();
        loop {
            self.peer.drain();
            let sent = self.sent();
            if sent.is_empty() {
                return all;
            }
            all.extend(sent);
            assert!(all.len() < 10_000, "frames without end");
        }
    }

    /// The session window alone.
    fn window(&mut self, incoming_window: u32, next_incoming_id: u32, echo: bool) -> Vec<Sent> {
        self.feed(&amqp(0, Performative::Flow(Flow {
            next_incoming_id: Some(next_incoming_id),
            incoming_window,
            next_outgoing_id: 0,
            outgoing_window: 2048,
            echo,
            ..Default::default()
        })))
    }
}

fn send(control: &mut dyn Amqp1ClientControl, handle: u32, tag: &[u8], body: Vec<u8>) {
    control.send(handle, tag, None, None, &[], body.into(), false).expect("send");
}

/// Send one message on the first flow only.
fn send_once(app: &App, bodies: Vec<Vec<u8>>) {
    let mut bodies = Some(bodies);
    app.on_send(move |control, handle| {
        for (i, body) in bodies.take().into_iter().flatten().enumerate() {
            send(control, handle, &[i as u8], body);
        }
    });
}

fn transfers(sent: &[Sent]) -> Vec<&Sent> {
    sent.iter().filter(|s| matches!(s.performative, Performative::Transfer(_))).collect()
}

/// The message the transfer frames carry: a single data section.
fn message_of(body: &[u8]) -> Vec<u8> {
    let mut message = data_section_header(body.len() as u32);
    message.extend_from_slice(body);
    message
}

fn payload_of(sent: &[&Sent]) -> Vec<u8> {
    sent.iter().flat_map(|s| s.payload.clone()).collect()
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn no_more_transfer_frames_are_sent_than_the_peers_window_holds() {
    let mut broker = Broker::attached(1, Terms { max_frame_size: 512, incoming_window: 2, ..Terms::default() });
    send_once(&broker.app, vec![pattern(3000)]);
    let mut all = broker.credit(10, 2, 0);
    assert_eq!(transfers(&all).len(), 2);

    let more = broker.window(3, 2, false);
    assert_eq!(transfers(&more).len(), 3);
    all.extend(more);

    all.extend(broker.window(100, 5, false));
    let frames = transfers(&all);
    assert_eq!(payload_of(&frames), message_of(&pattern(3000)));
    assert!(frames.iter().all(|f| f.size <= 512), "over the frame size");
}

#[test]
fn transfer_ids_count_frames_and_delivery_ids_count_messages() {
    let mut broker = Broker::attached(1, Terms { max_frame_size: 512, ..Terms::default() });
    send_once(&broker.app, vec![pattern(2000), pattern(2000)]);
    let sent = broker.credit(10, 100_000, 0);
    let frames = transfers(&sent);
    let ids: Vec<u32> = frames
        .iter()
        .filter_map(|f| match &f.performative {
            Performative::Transfer(t) => t.delivery_id,
            _ => None,
        })
        .collect();
    assert_eq!(ids, [0, 1]);
    let count = frames.len() as u32;
    assert!(count > 2);

    let echoed = broker.window(100_000, count, true);
    let Some(Performative::Flow(flow)) = echoed.last().map(|s| &s.performative) else {
        panic!("no flow in answer");
    };
    assert_eq!(flow.next_outgoing_id, count);
}

/// The peer numbers its own transfers as it likes.
#[test]
fn the_first_window_does_not_depend_on_the_peers_transfer_numbers() {
    let broker = Broker::attached(1, Terms { incoming_window: 100, next_outgoing_id: 0x9000_0000, ..Terms::default() });
    assert_eq!(broker.peer.handler.sessions[&0].remote_incoming_window, 100);
}

#[test]
fn link_handles_are_not_shared_between_sessions() {
    let broker = Broker::attached(2, Terms::default());
    let handles = broker.app.handles.lock().unwrap().clone();
    assert_eq!(handles.len(), 2);
    assert_ne!(handles[0], handles[1]);
}

#[test]
fn a_large_message_is_sent_as_the_connection_takes_it() {
    let mut broker = Broker::attached(1, Terms::default());
    let body = pattern(1024 * 1024);
    send_once(&broker.app, vec![body.clone()]);
    let mut all = broker.credit(10, 100_000, 0);
    let waiting: usize = all.iter().map(|s| s.size).sum();
    assert!(waiting <= 128 * 1024, "{waiting} bytes queued on a connection nothing is reading");

    let expected = message_of(&body);
    for _ in 0..200 {
        if payload_of(&transfers(&all)).len() >= expected.len() {
            break;
        }
        broker.peer.drain();
        all.extend(broker.sent());
    }
    assert_eq!(payload_of(&transfers(&all)), expected);
}

/// What the frames were, leaving out their contents: `T` for a transfer, then
/// `D`, `E` or `C`.
fn kinds(sent: &[Sent]) -> String {
    let mut out = String::new();
    for s in sent {
        let kind = match s.performative {
            Performative::Transfer(_) => 'T',
            Performative::Detach(_) => 'D',
            Performative::End(_) => 'E',
            Performative::Close(_) => 'C',
            _ => '?',
        };
        if !(kind == 'T' && out.ends_with('T')) {
            out.push(kind);
        }
    }
    out
}

#[test]
fn a_body_given_in_parts_is_taken_as_there_is_room_for_it() {
    let mut broker = Broker::attached(1, Terms::default());
    let body = pattern(1024 * 1024);
    let mut rest = Some(Bytes::from(body.clone()));
    let len = body.len() as u64;
    let mut started = false;
    let untaken = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&untaken);
    broker.app.on_send(move |control, handle| {
        let Some(data) = rest.as_mut() else { return };
        if !std::mem::replace(&mut started, true) {
            control.send_start(handle, b"big", None, None, &[], len, false).expect("send_start");
        }
        control.send_body(handle, data);
        seen.lock().unwrap().push(data.len());
        if data.is_empty() {
            rest = None;
        }
    });
    let mut all = broker.credit(1, 100_000, 0);
    let waiting: usize = all.iter().map(|s| s.size).sum();
    assert!(waiting <= 128 * 1024, "{waiting} bytes queued");
    assert!(untaken.lock().unwrap()[0] > 900_000, "took what there was no room for");
    all.extend(broker.drain());
    assert_eq!(untaken.lock().unwrap().last(), Some(&0), "not told of room");
    let frames = transfers(&all);
    assert_eq!(payload_of(&frames), message_of(&body));
    let Performative::Transfer(last) = &frames.last().unwrap().performative else { unreachable!() };
    assert!(!last.more);
}

#[test]
fn there_is_no_room_while_the_window_is_full_and_the_driver_is_told_when_it_opens() {
    let mut broker = Broker::attached(1, Terms { max_frame_size: 512, incoming_window: 1, ..Terms::default() });
    let rooms = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&rooms);
    let mut calls = 0;
    broker.app.on_send(move |control, handle| {
        calls += 1;
        let before = control.write_room(handle);
        if calls == 1 {
            send(control, handle, b"one", pattern(100));
            seen.lock().unwrap().push((before, control.write_room(handle)));
            control.on_writable(handle);
        } else {
            seen.lock().unwrap().push((before, 0));
        }
    });
    broker.credit(10, 1, 0);
    assert!(broker.drain().is_empty(), "sent into a full window");
    assert_eq!(rooms.lock().unwrap().len(), 1, "told of room there is not");
    let (before, after) = rooms.lock().unwrap()[0];
    assert!(before > 0);
    assert_eq!(after, 0);

    broker.window(5, 1, false);
    assert_eq!(rooms.lock().unwrap().len(), 2);
    assert!(rooms.lock().unwrap()[1].0 > 0);
}

#[test]
fn a_new_message_has_no_room_without_credit() {
    let mut broker = Broker::attached(1, Terms::default());
    let rooms = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&rooms);
    broker.app.on_send(move |control, handle| {
        send(control, handle, b"only", pattern(10));
        seen.lock().unwrap().push(control.write_room(handle));
        let refused = control.send(handle, b"next", None, None, &[], Bytes::new(), true);
        assert!(matches!(refused, Err(Amqp1ClientError::NoLinkCredit)));
    });
    broker.credit(1, 100, 0);
    assert_eq!(*rooms.lock().unwrap(), [0]);
}

#[test]
fn detach_end_and_close_follow_the_messages_already_sent() {
    for (last, after) in [('D', 0), ('E', 1), ('C', 2)] {
        let mut broker = Broker::attached(1, Terms::default());
        let body = pattern(512 * 1024);
        let mut once = Some(body.clone());
        broker.app.on_send(move |control, handle| {
            let Some(body) = once.take() else { return };
            send(control, handle, b"big", body);
            match after {
                0 => control.detach_link(handle, true, None),
                1 => control.end_session(0, None),
                _ => control.close(None),
            }
        });
        let mut all = broker.credit(10, 100_000, 0);
        assert_eq!(kinds(&all), "T");
        assert!(!broker.peer.is_closed());
        all.extend(broker.drain());
        assert_eq!(kinds(&all), format!("T{last}"));
        assert_eq!(payload_of(&transfers(&all)), message_of(&body));
        assert_eq!(broker.peer.is_closed(), last == 'C');
    }
}

#[test]
fn a_body_the_driver_never_finishes_does_not_hold_up_the_end_of_a_session() {
    let mut broker = Broker::attached(1, Terms::default());
    broker.app.on_send(move |control, handle| {
        control.send_start(handle, b"part", None, None, &[], 100, false).expect("send_start");
        control.send_body(handle, &mut Bytes::from_static(b"some of it"));
        send(control, handle, b"after", pattern(10));
        control.end_session(0, None);
    });
    let all = broker.credit(10, 100_000, 0);
    assert_eq!(kinds(&all), "TE");
    assert_eq!(transfers(&all).len(), 1, "sent a message in the middle of another");
}

#[test]
fn links_take_turns_on_the_connection() {
    let mut broker = Broker::attached(2, Terms::default());
    broker.app.on_send(move |control, handle| send(control, handle, b"big", pattern(1024 * 1024)));
    let mut all = broker.credit_link(0, 1, 100_000, 0);
    all.extend(broker.credit_link(1, 1, 100_000, 0));
    for _ in 0..6 {
        broker.peer.drain();
        all.extend(broker.sent());
    }
    let of = |link: u32| {
        transfers(&all)
            .iter()
            .filter(|s| matches!(&s.performative, Performative::Transfer(t) if t.handle == link))
            .count()
    };
    let handles = broker.app.handles.lock().unwrap().clone();
    assert!(of(handles[0]) >= 2 && of(handles[1]) >= 2, "{} and {}", of(handles[0]), of(handles[1]));
}

#[test]
fn nothing_more_is_accepted_after_detach_end_or_close() {
    for after in 0..3 {
        let mut broker = Broker::attached(1, Terms::default());
        let answers = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&answers);
        broker.app.on_send(move |control, handle| {
            for _ in 0..2 {
                match after {
                    0 => control.detach_link(handle, true, None),
                    1 => control.end_session(0, None),
                    _ => control.close(None),
                }
            }
            let room = control.write_room(handle);
            let refused = control.send(handle, b"late", None, None, &[], Bytes::new(), true).is_err();
            seen.lock().unwrap().push((room, refused));
        });
        let all = broker.credit(10, 100_000, 0);
        assert_eq!(*answers.lock().unwrap(), [(0, true)], "after {after}");
        assert_eq!(all.len(), 1, "after {after}: said twice");
    }
}

/// A flow that opens the window lets an older message go first, so that the
/// application finds room when it is told of the credit that came with it.
#[test]
fn what_was_waiting_has_gone_before_the_driver_is_told_of_credit() {
    let mut broker = Broker::attached(1, Terms { max_frame_size: 512, incoming_window: 1, ..Terms::default() });
    let rooms = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&rooms);
    let mut calls = 0;
    broker.app.on_send(move |control, handle| {
        calls += 1;
        seen.lock().unwrap().push(control.write_room(handle));
        if calls == 1 {
            send(control, handle, b"long", pattern(700));
        }
    });
    broker.credit(10, 1, 0);
    broker.credit(10, 100, 1);
    assert!(rooms.lock().unwrap()[1] > 0, "{:?}", rooms.lock().unwrap());
}

/// Each side's `max-frame-size` is what it will accept: the peer's limits what
/// is sent to it, not what it may send.
#[test]
fn the_peers_frame_size_does_not_limit_what_it_may_send() {
    let mut broker = Broker::attached(1, Terms { max_frame_size: 512, ..Terms::default() });
    let transfer = Transfer { handle: 0, delivery_id: Some(0), more: true, ..Default::default() };
    let mut body = Performative::Transfer(transfer).encode();
    body.extend_from_slice(&pattern(4000));
    broker.feed(&frame(FRAME_TYPE_AMQP, 0, &body));
    assert!(!broker.peer.is_closed(), "a frame within our own limit was refused");
}

fn accepted(first: u32, last: u32) -> Vec<u8> {
    amqp(0, Performative::Disposition(Disposition {
        role_receiver: true,
        first,
        last,
        settled: true,
        state: Some(DeliveryState::Accepted),
        batchable: false,
    }))
}

/// The peer names a range, and may name any it likes: what it costs must not
/// depend on how wide it is.
#[test]
fn a_disposition_over_a_vast_range_is_quickly_dealt_with() {
    // On a thread of its own, so that walking the range fails the test instead
    // of holding it up.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut broker = Broker::attached(1, Terms::default());
        send_once(&broker.app, vec![pattern(10)]);
        broker.credit(10, 100, 0);
        broker.feed(&accepted(0, u32::MAX - 1));
        let outcomes = broker.app.outcomes.lock().unwrap().clone();
        tx.send((outcomes, broker.peer.handler.sessions[&0].unsettled_sent.len())).ok();
    });
    let got = rx.recv_timeout(Duration::from_secs(5)).expect("still walking the range");
    assert_eq!(got, (vec![vec![0]], 0));
}

/// Delivery-ids wrap round, and outcomes are told in the order of the range.
#[test]
fn a_disposition_range_may_wrap() {
    let mut broker = Broker::attached(1, Terms::default());
    broker.peer.handler.sessions.get_mut(&0).unwrap().next_delivery_id = u32::MAX - 1;
    send_once(&broker.app, (0..5).map(|_| pattern(10)).collect());
    broker.credit(10, 100, 0);
    // The ids are MAX-1, MAX, 0, 1 and 2; the last is left out.
    broker.feed(&accepted(u32::MAX - 1, 1));
    assert_eq!(*broker.app.outcomes.lock().unwrap(), [[0], [1], [2], [3]]);
    assert_eq!(broker.peer.handler.sessions[&0].unsettled_sent.len(), 1);
}

// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! What the client has still to send.
//!
//! A message goes out a `transfer` frame at a time, and only while the
//! connection has room for it and the peer's session window holds another
//! frame (core spec 2.5.6). Transfers of different links may be interleaved,
//! so each link has its own queue and they take turns.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use hopf_core::{Bytes, Endpoint};

use crate::codec::serial::serial_add;
use crate::codec::{Close, Detach, End, Performative, Transfer, FRAME_TYPE_AMQP};

use super::session::{LinkState, SessionState};

/// The bytes of a frame before its body.
const FRAME_HEADER: usize = 8;

/// A transfer frame carries at least this much of a message, if it has it,
/// however little room there is: frames of a few bytes would use up the
/// peer's window for nothing.
const MIN_CHUNK: usize = 256;

/// One message waiting on a link, or part way out.
pub(super) struct Delivery {
    tag: Vec<u8>,
    settled: bool,
    /// Assigned with the first transfer frame.
    id: Option<u32>,
    /// The message sections before the body, not yet sent.
    head: Bytes,
    body: Body,
}

enum Body {
    /// A body the client holds.
    Held(Bytes),
    /// A body the driver is giving a part at a time: how much is still to
    /// come.
    Streamed(u64),
}

impl Delivery {
    pub(super) fn held(tag: Vec<u8>, settled: bool, head: Bytes, body: Bytes) -> Self {
        Self { tag, settled, id: None, head, body: Body::Held(body) }
    }

    pub(super) fn streamed(tag: Vec<u8>, settled: bool, head: Bytes, len: u64) -> Self {
        // With no body there is nothing for the driver to give.
        let body = if len == 0 { Body::Held(Bytes::new()) } else { Body::Streamed(len) };
        Self { tag, settled, id: None, head, body }
    }

    fn is_streamed(&self) -> bool {
        matches!(self.body, Body::Streamed(_))
    }
}

/// Send `body` as one frame.
pub(super) fn send_frame(ep: &mut dyn Endpoint, frame_type: u8, channel: u16, body: &[u8]) {
    ep.send(&frame_start(frame_type, channel, body, 0));
}

/// The frame header and `body`, for a frame with `more` bytes to follow them.
fn frame_start(frame_type: u8, channel: u16, body: &[u8], more: usize) -> Vec<u8> {
    let size = (FRAME_HEADER + body.len() + more) as u32;
    let mut frame = Vec::with_capacity(FRAME_HEADER + body.len());
    frame.extend_from_slice(&size.to_be_bytes());
    frame.push(2); // doff
    frame.push(frame_type);
    frame.extend_from_slice(&channel.to_be_bytes());
    frame.extend_from_slice(body);
    frame
}

/// What [`send_transfer`] did.
enum Step {
    /// Nothing could be sent.
    Blocked,
    /// A frame of a delivery that has more to come.
    Part,
    /// The last frame of a delivery.
    Last,
}

/// Send the next transfer frame of the delivery at the front of `handle`'s
/// queue, if the peer's window and the connection allow. `data` is what the
/// driver has for a streamed body; what is sent of it is taken from its front,
/// without being copied.
fn send_transfer(
    ep: &mut dyn Endpoint,
    session: &mut SessionState,
    handle: u32,
    data: Option<&mut Bytes>,
    max_frame_size: u32,
) -> Step {
    if session.remote_incoming_window == 0 || ep.write_room() == 0 {
        return Step::Blocked;
    }
    let channel = session.local_channel;
    let Some(link) = session.links.get_mut(&handle) else { return Step::Blocked };
    let Some(delivery) = link.outgoing.front_mut() else { return Step::Blocked };
    let Delivery { tag, settled, id, head, body } = delivery;
    let (source, left) = match body {
        Body::Held(held) => {
            let left = held.len() as u64;
            (held, left)
        }
        Body::Streamed(left) => match data {
            Some(data) if !data.is_empty() => (data, *left),
            _ => return Step::Blocked,
        },
    };

    let first = id.is_none();
    let delivery_id = *id.get_or_insert(session.next_delivery_id);
    let mut transfer = Transfer {
        handle,
        delivery_id: first.then_some(delivery_id),
        delivery_tag: first.then(|| tag.clone()),
        settled: first.then_some(*settled),
        more: true,
        ..Default::default()
    };
    let mut performative = Performative::Transfer(transfer.clone()).encode();
    let overhead = FRAME_HEADER + performative.len();
    let largest = (max_frame_size as usize).saturating_sub(overhead).max(1);
    let budget = largest.min(ep.write_room().saturating_sub(overhead).max(MIN_CHUNK));

    let head_part = head.split_to(head.len().min(budget));
    let n = source
        .len()
        .min(budget - head_part.len())
        .min(usize::try_from(left).unwrap_or(usize::MAX));
    let body_part = source.split_to(n);
    let left = left - n as u64;
    let more = !head.is_empty() || left > 0;
    if let Body::Streamed(remaining) = body {
        *remaining = left;
    }
    if !more {
        transfer.more = false;
        performative = Performative::Transfer(transfer).encode();
    }

    ep.send(&frame_start(FRAME_TYPE_AMQP, channel, &performative, head_part.len() + body_part.len()));
    for part in [head_part, body_part] {
        if !part.is_empty() {
            ep.send_bytes(part);
        }
    }

    session.remote_incoming_window -= 1;
    session.next_outgoing_id = serial_add(session.next_outgoing_id, 1);
    if first {
        session.next_delivery_id = serial_add(session.next_delivery_id, 1);
        if !*settled {
            session.unsettled_sent.insert(delivery_id, (handle, tag.clone()));
        }
    }
    if more {
        Step::Part
    } else {
        link.outgoing.pop_front();
        Step::Last
    }
}

/// Drop the first body on `link` that the driver has not finished, and what
/// follows it: nothing can be sent on a link in the middle of a message.
pub(super) fn abandon(link: &mut LinkState) {
    if let Some(at) = link.outgoing.iter().position(Delivery::is_streamed) {
        link.outgoing.truncate(at);
    }
}

fn link_of(sessions: &HashMap<u16, SessionState>, handle: u32) -> Option<(&SessionState, &LinkState)> {
    sessions.values().find_map(|s| s.links.get(&handle).map(|l| (s, l)))
}

#[derive(Default)]
pub(super) struct Outgoing {
    /// Links whose driver is to be told when there is room.
    wanted: BTreeSet<u32>,
    /// The link that last sent a frame, so that the others go next.
    served: u32,
    /// A write-ready callback is registered.
    armed: bool,
    /// Set by that callback.
    ready: Arc<AtomicBool>,
    /// The application has closed the connection.
    pub(super) closing: bool,
    /// `close`, held until the messages before it have gone.
    pub(super) close: Option<Close>,
}

impl Outgoing {
    /// Send what is waiting, a frame from each link in turn, until the
    /// connection or the peer can take no more.
    pub(super) fn send_waiting(
        &mut self,
        ep: &mut dyn Endpoint,
        sessions: &mut HashMap<u16, SessionState>,
        max_frame_size: u32,
    ) {
        let mut waiting: Vec<(u32, u16)> = sessions
            .iter()
            .flat_map(|(&channel, s)| {
                s.links.iter().filter(|(_, l)| !l.outgoing.is_empty()).map(move |(&h, _)| (h, channel))
            })
            .collect();
        waiting.sort_unstable();
        let next = waiting.partition_point(|&(h, _)| h <= self.served);
        waiting.rotate_left(next);
        loop {
            let mut sent = false;
            for &(handle, channel) in &waiting {
                let Some(session) = sessions.get_mut(&channel) else { continue };
                if !matches!(send_transfer(ep, session, handle, None, max_frame_size), Step::Blocked) {
                    self.served = handle;
                    sent = true;
                }
            }
            if !sent {
                break;
            }
        }
    }

    /// Send as much of the streamed body next on `handle` as there is room
    /// for, from the front of `data`.
    pub(super) fn feed(
        &mut self,
        ep: &mut dyn Endpoint,
        sessions: &mut HashMap<u16, SessionState>,
        handle: u32,
        data: &mut Bytes,
        max_frame_size: u32,
    ) {
        self.send_waiting(ep, sessions, max_frame_size);
        let Some(session) = sessions.values_mut().find(|s| s.links.contains_key(&handle)) else {
            return;
        };
        loop {
            let link = &session.links[&handle];
            let streamed = link.outgoing.front().is_some_and(Delivery::is_streamed);
            match send_transfer(ep, session, handle, Some(data), max_frame_size) {
                Step::Blocked => break,
                // What is left is not the next message's.
                Step::Last if streamed => break,
                Step::Part | Step::Last => {}
            }
        }
        // What is left is wanted only if a body is still waiting for it.
        if !data.is_empty() && session.links[&handle].outgoing.iter().any(Delivery::is_streamed) {
            self.wanted.insert(handle);
        }
    }

    /// Whether `handle` could take more of a message, the connection's own
    /// room aside.
    fn can_take(&self, sessions: &HashMap<u16, SessionState>, handle: u32) -> bool {
        let Some((session, link)) = link_of(sessions, handle) else { return false };
        if self.closing
            || session.end_sent
            || link.detaching
            || link.is_receiver
            || session.remote_incoming_window == 0
        {
            return false;
        }
        match link.outgoing.front() {
            // A new message needs credit.
            None => link.link_credit > 0,
            // One already started, which the driver is giving, does not.
            Some(delivery) => delivery.is_streamed(),
        }
    }

    /// How many bytes of message `handle` can take now.
    pub(super) fn write_room(&self, ep_room: usize, sessions: &HashMap<u16, SessionState>, handle: u32) -> usize {
        if self.can_take(sessions, handle) {
            ep_room
        } else {
            0
        }
    }

    /// Tell the driver when there is room on `handle`.
    pub(super) fn want(&mut self, handle: u32) {
        self.wanted.insert(handle);
    }

    /// The write-ready callback, if it has run, is no longer registered.
    pub(super) fn woken(&mut self) {
        if self.ready.swap(false, Ordering::SeqCst) {
            self.armed = false;
        }
    }

    /// The links whose driver is now to be told that there is room.
    pub(super) fn take_writable(&mut self, ep_room: usize, sessions: &HashMap<u16, SessionState>) -> Vec<u32> {
        self.wanted.retain(|&h| link_of(sessions, h).is_some());
        if ep_room == 0 {
            return Vec::new();
        }
        let told: Vec<u32> = self.wanted.iter().copied().filter(|&h| self.can_take(sessions, h)).collect();
        for handle in &told {
            self.wanted.remove(handle);
        }
        told
    }

    /// Ask the connection to say when it has room, if anything waits for only
    /// that. What waits for the peer's window or credit is woken by its `flow`.
    pub(super) fn arm(&mut self, ep: &mut dyn Endpoint, sessions: &HashMap<u16, SessionState>) {
        if self.armed {
            return;
        }
        let held = sessions.values().any(|s| {
            s.remote_incoming_window > 0
                && s.links.values().any(|l| l.outgoing.front().is_some_and(|d| !d.is_streamed()))
        });
        if !held && !self.wanted.iter().any(|&h| self.can_take(sessions, h)) {
            return;
        }
        self.armed = true;
        let ready = Arc::clone(&self.ready);
        ep.on_write_ready(Some(Box::new(move |ep| {
            ready.store(true, Ordering::SeqCst);
            ep.poke_handler();
        })));
    }

    /// Send the `detach`, `end` and `close` that waited for messages to go.
    pub(super) fn finish(&mut self, ep: &mut dyn Endpoint, sessions: &mut HashMap<u16, SessionState>) {
        for session in sessions.values_mut() {
            let channel = session.local_channel;
            for link in session.links.values_mut() {
                if link.outgoing.is_empty() {
                    if let Some(detach) = link.detach.take() {
                        send_detach(ep, channel, detach);
                    }
                }
            }
            if session.links.values().all(|l| l.outgoing.is_empty()) {
                if let Some(end) = session.end.take() {
                    send_end(ep, channel, end);
                }
            }
        }
        let sent = sessions.values().all(|s| s.links.values().all(|l| l.outgoing.is_empty()));
        if sent {
            if let Some(close) = self.close.take() {
                send_frame(ep, FRAME_TYPE_AMQP, 0, &Performative::Close(close).encode());
                ep.close();
            }
        }
    }

    pub(super) fn clear(&mut self) {
        self.wanted.clear();
        self.close = None;
    }
}

pub(super) fn send_detach(ep: &mut dyn Endpoint, channel: u16, detach: Detach) {
    send_frame(ep, FRAME_TYPE_AMQP, channel, &Performative::Detach(detach).encode());
}

pub(super) fn send_end(ep: &mut dyn Endpoint, channel: u16, end: End) {
    send_frame(ep, FRAME_TYPE_AMQP, channel, &Performative::End(end).encode());
}

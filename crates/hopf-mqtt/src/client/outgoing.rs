// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! What the client has still to send.
//!
//! A payload goes to the connection only as the connection has room for it.
//! MQTT allows nothing inside a PUBLISH, so what else is to be sent meanwhile
//! waits its turn here. With nothing part way out, packets go straight to the
//! connection.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use hopf_core::{Bytes, Endpoint};

use crate::codec::encode;

/// The most bytes of acknowledgement that can be waiting. A broker may have
/// no more unacknowledged than there are packet ids, which this is more than
/// enough for.
const MAX_URGENT: usize = 512 * 1024;

/// One thing waiting to be sent.
enum Item {
    /// Acknowledgements, which go ahead of anything not yet started.
    Urgent(Vec<u8>),
    /// A PINGREQ, which does the same.
    Ping,
    /// A packet sent in its turn.
    Packet(Vec<u8>),
    /// A PUBLISH: its header until it has been sent, and what is left of its
    /// payload.
    Publish { header: Option<Vec<u8>>, body: Body },
}

enum Body {
    /// A payload the client holds.
    Held(Bytes),
    /// A payload the driver is giving a part at a time: how much is still to
    /// come.
    Streamed(u64),
}

#[derive(Default)]
pub(super) struct Outgoing {
    queue: VecDeque<Item>,
    /// The driver is to be told when there is room for more.
    wanted: bool,
    /// The driver is to be told when the streamed payload can take more.
    feeding: bool,
    /// A write-ready callback is registered.
    armed: bool,
    /// Set by that callback.
    ready: Arc<AtomicBool>,
    /// DISCONNECT has been asked for: the connection closes once it has gone.
    closing: bool,
    /// A PINGREQ has gone, and its answer is now due.
    pinged: bool,
    /// Some payload has gone since a PINGREQ last fell due.
    moved: bool,
    /// Why the connection cannot go on.
    failed: Option<(io::ErrorKind, &'static str)>,
}

impl Outgoing {
    /// Send `packet` after everything already waiting.
    pub(super) fn packet(&mut self, ep: &mut dyn Endpoint, packet: Vec<u8>) {
        self.queue.push_back(Item::Packet(packet));
        self.drain(ep);
    }

    /// Send an acknowledgement as soon as the packet now going out is done.
    pub(super) fn urgent(&mut self, ep: &mut dyn Endpoint, packet: Vec<u8>) {
        let at = self.boundary();
        match self.queue.get_mut(at) {
            Some(Item::Urgent(waiting)) => {
                if waiting.len() + packet.len() > MAX_URGENT {
                    self.failed = Some((io::ErrorKind::InvalidData, "too many messages from the broker to acknowledge"));
                } else {
                    waiting.extend_from_slice(&packet);
                }
            }
            _ => self.queue.insert(at, Item::Urgent(packet)),
        }
        self.drain(ep);
    }

    /// A PINGREQ has fallen due: send it as soon as the packet now going out
    /// is done. If the last one is still waiting, and no payload has gone
    /// since it fell due, the connection is going nowhere.
    pub(super) fn ping(&mut self, ep: &mut dyn Endpoint) {
        let moved = std::mem::take(&mut self.moved);
        if self.queue.iter().any(|item| matches!(item, Item::Ping)) {
            if !moved {
                self.failed = Some((io::ErrorKind::TimedOut, "nothing sent for a keep-alive interval"));
            }
            return;
        }
        let mut at = self.boundary();
        if matches!(self.queue.get(at), Some(Item::Urgent(_))) {
            at += 1;
        }
        self.queue.insert(at, Item::Ping);
        self.drain(ep);
    }

    /// Where something can go ahead of the rest: after the packet part way
    /// out, if there is one.
    fn boundary(&self) -> usize {
        usize::from(matches!(self.queue.front(), Some(Item::Publish { header: None, .. })))
    }

    /// Why the connection has to be given up, if it does.
    pub(super) fn take_failure(&mut self) -> Option<io::Error> {
        self.failed.take().map(|(kind, why)| io::Error::new(kind, why))
    }

    /// Send a PUBLISH whose payload the client holds.
    pub(super) fn publish(&mut self, ep: &mut dyn Endpoint, header: Vec<u8>, payload: Bytes) {
        self.queue.push_back(Item::Publish { header: Some(header), body: Body::Held(payload) });
        self.drain(ep);
    }

    /// Expect `len` bytes of payload from the driver, through [`Self::feed`].
    /// The header goes with the first of them.
    pub(super) fn publish_streamed(&mut self, ep: &mut dyn Endpoint, header: Vec<u8>, len: u64) {
        let body = if len == 0 { Body::Held(Bytes::new()) } else { Body::Streamed(len) };
        self.queue.push_back(Item::Publish { header: Some(header), body });
        self.drain(ep);
    }

    /// Take from the front of `data` what belongs to the streamed payload next
    /// to be sent and there is room for.
    pub(super) fn feed(&mut self, ep: &mut dyn Endpoint, data: &mut Bytes) {
        self.drain(ep);
        let mut complete = false;
        if let Some(Item::Publish { header, body: Body::Streamed(left) }) = self.queue.front_mut() {
            let room = ep.write_room();
            if !data.is_empty() && room > 0 {
                if let Some(header) = header.take() {
                    ep.send(&header);
                }
                let n = data.len().min(room).min(usize::try_from(*left).unwrap_or(usize::MAX));
                ep.send_bytes(data.split_to(n));
                self.moved = true;
                *left -= n as u64;
                complete = *left == 0;
            }
        }
        if complete {
            self.queue.pop_front();
            self.drain(ep);
        }
        // What is left is wanted only if a payload is still waiting for it.
        if !data.is_empty() && self.queue.iter().any(is_streamed) {
            self.feeding = true;
        }
    }

    /// Send what is waiting until there is no more room, or what is next is
    /// for the driver to give. Packets other than PUBLISH are small, and go
    /// whether there is room or not.
    pub(super) fn drain(&mut self, ep: &mut dyn Endpoint) {
        while let Some(item) = self.queue.front_mut() {
            match item {
                Item::Urgent(packet) | Item::Packet(packet) => ep.send(packet),
                Item::Ping => {
                    ep.send(&encode::encode_pingreq());
                    self.pinged = true;
                }
                Item::Publish { body: Body::Streamed(_), .. } => break,
                Item::Publish { header, body: Body::Held(payload) } => {
                    if ep.write_room() == 0 {
                        break;
                    }
                    if let Some(header) = header.take() {
                        ep.send(&header);
                    }
                    let n = payload.len().min(ep.write_room());
                    if n > 0 {
                        ep.send_bytes(payload.split_to(n));
                        self.moved = true;
                    }
                    if !payload.is_empty() {
                        break;
                    }
                }
            }
            self.queue.pop_front();
        }
    }

    /// Whether a PINGREQ has gone since last asked.
    pub(super) fn take_pinged(&mut self) -> bool {
        std::mem::take(&mut self.pinged)
    }

    /// How many bytes of message can be taken now: none while the client is
    /// still sending what it was given before, or while something already
    /// waits behind a streamed payload.
    pub(super) fn write_room(&self, ep_room: usize) -> usize {
        let waiting = |item: &Item| matches!(item, Item::Packet(_) | Item::Publish { .. });
        let free = match self.queue.front() {
            None => true,
            Some(front) => is_streamed(front) && !self.queue.iter().skip(1).any(waiting),
        };
        if free && !self.closing {
            ep_room
        } else {
            0
        }
    }

    /// Whether the driver, asked to, could give more of a streamed payload now.
    fn can_feed(&self) -> bool {
        self.feeding && self.queue.front().is_some_and(is_streamed)
    }

    /// Tell the driver when there is room.
    pub(super) fn want(&mut self) {
        self.wanted = true;
    }

    /// The write-ready callback, if it has run, is no longer registered.
    pub(super) fn woken(&mut self) {
        if self.ready.swap(false, Ordering::SeqCst) {
            self.armed = false;
        }
    }

    /// Whether the driver is now to be told that there is room.
    pub(super) fn take_writable(&mut self, ep_room: usize) -> bool {
        let more = self.wanted && self.write_room(ep_room) > 0;
        let feed = self.can_feed() && ep_room > 0;
        if more {
            self.wanted = false;
        }
        if feed {
            self.feeding = false;
        }
        more || feed
    }

    /// Ask the connection to say when it has room, if anything waits for that.
    pub(super) fn arm(&mut self, ep: &mut dyn Endpoint) {
        let held = matches!(self.queue.front(), Some(Item::Publish { body: Body::Held(_), .. }));
        let wanted = self.wanted && self.write_room(1) > 0;
        if self.armed || !(held || wanted || self.can_feed()) {
            return;
        }
        self.armed = true;
        let ready = Arc::clone(&self.ready);
        ep.on_write_ready(Some(Box::new(move |ep| {
            ready.store(true, Ordering::SeqCst);
            ep.poke_handler();
        })));
    }

    /// Send DISCONNECT once the payloads the client holds have gone, and close
    /// the connection. A streamed payload the driver has not finished cannot be
    /// waited for: it is dropped, with what was to follow it, and if it was
    /// part way out the connection is closed without a DISCONNECT, there being
    /// nowhere to put one.
    pub(super) fn disconnect(&mut self, ep: &mut dyn Endpoint, packet: Vec<u8>) {
        if self.closing {
            return;
        }
        self.closing = true;
        if let Some(at) = self.queue.iter().position(is_streamed) {
            if matches!(self.queue[at], Item::Publish { header: None, .. }) {
                self.queue.clear();
                ep.close();
                return;
            }
            self.queue.truncate(at);
        }
        self.queue.push_back(Item::Packet(packet));
        self.drain(ep);
        self.close_if_sent(ep);
    }

    /// Close the connection if DISCONNECT was asked for and has gone.
    pub(super) fn close_if_sent(&mut self, ep: &mut dyn Endpoint) {
        if self.closing && self.queue.is_empty() && ep.is_open() {
            ep.close();
        }
    }

    pub(super) fn is_closing(&self) -> bool {
        self.closing
    }

    /// The connection is going: nothing more will be sent.
    pub(super) fn clear(&mut self) {
        self.queue.clear();
        self.wanted = false;
        self.feeding = false;
    }
}

fn is_streamed(item: &Item) -> bool {
    matches!(item, Item::Publish { body: Body::Streamed(_), .. })
}

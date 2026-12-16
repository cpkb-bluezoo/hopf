// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! What the client has still to send.
//!
//! A message body goes to the connection only as the connection has room for
//! it. Nothing else may be sent on a channel between the frames of one body,
//! so what a channel sends meanwhile waits its turn here. A channel with
//! nothing waiting is written to directly.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use hopf_core::{Bytes, Endpoint};

use crate::codec::encode::max_body_per_frame;
use crate::codec::types::{FRAME_BODY, FRAME_END};

/// The bytes of a frame besides its payload.
const FRAME_OVERHEAD: usize = 8;

/// One thing waiting on a channel.
enum Item {
    /// Whole frames.
    Frames(Vec<u8>),
    /// A body the client holds, framed as there is room.
    Body(Bytes),
    /// A body the driver is giving a part at a time: how much is still to
    /// come.
    Streamed(u64),
}

#[derive(Default)]
pub(super) struct Outgoing {
    /// Only channels with something waiting are here.
    channels: HashMap<u16, VecDeque<Item>>,
    /// Channels whose driver is to be told when there is room.
    wanted: BTreeSet<u16>,
    /// A write-ready callback is registered.
    armed: bool,
    /// Set by that callback.
    ready: Arc<AtomicBool>,
    /// `connection.close`, held until the bodies before it have gone.
    closing: Option<Vec<u8>>,
}

/// Send as much of `data`, up to `limit`, as there is room for, as body
/// frames. The payload is handed on without being copied. Returns how much of
/// it went.
fn send_body(ep: &mut dyn Endpoint, channel: u16, data: &mut Bytes, limit: u64, frame_max: u32) -> u64 {
    let max = max_body_per_frame(frame_max).max(1);
    let mut sent = 0u64;
    while !data.is_empty() && sent < limit {
        let room = ep.write_room();
        if room == 0 {
            break;
        }
        // With room for less than a frame's own overhead a single byte still
        // goes: to send nothing and wait for room that is already there would
        // never end.
        let fits = room.saturating_sub(FRAME_OVERHEAD).max(1);
        let left = usize::try_from(limit - sent).unwrap_or(usize::MAX);
        let n = data.len().min(max).min(fits).min(left);
        let mut header = [0u8; FRAME_OVERHEAD - 1];
        header[0] = FRAME_BODY;
        header[1..3].copy_from_slice(&channel.to_be_bytes());
        header[3..7].copy_from_slice(&(n as u32).to_be_bytes());
        ep.send(&header);
        ep.send_bytes(data.split_to(n));
        ep.send(&[FRAME_END]);
        sent += n as u64;
    }
    sent
}

impl Outgoing {
    /// Send whole frames on `channel`, after whatever is waiting there.
    pub(super) fn frames(&mut self, ep: &mut dyn Endpoint, channel: u16, frames: Vec<u8>) {
        match self.channels.get_mut(&channel) {
            Some(queue) => queue.push_back(Item::Frames(frames)),
            None => ep.send(&frames),
        }
    }

    /// Send a body whose header has just been given to [`Self::frames`].
    pub(super) fn body(&mut self, ep: &mut dyn Endpoint, channel: u16, body: Bytes, frame_max: u32) {
        if body.is_empty() {
            return;
        }
        self.channels.entry(channel).or_default().push_back(Item::Body(body));
        self.drain(ep, channel, frame_max);
        self.arm(ep);
    }

    /// Expect `len` bytes of body from the driver, through [`Self::feed`].
    pub(super) fn streamed(&mut self, channel: u16, len: u64) {
        if len > 0 {
            self.channels.entry(channel).or_default().push_back(Item::Streamed(len));
        }
    }

    /// Take from the front of `data` what belongs to the streamed body next on
    /// `channel` and there is room for.
    pub(super) fn feed(&mut self, ep: &mut dyn Endpoint, channel: u16, data: &mut Bytes, frame_max: u32) {
        let Some(queue) = self.channels.get_mut(&channel) else {
            return;
        };
        let mut complete = false;
        if let Some(Item::Streamed(left)) = queue.front_mut() {
            *left -= send_body(ep, channel, data, *left, frame_max);
            complete = *left == 0;
        }
        if complete {
            queue.pop_front();
            self.drain(ep, channel, frame_max);
        }
        // What is left is wanted only if a body is still waiting for it.
        let awaited = self
            .channels
            .get(&channel)
            .is_some_and(|q| q.iter().any(|item| matches!(item, Item::Streamed(_))));
        if !data.is_empty() && awaited {
            self.wanted.insert(channel);
        }
        self.arm(ep);
    }

    /// How many bytes may be given for `channel` now.
    pub(super) fn write_room(&self, ep_room: usize, channel: u16) -> usize {
        match self.channels.get(&channel).and_then(VecDeque::front) {
            None | Some(Item::Streamed(_)) => ep_room,
            // The client is still sending what it was given before.
            Some(Item::Frames(_) | Item::Body(_)) => 0,
        }
    }

    /// Tell the driver when there is room on `channel`.
    pub(super) fn want(&mut self, ep: &mut dyn Endpoint, channel: u16) {
        self.wanted.insert(channel);
        self.arm(ep);
    }

    /// `channel` has closed: what was waiting on it is dropped.
    pub(super) fn drop_channel(&mut self, channel: u16) {
        self.channels.remove(&channel);
        self.wanted.remove(&channel);
    }

    pub(super) fn clear(&mut self) {
        self.channels.clear();
        self.wanted.clear();
        self.closing = None;
    }

    /// Send `connection.close` once the bodies the client holds have gone. A
    /// streamed body the driver has not finished cannot be waited for.
    pub(super) fn close(&mut self, ep: &mut dyn Endpoint, frame: Vec<u8>) {
        self.closing = Some(frame);
        self.close_if_sent(ep);
    }

    /// Carry on if the connection has said it has room. Returns the channels
    /// whose driver is to be told so; call [`Self::arm`] when it has been.
    pub(super) fn service(&mut self, ep: &mut dyn Endpoint, frame_max: u32) -> Vec<u16> {
        if !self.ready.swap(false, Ordering::SeqCst) {
            return Vec::new();
        }
        self.armed = false;
        let waiting: Vec<u16> = self.channels.keys().copied().collect();
        for channel in waiting {
            self.drain(ep, channel, frame_max);
        }
        self.close_if_sent(ep);
        let room = ep.write_room();
        let told: Vec<u16> = self.wanted.iter().copied().filter(|&c| self.write_room(room, c) > 0).collect();
        for channel in &told {
            self.wanted.remove(channel);
        }
        told
    }

    /// Ask the connection to say when it has room, if anything waits for that.
    pub(super) fn arm(&mut self, ep: &mut dyn Endpoint) {
        if self.armed || (self.wanted.is_empty() && !self.sending()) {
            return;
        }
        self.armed = true;
        let ready = Arc::clone(&self.ready);
        ep.on_write_ready(Some(Box::new(move |ep| {
            ready.store(true, Ordering::SeqCst);
            ep.poke_handler();
        })));
    }

    /// Whether something the client holds is waiting for room.
    fn sending(&self) -> bool {
        self.channels.values().any(|q| matches!(q.front(), Some(Item::Frames(_) | Item::Body(_))))
    }

    fn close_if_sent(&mut self, ep: &mut dyn Endpoint) {
        if self.sending() {
            self.arm(ep);
        } else if let Some(frame) = self.closing.take() {
            self.channels.clear();
            ep.send(&frame);
        }
    }

    /// Send what is waiting on `channel` until there is no more room, or what
    /// is next is for the driver to give.
    fn drain(&mut self, ep: &mut dyn Endpoint, channel: u16, frame_max: u32) {
        let Some(queue) = self.channels.get_mut(&channel) else {
            return;
        };
        while let Some(item) = queue.front_mut() {
            match item {
                Item::Frames(frames) => {
                    if ep.write_room() == 0 {
                        break;
                    }
                    ep.send(frames);
                }
                Item::Body(body) => {
                    send_body(ep, channel, body, u64::MAX, frame_max);
                    if !body.is_empty() {
                        break;
                    }
                }
                Item::Streamed(_) => break,
            }
            queue.pop_front();
        }
        if queue.is_empty() {
            self.channels.remove(&channel);
        }
    }
}

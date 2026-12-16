// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! What the broker holds for one session.
//!
//! Every message for a session goes into its queue, and its connection takes
//! them out as it has room. The queue is bounded: what a session has waiting,
//! sent and not yet acknowledged, or stored while it is offline, counts
//! against it, and once it is full new messages for it are dropped.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use hopf_core::Bytes;

use crate::codec::QoS;
use crate::server::expiry::is_expired;
use crate::server::store::QueuedMessage;

use super::RetainedSnapshot;

/// How much one session may have.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub(super) messages: usize,
    pub(super) bytes: usize,
}

/// A retained message a new subscription is to be sent. Its payload stays on
/// disk until the connection is ready for it.
#[derive(Debug)]
pub(crate) struct RetainedDue {
    pub(crate) topic: String,
    pub(crate) msg: RetainedSnapshot,
    pub(crate) max_qos: QoS,
}

/// What the connection is to do next.
pub(crate) enum Delivery {
    /// Send a PUBLISH: its header, then its payload.
    Send { header: Vec<u8>, payload: Bytes },
    /// Read a retained message.
    Load(RetainedDue),
    /// Wait for more room.
    NoRoom,
}

pub(super) enum Entry {
    Message(QueuedMessage),
    Retained(RetainedDue),
}

struct Unacked {
    bytes: usize,
    /// PUBREC has come: only PUBCOMP is awaited.
    released: bool,
}

/// What a message counts against its session.
pub(super) fn cost(msg: &QueuedMessage) -> usize {
    msg.payload.len() + msg.topic.len() + msg.properties.encoded_len()
}

#[derive(Default)]
pub(super) struct SessionQueue {
    /// Not yet sent.
    waiting: VecDeque<Entry>,
    messages: usize,
    bytes: usize,
    /// Sent at QoS 1 or 2 and not yet acknowledged, by packet id.
    unacked: HashMap<u16, Unacked>,
    unacked_bytes: usize,
    /// Held by the message store while the session is offline.
    offline_messages: usize,
    offline_bytes: usize,
    /// To be sent again.
    resend: VecDeque<(u16, QueuedMessage)>,
    /// CONNACK has gone, so messages may follow it.
    pub(super) live: bool,
    /// The connection has been told there is something for it, and has not yet
    /// found the queue empty.
    pub(super) woken: bool,
    /// A retained message is being read.
    pub(super) loading: bool,
}

impl SessionQueue {
    /// Whether there is a place for a message costing `size`. One always is,
    /// however large, when the session has nothing.
    pub(super) fn admits(&self, size: usize, limits: Limits) -> bool {
        let messages = self.messages + self.unacked.len() + self.offline_messages;
        let bytes = self.bytes + self.unacked_bytes + self.offline_bytes;
        messages == 0 || (messages < limits.messages && bytes.saturating_add(size) <= limits.bytes)
    }

    pub(super) fn push(&mut self, msg: QueuedMessage) {
        self.messages += 1;
        self.bytes += cost(&msg);
        self.waiting.push_back(Entry::Message(msg));
    }

    /// Queue a retained message, in place of one for the same topic that has
    /// yet to be read.
    pub(super) fn push_retained(&mut self, due: RetainedDue) {
        let same = |e: &&mut Entry| matches!(e, Entry::Retained(r) if r.topic == due.topic);
        match self.waiting.iter_mut().find(same) {
            Some(entry) => *entry = Entry::Retained(due),
            None => self.waiting.push_back(Entry::Retained(due)),
        }
    }

    /// Put a retained message that has been read back where it came from.
    pub(super) fn push_loaded(&mut self, msg: QueuedMessage) {
        self.messages += 1;
        self.bytes += cost(&msg);
        self.waiting.push_front(Entry::Message(msg));
    }

    /// The next thing to do, leaving messages past their expiry behind.
    pub(super) fn front(&mut self) -> Option<&Entry> {
        let now = Instant::now();
        while matches!(self.waiting.front(), Some(Entry::Message(m)) if is_expired(&m.properties, m.received_at, now)) {
            self.pop_message();
        }
        self.waiting.front()
    }

    pub(super) fn pop(&mut self) -> Option<Entry> {
        let entry = self.waiting.pop_front();
        if let Some(Entry::Message(m)) = &entry {
            self.messages -= 1;
            self.bytes -= cost(m);
        }
        entry
    }

    fn pop_message(&mut self) -> Option<QueuedMessage> {
        match self.pop() {
            Some(Entry::Message(m)) => Some(m),
            _ => None,
        }
    }

    pub(super) fn resend(&mut self, packet_id: u16, msg: QueuedMessage) -> bool {
        let wanted = self.unacked.get(&packet_id).is_some_and(|u| !u.released)
            && !self.resend.iter().any(|(id, _)| *id == packet_id);
        if wanted {
            self.resend.push_back((packet_id, msg));
        }
        wanted
    }

    pub(super) fn next_resend(&mut self) -> Option<(u16, QueuedMessage)> {
        self.resend.pop_front()
    }

    pub(super) fn has_more(&self) -> bool {
        !self.waiting.is_empty() || !self.resend.is_empty()
    }

    pub(super) fn in_flight(&self) -> usize {
        self.unacked.len()
    }

    pub(super) fn is_unacked(&self, packet_id: u16) -> bool {
        self.unacked.contains_key(&packet_id)
    }

    pub(super) fn sent(&mut self, packet_id: u16, bytes: usize) {
        self.unacked_bytes += bytes;
        self.unacked.insert(packet_id, Unacked { bytes, released: false });
    }

    pub(super) fn acknowledged(&mut self, packet_id: u16) {
        if let Some(u) = self.unacked.remove(&packet_id) {
            self.unacked_bytes -= u.bytes;
            self.resend.retain(|(id, _)| *id != packet_id);
        }
    }

    /// The subscriber has the message: it need not be held any longer.
    /// Returns whether the packet id was one awaiting that.
    pub(super) fn released(&mut self, packet_id: u16) -> bool {
        let Some(u) = self.unacked.get_mut(&packet_id) else {
            return false;
        };
        self.unacked_bytes -= u.bytes;
        u.bytes = 0;
        u.released = true;
        self.resend.retain(|(id, _)| *id != packet_id);
        true
    }

    pub(super) fn stored_offline(&mut self, bytes: usize) {
        self.offline_messages += 1;
        self.offline_bytes += bytes;
    }

    /// A new connection has taken over the session: nothing is to be sent on
    /// it before its CONNACK, and what the last one was sent is forgotten.
    pub(super) fn attach(&mut self) {
        self.live = false;
        self.woken = false;
        self.unacked.clear();
        self.unacked_bytes = 0;
        self.resend.clear();
    }

    /// The connection has gone. Returns the messages that are now the
    /// store's to keep; retained messages not yet read stay here.
    pub(super) fn detach(&mut self) -> Vec<QueuedMessage> {
        self.attach();
        let mut messages = Vec::new();
        for entry in std::mem::take(&mut self.waiting) {
            match entry {
                Entry::Message(m) => messages.push(m),
                retained => self.waiting.push_back(retained),
            }
        }
        self.messages = 0;
        self.bytes = 0;
        messages
    }

    /// Take back from the store what was kept while the session was offline.
    /// It is older than anything queued since, save retained messages.
    pub(super) fn restore(&mut self, messages: Vec<QueuedMessage>) {
        let at = self.waiting.iter().take_while(|e| matches!(e, Entry::Retained(_))).count();
        let newer = self.waiting.split_off(at);
        for msg in messages {
            self.push(msg);
        }
        self.waiting.extend(newer);
        self.offline_messages = 0;
        self.offline_bytes = 0;
    }
}

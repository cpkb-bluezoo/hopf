// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! What an HTTP/2 connection has to send, in order.
//!
//! Frame headers, control frames and header blocks are gathered in one small
//! buffer. A DATA payload is not copied into it: it is queued as the
//! [`Bytes`] it came as, between the buffer's earlier contents (sealed into a
//! part of their own) and what is gathered after it.

use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};

use hopf_core::{Bytes, Endpoint};

use super::frame;

/// A payload this small is copied into the buffer: a part of its own costs
/// more than the copy.
const COPY_BELOW: usize = 512;

/// The connection's output queue. It derefs to the buffer that frames are
/// written into, so `frame::write_*(&mut out, ..)` goes on working.
#[derive(Default, Debug)]
pub(crate) struct Outbound {
    /// Parts already in their final order, before `head`.
    parts: VecDeque<Bytes>,
    /// Bytes held in `parts`.
    parts_len: usize,
    /// Frames being written; whatever is in it goes after `parts`.
    head: Vec<u8>,
}

impl Outbound {
    /// Whether nothing is waiting.
    pub(crate) fn is_empty(&self) -> bool {
        self.parts.is_empty() && self.head.is_empty()
    }

    /// Bytes waiting.
    pub(crate) fn len(&self) -> usize {
        self.parts_len + self.head.len()
    }

    /// Drop everything.
    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.parts.clear();
        self.parts_len = 0;
        self.head.clear();
    }

    /// A DATA frame for `payload`, which is queued by reference when it is
    /// big enough to be worth it.
    pub(crate) fn data_frame(&mut self, stream_id: u32, flags: u8, payload: Bytes) {
        if payload.len() <= COPY_BELOW {
            frame::write_data(&mut self.head, &payload, flags, stream_id);
            return;
        }
        frame::write_frame_header(&mut self.head, payload.len() as u32, frame::TYPE_DATA, flags, stream_id);
        self.seal();
        self.parts_len += payload.len();
        self.parts.push_back(payload);
    }

    /// Move the frames written so far into a part of their own.
    fn seal(&mut self) {
        if !self.head.is_empty() {
            let head = std::mem::replace(&mut self.head, Vec::with_capacity(256));
            self.parts_len += head.len();
            self.parts.push_back(Bytes::from(head));
        }
    }

    /// Hand everything to `endpoint`, in order, and leave the queue empty.
    pub(crate) fn send_to(&mut self, endpoint: &mut dyn Endpoint) {
        while let Some(part) = self.parts.pop_front() {
            endpoint.send_bytes(part);
        }
        self.parts_len = 0;
        if !self.head.is_empty() {
            endpoint.send(&self.head);
            self.head.clear();
        }
    }

    /// Everything waiting as one buffer, leaving the queue empty. This
    /// copies: it is for the client upgrade path and for tests.
    pub(crate) fn take_flat(&mut self) -> Vec<u8> {
        let mut all = Vec::with_capacity(self.len());
        for part in self.parts.drain(..) {
            all.extend_from_slice(&part);
        }
        self.parts_len = 0;
        all.append(&mut self.head);
        all
    }
}

impl Deref for Outbound {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.head
    }
}

impl DerefMut for Outbound {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.head
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_big_payload_is_queued_by_reference_between_the_frames_around_it() {
        let mut out = Outbound::default();
        frame::write_ping(&mut out, &[1; 8], false);
        let payload = Bytes::from(vec![9u8; 4000]);
        let at = payload.as_ptr();
        out.data_frame(1, 0, payload);
        frame::write_ping(&mut out, &[2; 8], true);

        assert_eq!(out.parts.len(), 2, "the frames before it, and the payload");
        assert_eq!(out.parts[1].as_ptr(), at, "not copied");
        let flat = out.take_flat();
        assert_eq!(flat.len(), 17 + 9 + 4000 + 17);
        assert_eq!(flat[0 + 3], frame::TYPE_PING);
        assert_eq!(flat[17 + 3], frame::TYPE_DATA);
        assert_eq!(flat[17 + 9], 9);
        assert_eq!(flat[17 + 9 + 4000 + 3], frame::TYPE_PING);
        assert!(out.is_empty());
    }

    #[test]
    fn a_small_payload_is_copied_in_with_its_frame() {
        let mut out = Outbound::default();
        out.data_frame(3, frame::FLAG_END_STREAM, Bytes::from_static(b"tiny"));
        assert!(out.parts.is_empty());
        assert_eq!(out.len(), 9 + 4);
    }
}

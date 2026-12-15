// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Bytes waiting to be written, as a queue of segments.
//!
//! A buffer given by reference stays where it is and becomes a segment of its
//! own; bytes given by slice are copied onto the end. So a frame header and its
//! payload go to the socket in one vectored write without being joined, and
//! nothing is shifted when a write is only partly taken.

use std::collections::VecDeque;
use std::io::IoSlice;

use bytes::{Buf, Bytes, BytesMut};

/// A referenced buffer no longer than this is copied onto the end instead:
/// a segment of its own would cost more than the copy.
const COPY_LIMIT: usize = 512;

/// The copy buffer of an emptied queue is let go above this size, so that an
/// idle connection does not hold what its busiest moment needed.
const KEPT_CAPACITY: usize = 16 * 1024;

/// Bytes waiting to be written, shared with the other transports of this
/// workspace; not part of the supported API.
#[derive(Debug, Default)]
pub struct ByteQueue {
    segments: VecDeque<Bytes>,
    /// Copied bytes, which follow every segment.
    tail: BytesMut,
    len: usize,
}

impl ByteQueue {
    /// How many bytes are queued.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing is queued.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Drops everything queued.
    pub fn clear(&mut self) {
        self.segments.clear();
        self.tail = BytesMut::new();
        self.len = 0;
    }

    /// Queues a copy of `data`.
    pub fn push_slice(&mut self, data: &[u8]) {
        self.tail.extend_from_slice(data);
        self.len += data.len();
    }

    /// Queues `data` by reference, unless it is short.
    pub fn push_bytes(&mut self, data: Bytes) {
        if data.len() <= COPY_LIMIT {
            self.push_slice(&data);
            return;
        }
        self.end_tail();
        self.len += data.len();
        self.segments.push_back(data);
    }

    /// Queues `data`, taking the buffer rather than copying from it.
    pub fn push_vec(&mut self, data: Vec<u8>) {
        self.push_bytes(Bytes::from(data));
    }

    /// Makes a segment of what has been copied, so that another can follow it.
    fn end_tail(&mut self) {
        if !self.tail.is_empty() {
            let copied = self.tail.split().freeze();
            self.segments.push_back(copied);
        }
    }

    /// Points `slices` at the front of the queue, for a vectored write, and
    /// returns how many were filled.
    pub fn io_slices<'a>(&'a self, slices: &mut [IoSlice<'a>]) -> usize {
        let tail = (!self.tail.is_empty()).then_some(&self.tail[..]);
        let mut n = 0;
        for (slot, part) in slices.iter_mut().zip(self.segments.iter().map(|s| &s[..]).chain(tail)) {
            *slot = IoSlice::new(part);
            n += 1;
        }
        n
    }

    /// Drops `n` bytes from the front: what a write took.
    pub fn advance(&mut self, mut n: usize) {
        debug_assert!(n <= self.len);
        self.len -= n;
        while n > 0 {
            let Some(front) = self.segments.front_mut() else {
                self.tail.advance(n);
                break;
            };
            if n < front.len() {
                front.advance(n);
                return;
            }
            n -= front.len();
            self.segments.pop_front();
        }
        if self.len == 0 && self.tail.capacity() > KEPT_CAPACITY {
            self.tail = BytesMut::new();
        }
    }

    /// The first segment, by reference, left queued: for a writer that
    /// takes what it can and then calls [`advance`](Self::advance).
    pub fn front_chunk(&mut self) -> Option<Bytes> {
        if self.segments.is_empty() {
            self.end_tail();
        }
        self.segments.front().cloned()
    }

    /// Takes up to `max` bytes off the front, from one segment, without
    /// copying them.
    pub fn pop_chunk(&mut self, max: usize) -> Option<Bytes> {
        if self.segments.is_empty() {
            self.end_tail();
        }
        let front = self.segments.front_mut()?;
        let chunk = if front.len() > max {
            front.split_to(max)
        } else {
            self.segments.pop_front()?
        };
        self.len -= chunk.len();
        Some(chunk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slices(q: &ByteQueue) -> Vec<Vec<u8>> {
        let mut slices = [IoSlice::new(&[]); 16];
        let n = q.io_slices(&mut slices);
        slices[..n].iter().map(|s| s.to_vec()).collect()
    }

    #[test]
    fn a_large_buffer_is_queued_by_reference_between_what_was_copied() {
        let payload = Bytes::from(vec![7u8; 4096]);
        let mut q = ByteQueue::default();
        q.push_slice(b"head");
        q.push_bytes(payload.clone());
        q.push_slice(b"trail");

        let mut got = [IoSlice::new(&[]); 16];
        assert_eq!(q.io_slices(&mut got), 3);
        assert_eq!(&got[0][..], b"head");
        assert_eq!(got[1].as_ptr(), payload.as_ptr(), "the payload was copied");
        assert_eq!(&got[2][..], b"trail");
        assert_eq!(q.len(), 4096 + 9);
    }

    #[test]
    fn short_buffers_share_the_copied_segment() {
        let mut q = ByteQueue::default();
        q.push_bytes(Bytes::from_static(b"ab"));
        q.push_slice(b"cd");
        q.push_bytes(Bytes::from_static(b"ef"));
        assert_eq!(slices(&q), [b"abcdef".to_vec()]);
    }

    #[test]
    fn advance_crosses_segments_and_the_copied_tail() {
        let mut q = ByteQueue::default();
        q.push_slice(b"abc");
        q.push_bytes(Bytes::from(vec![b'x'; 600]));
        q.push_slice(b"def");

        q.advance(2);
        assert_eq!(slices(&q)[0], b"c");
        q.advance(1 + 599);
        assert_eq!(slices(&q), [b"x".to_vec(), b"def".to_vec()]);
        q.advance(2);
        assert_eq!(slices(&q), [b"ef".to_vec()]);
        q.advance(2);
        assert!(q.is_empty());
        assert!(slices(&q).is_empty());
    }

    #[test]
    fn chunks_come_off_the_front_in_order() {
        let mut q = ByteQueue::default();
        q.push_slice(b"ab");
        q.push_bytes(Bytes::from(vec![b'x'; 1000]));
        q.push_slice(b"cd");
        let mut got = Vec::new();
        while let Some(chunk) = q.pop_chunk(300) {
            assert!(chunk.len() <= 300);
            got.extend_from_slice(&chunk);
        }
        let mut want = b"ab".to_vec();
        want.extend(vec![b'x'; 1000]);
        want.extend_from_slice(b"cd");
        assert_eq!(got, want);
        assert!(q.is_empty());
    }
}

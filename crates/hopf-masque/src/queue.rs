// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! The bounded queue datagrams wait in for the tunnel to take them.
//!
//! Datagrams are unreliable by design (RFC 9297), so when the peer does not
//! take them as fast as they are made the newest are dropped rather than
//! queued without limit.

use std::collections::VecDeque;

/// Most bytes of datagrams that wait for the tunnel at one time.
pub(crate) const QUEUE_LIMIT: usize = 256 * 1024;

/// Datagrams waiting to be written to the tunnel.
#[derive(Default)]
pub(crate) struct DatagramQueue {
    queue: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl DatagramQueue {
    /// Queue `datagram`, unless that would hold more than [`QUEUE_LIMIT`]
    /// bytes. Returns whether it was queued; one that was not is dropped.
    pub(crate) fn push(&mut self, datagram: Vec<u8>) -> bool {
        if self.bytes + datagram.len() > QUEUE_LIMIT && !self.queue.is_empty() {
            return false;
        }
        self.bytes += datagram.len();
        self.queue.push_back(datagram);
        true
    }

    /// The oldest datagram.
    pub(crate) fn pop(&mut self) -> Option<Vec<u8>> {
        let datagram = self.queue.pop_front()?;
        self.bytes -= datagram.len();
        Some(datagram)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_queue_drops_the_newest() {
        let mut q = DatagramQueue::default();
        let mut taken = 0;
        while q.push(vec![0u8; 1000]) {
            taken += 1;
            assert!(taken < 10_000, "never full");
        }
        assert!(taken * 1000 <= QUEUE_LIMIT);
        assert!(taken * 1000 > QUEUE_LIMIT - 1000);
        // Room again once one is taken.
        assert!(q.pop().is_some());
        assert!(q.push(vec![0u8; 1000]));
    }

    #[test]
    fn one_datagram_is_always_queued() {
        let mut q = DatagramQueue::default();
        assert!(q.push(vec![0u8; QUEUE_LIMIT + 1]));
        assert!(!q.push(vec![0u8; 1]));
    }
}

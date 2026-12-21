// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Datagram packetization layer path MTU discovery (RFC 8899, RFC 9000
//! section 14.3): how large a UDP payload one path is known to carry.
//!
//! The size starts at the 1200 bytes every QUIC path carries. A probe of the
//! ceiling goes first, since most paths carry it; after that fails, the
//! range between the current size and the smallest size ruled out is halved
//! until it is narrower than [`SEARCH_STEP`].

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// The size every QUIC path carries (RFC 9000 section 14).
pub(crate) const BASE_DATAGRAM_SIZE: usize = 1200;

/// A search stops once less than this could still be gained.
const SEARCH_STEP: usize = 20;
/// Probes of one size that must be lost before it is ruled out
/// (RFC 8899 `MAX_PROBES`).
const MAX_PROBES: u32 = 3;
/// Loss events that took only large packets before the path is thought to
/// have stopped carrying them.
const BLACK_HOLE_LOSS_EVENTS: u32 = 3;
/// Probe Timeouts in a row, with nothing acknowledged, that mean the same.
const BLACK_HOLE_TIMEOUTS: u32 = 2;
/// How long a search waits before its first probe. A probe is a full-size
/// packet of padding, which a connection that is over in a few round trips
/// would pay for and never gain from.
pub(crate) const FIRST_PROBE_DELAY: Duration = Duration::from_secs(1);
/// How long after a search ends below the ceiling to look again
/// (RFC 8899 `PMTU_RAISE_TIMER`).
const RAISE_INTERVAL: Duration = Duration::from_secs(600);

/// Whether this platform can be told not to fragment datagrams sent to
/// `remote`; without that a probe would arrive in pieces and prove nothing.
fn can_forbid_fragmentation(remote: SocketAddr) -> bool {
    let apple = cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos"
    ));
    let linux = cfg!(target_os = "linux");
    if is_ipv4(remote) {
        linux
            || apple
            || cfg!(any(
                windows,
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ))
    } else {
        linux || apple || cfg!(target_os = "freebsd")
    }
}

fn is_ipv4(remote: SocketAddr) -> bool {
    match remote.ip() {
        IpAddr::V4(_) => true,
        IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some(),
    }
}

/// The largest UDP payload worth probing for towards `remote`: what fits an
/// Ethernet MTU of 1500 bytes after the IP and UDP headers, within the
/// peer's `max_udp_payload_size`.
pub(crate) fn ceiling(remote: SocketAddr, peer_max_udp_payload: u64) -> usize {
    if !can_forbid_fragmentation(remote) {
        return BASE_DATAGRAM_SIZE;
    }
    let local = if is_ipv4(remote) { 1500 - 20 - 8 } else { 1500 - 40 - 8 };
    usize::try_from(peer_max_udp_payload).map_or(local, |peer| local.min(peer))
}

/// The search state of one path.
#[derive(Debug)]
pub(crate) struct Mtu {
    current: usize,
    /// The largest size not ruled out; `None` until a size has been.
    limit: Option<usize>,
    /// Packet number and size of the probe in flight.
    probe: Option<(u64, usize)>,
    /// Probes of the size being tried that were lost.
    lost_probes: u32,
    /// The search has ended.
    done: bool,
    /// When to search again.
    raise_at: Option<Instant>,
    large_loss_events: u32,
    timeouts: u32,
    /// When the first probe may be sent; set by [`Self::may_start`].
    start_at: Option<Instant>,
}

impl Mtu {
    pub(crate) fn new() -> Self {
        Self {
            current: BASE_DATAGRAM_SIZE,
            limit: None,
            probe: None,
            lost_probes: 0,
            done: false,
            raise_at: None,
            large_loss_events: 0,
            timeouts: 0,
            start_at: None,
        }
    }

    /// Whether the search may begin at `now`. The wait for the first probe
    /// starts the first time this is asked.
    pub(crate) fn may_start(&mut self, now: Instant) -> bool {
        now >= *self.start_at.get_or_insert(now + FIRST_PROBE_DELAY)
    }

    /// The largest datagram the path is known to carry.
    pub(crate) fn current(&self) -> usize {
        self.current
    }

    /// Whether the search has ended.
    pub(crate) fn is_done(&self) -> bool {
        self.done
    }

    /// The size to probe now, if a probe is due.
    pub(crate) fn next_probe(&mut self, ceiling: usize, now: Instant) -> Option<usize> {
        if self.done || self.probe.is_some() {
            return None;
        }
        let limit = self.limit.map_or(ceiling, |limit| limit.min(ceiling));
        let gap = limit.saturating_sub(self.current);
        if gap == 0 || (self.limit.is_some() && gap < SEARCH_STEP) {
            self.done = true;
            self.raise_at = (self.current < ceiling).then(|| now + RAISE_INTERVAL);
            return None;
        }
        Some(match self.limit {
            None => limit,
            Some(_) => self.current + gap.div_ceil(2),
        })
    }

    pub(crate) fn on_probe_sent(&mut self, packet_number: u64, size: usize) {
        self.probe = Some((packet_number, size));
    }

    /// The probe numbered `packet_number` arrived. The new size, if it was
    /// the probe in flight.
    pub(crate) fn on_probe_acked(&mut self, packet_number: u64) -> Option<usize> {
        let (_, size) = self.probe.take_if(|(pn, _)| *pn == packet_number)?;
        self.current = size;
        self.lost_probes = 0;
        self.large_loss_events = 0;
        Some(size)
    }

    /// The probe numbered `packet_number` was lost.
    pub(crate) fn on_probe_lost(&mut self, packet_number: u64) {
        let Some((_, size)) = self.probe.take_if(|(pn, _)| *pn == packet_number) else {
            return;
        };
        self.lost_probes += 1;
        if self.lost_probes >= MAX_PROBES {
            self.lost_probes = 0;
            self.limit = Some(size - 1);
        }
    }

    /// Feed what one acknowledgement or loss timer settled among the other
    /// packets: the largest size newly acknowledged and newly lost. The new
    /// size, if large packets have stopped getting through.
    pub(crate) fn on_packets(&mut self, largest_acked: Option<usize>, largest_lost: Option<usize>) -> Option<usize> {
        if largest_acked.is_some() {
            self.timeouts = 0;
        }
        if largest_acked.is_some_and(|size| size > BASE_DATAGRAM_SIZE) {
            self.large_loss_events = 0;
        } else if largest_lost.is_some_and(|size| size > BASE_DATAGRAM_SIZE) && self.current > BASE_DATAGRAM_SIZE {
            self.large_loss_events += 1;
            if self.large_loss_events >= BLACK_HOLE_LOSS_EVENTS {
                return Some(self.fall_back());
            }
        }
        None
    }

    /// A Probe Timeout passed. The new size, if this is taken to mean that
    /// large packets have stopped getting through.
    pub(crate) fn on_timeout(&mut self) -> Option<usize> {
        if self.current == BASE_DATAGRAM_SIZE {
            return None;
        }
        self.timeouts += 1;
        (self.timeouts >= BLACK_HOLE_TIMEOUTS).then(|| self.fall_back())
    }

    /// Return to the size every path carries and search afresh.
    fn fall_back(&mut self) -> usize {
        *self = Self::new();
        self.current
    }

    /// When to search again, if the last search ended short of the ceiling.
    pub(crate) fn raise_at(&self) -> Option<Instant> {
        self.raise_at
    }

    /// Start a new search above the current size if one is due.
    pub(crate) fn raise_if_due(&mut self, now: Instant) {
        if self.raise_at.is_some_and(|at| now >= at) {
            self.raise_at = None;
            self.done = false;
            self.limit = None;
            self.lost_probes = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lose every probe larger than `mtu` and acknowledge the rest.
    fn search(mtu: &mut Mtu, path: usize, ceiling: usize, now: Instant) {
        let mut packet_number = 0;
        while let Some(size) = mtu.next_probe(ceiling, now) {
            mtu.on_probe_sent(packet_number, size);
            if size <= path {
                mtu.on_probe_acked(packet_number);
            } else {
                mtu.on_probe_lost(packet_number);
            }
            packet_number += 1;
            assert!(packet_number < 100, "the search does not end");
        }
    }

    #[test]
    fn a_search_ends_within_a_step_of_the_path_mtu() {
        let now = Instant::now();
        for path in 1200..1452 {
            let mut mtu = Mtu::new();
            search(&mut mtu, path, 1452, now);
            assert!(mtu.is_done());
            assert!(mtu.current() <= path && path - mtu.current() < SEARCH_STEP, "{path}: {}", mtu.current());
        }
    }

    #[test]
    fn a_search_that_fell_short_is_repeated_later() {
        let now = Instant::now();
        let mut mtu = Mtu::new();
        search(&mut mtu, 1300, 1452, now);
        let at = mtu.raise_at().expect("another search");
        mtu.raise_if_due(at - Duration::from_secs(1));
        assert_eq!(mtu.next_probe(1452, at), None);
        mtu.raise_if_due(at);
        search(&mut mtu, 1452, 1452, at);
        assert_eq!(mtu.current(), 1452);
        assert_eq!(mtu.raise_at(), None);
    }

    #[test]
    fn repeated_loss_of_only_large_packets_falls_back() {
        let now = Instant::now();
        let mut mtu = Mtu::new();
        search(&mut mtu, 1452, 1452, now);
        assert_eq!(mtu.on_packets(None, Some(1452)), None);
        // One that gets through shows the path still carries them.
        assert_eq!(mtu.on_packets(Some(1452), None), None);
        assert_eq!(mtu.on_packets(None, Some(1452)), None);
        assert_eq!(mtu.on_packets(Some(100), Some(1452)), None);
        assert_eq!(mtu.on_packets(None, Some(1452)), Some(BASE_DATAGRAM_SIZE));
        assert!(!mtu.is_done());
    }

    #[test]
    fn the_ceiling_allows_for_the_address_family_and_the_peer() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();
        assert_eq!(ceiling(v4, 65527), 1472);
        assert_eq!(ceiling(v6, 65527), 1452);
        assert_eq!(ceiling(mapped, 65527), 1472);
        assert_eq!(ceiling(v4, 1300), 1300);
    }
}

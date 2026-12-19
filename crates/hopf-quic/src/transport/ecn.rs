// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Explicit Congestion Notification (RFC 9000 section 13.4).
//!
//! Packets are marked ECT(0) while a path is being tested. Marking goes on
//! once the peer's ACK_ECN counts account for them, and stops for good if the
//! counts do not add up or marked packets do not get through (appendix A.4).

use crate::transport::frame::EcnCounts;

/// The ECT(1) codepoint of the IP header's ECN field.
const ECT1: u8 = 0b01;
/// The ECT(0) codepoint: what this endpoint marks with.
pub(crate) const ECT0: u8 = 0b10;
/// Congestion Experienced.
const CE: u8 = 0b11;

/// Packets marked to test a path before waiting to hear about them.
const TESTING_PACKETS: u64 = 10;
/// Probe Timeouts, on a path not yet shown to pass marked packets, before
/// marking is given up.
const TESTING_TIMEOUTS: u32 = 2;
/// The same for a path that has passed them before.
const CAPABLE_TIMEOUTS: u32 = 3;

/// Whether the codepoint of a datagram can be set and read here.
const fn supported() -> bool {
    cfg!(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos"
    ))
}

/// Count a received codepoint.
pub(crate) fn count(counts: &mut EcnCounts, codepoint: u8) {
    match codepoint & 0b11 {
        ECT0 => counts.ect0 += 1,
        ECT1 => counts.ect1 += 1,
        CE => counts.ce += 1,
        _ => {}
    }
}

/// Whether a received codepoint is Congestion Experienced.
pub(crate) fn is_congestion_experienced(codepoint: u8) -> bool {
    codepoint & 0b11 == CE
}

/// The ECN state of one packet number space.
#[derive(Debug, Default)]
pub(crate) struct EcnSpace {
    /// What has been received, to report to the peer.
    pub(crate) received: EcnCounts,
    /// Packets sent marked.
    pub(crate) marked_sent: u64,
    /// The counts the peer last reported.
    reported: EcnCounts,
    /// The Largest Acknowledged of the ACK that reported them.
    largest_acked: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Marking, to see what happens.
    Testing,
    /// Not marking until the packets used to test are acknowledged.
    Unknown,
    Capable,
    Failed,
}

/// Whether one path carries ECN.
#[derive(Debug)]
pub(crate) struct EcnPath {
    state: State,
    marked_sent: u64,
    marked_lost: u64,
    timeouts: u32,
}

impl EcnPath {
    pub(crate) fn new() -> Self {
        Self {
            state: if supported() { State::Testing } else { State::Failed },
            marked_sent: 0,
            marked_lost: 0,
            timeouts: 0,
        }
    }

    /// Whether to mark the next packet.
    pub(crate) fn marking(&self) -> bool {
        matches!(self.state, State::Testing | State::Capable)
    }

    /// A marked packet was sent.
    pub(crate) fn on_marked_sent(&mut self) {
        self.marked_sent += 1;
        if self.state == State::Testing && self.marked_sent >= TESTING_PACKETS {
            self.state = State::Unknown;
        }
    }

    /// Marked packets were declared lost.
    pub(crate) fn on_marked_lost(&mut self, packets: u64) {
        self.marked_lost += packets;
        if self.state == State::Unknown && self.marked_lost >= self.marked_sent {
            self.state = State::Failed;
        }
    }

    /// A Probe Timeout passed.
    pub(crate) fn on_timeout(&mut self) {
        if self.marked_sent == 0 {
            return;
        }
        self.timeouts += 1;
        let limit = if self.state == State::Capable { CAPABLE_TIMEOUTS } else { TESTING_TIMEOUTS };
        if self.timeouts >= limit {
            self.state = State::Failed;
        }
    }

    /// Check an acknowledgement against what was sent marked (RFC 9000
    /// section 13.4.2): `newly_marked` of the packets it newly acknowledges
    /// were. Returns whether it reports a new CE mark.
    pub(crate) fn on_ack(
        &mut self,
        space: &mut EcnSpace,
        largest: u64,
        counts: Option<EcnCounts>,
        newly_marked: u64,
    ) -> bool {
        // Counts from an ACK that was overtaken say nothing new.
        if self.state == State::Failed || space.largest_acked.is_some_and(|l| largest <= l) {
            return false;
        }
        space.largest_acked = Some(largest);
        let Some(counts) = counts else {
            if newly_marked > 0 {
                self.state = State::Failed;
            }
            return false;
        };
        let increase = (
            counts.ect0.checked_sub(space.reported.ect0),
            counts.ect1.checked_sub(space.reported.ect1),
            counts.ce.checked_sub(space.reported.ce),
        );
        let (Some(ect0), Some(0), Some(ce)) = increase else {
            // A count went down, or packets arrived as ECT(1), which is
            // never sent.
            self.state = State::Failed;
            return false;
        };
        if ect0.saturating_add(ce) < newly_marked || counts.ect0.saturating_add(counts.ce) > space.marked_sent {
            self.state = State::Failed;
            return false;
        }
        space.reported = counts;
        if newly_marked > 0 {
            self.state = State::Capable;
            self.timeouts = 0;
        }
        ce > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(ect0: u64, ect1: u64, ce: u64) -> Option<EcnCounts> {
        Some(EcnCounts { ect0, ect1, ce })
    }

    #[test]
    fn testing_stops_marking_until_an_acknowledgement_validates_the_path() {
        if !supported() {
            return;
        }
        let mut path = EcnPath::new();
        let mut space = EcnSpace::default();
        for _ in 0..TESTING_PACKETS {
            assert!(path.marking());
            space.marked_sent += 1;
            path.on_marked_sent();
        }
        assert!(!path.marking());
        assert!(!path.on_ack(&mut space, 0, counts(1, 0, 0), 1));
        assert!(path.marking());
    }

    #[test]
    fn losing_every_packet_of_the_test_ends_marking() {
        if !supported() {
            return;
        }
        let mut path = EcnPath::new();
        for _ in 0..TESTING_PACKETS {
            path.on_marked_sent();
        }
        path.on_marked_lost(TESTING_PACKETS);
        let mut space = EcnSpace { marked_sent: TESTING_PACKETS, ..Default::default() };
        path.on_ack(&mut space, 0, counts(1, 0, 0), 1);
        assert!(!path.marking());
    }

    #[test]
    fn an_overtaken_acknowledgement_is_not_checked() {
        if !supported() {
            return;
        }
        let mut path = EcnPath::new();
        let mut space = EcnSpace { marked_sent: 5, ..Default::default() };
        assert!(path.on_ack(&mut space, 4, counts(2, 0, 1), 3));
        assert!(!path.on_ack(&mut space, 3, counts(1, 0, 0), 1));
        assert!(path.marking());
    }
}

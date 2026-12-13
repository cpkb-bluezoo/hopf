// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! The recovery state that belongs to one network path: the round-trip
//! estimate and the congestion controller say nothing about any other path
//! (RFC 9000 section 9.4).

use std::time::Instant;

use super::congestion::{CongestionAlgorithm, CongestionController};
use super::rtt::RttEstimator;

/// Round-trip and congestion state of one path, fed by the
/// [`LossDetector`](super::LossDetector).
#[derive(Debug)]
pub struct PathRecovery {
    /// Distinguishes this path's packets from those of other paths.
    pub(super) id: u64,
    pub(super) rtt: RttEstimator,
    pub(super) congestion: CongestionController,
    /// When the first RTT sample was taken: persistent congestion is only
    /// declared for packets sent after it (RFC 9002 section 7.6.2).
    pub(super) first_rtt_sample: Option<Instant>,
}

impl PathRecovery {
    /// Fresh state for path number `id`, running `algorithm`.
    pub fn new(id: u64, max_datagram_size: usize, algorithm: CongestionAlgorithm) -> Self {
        Self {
            id,
            rtt: RttEstimator::new(),
            congestion: CongestionController::with_algorithm(max_datagram_size, algorithm),
            first_rtt_sample: None,
        }
    }

    /// The path's number.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// RTT estimator.
    pub fn rtt(&self) -> &RttEstimator {
        &self.rtt
    }

    /// Congestion controller.
    pub fn congestion(&self) -> &CongestionController {
        &self.congestion
    }

    /// Mutable congestion controller (for `can_send` gating).
    pub fn congestion_mut(&mut self) -> &mut CongestionController {
        &mut self.congestion
    }
}

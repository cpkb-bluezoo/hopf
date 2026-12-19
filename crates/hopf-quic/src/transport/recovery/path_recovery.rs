// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! The recovery state that belongs to one network path: the round-trip
//! estimate and the congestion controller say nothing about any other path
//! (RFC 9000 section 9.4).

use std::time::Instant;

use crate::transport::types::ConnectionId;

use super::bbr::Bbr3;
use super::congestion::{CongestionAlgorithm, CongestionController, Controller};
use super::delivery_rate::DeliveryRate;
use super::rtt::RttEstimator;

/// Round-trip and congestion state of one path, fed by the
/// [`LossDetector`](super::LossDetector).
#[derive(Debug)]
pub struct PathRecovery {
    /// Distinguishes this path's packets from those of other paths.
    pub(super) id: u64,
    pub(super) rtt: RttEstimator,
    pub(super) congestion: Box<dyn Controller>,
    /// How fast the path delivers, for controllers that ask.
    pub(super) rate: DeliveryRate,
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
            congestion: match algorithm {
                CongestionAlgorithm::Bbr3 => {
                    let mut seed = [0u8; 8];
                    seed.copy_from_slice(ConnectionId::random(8).as_slice());
                    Box::new(Bbr3::new(max_datagram_size, u64::from_le_bytes(seed)))
                }
                _ => Box::new(CongestionController::with_algorithm(max_datagram_size, algorithm)),
            },
            rate: DeliveryRate::default(),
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
    pub fn congestion(&self) -> &dyn Controller {
        self.congestion.as_ref()
    }

    /// Mutable congestion controller (for `can_send` gating).
    pub fn congestion_mut(&mut self) -> &mut dyn Controller {
        self.congestion.as_mut()
    }

    /// The sender has run out of data with room left to send it.
    pub fn on_app_limited(&mut self) {
        self.rate.on_app_limited(self.congestion.bytes_in_flight());
    }
}

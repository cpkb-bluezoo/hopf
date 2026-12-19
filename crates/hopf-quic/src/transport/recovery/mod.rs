// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! RFC 9002 loss recovery (Gumdrop-shaped).

mod bbr;
mod congestion;
mod delivery_rate;
mod loss_detector;
mod path_recovery;
mod rtt;
mod sent_packet;
#[cfg(test)]
mod sim;

pub use congestion::{CongestionAlgorithm, CongestionController};
pub use loss_detector::LossDetector;
pub use path_recovery::PathRecovery;
pub use sent_packet::{RecoverableFrame, SentPacket};
pub mod pacer;
pub use pacer::Pacer;

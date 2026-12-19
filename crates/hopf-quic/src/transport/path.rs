// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! What a connection knows about the network path it sends on (RFC 9000
//! section 9): the peer's address there, and the state that does not carry
//! over to another address.

use std::net::SocketAddr;

use crate::transport::ecn::EcnPath;
use crate::transport::mtu::{Mtu, BASE_DATAGRAM_SIZE};
use crate::transport::recovery::{CongestionAlgorithm, CongestionController, Pacer, PathRecovery};
use crate::transport::types::ConnectionId;

/// The path to the peer.
#[derive(Debug)]
pub(crate) struct Path {
    /// The peer's address on this path.
    pub(crate) remote: SocketAddr,
    /// Which of our sockets the path uses (see `Transmit::local`).
    pub(crate) local: usize,
    /// Round-trip estimate and congestion controller.
    pub(crate) recovery: PathRecovery,
    /// Spreads stream data over the round trip (RFC 9002 section 7.7).
    pub(crate) pacer: Pacer,
    /// How large a datagram the path is known to carry.
    pub(crate) mtu: Mtu,
    /// Whether packets on the path are marked for congestion notification.
    pub(crate) ecn: EcnPath,
    /// The peer is known to receive at this address (RFC 9000 section 8.1).
    /// Only a server ever has a path for which this is `false`.
    pub(crate) validated: bool,
    /// Bytes received from, and sent to, the address while it was not
    /// validated; sends are capped at three times the receipts.
    unvalidated_bytes_received: u64,
    unvalidated_bytes_sent: u64,
    /// The connection ID of ours the peer last sent a non-probing packet to
    /// here: a different one on a new address means it moved on purpose.
    pub(crate) dcid_received: Option<ConnectionId>,
}

impl Path {
    /// A validated path to `remote` with no history, numbered `id`.
    pub(crate) fn new(id: u64, remote: SocketAddr, max_datagram_size: usize, congestion: CongestionAlgorithm) -> Self {
        Self {
            remote,
            local: 0,
            recovery: PathRecovery::new(id, max_datagram_size, congestion),
            pacer: Pacer::new(max_datagram_size, CongestionController::initial_window(max_datagram_size)),
            mtu: Mtu::new(),
            ecn: EcnPath::new(),
            validated: true,
            unvalidated_bytes_received: 0,
            unvalidated_bytes_sent: 0,
            dcid_received: None,
        }
    }

    /// Tell congestion control and pacing that datagrams are now `size`
    /// bytes.
    pub(crate) fn set_datagram_size(&mut self, size: usize) {
        self.recovery.congestion_mut().set_max_datagram_size(size);
        self.pacer.set_max_datagram_size(size);
    }

    /// Forget what is known about the path's MTU and ECN support: its
    /// address changed.
    pub(crate) fn forget_capabilities(&mut self) {
        self.ecn = EcnPath::new();
        self.mtu = Mtu::new();
        self.set_datagram_size(BASE_DATAGRAM_SIZE);
    }

    /// Whether `bytes` more may be sent: always once validated, else within
    /// the anti-amplification limit (RFC 9000 section 8.1).
    pub(crate) fn amplification_allows(&self, bytes: usize) -> bool {
        bytes <= self.amplification_budget()
    }

    /// How many more bytes may be sent under that limit.
    pub(crate) fn amplification_budget(&self) -> usize {
        if self.validated {
            return usize::MAX;
        }
        let left = (3 * self.unvalidated_bytes_received).saturating_sub(self.unvalidated_bytes_sent);
        usize::try_from(left).unwrap_or(usize::MAX)
    }

    /// Count a datagram received on this path.
    pub(crate) fn on_datagram_received(&mut self, bytes: usize) {
        if !self.validated {
            self.unvalidated_bytes_received += bytes as u64;
        }
    }

    /// Count a datagram sent on this path.
    pub(crate) fn on_datagram_sent(&mut self, bytes: usize) {
        if !self.validated {
            self.unvalidated_bytes_sent += bytes as u64;
        }
    }
}

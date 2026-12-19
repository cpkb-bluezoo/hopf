// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Outstanding sent-packet record (RFC 9002 Appendix A.1.1).

use std::time::Instant;

use bytes::Bytes;

use super::delivery_rate::TxState;

use crate::transport::types::StreamId;

/// Frame payload that can be retransmitted after loss detection.
#[derive(Debug, Clone)]
pub enum RecoverableFrame {
    /// NEW_TOKEN frame, sent again if lost (RFC 9000 section 13.3).
    NewToken {
        /// The token.
        token: Bytes,
    },
    /// CRYPTO frame at a fixed offset.
    Crypto {
        /// CRYPTO stream offset.
        offset: u64,
        /// Frame payload.
        data: Bytes,
    },
    /// STREAM frame.
    Stream {
        /// Stream identifier.
        id: StreamId,
        /// Stream offset.
        offset: u64,
        /// Frame payload.
        data: Bytes,
        /// FIN bit.
        fin: bool,
    },
    /// PING (PTO probe).
    Ping,
    /// HANDSHAKE_DONE (RFC 9000 section 13.3: sent until acknowledged).
    HandshakeDone,
    /// DATA_BLOCKED at the given connection limit (RFC 9000 section 13.3:
    /// sent again only while still blocked at that limit).
    DataBlocked {
        /// The peer's connection limit the sender was blocked at.
        max: u64,
    },
    /// STREAM_DATA_BLOCKED at the given stream limit.
    StreamDataBlocked {
        /// Stream identifier.
        id: StreamId,
        /// The peer's stream limit the sender was blocked at.
        max: u64,
    },
    /// MAX_DATA advertising the given connection limit (sent again after
    /// loss while it is still the current limit).
    MaxData {
        /// The limit advertised.
        max: u64,
    },
    /// MAX_STREAM_DATA advertising the given stream limit.
    MaxStreamData {
        /// Stream identifier.
        id: StreamId,
        /// The limit advertised.
        max: u64,
    },
    /// MAX_STREAMS for bidirectional streams (sent again after loss while
    /// it is still the current limit).
    MaxStreamsBidi {
        /// The limit advertised.
        max: u64,
    },
    /// RETIRE_CONNECTION_ID for one of the peer's connection IDs.
    RetireConnectionId {
        /// Sequence number being retired.
        seq: u64,
    },
    /// NEW_CONNECTION_ID for one of our connection IDs (sent again after
    /// loss while the ID is still active).
    NewConnectionId {
        /// Sequence number of the ID issued.
        seq: u64,
    },
    /// RESET_STREAM (sent again after loss while the stream is still reset).
    ResetStream {
        /// Stream identifier.
        id: StreamId,
        /// Application error code.
        error_code: u64,
        /// Final size.
        final_size: u64,
    },
    /// STOP_SENDING (sent again after loss while still wanted).
    StopSending {
        /// Stream identifier.
        id: StreamId,
        /// Application error code.
        error_code: u64,
    },
    /// An ACK frame we sent, noting its Largest Acknowledged: once the peer
    /// acknowledges this packet, received packets up to there need no
    /// further acknowledging (RFC 9000 section 13.2.4). Never resent.
    Ack {
        /// Largest Acknowledged in the frame.
        largest: u64,
    },
}

/// A tracked outstanding (sent, not yet acknowledged or declared lost) packet.
#[derive(Debug, Clone)]
pub struct SentPacket {
    /// Packet number.
    pub packet_number: u64,
    /// Send time.
    pub time_sent: Instant,
    /// Whether an acknowledgment is expected.
    pub ack_eliciting: bool,
    /// Whether this packet counts toward bytes in flight.
    pub in_flight: bool,
    /// Bytes sent (QUIC framing included, UDP/IP overhead excluded).
    pub sent_bytes: usize,
    /// Recoverable frames carried for retransmission on loss.
    pub frames: Vec<RecoverableFrame>,
    /// Which path it was sent on: only that path's RTT and congestion state
    /// learn anything from its fate (RFC 9000 section 9.4).
    pub path_id: u64,
    /// A path MTU probe, whose loss is not a sign of congestion (RFC 9000
    /// section 14.4).
    pub mtu_probe: bool,
    /// Sent marked ECT(0).
    pub ecn_marked: bool,
    /// The path's delivery record when it left.
    pub tx: TxState,
}

impl SentPacket {
    /// Create a sent-packet record.
    pub fn new(
        packet_number: u64,
        time_sent: Instant,
        ack_eliciting: bool,
        in_flight: bool,
        sent_bytes: usize,
        frames: Vec<RecoverableFrame>,
    ) -> Self {
        Self {
            packet_number,
            time_sent,
            ack_eliciting,
            in_flight,
            sent_bytes,
            frames,
            path_id: 0,
            mtu_probe: false,
            ecn_marked: false,
            tx: TxState::default(),
        }
    }
}

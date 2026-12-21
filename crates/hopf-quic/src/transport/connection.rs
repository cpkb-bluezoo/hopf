// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! QUIC connection state machine (minimal echo subset).


use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::idmap::{IdMap, IdSet};
use crate::qlog::QlogSink;
use crate::token_store::TokenStore;
use crate::qlog_events::{INITIATOR_LOCAL, INITIATOR_REMOTE};
use crate::qlog_transport::{
    self, build_connection_closed, build_connection_started, build_packet_lost,
    build_packet_received, build_packet_sent, build_parameters_set, build_recovery_metrics,
    space_packet_type, CONNECTION_CLOSED, CONNECTION_STARTED, PARAMETERS_SET, PACKET_LOST,
    PACKET_RECEIVED, PACKET_SENT, RECOVERY_METRICS_UPDATED, build_mtu_updated, MTU_UPDATED,
};

use bytes::Bytes;
use hopf_core::security::SecurityInfo;
use hopf_core::tls::{HandshakeConfig, Tls13Aead, TrafficSecret};

use crate::transport::ecn::{self, EcnSpace};
use crate::transport::varint;
use crate::transport::frame::{parse_all, writer, EcnCounts, Frame};
use crate::transport::packet::long_header::{self, TYPE_0RTT, TYPE_HANDSHAKE, TYPE_INITIAL};
use crate::transport::packet::pn;
use crate::transport::key_update::{OneRttKeys, OpenError};
use crate::transport::packet::protection::{KeyPair, PacketKeys, TAG_LEN};
use crate::transport::packet::retry;
use crate::transport::packet::short_header;
use crate::transport::packet::version_negotiation;
use crate::transport::version::{self, QuicVersion};
use crate::transport::packet::transport_params::{PreferredAddress, VersionInformation};
use crate::transport::packet::TransportParameters;
use crate::transport::mtu::{self, BASE_DATAGRAM_SIZE};
use crate::transport::path::Path;
use crate::transport::recovery::{CongestionAlgorithm, LossDetector, RecoverableFrame, SentPacket};
use crate::transport::stream::{RecvStream, SendStream, StreamReassembler};
use crate::transport::tls_bridge::{self, OutboundCrypto, TlsBridge, TlsBridgeEvents};
use crate::transport::types::{
    ConnectionError, ConnectionEvent, ConnectionId, Dir, EndpointEvent, Event, FlowControlLimits,
    Side, SpaceId, StreamEvent, StreamId, Transmit, VarInt,
};

/// The datagram size a path starts at, before path MTU discovery shows it
/// carries more (RFC 9000 section 14).
const MAX_DATAGRAM_SIZE: usize = BASE_DATAGRAM_SIZE;
/// The longest packet number encoding.
const MAX_PN_LEN: usize = 4;

/// Minimum size of a datagram carrying an Initial packet (RFC 9000 §14.1).
const MIN_INITIAL_DATAGRAM_SIZE: usize = 1200;
/// APPLICATION_ERROR, which stands for an application's own code where that
/// may not be sent (RFC 9000 section 10.2.3).
const APPLICATION_ERROR: u64 = 0x0c;
/// A TLS alert's error code is this plus its description (RFC 9001 section
/// 4.8).
const CRYPTO_ERROR: u64 = 0x100;
/// TRANSPORT_PARAMETER_ERROR (RFC 9000 section 20.1).
const TRANSPORT_PARAMETER_ERROR: u64 = 0x08;
/// RFC 9000 section 20.1: the peer sent more data than it was allowed.
const FLOW_CONTROL_ERROR: u64 = 0x03;
const STREAM_LIMIT_ERROR: u64 = 0x04;
/// RFC 9000 section 20.1: a malformed or unknown frame.
const FRAME_ENCODING_ERROR: u64 = 0x07;
/// RFC 9000 section 20.1: a frame for a stream in a state that forbids it.
const STREAM_STATE_ERROR: u64 = 0x05;
/// RFC 9000 section 20.1: more active connection IDs than we allow.
const CONNECTION_ID_LIMIT_ERROR: u64 = 0x09;
/// RFC 9000 section 20.1: a frame the peer may not send in its role or state.
const PROTOCOL_VIOLATION: u64 = 0x0a;
/// VERSION_NEGOTIATION_ERROR (RFC 9368 section 10.2).
const VERSION_NEGOTIATION_ERROR: u64 = 0x11;
/// RFC 9001 section 6: a peer's key update broke the rules.
const KEY_UPDATE_ERROR: u64 = 0x0e;
/// RFC 9001 section 6.6: the packet keys may protect or reject no more.
const AEAD_LIMIT_REACHED: u64 = 0x0f;

/// Per-PN-space state.
struct Space {
    /// Client and server traffic secrets (when installed).
    secrets: Option<(TrafficSecret, TrafficSecret)>,
    /// AEAD paired with `secrets` — always AES-128-GCM for Initial (RFC 9001
    /// §5.2 fixes it regardless of the handshake's own negotiated suite);
    /// for Handshake/1-RTT this is set alongside `secrets` from the
    /// handshake's actual negotiation (see `TlsBridgeEvents::aead`). The
    /// default matches Initial's fixed requirement, so Initial's own
    /// `secrets` assignment never needs to touch this field.
    aead: Tls13Aead,
    next_pn: u64,
    largest_received: Option<u64>,
    largest_acked: Option<u64>,
    crypto_recv: StreamReassembler,
    crypto_send_offset: u64,
    crypto_pending: VecDeque<Bytes>,
    /// Lost CRYPTO chunks to resend at their original offsets (before new data).
    crypto_retransmit: VecDeque<(u64, Bytes)>,
    /// Ack-eliciting packets received since the last ACK was sent.
    pending_ack: IdSet<u64>,
    /// Packet numbers received and still to be reported in ACK frames, as
    /// `(low, high)` inclusive ranges in ascending order.
    received: Vec<(u64, u64)>,
    /// When the largest received packet arrived (for the ACK Delay field).
    largest_received_at: Option<Instant>,
    /// Received packet numbers no longer tracked: all those up to this.
    forgotten_up_to: Option<u64>,
    ecn: EcnSpace,
}

impl Space {
    fn new() -> Self {
        Self {
            secrets: None,
            aead: Tls13Aead::Aes128GcmSha256,
            next_pn: 0,
            largest_received: None,
            largest_acked: None,
            crypto_recv: StreamReassembler::new(1 << 20),
            crypto_send_offset: 0,
            crypto_pending: VecDeque::new(),
            crypto_retransmit: VecDeque::new(),
            pending_ack: IdSet::default(),
            received: Vec::new(),
            largest_received_at: None,
            forgotten_up_to: None,
            ecn: EcnSpace::default(),
        }
    }

    /// Record a received packet number in the ACK ranges. Whether it is one
    /// not seen before.
    fn note_received(&mut self, pn: u64) -> bool {
        let r = &mut self.received;
        let pos = r.partition_point(|&(_, high)| high < pn);
        if pos < r.len() && r[pos].0 <= pn {
            return false; // already tracked
        }
        let joins_prev = pos > 0 && r[pos - 1].1 + 1 == pn;
        let joins_next = pos < r.len() && r[pos].0 == pn + 1;
        match (joins_prev, joins_next) {
            (true, true) => {
                r[pos - 1].1 = r[pos].1;
                r.remove(pos);
            }
            (true, false) => r[pos - 1].1 = pn,
            (false, true) => r[pos].0 = pn,
            (false, false) => r.insert(pos, (pn, pn)),
        }
        self.forgotten_up_to.is_none_or(|floor| pn > floor)
    }

    /// Stop tracking received packets at or below `largest` (RFC 9000
    /// section 13.2.4): the peer has acknowledged an ACK that covered them.
    fn forget_received_up_to(&mut self, largest: u64) {
        self.forgotten_up_to = self.forgotten_up_to.max(Some(largest));
        self.received.retain(|&(_, high)| high > largest);
        if let Some(first) = self.received.first_mut() {
            if first.0 <= largest {
                first.0 = largest + 1;
            }
        }
    }

    fn keys(&self, side: Side, version: QuicVersion) -> Option<KeyPair> {
        let (c, s) = self.secrets?;
        Some(KeyPair::from_traffic_secrets(version, side, self.aead, c, s))
    }
}

/// RFC 9000 sections 12.4 (table 3) and 12.5, and RFC 9221 section 4: whether
/// `frame` may arrive in a packet of this type. Initial and Handshake keys do
/// not show who sent a packet, so those types carry only what the handshake
/// needs.
fn frame_permitted(frame: &Frame, space: SpaceId, zero_rtt: bool) -> bool {
    let application = space == SpaceId::Data;
    let one_rtt = application && !zero_rtt;
    match frame {
        Frame::Padding { .. } | Frame::Ping => true,
        Frame::ConnectionClose { application: false, .. } => true,
        Frame::Ack { .. } | Frame::Crypto { .. } => !zero_rtt,
        Frame::NewToken { .. }
        | Frame::PathResponse { .. }
        | Frame::RetireConnectionId { .. }
        | Frame::HandshakeDone => one_rtt,
        Frame::Stream { .. }
        | Frame::ResetStream { .. }
        | Frame::StopSending { .. }
        | Frame::MaxData { .. }
        | Frame::MaxStreamData { .. }
        | Frame::MaxStreamsBidi { .. }
        | Frame::MaxStreamsUni { .. }
        | Frame::DataBlocked { .. }
        | Frame::StreamDataBlocked { .. }
        | Frame::StreamsBlocked { .. }
        | Frame::NewConnectionId { .. }
        | Frame::PathChallenge { .. }
        | Frame::Datagram { .. }
        | Frame::ConnectionClose { application: true, .. } => application,
    }
}

/// The largest stored token a client sends: more would leave too little room
/// in the datagram for the ClientHello.
const MAX_SENT_TOKEN_LEN: usize = 900;

/// How many of a server's tokens a client remembers having been given, to
/// tell a repeated NEW_TOKEN from a new one.
const REMEMBERED_TOKENS: usize = 16;

/// The client-side constructor arguments a version restart replays.
#[derive(Clone)]
struct ClientRestart {
    server_name: String,
    handshake: HandshakeConfig,
    max_datagram_frame_size: Option<u64>,
    max_idle_timeout: Option<Duration>,
    initial_max_streams_bidi: Option<u64>,
    initial_max_streams_uni: Option<u64>,
    keep_alive_interval: Option<Duration>,
    flow: FlowControlLimits,
    congestion: CongestionAlgorithm,
}

/// RFC 9000 section 10.2: what is left of a connection this side has closed.
/// It answers further packets with its CONNECTION_CLOSE until `until`.
struct Closing {
    until: Instant,
    /// The datagrams that said so, sent again as they are (section 10.2.1).
    /// There are none if there were no keys to say it with.
    close: Vec<(Transmit, Vec<u8>)>,
    received: u32,
}

/// The least room left in a packet worth putting part of another stream in.
const MIN_SHARED_ROOM: usize = 64;

/// The largest ACK frame sent in a packet of stream data.
const MAX_SHARED_ACK: usize = 256;

/// Control frames waiting for a packet of stream data to take them.
struct ControlFrames {
    payload: Vec<u8>,
    frames: Vec<RecoverableFrame>,
}

/// A 1-RTT packet being filled with STREAM frames.
struct StreamPacket {
    /// The frames, behind `headroom` bytes for the header.
    payload: Vec<u8>,
    headroom: usize,
    frames: Vec<RecoverableFrame>,
    /// What an ACK frame in it covers, to be restored if it is withheld.
    acked: Option<IdSet<u64>>,
}

/// In-tree QUIC connection.
pub struct Connection {
    side: Side,
    /// The QUIC version in use (RFC 9000/9369): selects Initial salt, key
    /// derivation labels, long-header type bits and Retry integrity keys.
    version: QuicVersion,
    /// Client: the versions this connection may speak, most preferred first
    /// (empty for a server). A Version Negotiation packet restarts the
    /// attempt in the first of these the server offers.
    client_versions: Vec<QuicVersion>,
    /// Client: what a restart needs to rebuild the connection from scratch.
    client_restart: Option<ClientRestart>,
    /// Client: this attempt began by reacting to a Version Negotiation packet
    /// (RFC 9368 section 4: further ones are ignored, and the server's
    /// `version_information` must then be present and consistent).
    reacted_to_version_negotiation: bool,
    /// The path to the peer.
    path: Path,
    /// Server: the path to fall back to while `path` is unvalidated after a
    /// migration.
    previous_path: Option<PreviousPath>,
    next_path_id: u64,
    /// Highest-numbered non-probing 1-RTT packet received: only a higher one
    /// moves the path (RFC 9000 section 9.3).
    largest_non_probing: Option<u64>,
    /// Size of the datagram being processed.
    rx_len: usize,
    /// Our local CID (SCID we advertise).
    local_cid: ConnectionId,
    /// Peer's CID (DCID we send to).
    rem_cid: ConnectionId,
    /// Original DCID from client's first Initial (Initial keying).
    initial_dcid: ConnectionId,
    spaces: [Space; 3],
    tls: TlsBridge,
    local_tp: TransportParameters,
    peer_tp: Option<TransportParameters>,
    events: VecDeque<Event>,
    transmits: VecDeque<(Transmit, Vec<u8>)>,
    established: bool,
    handshake_done: bool,
    handshake_done_pending: bool,
    closed: bool,
    /// Kept while a connection this side closed is in its closing period.
    closing: Option<Closing>,
    idle_timeout: Duration,
    /// Local advertised idle timeout in ms (0 = infinite).
    local_idle_timeout_ms: u64,
    last_activity: Instant,
    security_info: Option<SecurityInfo>,
    streams: IdMap<StreamId, StreamState>,
    next_local_bi: u64,
    next_local_uni: u64,
    next_remote_bi_expected: u64,
    next_remote_uni_expected: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    /// Cumulative bi stream limit we have advertised to the peer.
    local_max_streams_bidi: u64,
    /// Pending MAX_STREAMS_BIDI to send on next flush.
    pending_max_streams_bidi: Option<u64>,
    conn_max_data: u64,
    /// Stream bytes sent for the first time on this connection: the sum of
    /// every stream's send offset, which `conn_max_data` bounds (RFC 9000
    /// section 4.1). Retransmissions do not count.
    conn_data_sent: u64,
    /// The `conn_max_data` a DATA_BLOCKED was last sent for.
    data_blocked_sent_at: Option<u64>,
    /// The application waits for connection credit.
    conn_wants_more: bool,
    /// Receive windows and send buffer cap this connection was built with.
    flow: FlowControlLimits,
    /// Connection receive limit advertised to the peer: the current
    /// MAX_DATA value, kept at `conn_consumed + conn_recv_window`.
    local_max_data: u64,
    /// Connection receive window; grows up to the configured ceiling.
    conn_recv_window: u64,
    /// When the current connection window was advertised.
    conn_window_opened_at: Instant,
    /// Stream bytes the application has read, summed over all streams.
    conn_consumed: u64,
    /// Sum over all streams of the largest offset the peer has sent (or
    /// declared as final size), which `local_max_data` bounds.
    conn_recv_highest: u64,
    /// A MAX_DATA for `local_max_data` is due (new or lost).
    pending_max_data: bool,
    /// Stream bytes queued for sending but not yet sent, which
    /// `flow.send_window` bounds.
    send_queued: u64,
    /// The peer's connection IDs we may send to (RFC 9000 section 5.1.1),
    /// sequence number 0 being the handshake one, filled in lazily.
    peer_cids: Vec<PeerCid>,
    /// RETIRE_CONNECTION_ID frames due (new or lost).
    pending_retire_cids: Vec<u64>,
    /// PATH_CHALLENGE data to answer with PATH_RESPONSE on the next flush,
    /// each on the path it arrived from.
    pending_path_responses: VecDeque<([u8; 8], SocketAddr, usize, usize)>,
    /// The path being validated, if any.
    probe: Option<PathProbe>,
    /// Source address of the datagram being processed.
    rx_remote: Option<SocketAddr>,
    /// Where the packet being built goes, when not the current path.
    tx_destination: Option<(SocketAddr, usize)>,
    /// The most it may measure, when that is an address we hold no path to.
    tx_limit: usize,
    /// Peer-initiated streams ever created, per direction: an index below
    /// this that is no longer in `streams` was released.
    peer_bi_opened: u64,
    peer_uni_opened: u64,
    /// Streams the driver has retired that the wire is not yet done with.
    retiring: Vec<StreamId>,
    /// Our connection IDs, sequence number 0 first.
    local_cids: Vec<LocalCid>,
    /// Sequence number the next issued ID gets.
    next_local_cid_seq: u64,
    /// IDs asked of the endpoint but not yet delivered.
    local_cids_requested: usize,
    /// A client with a server's preferred address to move to, waiting for
    /// its spare connection IDs to be sent first.
    preferred_move_due: bool,
    /// Sequence numbers whose NEW_CONNECTION_ID is due (new or lost).
    pending_new_cids: Vec<u64>,
    /// Server: NEW_TOKEN tokens not yet sent (or lost).
    pending_new_tokens: Vec<Bytes>,
    /// Events for the endpoint (routing changes).
    endpoint_events: VecDeque<EndpointEvent>,
    /// Destination ID of the packet being processed, for the rule that a
    /// peer may not retire the ID it is using (RFC 9000 section 19.16).
    rx_dcid: Option<ConnectionId>,
    /// Token for Initial: from the store, or from a Retry, which replaces it.
    token: Vec<u8>,
    /// Client: where the server's NEW_TOKEN tokens go.
    token_store: Option<Arc<dyn TokenStore>>,
    /// Client: tokens already received, so that a retransmitted NEW_TOKEN
    /// does not leave one to be presented twice.
    tokens_seen: VecDeque<Bytes>,
    /// Short-header CID length (peer's CID length we send to).
    short_cid_len: usize,
    /// Client: already processed one Retry.
    retry_processed: bool,
    /// A server packet has been decrypted and processed (RFC 9000 section
    /// 6.2: from then on Version Negotiation packets are ignored).
    server_packet_processed: bool,
    /// Client: Retry SCID that must match peer `retry_source_connection_id`.
    expected_retry_scid: Option<ConnectionId>,
    /// The Source Connection ID of the peer's Initial packets, which its
    /// `initial_source_connection_id` must repeat (RFC 9000 section 7.3).
    /// A server knows it at accept time. A client starts with its own
    /// random choice as `rem_cid`, moves to a Retry's SCID if one arrives,
    /// then to that of each server Initial that decrypts, and settles here
    /// on the first Initial carrying CRYPTO data (section 7.2): a Retry's
    /// ID and an acknowledgement-only Initial's are provisional.
    peer_initial_scid: Option<ConnectionId>,
    /// Client: Initial CRYPTO chunks for requeue after Retry.
    initial_crypto_chunks: Vec<Bytes>,
    /// Inbound DATAGRAM payloads.
    datagram_rx: VecDeque<Bytes>,
    /// Outbound DATAGRAM payloads.
    datagram_tx: VecDeque<Bytes>,
    /// Path MTU discovery is wanted.
    mtu_discovery: bool,
    /// The packet being queued is a path MTU probe.
    tx_mtu_probe: bool,
    /// Client: how a migration of ours ended, until the driver asks.
    migration_outcome: Option<bool>,
    /// The socket the datagram being processed arrived on.
    rx_local: usize,
    /// ECN bits of the datagram being processed.
    rx_ecn: Option<u8>,
    /// Peer's max_datagram_frame_size (0 = unsupported).
    peer_max_datagram: u64,
    /// RFC 9002 loss recovery / congestion control.
    loss: LossDetector,
    /// Spaces that need a PTO probe PING on the next flush.
    pto_ping_pending: [bool; 3],
    /// A 1-RTT Probe Timeout probe is being built: the next Data packet may
    /// exceed the congestion window (RFC 9002 section 7.5). Cleared once
    /// that one packet is queued.
    probe_bypass: bool,
    /// When set, pad each built packet (PADDING frames before AEAD) so the
    /// final UDP payload length equals this size — required for Linux UDP GSO.
    gso_pad_to: Option<usize>,
    /// Size that STREAM and DATAGRAM packets are padded to while a send batch
    /// is being filled. Other packets keep their own size.
    batch_pad_to: Option<usize>,
    /// When the 1-RTT acknowledgement now owed must be sent. `None` if it is
    /// to go with the next flush, or nothing is owed.
    ack_deadline: Option<Instant>,
    /// 1-RTT packet keys and their updates, built from the Data space's
    /// secrets when first needed.
    one_rtt: Option<Box<OneRttKeys>>,
    /// Packets sent under one set of 1-RTT keys before we update them
    /// (`None`: only as the AEAD's limit requires).
    key_update_interval: Option<u64>,
    /// The packet being processed used the previous 1-RTT keys.
    rx_previous_keys: bool,
    /// Client early traffic secret for 0-RTT (client write / server read).
    early_secret: Option<TrafficSecret>,
    /// AEAD paired with `early_secret` — see `Space::aead`'s doc comment;
    /// same default-matches-fixed-Initial reasoning (0-RTT never installs
    /// before `early_secret` is `Some`, so the default is never actually used).
    early_aead: Tls13Aead,
    /// Client: EE early_data acceptance (`None` until EncryptedExtensions).
    early_data_accepted: Option<bool>,
    /// STREAM chunks sent under 0-RTT keys: requeued for 1-RTT if the
    /// server rejects early data, or as 0-RTT again after a Retry.
    pending_0rtt_retransmit: Vec<Sent0Rtt>,
    /// Remembered peer stream limit for 0-RTT sends (client bidi remote).
    remembered_0rtt_stream_max: Option<u64>,
    /// Optional keep-alive PING interval.
    keep_alive_interval: Option<Duration>,
    /// Last time a keep-alive PING was sent (or connection start).
    last_keep_alive: Instant,
    /// Per-connection qlog sink (absent when export is off).
    qlog: Option<Arc<dyn QlogSink + Send + Sync>>,
    qlog_started: bool,
    qlog_local_params_logged: bool,
    qlog_last_metrics: Option<[i64; 4]>,
}

/// One of the peer's connection IDs (RFC 9000 section 5.1.1), as received
/// in NEW_CONNECTION_ID or used for the handshake (sequence number 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCid {
    /// Sequence number.
    pub seq: u64,
    /// The connection ID.
    pub cid: ConnectionId,
    /// Stateless reset token, `None` for the handshake ID.
    pub reset_token: Option<[u8; 16]>,
}

/// One of our connection IDs (RFC 9000 section 5.1.1): sequence number 0
/// is the handshake ID, later ones were issued by the endpoint on request.
#[derive(Debug, Clone)]
struct LocalCid {
    seq: u64,
    cid: ConnectionId,
    /// Stateless reset token sent with the ID (`None` for the handshake ID).
    reset_token: Option<[u8; 16]>,
    /// The peer retired it.
    retired: bool,
}

/// A path under validation (RFC 9000 section 8.2): a new client address a
/// server is probing before migrating to it, or the preferred address a
/// client has moved to and is confirming.
#[derive(Debug, Clone)]
struct PathProbe {
    remote: SocketAddr,
    challenge: [u8; 8],
    /// When the current challenge left; `None` while one is due.
    sent_at: Option<Instant>,
    /// When it became due. The validation timer runs from here until it
    /// leaves, as the amplification limit may never let it (a server whose
    /// data used the allowance, and a peer that sends nothing more).
    due_at: Instant,
    attempts: u32,
    /// Client: a non-probing PING goes first, making this a migration.
    ping_first: bool,
    /// Client: the path and destination ID to return to if validation
    /// fails.
    fallback: Option<(SocketAddr, ConnectionId)>,
}

/// Server: the last validated path, kept while the address the client has
/// moved to is validated (RFC 9000 section 9.3).
struct PreviousPath {
    path: Path,
    /// The peer's connection ID in use on it.
    rem_cid: ConnectionId,
    /// The new path differs only in port, so it has this one's RTT,
    /// congestion and pacing state until validation settles which is used.
    shares_recovery: bool,
    /// A PATH_CHALLENGE to it is due (section 9.3.3).
    challenge_due: bool,
}

/// Why a connection will not migrate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MigrationRefused {
    Server,
    Closed,
    NotConfirmed,
    DisabledByPeer,
    NoSpareConnectionId,
    Busy,
}

/// Whether `frame` only tests a path, without migrating to it (RFC 9000
/// section 9.1).
fn is_probing(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::PathChallenge { .. } | Frame::PathResponse { .. } | Frame::NewConnectionId { .. } | Frame::Padding { .. }
    )
}

/// RFC 9000 section 8.2.4: challenges before a path is given up on.
const PATH_PROBE_ATTEMPTS: u32 = 3;

/// A STREAM chunk sent in a 0-RTT packet, with the packet that carried it.
struct Sent0Rtt {
    packet_number: u64,
    id: StreamId,
    offset: u64,
    data: Bytes,
    fin: bool,
}

/// How far the send side of a stream has got.
pub struct SendProgress {
    /// Bytes not yet sent for the first time.
    pub queued: u64,
    /// The stream has been finished.
    pub fin: bool,
    /// Changes whenever the peer is still taking data.
    pub marker: (u64, u64),
}

struct StreamState {
    send: SendStream,
    recv: RecvStream,
    /// Peer bi stream: already raised local MAX_STREAMS for this id.
    bidi_credit_granted: bool,
    /// The driver is done with the stream: release it once the wire is.
    retire_requested: bool,
}

impl Connection {
    fn space_mut(&mut self, id: SpaceId) -> &mut Space {
        &mut self.spaces[space_index(id)]
    }

    /// Discard a packet number space (RFC 9001 section 4.9, RFC 9002
    /// Appendix A.11): its keys, queued and tracked data, and the loss
    /// detector's in-flight accounting, without a congestion event.
    /// Packets for the space are dropped from then on, and none are sent.
    fn discard_space(&mut self, space: SpaceId) {
        let sp = self.space_mut(space);
        if sp.secrets.is_none() {
            return;
        }
        sp.secrets = None;
        if space == SpaceId::Data {
            self.one_rtt = None;
        }
        let sp = self.space_mut(space);
        sp.crypto_pending.clear();
        sp.crypto_retransmit.clear();
        sp.pending_ack.clear();
        sp.received.clear();
        self.pto_ping_pending[space_index(space)] = false;
        self.loss.discard_packet_number_space(&mut self.path.recovery, space);
    }

    fn space(&self, id: SpaceId) -> &Space {
        &self.spaces[space_index(id)]
    }

    /// Client connection after `Endpoint::connect`.
    // QUIC client connection constructor; each parameter is an independent transport/handshake setting.
    #[allow(clippy::too_many_arguments)]
    pub fn new_client(
        now: Instant,
        remote: SocketAddr,
        server_name: &str,
        handshake: HandshakeConfig,
        local_cid: ConnectionId,
        initial_dcid: ConnectionId,
        // Versions this client speaks, most preferred first (kept for
        // Version Negotiation and its downgrade check), and the one this
        // attempt opens with.
        preference: &[QuicVersion],
        version: QuicVersion,
        max_datagram_frame_size: Option<u64>,
        max_idle_timeout: Option<Duration>,
        initial_max_streams_bidi: Option<u64>,
        initial_max_streams_uni: Option<u64>,
        keep_alive_interval: Option<Duration>,
        flow: FlowControlLimits,
        congestion: CongestionAlgorithm,
    ) -> Self {
        let restart = ClientRestart {
            server_name: server_name.to_string(),
            handshake: handshake.clone(),
            max_datagram_frame_size,
            max_idle_timeout,
            initial_max_streams_bidi,
            initial_max_streams_uni,
            keep_alive_interval,
            flow: flow.clone(),
            congestion,
        };
        // RFC 9369 section 4 / RFC 9368: send version_information. Only the
        // chosen version is listed as available, which disables compatible
        // version negotiation (RFC 9368 section 3) - this client does not
        // switch versions mid-handshake.
        let mut local_tp = TransportParameters {
            initial_src_cid: Some(local_cid.clone()),
            max_datagram_frame_size,
            version_information: Some(VersionInformation { chosen: version.wire(), available: vec![version.wire()] }),
            ..Default::default()
        };
        if let Some(d) = max_idle_timeout {
            local_tp.max_idle_timeout = d.as_millis() as u64;
        }
        if let Some(n) = initial_max_streams_bidi {
            local_tp.initial_max_streams_bidi = n;
        }
        if let Some(n) = initial_max_streams_uni {
            local_tp.initial_max_streams_uni = n;
        }
        local_tp.initial_max_data = flow.receive_window;
        local_tp.initial_max_stream_data_bidi_local = flow.stream_receive_window;
        local_tp.initial_max_stream_data_bidi_remote = flow.stream_receive_window;
        local_tp.initial_max_stream_data_uni = flow.stream_receive_window;
        let local_idle_timeout_ms = local_tp.max_idle_timeout;
        let idle_timeout = idle_timeout_from_ms(local_idle_timeout_ms);
        let local_max_streams_bidi = local_tp.initial_max_streams_bidi;
        let local_max_data = local_tp.initial_max_data;
        let mut hs = handshake;
        // Dial-time SNI always wins over any name baked into the client
        // config (shared configs / PEM helpers must not pin "localhost").
        hs.server_name = Some(server_name.to_string());
        // RFC 9369 section 5: never present a ticket another version issued.
        hs.ticket_namespace = version.ticket_namespace();
        let (tls, events) = TlsBridge::start_client(hs, &local_tp);
        let mut conn = Self {
            side: Side::Client,
            version,
            client_versions: preference.to_vec(),
            client_restart: Some(restart),
            reacted_to_version_negotiation: false,
            path: Path::new(0, remote, MAX_DATAGRAM_SIZE, congestion),
            mtu_discovery: true,
            tx_mtu_probe: false,
            rx_ecn: None,
            rx_local: 0,
            migration_outcome: None,
            previous_path: None,
            next_path_id: 1,
            largest_non_probing: None,
            rx_len: 0,
            local_cid: local_cid.clone(),
            rem_cid: initial_dcid.clone(),
            initial_dcid: initial_dcid.clone(),
            spaces: [Space::new(), Space::new(), Space::new()],
            tls,
            local_tp,
            peer_tp: None,
            events: VecDeque::new(),
            transmits: VecDeque::new(),
            established: false,
            handshake_done: false,
            handshake_done_pending: false,
            closed: false,
            closing: None,
            idle_timeout,
            local_idle_timeout_ms,
            last_activity: now,
            security_info: None,
            streams: IdMap::default(),
            next_local_bi: 0,
            next_local_uni: 0,
            next_remote_bi_expected: 0,
            next_remote_uni_expected: 0,
            peer_max_streams_bidi: 100,
            peer_max_streams_uni: 100,
            local_max_streams_bidi,
            pending_max_streams_bidi: None,
            conn_max_data: 10 * 1024 * 1024,
            conn_data_sent: 0,
            data_blocked_sent_at: None,
            conn_wants_more: false,
            local_max_data,
            conn_recv_window: flow.receive_window,
            conn_window_opened_at: now,
            conn_consumed: 0,
            conn_recv_highest: 0,
            pending_max_data: false,
            send_queued: 0,
            peer_cids: Vec::new(),
            pending_retire_cids: Vec::new(),
            pending_path_responses: VecDeque::new(),
            probe: None,
            rx_remote: None,
            tx_destination: None,
            tx_limit: 0,
            peer_bi_opened: 0,
            peer_uni_opened: 0,
            retiring: Vec::new(),
            local_cids: vec![LocalCid { seq: 0, cid: local_cid.clone(), reset_token: None, retired: false }],
            next_local_cid_seq: 1,
            local_cids_requested: 0,
            preferred_move_due: false,
            pending_new_cids: Vec::new(),
            pending_new_tokens: Vec::new(),
            endpoint_events: VecDeque::new(),
            rx_dcid: None,
            flow,
            token: Vec::new(),
            token_store: None,
            tokens_seen: VecDeque::new(),
            short_cid_len: initial_dcid.len(),
            retry_processed: false,
            server_packet_processed: false,
            expected_retry_scid: None,
            peer_initial_scid: None,
            initial_crypto_chunks: Vec::new(),
            datagram_rx: VecDeque::new(),
            datagram_tx: VecDeque::new(),
            peer_max_datagram: 0,
            loss: LossDetector::new(),
            pto_ping_pending: [false; 3],
            probe_bypass: false,
            gso_pad_to: None,
            batch_pad_to: None,
            ack_deadline: None,
            one_rtt: None,
            key_update_interval: None,
            rx_previous_keys: false,
            early_secret: None,
            early_aead: Tls13Aead::Aes128GcmSha256,
            early_data_accepted: None,
            pending_0rtt_retransmit: Vec::new(),
            remembered_0rtt_stream_max: None,
            keep_alive_interval,
            last_keep_alive: now,
            qlog: None,
            qlog_started: false,
            qlog_local_params_logged: false,
            qlog_last_metrics: None,
        };
        conn.spaces[0].secrets = Some(crate::transport::packet::protection::initial_secrets(
            version,
            initial_dcid.as_slice(),
        ));
        conn.apply_tls_events(events);
        conn
    }

    /// Server connection after accept.
    // QUIC server connection constructor; same shape as new_client above.
    #[allow(clippy::too_many_arguments)]
    pub fn new_server(
        now: Instant,
        remote: SocketAddr,
        handshake: HandshakeConfig,
        local_cid: ConnectionId,
        // DCID the client used on this Initial (Initial keying material).
        initial_dcid: ConnectionId,
        // Version of the client's Initial, which this connection speaks, and
        // every version this listener offers.
        version: QuicVersion,
        server_versions: &[QuicVersion],
        client_src_cid: ConnectionId,
        // original_destination_connection_id transport parameter.
        original_dst_cid: ConnectionId,
        // Present when this accept followed a Retry.
        retry_src_cid: Option<ConnectionId>,
        max_datagram_frame_size: Option<u64>,
        max_idle_timeout: Option<Duration>,
        initial_max_streams_bidi: Option<u64>,
        initial_max_streams_uni: Option<u64>,
        keep_alive_interval: Option<Duration>,
        flow: FlowControlLimits,
        congestion: CongestionAlgorithm,
        allow_migration: bool,
        preferred_address: Option<PreferredAddress>,
    ) -> Self {
        // RFC 9368 section 3: the server's Available Versions are its
        // deployment's versions; the Chosen Version is the one in use.
        let mut local_tp = TransportParameters {
            initial_src_cid: Some(local_cid.clone()),
            original_dst_cid: Some(original_dst_cid),
            retry_src_cid,
            version_information: Some(VersionInformation {
                chosen: version.wire(),
                available: server_versions.iter().map(|v| v.wire()).collect(),
            }),
            max_datagram_frame_size,
            disable_active_migration: !allow_migration,
            preferred_address: preferred_address.clone(),
            ..Default::default()
        };
        if let Some(d) = max_idle_timeout {
            local_tp.max_idle_timeout = d.as_millis() as u64;
        }
        if let Some(n) = initial_max_streams_bidi {
            local_tp.initial_max_streams_bidi = n;
        }
        if let Some(n) = initial_max_streams_uni {
            local_tp.initial_max_streams_uni = n;
        }
        local_tp.initial_max_data = flow.receive_window;
        local_tp.initial_max_stream_data_bidi_local = flow.stream_receive_window;
        local_tp.initial_max_stream_data_bidi_remote = flow.stream_receive_window;
        local_tp.initial_max_stream_data_uni = flow.stream_receive_window;
        let local_idle_timeout_ms = local_tp.max_idle_timeout;
        let idle_timeout = idle_timeout_from_ms(local_idle_timeout_ms);
        let local_max_streams_bidi = local_tp.initial_max_streams_bidi;
        let local_max_data = local_tp.initial_max_data;
        // RFC 9369 section 5: only accept tickets this version issued.
        let mut handshake = handshake;
        handshake.ticket_key = handshake.ticket_key.map(|k| version.ticket_keys(k));
        let tls = TlsBridge::start_server(handshake, &local_tp);
        let mut local_cids = vec![LocalCid { seq: 0, cid: local_cid.clone(), reset_token: None, retired: false }];
        if let Some(preferred) = preferred_address {
            local_cids.push(LocalCid { seq: 1, cid: preferred.cid, reset_token: Some(preferred.reset_token), retired: false });
        }
        let next_local_cid_seq = local_cids.len() as u64;
        let mut conn = Self {
            side: Side::Server,
            version,
            client_versions: Vec::new(),
            client_restart: None,
            reacted_to_version_negotiation: false,
            path: Path::new(0, remote, MAX_DATAGRAM_SIZE, congestion),
            mtu_discovery: true,
            tx_mtu_probe: false,
            rx_ecn: None,
            rx_local: 0,
            migration_outcome: None,
            previous_path: None,
            next_path_id: 1,
            largest_non_probing: None,
            rx_len: 0,
            local_cid: local_cid.clone(),
            rem_cid: client_src_cid.clone(),
            initial_dcid: initial_dcid.clone(),
            spaces: [Space::new(), Space::new(), Space::new()],
            tls,
            local_tp,
            peer_tp: None,
            events: VecDeque::new(),
            transmits: VecDeque::new(),
            established: false,
            handshake_done: false,
            handshake_done_pending: false,
            closed: false,
            closing: None,
            idle_timeout,
            local_idle_timeout_ms,
            last_activity: now,
            security_info: None,
            streams: IdMap::default(),
            next_local_bi: 0,
            next_local_uni: 0,
            next_remote_bi_expected: 0,
            next_remote_uni_expected: 0,
            peer_max_streams_bidi: 100,
            peer_max_streams_uni: 100,
            local_max_streams_bidi,
            pending_max_streams_bidi: None,
            conn_max_data: 10 * 1024 * 1024,
            conn_data_sent: 0,
            data_blocked_sent_at: None,
            conn_wants_more: false,
            local_max_data,
            conn_recv_window: flow.receive_window,
            conn_window_opened_at: now,
            conn_consumed: 0,
            conn_recv_highest: 0,
            pending_max_data: false,
            send_queued: 0,
            peer_cids: Vec::new(),
            pending_retire_cids: Vec::new(),
            pending_path_responses: VecDeque::new(),
            probe: None,
            rx_remote: None,
            tx_destination: None,
            tx_limit: 0,
            peer_bi_opened: 0,
            peer_uni_opened: 0,
            retiring: Vec::new(),
            local_cids,
            next_local_cid_seq,
            local_cids_requested: 0,
            preferred_move_due: false,
            pending_new_cids: Vec::new(),
            pending_new_tokens: Vec::new(),
            endpoint_events: VecDeque::new(),
            rx_dcid: None,
            flow,
            token: Vec::new(),
            token_store: None,
            tokens_seen: VecDeque::new(),
            short_cid_len: 0,
            retry_processed: false,
            server_packet_processed: false,
            expected_retry_scid: None,
            peer_initial_scid: Some(client_src_cid.clone()),
            initial_crypto_chunks: Vec::new(),
            datagram_rx: VecDeque::new(),
            datagram_tx: VecDeque::new(),
            peer_max_datagram: 0,
            loss: LossDetector::new(),
            pto_ping_pending: [false; 3],
            probe_bypass: false,
            gso_pad_to: None,
            batch_pad_to: None,
            ack_deadline: None,
            one_rtt: None,
            key_update_interval: None,
            rx_previous_keys: false,
            early_secret: None,
            early_aead: Tls13Aead::Aes128GcmSha256,
            early_data_accepted: None,
            pending_0rtt_retransmit: Vec::new(),
            remembered_0rtt_stream_max: None,
            keep_alive_interval,
            last_keep_alive: now,
            qlog: None,
            qlog_started: false,
            qlog_local_params_logged: false,
            qlog_last_metrics: None,
        };
        conn.short_cid_len = conn.rem_cid.len();
        // RFC 9000 section 8.1: a Retry token validates the address; without
        // one, sends are limited until a Handshake packet arrives.
        conn.path.validated = conn.local_tp.retry_src_cid.is_some();
        conn.path.dcid_received = Some(conn.local_cid.clone());
        conn.spaces[0].secrets = Some(crate::transport::packet::protection::initial_secrets(
            version,
            initial_dcid.as_slice(),
        ));
        conn
    }

    /// Whether to search for a path MTU above 1200 bytes (on by default).
    pub(crate) fn set_path_mtu_discovery(&mut self, enabled: bool) {
        self.mtu_discovery = enabled;
    }

    /// Update the 1-RTT keys every `packets` sent, not only as the AEAD's
    /// limit requires.
    pub(crate) fn set_key_update_interval(&mut self, packets: Option<u64>) {
        self.key_update_interval = packets;
    }

    /// The 1-RTT keys, once the handshake has installed their secrets.
    fn one_rtt_keys(&mut self) -> Option<&mut OneRttKeys> {
        if self.one_rtt.is_none() {
            let space = &self.spaces[2];
            let (client, server) = space.secrets?;
            self.one_rtt = Some(Box::new(OneRttKeys::new(self.version, self.side, space.aead, client, server)));
        }
        self.one_rtt.as_deref_mut()
    }

    /// Attach a qlog sink for this connection (no-op when disabled).
    pub fn attach_qlog(&mut self, sink: Arc<dyn QlogSink + Send + Sync>) {
        if !sink.is_qlog_enabled() {
            return;
        }
        self.qlog = Some(sink);
        self.qlog_log_local_parameters();
    }

    /// Original destination connection ID (qlog group id).
    pub fn initial_destination_cid(&self) -> &[u8] {
        self.initial_dcid.as_slice()
    }

    fn qlog_enabled(&self) -> bool {
        self.qlog.as_ref().is_some_and(|s| s.is_qlog_enabled())
    }

    fn qlog_emit(&self, name: &str, data: String) {
        if let Some(s) = &self.qlog {
            s.emit_qlog(qlog_transport::schema_quic(), name, &data);
        }
    }

    fn qlog_log_local_parameters(&mut self) {
        if !self.qlog_enabled() || self.qlog_local_params_logged {
            return;
        }
        self.qlog_local_params_logged = true;
        let data = build_parameters_set(INITIATOR_LOCAL, &self.local_tp);
        self.qlog_emit(PARAMETERS_SET, data);
    }

    fn qlog_maybe_connection_started(&mut self) {
        if !self.qlog_enabled() || self.qlog_started {
            return;
        }
        self.qlog_started = true;
        let local_addr = SocketAddr::new(self.path.remote.ip(), 0);
        let data = build_connection_started(
            local_addr,
            self.path.remote,
            self.local_cid.as_slice(),
            self.rem_cid.as_slice(),
        );
        self.qlog_emit(CONNECTION_STARTED, data);
    }

    fn qlog_recovery_metrics(&mut self) {
        if !self.qlog_enabled() {
            return;
        }
        let rtt = self.path.recovery.rtt();
        let cc = self.path.recovery.congestion();
        let min = rtt.min_rtt().as_micros() as i64;
        let smoothed = rtt.smoothed_rtt().as_micros() as i64;
        let latest = rtt.latest_rtt().as_micros() as i64;
        let rttvar = rtt.rtt_var().as_micros() as i64;
        let cwnd = cc.congestion_window();
        let bifs = cc.bytes_in_flight();
        let ssthresh = cc.ssthresh();
        let sig = [min, smoothed, latest, rttvar];
        if self.qlog_last_metrics.as_ref() == Some(&sig) {
            return;
        }
        self.qlog_last_metrics = Some(sig);
        let pacing = rtt.has_rtt_sample().then(|| cc.pacing_rate(rtt.smoothed_rtt()) as u64);
        let data = build_recovery_metrics(
            min,
            smoothed,
            latest,
            rttvar,
            cwnd,
            bifs,
            ssthresh,
            pacing,
            rtt.has_rtt_sample(),
        );
        self.qlog_emit(RECOVERY_METRICS_UPDATED, data);
    }

    fn qlog_connection_closed(&mut self, trigger: &str) {
        if !self.qlog_enabled() {
            return;
        }
        self.qlog_emit(CONNECTION_CLOSED, build_connection_closed(trigger));
    }

    /// The transport parameters we advertised.
    #[cfg(test)]
    pub(crate) fn local_transport_parameters(&self) -> &TransportParameters {
        &self.local_tp
    }

    /// Peer address: the last validated one. While a migration is being
    /// validated, data already goes to the new address, which is reported
    /// here once it has proved to be the peer's.
    pub fn remote_address(&self) -> SocketAddr {
        self.previous_path.as_ref().map_or(self.path.remote, |p| p.path.remote)
    }

    /// Local CID.
    pub fn local_cid(&self) -> &ConnectionId {
        &self.local_cid
    }

    /// Security info after handshake.
    pub fn security_info(&self) -> Option<&SecurityInfo> {
        self.security_info.as_ref()
    }

    /// Whether 0-RTT keys are installed (early STREAM may be sent).
    pub fn has_0rtt(&self) -> bool {
        self.early_secret.is_some()
    }

    /// Poll application events.
    pub fn poll(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Poll outbound datagram.
    pub fn poll_transmit(&mut self, now: Instant, buf: &mut Vec<u8>) -> Option<Transmit> {
        self.flush_pending_packets(now);
        let (tx, data) = self.transmits.pop_front()?;
        *buf = data;
        Some(Transmit {
            destination: tx.destination,
            ecn: tx.ecn,
            size: buf.len(),
            segment_size: None,
            src_ip: None,
            local: tx.local,
        })
    }

    /// Next timeout (idle, keep-alive, or loss detection).
    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.closed {
            return self.closing.as_ref().map(|c| c.until);
        }
        let idle = self.last_activity + self.idle_timeout;
        let mut next = idle;
        if let Some(paced) = self.path.pacer.deadline() {
            next = next.min(paced);
        }
        if let Some(ack) = self.ack_deadline {
            next = next.min(ack);
        }
        if let Some(probe) = self.probe_deadline() {
            next = next.min(probe);
        }
        if let Some(raise) = self.path.mtu.raise_at() {
            next = next.min(raise);
        }
        if let Some(interval) = self.keep_alive_interval {
            if self.established && self.spaces[2].secrets.is_some() {
                next = next.min(self.last_keep_alive + interval);
            }
        }
        let loss = self.loss.loss_detection_timeout(
            &self.path.recovery,
            self.at_amplification_limit(),
            self.peer_address_validated(),
            self.spaces[1].secrets.is_some(),
            self.peer_max_ack_delay(),
            Instant::now(),
        );
        Some(match loss {
            Some(t) => next.min(t),
            None => next,
        })
    }

    /// Handle timeout.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.closed {
            if self.closing.as_ref().is_some_and(|c| now >= c.until) {
                self.closing = None;
            }
            return;
        }
        self.handle_probe_timeout(now);
        self.path.mtu.raise_if_due(now);
        if self.ack_deadline.is_some_and(|deadline| now >= deadline) {
            self.flush_pending_packets(now);
        }

        if let Some(interval) = self.keep_alive_interval {
            if self.established
                && self.spaces[2].secrets.is_some()
                && now >= self.last_keep_alive + interval
            {
                self.last_keep_alive = now;
                self.pto_ping_pending[space_index(SpaceId::Data)] = true;
                self.flush_pending_packets(now);
            }
        }

        let loss_due = self
            .loss
            .loss_detection_timeout(
                &self.path.recovery,
                self.at_amplification_limit(),
                self.peer_address_validated(),
                self.spaces[1].secrets.is_some(),
                self.peer_max_ack_delay(),
                now,
            )
            .map(|t| now >= t)
            .unwrap_or(false);

        if loss_due {
            let peer_validated = self.peer_address_validated();
            let has_handshake_keys = self.spaces[1].secrets.is_some();
            let max_ack_delay = self.peer_max_ack_delay();
            let result = self.loss.on_loss_detection_timeout(
                &mut self.path.recovery,
                peer_validated,
                has_handshake_keys,
                max_ack_delay,
                now,
            );
            if let Some(space) = result.loss_space {
                self.note_mtu_fates(&[], &result.newly_lost);
                for lost in result.newly_lost {
                    self.requeue_lost_packet(space, &lost);
                }
            } else if let Some(probe) = result.probe_space {
                // Marked packets may be what is not getting through.
                self.path.ecn.on_timeout();
                if probe == SpaceId::Data {
                    // Large packets may be what is not getting through.
                    let old = self.path.mtu.current();
                    if let Some(size) = self.path.mtu.on_timeout() {
                        self.datagram_size_changed(old, size);
                    }
                }
                if self.space(probe).secrets.is_some() {
                    // RFC 9002 section 6.2.4: the probe repeats the oldest
                    // unacknowledged data in the space, so it repairs a loss
                    // by itself; a PING only when there is nothing to repeat
                    // (Appendix A.9). The packet is not declared lost: that
                    // still waits for the acknowledgement the probe elicits.
                    match self.loss.oldest_ack_eliciting_frames(probe) {
                        Some(frames) => {
                            // Two datagrams while the handshake is under
                            // way (section 6.2.4 allows it): a loss of the
                            // one would cost a timeout twice as long, and
                            // the handshake is where each one is seconds.
                            if probe != SpaceId::Data {
                                self.requeue_probe_frames(probe, frames.clone());
                            }
                            self.requeue_probe_frames(probe, frames);
                        }
                        None => self.pto_ping_pending[space_index(probe)] = true,
                    }
                    if probe == SpaceId::Data {
                        // Section 7.5: the one probe packet may exceed the
                        // congestion window.
                        self.probe_bypass = true;
                    }
                }
            }
            self.flush_pending_packets(now);
        }

        if now >= self.last_activity + self.idle_timeout {
            self.closed = true;
            self.events.push_back(Event::ConnectionLost {
                reason: ConnectionError::TimedOut,
            });
        }
    }

    /// Close the connection with an application CONNECTION_CLOSE (0x1d).
    pub fn close(&mut self, now: Instant, error_code: VarInt, reason: Bytes) {
        if self.closed {
            return;
        }
        self.qlog_connection_closed(crate::qlog_events::TRIGGER_CLEAN);
        self.closed = true;
        let mut application = Vec::new();
        writer::connection_close_app(&mut application, error_code.0, reason.as_ref());
        // Section 10.2.3: the application's code and reason stay out of
        // Initial and Handshake packets.
        let mut handshake = Vec::new();
        writer::connection_close(&mut handshake, APPLICATION_ERROR, b"");
        let queued = self.queue_close(now, &handshake, application);
        self.begin_closing(now, queued);
        self.flush_pending_packets(now);
    }

    /// Queue CONNECTION_CLOSE where the peer can read it (RFC 9000 section
    /// 10.2.3): in 1-RTT once the handshake is confirmed, and until then at
    /// every level there are keys for. `handshake` is the frame for Initial
    /// and Handshake packets, `application` the one for 1-RTT and 0-RTT.
    /// Returns how many datagrams that took.
    fn queue_close(&mut self, now: Instant, handshake: &[u8], application: Vec<u8>) -> usize {
        let before = self.transmits.len();
        self.queue_packet(SpaceId::Data, application, Vec::new(), false, false, now);
        if !self.handshake_done {
            // Handshake first: a client that sends it has no more use for
            // Initial keys, and drops them.
            for space in [SpaceId::Handshake, SpaceId::Initial] {
                if self.space(space).secrets.is_some() {
                    self.queue_packet(space, handshake.to_vec(), Vec::new(), false, false, now);
                }
            }
        }
        self.transmits.len() - before
    }

    /// Start the closing period, of three probe timeouts (RFC 9000 section
    /// 10.2). The last `queued` datagrams are the CONNECTION_CLOSE.
    fn begin_closing(&mut self, now: Instant, queued: usize) {
        self.closing = Some(Closing {
            until: now + 3 * self.probe_timeout(),
            close: self.transmits.iter().skip(self.transmits.len() - queued).cloned().collect(),
            received: 0,
        });
    }

    /// Whether the connection is over, closing period or not.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether there is nothing left to do for the connection, so it may be
    /// discarded. A connection the peer closed, or that timed out, is at once;
    /// one closed from this side is after its closing period.
    pub fn is_drained(&self) -> bool {
        self.closed && self.closing.is_none()
    }

    /// Handle an endpoint→connection event: an inbound datagram, or the
    /// connection IDs the endpoint issued at this connection's request.
    pub fn handle_event(&mut self, now: Instant, ev: ConnectionEvent) {
        match ev {
            ConnectionEvent::Datagram { datagram, remote, ecn } => self.handle_datagram_ecn(now, remote, ecn, &datagram),
            ConnectionEvent::NewTokens(tokens) => {
                self.pending_new_tokens = tokens;
                self.flush_pending_packets(now);
            }
            ConnectionEvent::LocalConnectionIds(issued) => {
                self.local_cids_requested = self.local_cids_requested.saturating_sub(issued.len());
                for (cid, reset_token) in issued {
                    let seq = self.next_local_cid_seq;
                    self.next_local_cid_seq += 1;
                    self.local_cids.push(LocalCid { seq, cid, reset_token: Some(reset_token), retired: false });
                    self.pending_new_cids.push(seq);
                }
            }
        }
    }

    /// [`Self::handle_event`] for a datagram that arrived on socket `local`.
    pub(crate) fn handle_event_on(&mut self, local: usize, now: Instant, ev: ConnectionEvent) {
        self.rx_local = local;
        self.handle_event(now, ev);
        self.rx_local = 0;
    }

    pub(crate) fn set_receiving_local(&mut self, local: usize) {
        self.rx_local = local;
    }

    /// Send the current path's packets from socket `local`.
    pub(crate) fn use_local(&mut self, local: usize) {
        self.path.local = local;
    }

    /// The socket the current path uses.
    pub(crate) fn local_socket(&self) -> usize {
        self.path.local
    }

    /// Client: move to our socket number `local` (RFC 9000 section 9.2),
    /// from which the next packets go. The path left behind is kept until the
    /// new one is validated, and returned to if it is not; see
    /// [`Self::take_migration_outcome`].
    pub(crate) fn migrate_to_local(&mut self, local: usize, now: Instant) -> Result<(), MigrationRefused> {
        if self.side != Side::Client {
            return Err(MigrationRefused::Server);
        }
        if self.closed || self.closing.is_some() {
            return Err(MigrationRefused::Closed);
        }
        if !self.handshake_done {
            return Err(MigrationRefused::NotConfirmed);
        }
        // Section 18.2: the prohibition covers the handshake address only,
        // not a preferred address moved to since.
        let disabled = self.peer_tp.as_ref().is_some_and(|tp| {
            tp.disable_active_migration
                && !tp.preferred_address.as_ref().is_some_and(|pa| {
                    pa.v4.map(SocketAddr::V4) == Some(self.path.remote)
                        || pa.v6.map(SocketAddr::V6) == Some(self.path.remote)
                })
        });
        if disabled {
            return Err(MigrationRefused::DisabledByPeer);
        }
        if self.probe.is_some() || self.previous_path.is_some() {
            return Err(MigrationRefused::Busy);
        }
        // Section 9.5: the new address must not show an ID the old one did.
        let rem_cid = self.rem_cid.clone();
        if !self.use_spare_peer_cid() {
            return Err(MigrationRefused::NoSpareConnectionId);
        }
        let algorithm = self.path.recovery.congestion().algorithm();
        // Section 9.4: nothing learnt about the old path holds for this one.
        let mut path = Path::new(self.next_path_id, self.path.remote, MAX_DATAGRAM_SIZE, algorithm);
        self.next_path_id += 1;
        path.local = local;
        let previous = std::mem::replace(&mut self.path, path);
        self.previous_path = Some(PreviousPath { path: previous, rem_cid, shares_recovery: false, challenge_due: false });
        self.migration_outcome = None;
        self.probe = Some(PathProbe {
            remote: self.path.remote,
            challenge: fresh_challenge(),
            sent_at: None,
            due_at: now,
            attempts: 0,
            ping_first: true,
            fallback: None,
        });
        Ok(())
    }

    /// Whether a migration of ours is waiting for its path to be validated.
    pub(crate) fn migration_pending(&self) -> bool {
        self.side == Side::Client && self.previous_path.is_some()
    }

    /// Whether the last migration of ours succeeded, told once.
    pub(crate) fn take_migration_outcome(&mut self) -> Option<bool> {
        self.migration_outcome.take()
    }

    /// Poll connection→endpoint events.
    pub fn poll_endpoint_events(&mut self) -> Option<EndpointEvent> {
        self.endpoint_events.pop_front()
    }

    /// RFC 9000 section 5.1.1: keep the peer supplied with spare connection
    /// IDs, up to three or its active_connection_id_limit less one, asking
    /// the endpoint for whatever is missing.
    fn request_spare_cids(&mut self) {
        if !self.established {
            return;
        }
        let limit = self.peer_tp.as_ref().map_or(2, |t| t.active_connection_id_limit);
        let wanted_spares = limit.saturating_sub(1).min(3) as usize;
        let active = self.local_cids.iter().filter(|c| !c.retired).count();
        let have_spares = active.saturating_sub(1) + self.local_cids_requested;
        if wanted_spares > have_spares {
            let need = wanted_spares - have_spares;
            self.local_cids_requested += need;
            self.endpoint_events.push_back(EndpointEvent::NeedConnectionIds(need));
        }
    }

    /// Receive a datagram from `remote`, which may be a new path (RFC 9000
    /// section 9): a server follows a client that moves; a client takes
    /// packets only from the server address it uses.
    pub fn handle_datagram_from(&mut self, now: Instant, remote: SocketAddr, data: &[u8]) {
        if remote != self.path.remote && self.side == Side::Client {
            return;
        }
        self.rx_remote = Some(remote);
        self.rx_len = data.len();
        self.handle_packet(now, data);
        self.rx_remote = None;
    }

    /// Move to the server's preferred address once the spare connection IDs
    /// are on their way. A server that follows a migrating client needs one
    /// of the client's IDs for the new path (RFC 9000 section 9.5), and a
    /// peer that has none may refuse the move, so they go out on the
    /// handshake path first.
    fn maybe_start_preferred_address_migration(&mut self) {
        if self.preferred_move_due && self.local_cids_requested == 0 && self.pending_new_cids.is_empty() {
            self.preferred_move_due = false;
            self.start_preferred_address_migration();
        }
    }

    /// RFC 9000 section 9.6: a client offered a preferred_address moves to
    /// it once the handshake is done, on the connection ID the server gave
    /// for it (sequence number 1): a non-probing PING first, then a
    /// PATH_CHALLENGE to confirm the path, returning to the handshake
    /// address if that fails.
    fn start_preferred_address_migration(&mut self) {
        if self.side != Side::Client || self.probe.is_some() {
            return;
        }
        let Some(pa) = self.peer_tp.as_ref().and_then(|t| t.preferred_address.clone()) else {
            return;
        };
        // The family of the current path if it is offered, else the other.
        let v4 = pa.v4.map(SocketAddr::V4);
        let v6 = pa.v6.map(SocketAddr::V6);
        let target = match self.path.remote {
            SocketAddr::V4(_) => v4.or(v6),
            SocketAddr::V6(_) => v6.or(v4),
        };
        let Some(target) = target else {
            return;
        };
        if target == self.path.remote {
            return;
        }
        if self.peer_cids.is_empty() {
            self.peer_cids.push(PeerCid { seq: 0, cid: self.rem_cid.clone(), reset_token: None });
        }
        if !self.peer_cids.iter().any(|c| c.seq == 1) {
            self.peer_cids.push(PeerCid { seq: 1, cid: pa.cid.clone(), reset_token: Some(pa.reset_token) });
        }
        let fallback = (self.path.remote, self.rem_cid.clone());
        self.path.remote = target;
        self.path.forget_capabilities();
        self.rem_cid = pa.cid;
        self.short_cid_len = self.rem_cid.len();
        self.probe = Some(PathProbe {
            remote: target,
            challenge: fresh_challenge(),
            sent_at: None,
            due_at: self.last_activity,
            attempts: 0,
            ping_first: true,
            fallback: Some(fallback),
        });
    }

    /// Server: act on a non-probing 1-RTT packet from `remote` that is the
    /// latest the client has sent: it is where the client now is (RFC 9000
    /// section 9.3).
    fn follow_peer(&mut self, remote: SocketAddr, now: Instant) {
        let local = self.rx_local;
        if remote == self.path.remote && local == self.path.local {
            self.path.dcid_received = self.rx_dcid.clone();
        } else if self.previous_path.as_ref().is_some_and(|p| p.path.remote == remote && p.path.local == local) {
            // Back where it was validated before: nothing to prove again.
            self.abandon_migration();
        } else if remote == self.path.remote {
            self.move_to_local(local, now);
        } else {
            self.migrate_to(remote, now);
        }
    }

    /// Server: the client, at the address it had, now sends to another of
    /// ours (its preferred address, or back from it). That is a different
    /// network path, challenged at once so that the first datagram sent on
    /// it carries the challenge; the client's address needs no proof again.
    fn move_to_local(&mut self, local: usize, now: Instant) {
        self.abandon_migration();
        if local == self.path.local {
            return;
        }
        let algorithm = self.path.recovery.congestion().algorithm();
        let mut path = Path::new(self.next_path_id, self.path.remote, MAX_DATAGRAM_SIZE, algorithm);
        self.next_path_id += 1;
        path.local = local;
        path.validated = self.path.validated;
        path.dcid_received = self.rx_dcid.clone();
        let moved_on_purpose = self.path.dcid_received.is_some() && self.path.dcid_received != self.rx_dcid;
        self.path = path;
        if moved_on_purpose {
            // Section 9.5: not the ID the other address saw.
            let old = self.rem_cid.clone();
            if self.use_spare_peer_cid() {
                self.retire_peer_cid(&old);
            }
        }
        self.probe = Some(PathProbe {
            remote: self.path.remote,
            challenge: fresh_challenge(),
            sent_at: None,
            due_at: now,
            attempts: 0,
            ping_first: false,
            fallback: None,
        });
        self.queue_path_and_cid_frames(now);
    }

    /// Server: send to `remote` from now on, within the anti-amplification
    /// limit, while validating it.
    fn migrate_to(&mut self, remote: SocketAddr, now: Instant) {
        // Moving again before the last move was proved: the fallback is
        // still the last validated path.
        self.abandon_migration();
        let algorithm = self.path.recovery.congestion().algorithm();
        let mut path = Path::new(self.next_path_id, remote, MAX_DATAGRAM_SIZE, algorithm);
        self.next_path_id += 1;
        path.local = self.rx_local;
        path.validated = false;
        path.on_datagram_received(self.rx_len);
        path.dcid_received = self.rx_dcid.clone();
        let moved_on_purpose = self.path.dcid_received.is_some() && self.path.dcid_received != self.rx_dcid;
        // Section 9.4: a new port alone does not make a new network path.
        let shares_recovery = remote.ip() == self.path.remote.ip() && path.local == self.path.local;
        if shares_recovery {
            std::mem::swap(&mut path.recovery, &mut self.path.recovery);
            std::mem::swap(&mut path.pacer, &mut self.path.pacer);
            std::mem::swap(&mut path.mtu, &mut self.path.mtu);
            std::mem::swap(&mut path.ecn, &mut self.path.ecn);
        }
        let previous = std::mem::replace(&mut self.path, path);
        let rem_cid = self.rem_cid.clone();
        if moved_on_purpose {
            // Section 9.5: not the ID the old path saw.
            self.use_spare_peer_cid();
        }
        self.previous_path = Some(PreviousPath { path: previous, rem_cid, shares_recovery, challenge_due: true });
        self.probe = Some(PathProbe {
            remote,
            challenge: fresh_challenge(),
            sent_at: None,
            due_at: now,
            attempts: 0,
            ping_first: false,
            fallback: None,
        });
    }

    /// Server: ask the endpoint for tokens the client can use to prove this
    /// address on a later connection (RFC 9000 section 8.1.3).
    fn request_new_tokens(&mut self) {
        self.endpoint_events.push_back(EndpointEvent::NeedNewTokens {
            client_ip: self.path.remote.ip(),
            version: self.version,
        });
    }

    /// Server: the client's address was proved by the token it sent, so the
    /// anti-amplification limit does not apply.
    pub(crate) fn mark_address_validated(&mut self) {
        self.path.validated = true;
    }

    /// Server: give up on the address being validated and return to the
    /// last validated path (RFC 9000 section 9.3.2).
    fn abandon_migration(&mut self) {
        let Some(mut previous) = self.previous_path.take() else {
            return;
        };
        self.probe = None;
        if previous.shares_recovery {
            std::mem::swap(&mut previous.path.recovery, &mut self.path.recovery);
            std::mem::swap(&mut previous.path.pacer, &mut self.path.pacer);
            std::mem::swap(&mut previous.path.mtu, &mut self.path.mtu);
            std::mem::swap(&mut previous.path.ecn, &mut self.path.ecn);
        } else {
            let in_flight = self.loss.bytes_in_flight_on(previous.path.recovery.id());
            previous.path.recovery.congestion_mut().restore_bytes_in_flight(in_flight);
        }
        self.path = previous.path;
        // Unless the peer has since asked for the old ID to be retired.
        if previous.rem_cid != self.rem_cid && self.peer_cids.iter().any(|c| c.cid == previous.rem_cid) {
            let spent = std::mem::replace(&mut self.rem_cid, previous.rem_cid);
            self.short_cid_len = self.rem_cid.len();
            self.retire_peer_cid(&spent);
        }
    }

    /// The path under validation answered: it is the peer's (a server), or
    /// the client stays on it for good, on a connection ID not used on the
    /// old path (section 9.5), retiring the old one.
    fn on_path_validated(&mut self) {
        let Some(probe) = self.probe.take() else {
            return;
        };
        if self.side == Side::Server {
            self.path.validated = true;
            let Some(previous) = self.previous_path.take() else {
                return;
            };
            if previous.path.remote.ip() != self.path.remote.ip() {
                // Tokens are good for one address only (section 8.1.3).
                self.request_new_tokens();
            }
            if previous.rem_cid == self.rem_cid {
                let old = self.rem_cid.clone();
                if self.use_spare_peer_cid() {
                    self.retire_peer_cid(&old);
                }
            } else {
                self.retire_peer_cid(&previous.rem_cid);
            }
        } else if let Some((_, old_cid)) = probe.fallback {
            self.retire_peer_cid(&old_cid);
        } else if let Some(previous) = self.previous_path.take() {
            self.retire_peer_cid(&previous.rem_cid);
            self.migration_outcome = Some(true);
        }
    }

    /// Send to a spare connection ID of the peer's from now on, if it gave
    /// one.
    fn use_spare_peer_cid(&mut self) -> bool {
        let Some(spare) = self
            .peer_cids
            .iter()
            .filter(|c| c.cid != self.rem_cid)
            .min_by_key(|c| c.seq)
            .map(|c| c.cid.clone())
        else {
            return false;
        };
        self.rem_cid = spare;
        self.short_cid_len = self.rem_cid.len();
        true
    }

    /// Stop using the peer's connection ID `cid` for good.
    fn retire_peer_cid(&mut self, cid: &ConnectionId) {
        if let Some(seq) = self.peer_cids.iter().find(|c| c.cid == *cid).map(|c| c.seq) {
            self.peer_cids.retain(|c| c.seq != seq);
            self.pending_retire_cids.push(seq);
        }
    }

    /// RFC 9000 section 8.2.4: a challenge unanswered for a probe timeout
    /// is sent again, and after enough of them the path is given up: a
    /// server forgets the candidate, a client returns to its old path.
    fn probe_timeout(&self) -> Duration {
        // Section 8.2.4: allow for the slower of the old path and the new,
        // about which nothing may be known yet.
        let pto = |path: &Path| {
            let rtt = path.recovery.rtt();
            rtt.smoothed_rtt() + (4 * rtt.rtt_var()).max(Duration::from_millis(1))
        };
        let previous = self.previous_path.as_ref().map(|p| pto(&p.path));
        pto(&self.path).max(previous.unwrap_or_default()) + self.peer_max_ack_delay()
    }

    fn probe_deadline(&self) -> Option<Instant> {
        self.probe.as_ref().map(|p| p.sent_at.unwrap_or(p.due_at) + self.probe_timeout())
    }

    fn handle_probe_timeout(&mut self, now: Instant) {
        let Some(deadline) = self.probe_deadline() else {
            return;
        };
        if now < deadline {
            return;
        }
        let Some(probe) = self.probe.as_mut() else {
            return;
        };
        probe.attempts += 1;
        if probe.attempts < PATH_PROBE_ATTEMPTS {
            probe.challenge = fresh_challenge();
            probe.sent_at = None;
            probe.due_at = now;
            return;
        }
        if self.side == Side::Server || self.previous_path.is_some() {
            if self.side == Side::Client {
                self.migration_outcome = Some(false);
            }
            self.probe = None;
            self.abandon_migration();
            return;
        }
        if let Some((remote, cid)) = self.probe.take().and_then(|p| p.fallback) {
            self.path.remote = remote;
            self.path.forget_capabilities();
            self.rem_cid = cid;
            self.short_cid_len = self.rem_cid.len();
        }
    }

    /// How large a datagram on the path under validation may be: 1200 bytes
    /// (section 8.2.1), unless a server's amplification limit on it allows
    /// less.
    fn probe_pad_to(&self) -> usize {
        self.path.amplification_budget().min(MIN_INITIAL_DATAGRAM_SIZE)
    }

    /// [`Self::handle_datagram_from`], with the ECN bits of the IP header
    /// the datagram arrived in.
    pub fn handle_datagram_ecn(&mut self, now: Instant, remote: SocketAddr, ecn: Option<u8>, data: &[u8]) {
        self.rx_ecn = ecn;
        self.handle_datagram_from(now, remote, data);
        self.rx_ecn = None;
    }

    /// [`Self::handle_packet`] for a datagram that arrived with these ECN
    /// bits.
    pub(crate) fn handle_packet_ecn(&mut self, now: Instant, ecn: Option<u8>, data: &[u8]) {
        self.rx_ecn = ecn;
        self.handle_packet(now, data);
        self.rx_ecn = None;
    }

    /// Receive a decrypted-path datagram (may contain coalesced packets).
    pub fn handle_packet(&mut self, now: Instant, data: &[u8]) {
        if self.closed {
            // Closing: say so again, after the 1st, 2nd, 4th, 8th... datagram
            // (RFC 9000 section 10.2.1 asks for a limit).
            if let Some(closing) = &mut self.closing {
                closing.received = closing.received.saturating_add(1);
                if closing.received.is_power_of_two() {
                    self.transmits.extend(closing.close.iter().cloned());
                }
            }
            return;
        }
        self.last_activity = now;
        // Bytes from another address count only if the path moves there.
        if self.rx_remote.is_none_or(|r| r == self.path.remote) {
            self.path.on_datagram_received(data.len());
        }
        let mut rest = data;
        while !rest.is_empty() {
            let consumed = self.handle_one_packet(rest, now);
            if consumed == 0 {
                break;
            }
            rest = &rest[consumed..];
        }
        // Once the handshake is over, what there is to say waits for the
        // next poll: by then the application has had the data, and an
        // acknowledgement and new credit can go with its answer.
        if !self.loss.handshake_confirmed() {
            self.flush_pending_packets(now);
        }
    }

    fn handle_one_packet(&mut self, data: &[u8], now: Instant) -> usize {
        if data.is_empty() {
            return 0;
        }
        if data[0] & 0x80 != 0 {
            self.handle_long_packet(data, now)
        } else {
            self.handle_short_packet(data, now)
        }
    }

    fn handle_long_packet(&mut self, data: &[u8], now: Instant) -> usize {
        // Version Negotiation (version 0) and versions we don't speak can't go
        // through the header parsers: only the RFC 8999 invariants are readable.
        if let Some((version, _, _)) = version_negotiation::parse_invariants(data) {
            if version == 0 {
                return self.handle_version_negotiation(data, now);
            }
            // A connection speaks one version (RFC 9369 section 4.1: an endpoint
            // drops packets in any other), and a Retry's type bits depend on it.
            if version != self.version.wire() {
                return data.len();
            }
        }
        if long_header::is_retry(data) {
            return self.handle_retry_packet(data);
        }
        let Some(prefix) = long_header::parse_prefix(data) else {
            return data.len();
        };
        if prefix.version != self.version {
            return data.len();
        }
        self.rx_dcid = Some(prefix.dst_cid.clone());
        let space = match prefix.packet_type {
            TYPE_INITIAL => SpaceId::Initial,
            TYPE_HANDSHAKE => SpaceId::Handshake,
            TYPE_0RTT => SpaceId::Data,
            _ => return data.len(),
        };
        let packet_len = prefix.pn_offset + prefix.length as usize;
        if data.len() < packet_len {
            return data.len();
        }
        // RFC 9001 section 5.6: only a client sends 0-RTT. A client's early key
        // opens its own packets, so an echo of one must not get that far.
        if prefix.packet_type == TYPE_0RTT && self.side == Side::Client {
            return packet_len;
        }
        let mut packet = data[..packet_len].to_vec();
        // 0-RTT uses client early secret (server decrypts with remote = early).
        let (remote_keys, is_0rtt) = if prefix.packet_type == TYPE_0RTT {
            let Some(early) = self.early_secret else {
                return packet_len;
            };
            (PacketKeys::from_secret(self.version, self.early_aead, early.as_bytes()), true)
        } else {
            match self.space(space).keys(self.side, self.version) {
                Some(k) => (k.remote, false),
                None => return packet_len,
            }
        };
        if !remote_keys.protect_header(prefix.pn_offset, &mut packet, false) {
            return packet_len;
        }
        let pn_len = (packet[0] & 0x03) as usize + 1;
        if prefix.pn_offset + pn_len > packet.len() {
            return packet_len;
        }
        let truncated = pn::read_truncated(&packet[prefix.pn_offset..prefix.pn_offset + pn_len]);
        let full_pn = pn::decode(self.space(space).largest_received, truncated, pn_len);
        let header_len = prefix.pn_offset + pn_len;
        let mut payload = packet[header_len..].to_vec();
        let header = &packet[..header_len];
        let Ok(plain_len) = remote_keys.decrypt(full_pn, header, &mut payload) else {
            return packet_len;
        };
        payload.truncate(plain_len);
        // RFC 9000 section 7.2: the server's connection ID is the Source
        // Connection ID of its Initial packets. Until the first one carrying
        // CRYPTO data settles it (see `peer_initial_scid`), each Initial
        // that decrypts may move it, before ACKs are queued so the outbound
        // DCID is right; after that an Initial with another SCID is not
        // this server's and is discarded.
        if self.side == Side::Client && space == SpaceId::Initial {
            match &self.peer_initial_scid {
                Some(settled) => {
                    if prefix.src_cid != *settled {
                        return packet_len;
                    }
                }
                None => {
                    if prefix.src_cid != self.rem_cid {
                        self.rem_cid = prefix.src_cid;
                        self.short_cid_len = self.rem_cid.len();
                    }
                }
            }
        }
        if self.side == Side::Client {
            self.server_packet_processed = true;
        }
        self.on_decrypted(space, is_0rtt, full_pn, &payload, now);
        // RFC 9001 section 4.9.1: a server discards Initial keys when it
        // first successfully processes a Handshake packet, which also
        // validates the client's address (RFC 9000 section 8.1).
        if space == SpaceId::Handshake && self.side == Side::Server {
            self.discard_space(SpaceId::Initial);
            self.path.validated = true;
        }
        packet_len
    }

    /// RFC 9000 section 6.2 and RFC 9368 section 2.1: a valid Version
    /// Negotiation packet that offers a version this client speaks restarts
    /// the attempt in the first such version (a new first flight, with a new
    /// destination CID); one that offers none abandons it.
    ///
    /// Ignored when it lists the version the client already used (bogus), when
    /// it doesn't echo our connection IDs (an off-path forgery), when the
    /// client has already processed any other server packet, and when this
    /// attempt is itself the result of a Version Negotiation packet (RFC 9368
    /// section 4).
    fn handle_version_negotiation(&mut self, data: &[u8], now: Instant) -> usize {
        if self.side != Side::Client
            || self.established
            || self.retry_processed
            || self.server_packet_processed
            || self.reacted_to_version_negotiation
        {
            return data.len();
        }
        let Some(pkt) = version_negotiation::parse(data) else {
            return data.len();
        };
        if pkt.dst_cid != self.local_cid.as_slice() || pkt.src_cid != self.initial_dcid.as_slice() {
            return data.len();
        }
        if pkt.versions.contains(&self.version.wire()) {
            return data.len();
        }
        let Some(next) = self.client_versions.iter().copied().find(|v| pkt.versions.contains(&v.wire())) else {
            self.closed = true;
            self.events.push_back(Event::ConnectionLost { reason: ConnectionError::VersionMismatch });
            return data.len();
        };
        self.restart_client(now, next);
        data.len()
    }

    /// Start the client attempt over in `version`: a new first flight, keyed
    /// from a fresh destination CID, as if it were a new connection (RFC 9368
    /// section 2.4). Our own connection ID is kept, so the endpoint's routing
    /// entry still reaches this connection.
    fn restart_client(&mut self, now: Instant, version: QuicVersion) {
        let Some(ctx) = self.client_restart.clone() else {
            return;
        };
        let preference = self.client_versions.clone();
        let mut fresh = Connection::new_client(
            now,
            self.path.remote,
            &ctx.server_name,
            ctx.handshake,
            self.local_cid.clone(),
            ConnectionId::random(8),
            &preference,
            version,
            ctx.max_datagram_frame_size,
            ctx.max_idle_timeout,
            ctx.initial_max_streams_bidi,
            ctx.initial_max_streams_uni,
            ctx.keep_alive_interval,
            ctx.flow,
            ctx.congestion,
        );
        fresh.reacted_to_version_negotiation = true;
        // What was set since the connection was built.
        fresh.mtu_discovery = self.mtu_discovery;
        fresh.key_update_interval = self.key_update_interval;
        if let Some(sink) = self.qlog.take() {
            // The same trace goes on: it has already started.
            fresh.qlog_started = self.qlog_started;
            fresh.attach_qlog(sink);
        }
        if let Some(store) = self.token_store.take() {
            fresh.use_token_store(store);
        }
        *self = fresh;
    }

    /// Client: present a token `store` holds for this server, and keep there
    /// the ones it sends. Call before the first flight is sent.
    pub(crate) fn use_token_store(&mut self, store: Arc<dyn TokenStore>) {
        if let Some(ctx) = &self.client_restart {
            if let Some(token) = store.take(&ctx.server_name, self.version) {
                if token.len() <= MAX_SENT_TOKEN_LEN {
                    self.token = token.to_vec();
                }
            }
        }
        self.token_store = Some(store);
    }

    /// Client: keep a NEW_TOKEN token for a later connection.
    fn store_new_token(&mut self, token: Bytes) {
        let (Some(store), Some(ctx)) = (&self.token_store, &self.client_restart) else {
            return;
        };
        if self.tokens_seen.contains(&token) {
            return;
        }
        if self.tokens_seen.len() == REMEMBERED_TOKENS {
            self.tokens_seen.pop_front();
        }
        self.tokens_seen.push_back(token.clone());
        store.insert(&ctx.server_name, self.version, token);
    }

    fn handle_retry_packet(&mut self, data: &[u8]) -> usize {
        if self.side != Side::Client || self.retry_processed || self.established {
            return data.len();
        }
        let Some(retry_pkt) = retry::parse(data) else {
            return data.len();
        };
        // Retry DCID must echo our SCID.
        if retry_pkt.dst_cid.as_slice() != self.local_cid.as_slice() {
            return data.len();
        }
        if !retry::verify_integrity(
            self.version,
            self.initial_dcid.as_slice(),
            &retry_pkt.without_tag,
            &retry_pkt.tag,
        ) {
            return data.len();
        }

        self.retry_processed = true;
        self.token = retry_pkt.token;
        self.expected_retry_scid = Some(retry_pkt.src_cid.clone());
        self.rem_cid = retry_pkt.src_cid.clone();
        self.short_cid_len = self.rem_cid.len();

        // RFC 9001 §5.2: after Retry, Initial secrets use the new DCID
        // (Retry SCID).
        self.spaces[0].secrets = Some(crate::transport::packet::protection::initial_secrets(
            self.version,
            self.rem_cid.as_slice(),
        ));
        self.spaces[0].pending_ack.clear();
        self.spaces[0].received.clear();
        self.transmits.clear();

        // RFC 9000 section 17.2.5.2: the server discarded the 0-RTT packets
        // along with the connection attempt, so send that data again as
        // 0-RTT to the new connection ID, and stop counting the discarded
        // packets against the congestion window. Nothing was lost on the
        // path, so this is not a congestion event.
        let sent: Vec<Sent0Rtt> = self.pending_0rtt_retransmit.drain(..).collect();
        for sent in sent {
            self.loss.discard_packet(&mut self.path.recovery, SpaceId::Data, sent.packet_number);
            if let Some(st) = self.streams.get_mut(&sent.id) {
                st.send.requeue(sent.offset, sent.data, sent.fin);
            }
        }

        // RFC 9002 section 6.3: the Initial packets went the same way, so
        // stop tracking them; none was lost.
        self.loss.discard_packet_number_space(&mut self.path.recovery, SpaceId::Initial);

        // Requeue Initial CRYPTO (TLS transcript unchanged).
        let chunks = self.initial_crypto_chunks.clone();
        {
            let sp = self.space_mut(SpaceId::Initial);
            sp.crypto_retransmit.clear();
            sp.crypto_pending.clear();
            sp.crypto_send_offset = 0;
            for chunk in chunks {
                sp.crypto_pending.push_back(chunk);
            }
        }
        data.len()
    }

    fn handle_short_packet(&mut self, data: &[u8], now: Instant) -> usize {
        let cid_len = self.local_cid.len();
        let Some(prefix) = short_header::parse_prefix(data, cid_len) else {
            return data.len();
        };
        self.rx_dcid = Some(prefix.dst_cid.clone());
        let next_pn = self.space(SpaceId::Data).next_pn;
        let largest_received = self.space(SpaceId::Data).largest_received;
        let pto = self.probe_timeout();
        let Some(keys) = self.one_rtt_keys() else {
            return data.len();
        };
        let mut packet = data.to_vec();
        if !keys.unprotect_header(prefix.pn_offset, &mut packet) {
            return data.len();
        }
        let pn_len = (packet[0] & 0x03) as usize + 1;
        if prefix.pn_offset + pn_len > packet.len() {
            return data.len();
        }
        // Readable only now that header protection is off.
        let key_phase = packet[0] & 0x04 != 0;
        let truncated = pn::read_truncated(&packet[prefix.pn_offset..prefix.pn_offset + pn_len]);
        let full_pn = pn::decode(largest_received, truncated, pn_len);
        let header_len = prefix.pn_offset + pn_len;
        let (header, ciphertext) = packet.split_at(header_len);
        match keys.open(key_phase, full_pn, header, ciphertext, next_pn, now, pto) {
            Ok(opened) => {
                self.rx_previous_keys = opened.previous_keys;
                self.on_decrypted(SpaceId::Data, false, full_pn, &opened.payload, now);
                self.rx_previous_keys = false;
            }
            Err(OpenError::Unauthentic) => {}
            Err(OpenError::KeyUpdate(reason)) => self.fail_transport(KEY_UPDATE_ERROR, reason),
            Err(OpenError::IntegrityLimit) => {
                self.fail_transport(AEAD_LIMIT_REACHED, "too many packets failed to authenticate");
            }
        }
        data.len()
    }

    /// Act on the frames of a packet that decrypted. `zero_rtt` tells a 0-RTT
    /// packet from a 1-RTT one, which share `SpaceId::Data`.
    fn on_decrypted(&mut self, space: SpaceId, zero_rtt: bool, pn: u64, payload: &[u8], now: Instant) {
        let in_order;
        {
            let rx_ecn = self.rx_ecn;
            let sp = self.space_mut(space);
            in_order = pn == sp.largest_received.map_or(0, |l| l + 1);
            if sp.largest_received.is_none_or(|l| pn > l) {
                sp.largest_received = Some(pn);
                sp.largest_received_at = Some(now);
            }
            // RFC 9000 section 13.4.1: each packet is counted once.
            if sp.note_received(pn) {
                if let Some(codepoint) = rx_ecn {
                    ecn::count(&mut sp.ecn.received, codepoint);
                }
            }
        }
        // RFC 9000 section 12.4: a malformed frame, or a type this
        // endpoint does not know, is a FRAME_ENCODING_ERROR.
        let Ok(frames) = parse_all(payload) else {
            self.fail_transport(FRAME_ENCODING_ERROR, "malformed or unknown frame");
            return;
        };
        if self.qlog_enabled() {
            let pt = space_packet_type(space, zero_rtt);
            let data = build_packet_received(pt, pn, payload.len(), &frames);
            self.qlog_emit(PACKET_RECEIVED, data);
        }
        // Checked before any of them is acted on.
        if !frames.iter().all(|f| frame_permitted(f, space, zero_rtt)) {
            self.fail_transport(PROTOCOL_VIOLATION, "frame not permitted in this packet type");
            return;
        }
        // RFC 9000 §13.2.1: ACK/PADDING-only packets are not ack-eliciting —
        // ACKing them creates an infinite ACK loop.
        let ack_eliciting = frames.iter().any(|f| {
            !matches!(f, Frame::Ack { .. } | Frame::Padding { .. })
        });
        if ack_eliciting {
            self.space_mut(space).pending_ack.insert(pn);
        }
        // 0-RTT packets share the space but precede confirmation, before
        // which there is no migration (RFC 9000 section 9).
        if space == SpaceId::Data && !frames.iter().all(is_probing) && self.largest_non_probing.is_none_or(|l| pn > l) {
            self.largest_non_probing = Some(pn);
            if self.side == Side::Server && self.loss.handshake_confirmed() {
                if let Some(remote) = self.rx_remote {
                    self.follow_peer(remote, now);
                }
            }
        }
        for frame in frames {
            self.handle_frame(space, frame, now);
        }
        if ack_eliciting {
            if space == SpaceId::Data {
                self.schedule_ack(zero_rtt, in_order, now);
            }
            if space != SpaceId::Data || !self.loss.handshake_confirmed() {
                self.queue_acks(space, now);
            }
        }
    }

    fn handle_frame(&mut self, space: SpaceId, frame: Frame, now: Instant) {
        match frame {
            Frame::Padding { .. } | Frame::Ping => {}
            Frame::Ack {
                largest,
                delay,
                ranges,
                ecn: counts,
            } => {
                if space == SpaceId::Data {
                    let previous_keys = self.rx_previous_keys;
                    if let Some(keys) = self.one_rtt.as_deref_mut() {
                        if let Err(reason) = keys.on_ack_received(largest, previous_keys, now) {
                            self.fail_transport(KEY_UPDATE_ERROR, reason);
                            return;
                        }
                    }
                }
                {
                    let sp = self.space_mut(space);
                    sp.largest_acked =
                        Some(sp.largest_acked.map(|a| a.max(largest)).unwrap_or(largest));
                }
                // ACK Delay is in microseconds × 2^ack_delay_exponent, the
                // exponent being the peer's (RFC 9000 section 18.2; 3 if
                // not yet known).
                let exponent = self.peer_tp.as_ref().map_or(3, |t| t.ack_delay_exponent.min(20));
                let ack_delay = Duration::from_micros(delay.saturating_mul(1 << exponent));
                let peer_validated = self.peer_address_validated();
                let max_ack_delay = self.peer_max_ack_delay();
                let index = space_index(space);
                let ecn_space = &mut self.spaces[index].ecn;
                let ecn_path = &mut self.path.ecn;
                let result = self.loss.on_ack_received_ecn(
                    &mut self.path.recovery,
                    space,
                    largest,
                    ack_delay,
                    &ranges,
                    max_ack_delay,
                    now,
                    peer_validated,
                    &mut |acked| {
                        let marked = acked.iter().filter(|p| p.ecn_marked).count() as u64;
                        ecn_path.on_ack(ecn_space, largest, counts, marked)
                    },
                );
                self.note_mtu_fates(&result.newly_acked, &result.newly_lost);
                for lost in result.newly_lost {
                    if self.qlog_enabled() {
                        let pt = space_packet_type(space, false);
                        let data = build_packet_lost(
                            pt,
                            lost.packet_number,
                            Some(crate::qlog_events::TRIGGER_TIME_THRESHOLD),
                        );
                        self.qlog_emit(PACKET_LOST, data);
                    }
                    self.requeue_lost_packet(space, &lost);
                }
                for acked in &result.newly_acked {
                    self.note_acknowledged_frames(space, acked);
                }
                self.qlog_recovery_metrics();
                self.release_retiring();
            }
            Frame::Crypto { offset, data } => {
                if self.side == Side::Client && space == SpaceId::Initial && self.peer_initial_scid.is_none() {
                    // The server's ServerHello: its Initial Source Connection
                    // ID is now final (RFC 9000 section 7.2).
                    self.peer_initial_scid = Some(self.rem_cid.clone());
                }
                let contiguous = {
                    let sp = self.space_mut(space);
                    sp.crypto_recv.receive(offset, data).unwrap_or_default()
                };
                if !contiguous.is_empty() {
                    let events = self.tls.feed_crypto(space, &contiguous);
                    self.apply_tls_events(events);
                }
            }
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => {
                if !self.ensure_stream(id) {
                    return;
                }
                // RFC 9000 section 4.1: data past either limit we advertised
                // is a FLOW_CONTROL_ERROR. The largest offset seen, not the
                // bytes received, is what the limits bound.
                let end = offset.saturating_add(data.len() as u64);
                let credit_delta = match self.streams.get(&id) {
                    Some(st) if st.recv.reset => return,
                    Some(st) if end > st.recv.max_data => {
                        self.fail_transport(FLOW_CONTROL_ERROR, "stream data past MAX_STREAM_DATA");
                        return;
                    }
                    Some(st) => end.saturating_sub(st.recv.highest),
                    None => return,
                };
                if self.conn_recv_highest.saturating_add(credit_delta) > self.local_max_data {
                    self.fail_transport(FLOW_CONTROL_ERROR, "stream data past MAX_DATA");
                    return;
                }
                self.conn_recv_highest += credit_delta;
                let mut grant_credit = false;
                if let Some(st) = self.streams.get_mut(&id) {
                    st.recv.highest = st.recv.highest.max(end);
                    if st.recv.stop_sending.is_some() {
                        // Stopped: nothing is delivered, but a FIN still
                        // ends the peer's side for stream credit.
                        if fin {
                            st.recv.fin = true;
                            grant_credit = true;
                        }
                    } else if let Ok(readable) = st.recv.ingest(offset, data, fin) {
                        if readable || fin {
                            // Peer FIN is surfaced via `read_stream`'s fin flag,
                            // not `StreamEvent::Finished` (that means local send done).
                            self.events
                                .push_back(Event::Stream(StreamEvent::Readable { id }));
                        }
                        grant_credit = fin;
                    }
                }
                if grant_credit {
                    self.maybe_grant_bidi_credit(id);
                }
            }
            Frame::MaxData { max } => {
                self.conn_max_data = self.conn_max_data.max(max);
            }
            Frame::MaxStreamData { id, max } => {
                // RFC 9000 section 19.10: not for a stream we only receive on.
                if id.dir() == Dir::Uni && id.initiator() != self.side {
                    self.fail_transport(STREAM_STATE_ERROR, "MAX_STREAM_DATA for a receive-only stream");
                    return;
                }
                if !self.ensure_stream(id) {
                    return;
                }
                if let Some(st) = self.streams.get_mut(&id) {
                    st.send.max_data = st.send.max_data.max(max);
                }
            }
            Frame::StreamDataBlocked { id, .. } => {
                // Nothing to do with the hint, but it can be the first
                // heard of a stream (RFC 9000 section 3.2).
                self.ensure_stream(id);
            }
            Frame::DataBlocked { .. } | Frame::StreamsBlocked { .. } => {
                // The peer is waiting on a limit of ours. The receive side
                // raises its limits as the application reads, so there is
                // nothing extra to do with the hint.
            }
            Frame::MaxStreamsUni { max } => {
                if max > self.peer_max_streams_uni {
                    self.peer_max_streams_uni = max;
                    self.events
                        .push_back(Event::Stream(StreamEvent::Available { dir: Dir::Uni }));
                }
            }
            Frame::NewToken { token } => {
                // RFC 9000 section 19.7: only a server issues tokens.
                if self.side == Side::Server {
                    self.fail_transport(PROTOCOL_VIOLATION, "NEW_TOKEN from a client");
                } else {
                    self.store_new_token(token);
                }
            }
            Frame::NewConnectionId { seq, retire_prior_to, cid, reset_token } => {
                self.on_new_connection_id(seq, retire_prior_to, cid, reset_token);
            }
            Frame::RetireConnectionId { seq } => {
                // RFC 9000 section 19.16: only an ID we issued, and not the
                // one the frame itself arrived on.
                if seq >= self.next_local_cid_seq {
                    self.fail_transport(PROTOCOL_VIOLATION, "RETIRE_CONNECTION_ID for an unissued sequence number");
                    return;
                }
                let Some(entry) = self.local_cids.iter_mut().find(|c| c.seq == seq && !c.retired) else {
                    return;
                };
                if self.rx_dcid.as_ref() == Some(&entry.cid) {
                    self.fail_transport(PROTOCOL_VIOLATION, "RETIRE_CONNECTION_ID for the connection ID in use");
                    return;
                }
                entry.retired = true;
                let cid = entry.cid.clone();
                self.pending_new_cids.retain(|s| *s != seq);
                self.endpoint_events.push_back(EndpointEvent::RetireConnectionId(cid));
                self.request_spare_cids();
            }
            Frame::PathChallenge { data } => {
                let from = self.rx_remote.unwrap_or(self.path.remote);
                self.pending_path_responses.push_back((data, from, self.rx_local, self.rx_len));
            }
            Frame::PathResponse { data } => {
                if self.probe.as_ref().is_some_and(|p| p.challenge == data) {
                    self.on_path_validated();
                }
            }
            Frame::MaxStreamsBidi { max } => {
                if max > self.peer_max_streams_bidi {
                    self.peer_max_streams_bidi = max;
                    self.events
                        .push_back(Event::Stream(StreamEvent::Available { dir: Dir::Bi }));
                }
            }
            Frame::HandshakeDone => {
                if self.side == Side::Client {
                    self.handshake_done = true;
                    self.loss.set_handshake_confirmed(true);
                    // RFC 9001 section 4.9.2: the handshake is confirmed.
                    self.discard_space(SpaceId::Initial);
                    self.discard_space(SpaceId::Handshake);
                    self.maybe_establish();
                }
            }
            Frame::ConnectionClose {
                application,
                error_code,
                reason,
                ..
            } => {
                self.closed = true;
                let reason_err = if application {
                    ConnectionError::ApplicationClosed {
                        error_code: VarInt(error_code),
                        reason,
                    }
                } else {
                    ConnectionError::ConnectionClosed {
                        error_code: VarInt(error_code),
                        reason,
                    }
                };
                self.events
                    .push_back(Event::ConnectionLost { reason: reason_err });
            }
            Frame::ResetStream { id, error_code, final_size } => {
                if !self.ensure_stream(id) {
                    return;
                }
                // RFC 9000 section 4.5: the final size counts against the
                // connection limit like data would; nothing more will be
                // read on the stream, so its unread remainder is consumed.
                let accounted = self.streams.get(&id).map(|st| {
                    (st.recv.reset, final_size.saturating_sub(st.recv.highest), final_size.saturating_sub(st.recv.consumed))
                });
                if let Some((false, delta, unread)) = accounted {
                    if self.conn_recv_highest.saturating_add(delta) > self.local_max_data {
                        self.fail_transport(FLOW_CONTROL_ERROR, "final size past MAX_DATA");
                        return;
                    }
                    self.conn_recv_highest += delta;
                    self.conn_consumed += unread;
                    if let Some(st) = self.streams.get_mut(&id) {
                        st.recv.highest = st.recv.highest.max(final_size);
                        st.recv.consumed = final_size;
                        st.recv.readable.clear();
                        st.recv.reset = true;
                    }
                    self.maybe_grant_bidi_credit(id);
                }
                self.events.push_back(Event::Stream(StreamEvent::Stopped {
                    id,
                    error_code: VarInt(error_code),
                }));
            }
            Frame::StopSending { id, error_code } => {
                // RFC 9000 section 19.5: not for a stream we only receive on.
                if id.dir() == Dir::Uni && id.initiator() != self.side {
                    self.fail_transport(STREAM_STATE_ERROR, "STOP_SENDING for a receive-only stream");
                    return;
                }
                if !self.ensure_stream(id) {
                    return;
                }
                // Section 3.5: answer with RESET_STREAM carrying the peer's
                // code, unless the send side is already complete and
                // acknowledged (then there is nothing left to stop).
                self.reset_stream(id, VarInt(error_code));
                self.events.push_back(Event::Stream(StreamEvent::Stopped {
                    id,
                    error_code: VarInt(error_code),
                }));
            }
            Frame::Datagram { data } => {
                if self.local_tp.max_datagram_frame_size.is_none() {
                    // Peer sent DATAGRAM but we didn't advertise support — ignore
                    // for the echo milestone (or could close).
                    return;
                }
                self.datagram_rx.push_back(data);
                self.events.push_back(Event::DatagramReceived);
            }
        }
    }

    fn apply_tls_events(&mut self, events: TlsBridgeEvents) {
        if let Some(error) = events.failed {
            // The peer is given the alert, not our account of it.
            self.fail_with(CRYPTO_ERROR + u64::from(error.alert.code()), "", error.message);
            return;
        }
        if let Some((c, s)) = events.handshake_keys {
            self.spaces[1].secrets = Some((c, s));
            self.spaces[1].aead = events.aead.unwrap_or(Tls13Aead::Aes128GcmSha256);
        }
        if let Some(early) = events.early_keys {
            self.early_secret = Some(early);
            self.early_aead = events.aead.unwrap_or(Tls13Aead::Aes128GcmSha256);
        }
        if let Some(limits) = events.remembered_0rtt_limits {
            self.apply_remembered_peer_limits(limits);
        }
        if let Some(accepted) = events.early_data_accepted {
            self.early_data_accepted = Some(accepted);
            if !accepted {
                // Server rejected 0-RTT: stop sending under early keys and
                // retransmit any STREAM data already queued as 0-RTT under 1-RTT.
                self.early_secret = None;
                for sent in self.pending_0rtt_retransmit.drain(..) {
                    if let Some(st) = self.streams.get_mut(&sent.id) {
                        st.send.requeue(sent.offset, sent.data, sent.fin);
                    }
                }
            } else {
                self.pending_0rtt_retransmit.clear();
            }
        }
        if let Some((c, s)) = events.app_keys {
            self.spaces[2].secrets = Some((c, s));
            self.spaces[2].aead = events.aead.unwrap_or(Tls13Aead::Aes128GcmSha256);
        }
        if let Some(raw) = events.peer_tp {
            if let Some(tp) = TransportParameters::decode(&raw) {
                if let Some((code, reason)) = self.check_version_information(&tp) {
                    self.fail_transport(code, reason);
                    return;
                }
                if let Some((code, reason)) = self.check_connection_id_parameters(&tp) {
                    self.fail_transport(code, reason);
                    return;
                }
                self.peer_max_streams_bidi = tp.initial_max_streams_bidi;
                self.peer_max_streams_uni = tp.initial_max_streams_uni;
                self.conn_max_data = tp.initial_max_data;
                self.idle_timeout =
                    negotiate_idle_timeout(self.local_idle_timeout_ms, tp.max_idle_timeout);
                self.peer_max_datagram = tp.max_datagram_frame_size.unwrap_or(0);
                // Streams opened for 0-RTT run on the remembered limit,
                // and a server may now grant more (RFC 9000 section
                // 7.4.1) without ever sending MAX_STREAM_DATA for them.
                for (id, st) in self.streams.iter_mut() {
                    if id.initiator() == self.side && id.dir() == Dir::Bi {
                        st.send.max_data = st.send.max_data.max(tp.initial_max_stream_data_bidi_remote);
                    }
                }
                self.peer_tp = Some(tp.clone());
                if self.qlog_enabled() {
                    let data = build_parameters_set(INITIATOR_REMOTE, &tp);
                    self.qlog_emit(PARAMETERS_SET, data);
                }
            }
        }
        // Queue outbound CRYPTO. ServerHello stays on Initial; after handshake
        // keys are installed every subsequent server flight goes Handshake.
        // Client post-SH messages similarly move to Handshake.
        for OutboundCrypto { space, data } in events.outbound {
            let space = if data.first() == Some(&0x04) && self.spaces[2].secrets.is_some() {
                // NewSessionTicket on 1-RTT.
                SpaceId::Data
            } else if self.side == Side::Server && self.spaces[1].secrets.is_some() {
                if data.first() == Some(&0x02) {
                    if let Some((sh, rest)) = tls_bridge::split_server_hello(&data) {
                        self.queue_crypto(SpaceId::Initial, sh);
                        if !rest.is_empty() {
                            self.queue_crypto(SpaceId::Handshake, rest);
                        }
                        continue;
                    }
                    SpaceId::Initial
                } else if self.spaces[2].secrets.is_some() {
                    SpaceId::Data
                } else {
                    SpaceId::Handshake
                }
            } else if self.side == Side::Client
                && self.spaces[1].secrets.is_some()
                && space == SpaceId::Initial
            {
                SpaceId::Handshake
            } else {
                space
            };
            self.queue_crypto(space, data);
        }
        if let Some(info) = events.complete {
            self.security_info = Some(info);
            if self.side == Side::Server {
                self.handshake_done_pending = true;
                self.maybe_establish();
                self.request_new_tokens();
            } else {
                // Client waits for HANDSHAKE_DONE, but can establish for streams after TLS done
                // once we have 1-RTT keys — still wait for HANDSHAKE_DONE per RFC.
                // For echo, establish when we have app keys + peer TP.
                if self.spaces[2].secrets.is_some() {
                    // Will establish on HANDSHAKE_DONE; also allow early establish if server
                    // already sent it in same flight (handled in frame).
                }
            }
        }
    }

    /// Validate the peer's `version_information` (RFC 9368 section 4), which
    /// every endpoint supporting version 2 must process (RFC 9369 section 4).
    /// Returns the transport error to close the connection with, if any.
    fn check_version_information(&self, tp: &TransportParameters) -> Option<(u64, &'static str)> {
        if tp.version_information_invalid {
            return Some((TRANSPORT_PARAMETER_ERROR, "malformed version_information"));
        }
        let in_use = self.version.wire();
        match (self.side, &tp.version_information) {
            // A server may complete the handshake without it.
            (Side::Server, None) => None,
            (Side::Server, Some(vi)) => {
                if !vi.available.contains(&vi.chosen) {
                    Some((TRANSPORT_PARAMETER_ERROR, "chosen version missing from available versions"))
                } else if vi.chosen != in_use {
                    Some((VERSION_NEGOTIATION_ERROR, "client chosen version differs from the version in use"))
                } else {
                    None
                }
            }
            // A client may too, unless it is reacting to Version Negotiation.
            (Side::Client, None) if self.reacted_to_version_negotiation => {
                Some((VERSION_NEGOTIATION_ERROR, "server sent no version_information after version negotiation"))
            }
            (Side::Client, None) => None,
            (Side::Client, Some(vi)) => {
                if vi.chosen != in_use {
                    Some((VERSION_NEGOTIATION_ERROR, "server chosen version differs from the version in use"))
                } else if self.reacted_to_version_negotiation
                    && !version::validates_negotiation(&self.client_versions, &vi.available, self.version)
                {
                    Some((VERSION_NEGOTIATION_ERROR, "version negotiation was not genuine"))
                } else {
                    None
                }
            }
        }
    }

    /// RFC 9000 section 7.3: the peer's `initial_source_connection_id` must
    /// repeat the Source Connection ID of its Initial packets (the check
    /// that catches an on-path attacker rewriting that field), and a
    /// server's `retry_source_connection_id` is present exactly when it sent
    /// a Retry, repeating that Retry's SCID. A client that has not yet
    /// settled the server's ID (no Initial CRYPTO seen) has nothing to
    /// compare against.
    fn check_connection_id_parameters(&self, tp: &TransportParameters) -> Option<(u64, &'static str)> {
        if let Some(expected) = &self.peer_initial_scid {
            if tp.initial_src_cid.as_ref() != Some(expected) {
                return Some((TRANSPORT_PARAMETER_ERROR, "initial_source_connection_id mismatch"));
            }
        }
        if self.side == Side::Client && tp.retry_src_cid != self.expected_retry_scid {
            return Some((TRANSPORT_PARAMETER_ERROR, "retry_source_connection_id mismatch"));
        }
        None
    }

    /// Close the connection with a transport error: tell the peer with a
    /// CONNECTION_CLOSE (type 0x1c), and report it locally.
    fn fail_transport(&mut self, code: u64, reason: &'static str) {
        self.fail_with(code, reason, reason.to_string());
    }

    /// [`Self::fail_transport`], sending the peer `wire_reason` while keeping
    /// `reason` here.
    fn fail_with(&mut self, code: u64, wire_reason: &str, reason: String) {
        if self.closed {
            return;
        }
        self.qlog_connection_closed(crate::qlog_events::TRIGGER_ERROR);
        self.closed = true;
        let mut payload = Vec::new();
        writer::connection_close(&mut payload, code, wire_reason.as_bytes());
        let now = self.last_activity;
        let queued = self.queue_close(now, &payload, payload.clone());
        self.begin_closing(now, queued);
        self.events.push_back(Event::ConnectionLost {
            reason: ConnectionError::TransportError { code, reason },
        });
    }

    /// Close with a transport error, as a protocol violation would.
    #[cfg(all(test, feature = "integration"))]
    pub(crate) fn fail_for_test(&mut self, code: u64) {
        self.fail_transport(code, "test");
    }

    fn maybe_establish(&mut self) {
        if self.established {
            return;
        }
        let ready = self.spaces[2].secrets.is_some()
            && self.security_info.is_some()
            && (self.side == Side::Server
                || self.handshake_done
                || self.peer_tp.is_some());
        // Client: establish after HANDSHAKE_DONE; if peer_tp present and app keys, wait for HD.
        if self.side == Side::Client && !self.handshake_done {
            return;
        }
        if ready || (self.side == Side::Server && self.spaces[2].secrets.is_some()) {
            self.established = true;
            self.qlog_maybe_connection_started();
            self.events.push_back(Event::Connected);
            self.request_spare_cids();
            self.preferred_move_due = true;
            self.maybe_start_preferred_address_migration();
        }
    }

    fn queue_crypto(&mut self, space: SpaceId, data: Bytes) {
        if space == SpaceId::Initial {
            self.initial_crypto_chunks.push(data.clone());
        }
        let sp = self.space_mut(space);
        sp.crypto_pending.push_back(data);
    }

    /// Acknowledge what has arrived in `space` (RFC 9000 section 13.2):
    /// every received packet still tracked, as ranges, with the delay
    /// since the largest arrived, scaled by our ack_delay_exponent.
    /// Decide when to acknowledge the 1-RTT data space (RFC 9000 section
    /// 13.2): at once for a second ack-eliciting packet, one out of order or
    /// marked Congestion Experienced, and anything before the handshake is
    /// confirmed; otherwise within max_ack_delay.
    fn schedule_ack(&mut self, zero_rtt: bool, in_order: bool, now: Instant) {
        let immediate = zero_rtt
            || !self.loss.handshake_confirmed()
            || !in_order
            || self.rx_ecn.is_some_and(ecn::is_congestion_experienced)
            || self.space(SpaceId::Data).pending_ack.len() >= 2;
        // Short of the advertised delay by the timer granularity.
        let delay = Duration::from_millis(self.local_tp.max_ack_delay.saturating_sub(1));
        let deadline = if immediate { now } else { now + delay };
        self.ack_deadline = Some(self.ack_deadline.map_or(deadline, |d| d.min(deadline)));
    }

    fn queue_acks(&mut self, space: SpaceId, now: Instant) {
        if space == SpaceId::Data {
            if self.ack_deadline.is_some_and(|deadline| now < deadline) {
                return;
            }
            // Due. If it is withheld below, the next flush sends it.
            self.ack_deadline = None;
        }
        let Some((mut payload, largest)) = self.ack_frame(space, now) else {
            return;
        };
        let pending = std::mem::take(&mut self.space_mut(space).pending_ack);
        // ACK-only: not ack-eliciting, not in flight. The marker lets an
        // acknowledgement of this packet prune the ranges it reported.
        let mut frames = vec![RecoverableFrame::Ack { largest }];
        // A key update waits for the peer to acknowledge something. With a
        // PING the packet counts against the congestion window, which must
        // never hold back an acknowledgement.
        let ping = space == SpaceId::Data
            && self.one_rtt.as_ref().is_some_and(|k| k.needs_ack(self.key_update_interval))
            && self.can_send_data(self.max_datagram_size());
        if ping {
            writer::ping(&mut payload);
            frames.push(RecoverableFrame::Ping);
        }
        if !self.queue_packet(space, payload, frames, ping, ping, now) {
            // Withheld (amplification limit): acknowledge on the next flush.
            self.space_mut(space).pending_ack = pending;
        } else if space == SpaceId::Data {
            if let Some(keys) = self.one_rtt.as_deref_mut() {
                keys.on_ack_sent();
            }
        }
    }

    /// An ACK frame for everything tracked in `space` and the largest packet
    /// number it reports, if anything there waits to be acknowledged.
    fn ack_frame(&self, space: SpaceId, now: Instant) -> Option<(Vec<u8>, u64)> {
        let sp = self.space(space);
        if sp.pending_ack.is_empty() || sp.received.is_empty() {
            return None;
        }
        let ranges: Vec<(u64, u64)> = sp.received.iter().rev().copied().collect();
        let largest = ranges[0].1;
        let delay_us = sp
            .largest_received_at
            .map_or(0, |t| now.saturating_duration_since(t).as_micros() as u64);
        let delay = delay_us >> self.local_tp.ack_delay_exponent.min(20);
        let mut payload = Vec::new();
        if sp.ecn.received == EcnCounts::default() {
            writer::ack(&mut payload, delay, &ranges);
        } else {
            writer::ack_ecn(&mut payload, delay, &ranges, &sp.ecn.received);
        }
        Some((payload, largest))
    }

    /// The control frames that 1-RTT stream data is to take with it: an
    /// acknowledgement, due or not (RFC 9000 section 13.2.1), and the peer's
    /// new stream limit. Nothing is marked as sent until a packet takes them.
    fn control_for_data(&self, now: Instant) -> Option<ControlFrames> {
        self.spaces[2].secrets.as_ref()?;
        let mut control = ControlFrames { payload: Vec::new(), frames: Vec::new() };
        // A long list of gaps would crowd the data out: it goes by itself.
        if let Some((ack, largest)) = self.ack_frame(SpaceId::Data, now).filter(|(ack, _)| ack.len() <= MAX_SHARED_ACK) {
            control.payload = ack;
            control.frames.push(RecoverableFrame::Ack { largest });
        }
        if let Some(max) = self.pending_max_streams_bidi {
            writer::max_streams_bidi(&mut control.payload, max);
            control.frames.push(RecoverableFrame::MaxStreamsBidi { max });
        }
        (!control.frames.is_empty()).then_some(control)
    }

    /// Start a packet for `len` bytes of stream data or more, taking
    /// `control` with it.
    fn begin_stream_packet(&mut self, control: Option<ControlFrames>, len: usize) -> StreamPacket {
        // The data is copied once, into the packet, behind room for the
        // header, and encrypted where it lies.
        let headroom = self.short_header_len();
        let mut payload = Vec::with_capacity(self.max_datagram_size().max(headroom + len + TAG_LEN + 32));
        payload.resize(headroom, 0);
        let mut frames = Vec::new();
        let mut acked = None;
        if let Some(control) = control {
            for frame in &control.frames {
                match frame {
                    RecoverableFrame::Ack { .. } => {
                        acked = Some(std::mem::take(&mut self.space_mut(SpaceId::Data).pending_ack));
                        self.ack_deadline = None;
                    }
                    RecoverableFrame::MaxStreamsBidi { .. } => self.pending_max_streams_bidi = None,
                    _ => {}
                }
            }
            payload.extend_from_slice(&control.payload);
            frames = control.frames;
        }
        StreamPacket { payload, headroom, frames, acked }
    }

    fn flush_pending_packets(&mut self, now: Instant) {
        if self.handshake_done_pending && self.spaces[2].secrets.is_some() {
            let mut payload = Vec::new();
            writer::handshake_done(&mut payload);
            // Recoverable: a lost HANDSHAKE_DONE is sent again (RFC 9000
            // section 13.3), or the client keeps its Handshake keys forever.
            // Withheld (amplification limit): still pending for next time.
            if self.queue_packet(
                SpaceId::Data,
                payload,
                vec![RecoverableFrame::HandshakeDone],
                true,
                true,
                now,
            ) {
                self.handshake_done_pending = false;
                self.handshake_done = true;
                self.loss.set_handshake_confirmed(true);
                self.maybe_establish();
            }
        }

        // PTO probe PINGs.
        for space in [SpaceId::Initial, SpaceId::Handshake, SpaceId::Data] {
            let idx = space_index(space);
            if !self.pto_ping_pending[idx] {
                continue;
            }
            if self.space(space).secrets.is_none() {
                self.pto_ping_pending[idx] = false;
                continue;
            }
            let mut payload = Vec::new();
            writer::ping(&mut payload);
            if self.queue_packet(
                space,
                payload,
                vec![RecoverableFrame::Ping],
                true,
                true,
                now,
            ) {
                self.pto_ping_pending[idx] = false;
            }
        }

        // CRYPTO frames (retransmits first, at stored offsets).
        for space in [SpaceId::Initial, SpaceId::Handshake, SpaceId::Data] {
            loop {
                let retransmit = {
                    let sp = self.space_mut(space);
                    sp.crypto_retransmit.pop_front()
                };
                let Some((offset, mut chunk)) = retransmit else {
                    break;
                };
                let room = self.crypto_room(space, offset);
                if chunk.len() > room {
                    let rest = chunk.split_off(room);
                    self.space_mut(space)
                        .crypto_retransmit
                        .push_front((offset + room as u64, rest));
                }
                if space == SpaceId::Data && !self.can_send_data(self.max_datagram_size()) {
                    self.space_mut(space)
                        .crypto_retransmit
                        .push_front((offset, chunk));
                    break;
                }
                let mut payload = Vec::new();
                writer::crypto(&mut payload, offset, &chunk);
                let frames = vec![RecoverableFrame::Crypto {
                    offset,
                    data: chunk.clone(),
                }];
                let queued = self.queue_packet(space, payload, frames, true, true, now);
                if !queued {
                    // Withheld (keys gone, or the amplification limit):
                    // keep it for the next flush.
                    self.space_mut(space).crypto_retransmit.push_front((offset, chunk));
                    break;
                }
            }
            while let Some(mut chunk) = {
                let sp = self.space_mut(space);
                sp.crypto_pending.pop_front()
            } {
                if space == SpaceId::Data && !self.can_send_data(self.max_datagram_size()) {
                    self.space_mut(space).crypto_pending.push_front(chunk);
                    break;
                }
                let offset = self.space(space).crypto_send_offset;
                let room = self.crypto_room(space, offset);
                if chunk.len() > room {
                    let rest = chunk.split_off(room);
                    self.space_mut(space).crypto_pending.push_front(rest);
                }
                let mut payload = Vec::new();
                writer::crypto(&mut payload, offset, &chunk);
                let frames = vec![RecoverableFrame::Crypto {
                    offset,
                    data: chunk.clone(),
                }];
                let queued = self.queue_packet(space, payload, frames, true, true, now);
                if !queued {
                    self.space_mut(space).crypto_pending.push_front(chunk);
                    break;
                }
                self.space_mut(space).crypto_send_offset += chunk.len() as u64;
            }
        }

        self.queue_flow_control_updates(now);
        self.queue_path_and_cid_frames(now);
        self.queue_stream_abort_frames(now);
        for space in [SpaceId::Initial, SpaceId::Handshake] {
            self.queue_acks(space, now);
        }

        // STREAM frames on Data. Note whether the congestion window held
        // stream data back, or the loop ended for lack of data (RFC 9002
        // section 7.8: only the former lets acknowledgements grow the window).
        let mut window_limited = false;
        let mut conn_blocked = false;
        // Only streams with something to send: the rest would find nothing
        // to take, and most streams are idle at any one time.
        let ids: Vec<StreamId> = self
            .streams
            .iter()
            .filter(|(_, st)| st.send.has_data())
            .map(|(id, _)| *id)
            .collect();
        // Streams share a packet while it has room (RFC 9000 section 12.4).
        let mut open: Option<StreamPacket> = None;
        let mut control = self.control_for_data(now);
        'streams: for id in ids {
            loop {
                // A packet already begun has passed these.
                if open.is_none() {
                    if !self.amplification_allows(self.max_datagram_size()) {
                        break;
                    }
                    if !self.can_send_data(self.max_datagram_size()) {
                        window_limited |= self.streams.get(&id).is_some_and(|st| st.send.has_data());
                        break;
                    }
                    // Pacing holds bulk data back (a probe goes regardless);
                    // that is the sender's own doing, not being app-limited.
                    if !self.probe_bypass && !self.pacer_allows(now) {
                        window_limited |= self.streams.get(&id).is_some_and(|st| st.send.has_data());
                        break 'streams;
                    }
                }
                let Some(mut max_chunk) = self.stream_chunk_budget(id) else {
                    break;
                };
                if open.is_none() {
                    max_chunk = max_chunk.saturating_sub(control.as_ref().map_or(0, |c| c.payload.len()));
                }
                if let Some(packet) = &open {
                    let room = max_chunk.saturating_sub(packet.payload.len() - packet.headroom);
                    let waiting = self.streams.get(&id).is_some_and(|st| st.send.has_data());
                    if waiting && room < MIN_SHARED_ROOM {
                        if !open.take().is_some_and(|packet| self.send_stream_packet(packet, now)) {
                            window_limited = true;
                            break 'streams;
                        }
                        continue;
                    }
                    max_chunk = room;
                }
                // New data counts against the peer's limits (RFC 9000
                // section 4.1); retransmissions and a bare FIN do not.
                let (new_data, offset_before) = self
                    .streams
                    .get(&id)
                    .map(|st| (st.send.next_chunk_is_new_data(), st.send.offset))
                    .unwrap_or((false, 0));
                if new_data {
                    let conn_credit = self.conn_max_data.saturating_sub(self.conn_data_sent);
                    if conn_credit == 0 {
                        conn_blocked = true;
                        break;
                    }
                    let stream_credit = self
                        .streams
                        .get(&id)
                        .map(|st| st.send.max_data.saturating_sub(offset_before))
                        .unwrap_or(0);
                    if stream_credit == 0 {
                        break;
                    }
                    max_chunk = max_chunk.min(conn_credit.min(stream_credit) as usize);
                }
                let Some((offset, data, fin)) = self
                    .streams
                    .get_mut(&id)
                    .and_then(|st| st.send.take_chunk(max_chunk))
                else {
                    break;
                };
                // A frame header and its payload, say, are queued apart:
                // fill the frame from as many pieces as follow on, rather
                // than sending a packet for each.
                let mut len = data.len();
                let mut fin = fin;
                let mut parts = vec![(offset, data)];
                while !fin && len < max_chunk {
                    let Some(st) = self.streams.get_mut(&id) else {
                        break;
                    };
                    if st.send.next_chunk_is_new_data() != new_data
                        || st.send.next_offset() != offset + len as u64
                    {
                        break;
                    }
                    let Some((at, more, last)) = st.send.take_chunk(max_chunk - len) else {
                        break;
                    };
                    len += more.len();
                    fin = last;
                    parts.push((at, more));
                }
                if new_data {
                    self.conn_data_sent += len as u64;
                    self.send_queued = self.send_queued.saturating_sub(len as u64);
                }
                let mut packet = match open.take() {
                    Some(packet) => packet,
                    None => self.begin_stream_packet(control.take(), len),
                };
                writer::stream_header(&mut packet.payload, id, offset, len, fin);
                let last = parts.len() - 1;
                for (i, (at, part)) in parts.into_iter().enumerate() {
                    packet.payload.extend_from_slice(&part);
                    packet.frames.push(RecoverableFrame::Stream { id, offset: at, data: part, fin: fin && i == last });
                }
                // Say in the same packet that this reaches the stream's
                // limit, if it has room; `queue_blocked_hints` sends the
                // frame by itself otherwise.
                if new_data {
                    let room = self.max_datagram_size().saturating_sub(packet.payload.len() + TAG_LEN);
                    if let Some(st) = self.streams.get(&id) {
                        let max = st.send.max_data;
                        if st.send.blocked_on_peer() && st.send.blocked_sent_at != Some(max) {
                            let mut frame = Vec::new();
                            writer::stream_data_blocked(&mut frame, id, max);
                            // The packet number may take up to 4 bytes.
                            if frame.len() + 4 <= room {
                                packet.payload.extend_from_slice(&frame);
                                packet.frames.push(RecoverableFrame::StreamDataBlocked { id, max });
                            }
                        }
                    }
                }
                open = Some(packet);
            }
        }
        if open.take().is_some_and(|packet| !self.send_stream_packet(packet, now)) {
            window_limited = true;
        }
        // What no stream data took with it goes by itself.
        self.queue_acks(SpaceId::Data, now);
        if let Some(max) = self.pending_max_streams_bidi.take() {
            let mut payload = Vec::new();
            writer::max_streams_bidi(&mut payload, max);
            if self.spaces[2].secrets.is_none()
                || !self.queue_packet(SpaceId::Data, payload, vec![RecoverableFrame::MaxStreamsBidi { max }], true, true, now)
            {
                self.pending_max_streams_bidi = Some(max);
            }
        }

        self.loss.set_app_limited(!window_limited);
        conn_blocked |= std::mem::take(&mut self.conn_wants_more);
        self.queue_blocked_hints(conn_blocked, now);
        self.release_retiring();

        // DATAGRAM frames on 1-RTT.
        while let Some(data) = self.datagram_tx.pop_front() {
            if self.spaces[2].secrets.is_none() {
                self.datagram_tx.push_front(data);
                break;
            }
            // The path may have shrunk since it was accepted; a DATAGRAM
            // cannot be split, so it is dropped.
            if !self.datagram_fits(data.len()) {
                continue;
            }
            if !self.can_send_data(self.max_datagram_size()) || (!self.probe_bypass && !self.pacer_allows(now)) {
                self.datagram_tx.push_front(data);
                break;
            }
            let mut payload = Vec::new();
            writer::datagram(&mut payload, &data);
            // DATAGRAMs are not retransmitted on loss, but one withheld
            // here (amplification limit) has not been sent yet: keep it.
            self.gso_pad_to = self.batch_pad_to;
            let queued = self.queue_packet(SpaceId::Data, payload, Vec::new(), true, true, now);
            self.gso_pad_to = None;
            if !queued {
                self.datagram_tx.push_front(data);
                break;
            }
        }

        // Out of data with room to send it: rate samples of what follows
        // say nothing about the path.
        if !window_limited && self.datagram_tx.is_empty() && self.path.recovery.congestion().can_send(self.max_datagram_size()) {
            self.path.recovery.on_app_limited();
        }

        self.queue_mtu_probe(now);
    }

    /// Send a packet of STREAM frames. If it is withheld, what it carried is
    /// queued again and `false` returned.
    fn send_stream_packet(&mut self, packet: StreamPacket, now: Instant) -> bool {
        let StreamPacket { payload, headroom, frames, mut acked } = packet;
        let carried = frames.clone();
        self.gso_pad_to = self.batch_pad_to;
        let queued = self.queue_packet_behind(SpaceId::Data, payload, headroom, frames, true, true, now);
        self.gso_pad_to = None;
        // Sent under 0-RTT, to be sent again in 1-RTT if that is rejected.
        let early = self.side == Side::Client
            && self.spaces[2].secrets.is_none()
            && self.early_secret.is_some()
            && self.early_data_accepted != Some(true);
        for frame in carried {
            match frame {
                // Congestion blocked after the size estimate: the offsets
                // are allocated, so the bytes go to the retransmit queue and
                // stay counted in `conn_data_sent`.
                RecoverableFrame::Stream { id, offset, data, fin } if !queued => {
                    if let Some(st) = self.streams.get_mut(&id) {
                        st.send.requeue(offset, data, fin);
                    }
                }
                RecoverableFrame::Stream { id, offset, data, fin } => {
                    if early {
                        // `queue_packet` has just consumed this packet number.
                        let packet_number = self.space(SpaceId::Data).next_pn - 1;
                        self.pending_0rtt_retransmit.push(Sent0Rtt { packet_number, id, offset, data, fin });
                    }
                    if fin {
                        self.events.push_back(Event::Stream(StreamEvent::Finished { id }));
                    }
                }
                RecoverableFrame::Ack { .. } if queued => {
                    if let Some(keys) = self.one_rtt.as_deref_mut() {
                        keys.on_ack_sent();
                    }
                }
                // Withheld: the next flush acknowledges.
                RecoverableFrame::Ack { .. } => {
                    if let Some(pending) = acked.take() {
                        self.space_mut(SpaceId::Data).pending_ack = pending;
                        self.ack_deadline = Some(now);
                    }
                }
                RecoverableFrame::MaxStreamsBidi { max } if !queued => {
                    self.pending_max_streams_bidi = Some(max);
                }
                RecoverableFrame::StreamDataBlocked { id, max } if queued => {
                    if let Some(st) = self.streams.get_mut(&id) {
                        st.send.blocked_sent_at = Some(max);
                    }
                }
                _ => {}
            }
        }
        queued
    }

    /// Whether `bytes` more of 1-RTT data may be sent: within the congestion
    /// window, or as the one packet a Probe Timeout may send beyond it
    /// (RFC 9002 section 7.5).
    fn can_send_data(&self, bytes: usize) -> bool {
        self.probe_bypass || self.path.recovery.congestion().can_send(bytes)
    }

    /// Whether the pacer lets one more datagram of bulk data leave now.
    fn pacer_allows(&mut self, now: Instant) -> bool {
        let rtt = self.path.recovery.rtt();
        if !rtt.has_rtt_sample() {
            return self.path.pacer.unpaced();
        }
        let srtt = rtt.smoothed_rtt();
        let size = self.max_datagram_size();
        let cc = self.path.recovery.congestion();
        let rate = cc.pacing_rate(srtt);
        let (quantum, in_flight) = (cc.send_quantum(rate, size), cc.bytes_in_flight());
        self.path.pacer.allow_at(now, size, rate, quantum, in_flight)
    }

    /// RFC 9000 section 8.1: until the client's address is validated a
    /// server sends at most three times the bytes it has received from it.
    /// Whether `bytes` more fit under that limit (always, once validated or
    /// as a client).
    fn amplification_allows(&self, bytes: usize) -> bool {
        self.side == Side::Client || self.path.amplification_allows(bytes)
    }

    /// Whether the server is held at the anti-amplification limit: nothing
    /// more can leave until the client sends again, so no probe timer is
    /// armed (RFC 9002 section 6.2.2.1).
    fn at_amplification_limit(&self) -> bool {
        !self.amplification_allows(1)
    }

    /// Raise the receive limits the application has read into (RFC 9000
    /// section 4.1): MAX_DATA once more than half the connection window
    /// has been consumed, MAX_STREAM_DATA likewise per stream. A window
    /// the peer filled within two smoothed round trips is doubled, up to
    /// the configured ceiling, so a fast path is not held to the initial
    /// size; one filled slowly keeps its size. Due updates, new or lost,
    /// go out as recoverable frames (section 13.3).
    fn queue_flow_control_updates(&mut self, now: Instant) {
        if self.spaces[2].secrets.is_none() {
            return;
        }
        let two_rtt = self.path.recovery.rtt().smoothed_rtt() * 2;
        if self.local_max_data.saturating_sub(self.conn_consumed) < self.conn_recv_window / 2 {
            if now.saturating_duration_since(self.conn_window_opened_at) <= two_rtt {
                self.conn_recv_window = (self.conn_recv_window * 2)
                    .min(self.flow.receive_window_ceiling)
                    .max(self.conn_recv_window);
            }
            self.local_max_data = self.conn_consumed + self.conn_recv_window;
            self.conn_window_opened_at = now;
            self.pending_max_data = true;
        }
        let ceiling = self.flow.stream_receive_window_ceiling;
        for st in self.streams.values_mut() {
            let recv = &mut st.recv;
            if recv.window == 0 || recv.fin || recv.reset {
                continue;
            }
            if recv.max_data.saturating_sub(recv.consumed) < recv.window / 2 {
                if now.saturating_duration_since(recv.opened_at) <= two_rtt {
                    recv.window = (recv.window * 2).min(ceiling).max(recv.window);
                }
                recv.max_data = recv.consumed + recv.window;
                recv.reassembler.set_max_buffered(recv.window);
                recv.opened_at = now;
                recv.pending_max = true;
            }
        }

        let mut due: Vec<(StreamId, u64)> = self
            .streams
            .iter()
            .filter(|(_, st)| st.recv.pending_max)
            .map(|(id, st)| (*id, st.recv.max_data))
            .collect();
        due.sort();
        let mut payload = Vec::new();
        let mut frames = Vec::new();
        if self.pending_max_data {
            writer::max_data(&mut payload, self.local_max_data);
            frames.push(RecoverableFrame::MaxData { max: self.local_max_data });
        }
        for (id, max) in due {
            writer::max_stream_data(&mut payload, id, max);
            frames.push(RecoverableFrame::MaxStreamData { id, max });
            // Keep each packet comfortably inside the datagram budget.
            if payload.len() >= 1000 && !self.queue_flow_control_packet(&mut payload, &mut frames, now) {
                return;
            }
        }
        if !frames.is_empty() {
            self.queue_flow_control_packet(&mut payload, &mut frames, now);
        }
    }

    /// Send one packet of MAX_DATA / MAX_STREAM_DATA frames and clear the
    /// due flags it covers. On a congestion block the flags stay set for
    /// the next flush.
    fn queue_flow_control_packet(
        &mut self,
        payload: &mut Vec<u8>,
        frames: &mut Vec<RecoverableFrame>,
        now: Instant,
    ) -> bool {
        let sent = std::mem::take(frames);
        if !self.queue_packet(SpaceId::Data, std::mem::take(payload), sent.clone(), true, true, now) {
            return false;
        }
        for frame in sent {
            match frame {
                RecoverableFrame::MaxData { .. } => self.pending_max_data = false,
                RecoverableFrame::MaxStreamData { id, .. } => {
                    if let Some(st) = self.streams.get_mut(&id) {
                        st.recv.pending_max = false;
                    }
                }
                _ => {}
            }
        }
        true
    }

    /// Store a connection ID the peer issued (RFC 9000 section 19.15) and
    /// retire the ones it asked us to, switching the active destination ID
    /// if that was among them.
    fn on_new_connection_id(&mut self, seq: u64, retire_prior_to: u64, cid: ConnectionId, reset_token: [u8; 16]) {
        if self.rem_cid.is_empty() {
            self.fail_transport(PROTOCOL_VIOLATION, "NEW_CONNECTION_ID with zero-length connection IDs in use");
            return;
        }
        if self.peer_cids.is_empty() {
            self.peer_cids.push(PeerCid { seq: 0, cid: self.rem_cid.clone(), reset_token: None });
        }
        if let Some(known) = self.peer_cids.iter().find(|c| c.seq == seq) {
            if known.cid != cid {
                self.fail_transport(PROTOCOL_VIOLATION, "NEW_CONNECTION_ID reuses a sequence number");
            }
            // A repeat of a known ID (a retransmission): nothing to do.
            return;
        }
        if self.peer_cids.iter().any(|c| c.cid == cid) {
            self.fail_transport(PROTOCOL_VIOLATION, "NEW_CONNECTION_ID repeats a connection ID");
            return;
        }
        if seq >= retire_prior_to {
            self.peer_cids.push(PeerCid { seq, cid, reset_token: Some(reset_token) });
        } else {
            // Already retired by the time it arrived: just retire it.
            self.pending_retire_cids.push(seq);
        }
        // Retire what the peer asked for, moving off a retired active ID.
        let retired: Vec<u64> = self
            .peer_cids
            .iter()
            .filter(|c| c.seq < retire_prior_to)
            .map(|c| c.seq)
            .collect();
        if !retired.is_empty() {
            self.peer_cids.retain(|c| c.seq >= retire_prior_to);
            self.pending_retire_cids.extend(retired);
            let active_retired = !self.peer_cids.iter().any(|c| c.cid == self.rem_cid);
            if active_retired {
                if let Some(next) = self.peer_cids.iter().min_by_key(|c| c.seq) {
                    self.rem_cid = next.cid.clone();
                    self.short_cid_len = self.rem_cid.len();
                }
            }
        }
        // RFC 9000 section 5.1.1: never more active IDs than our limit.
        if self.peer_cids.len() as u64 > self.local_tp.active_connection_id_limit {
            self.fail_transport(CONNECTION_ID_LIMIT_ERROR, "more connection IDs than active_connection_id_limit");
        }
    }

    /// The peer's connection IDs currently held (sequence 0 being the one
    /// from the handshake), oldest first.
    pub fn peer_connection_ids(&self) -> &[PeerCid] {
        &self.peer_cids
    }

    /// Queue a path validation frame for `to`, in a datagram padded to 1200
    /// bytes or to `limit` if that is less, using `cid` if not the current
    /// connection ID. Never retransmitted: a new one is sent instead.
    fn queue_probe(&mut self, to: (SocketAddr, usize), cid: Option<ConnectionId>, payload: Vec<u8>, limit: usize, now: Instant) -> bool {
        let pad = limit.min(MIN_INITIAL_DATAGRAM_SIZE);
        let padding = self.gso_pad_to;
        // A capped datagram must not be grown to suit a send batch.
        self.gso_pad_to = Some(if limit < MIN_INITIAL_DATAGRAM_SIZE { pad } else { padding.unwrap_or(0).max(pad) });
        self.tx_destination = (to != (self.path.remote, self.path.local)).then_some(to);
        self.tx_limit = limit;
        let current = cid.map(|cid| std::mem::replace(&mut self.rem_cid, cid));
        let queued = self.queue_packet(SpaceId::Data, payload, Vec::new(), true, true, now);
        if let Some(current) = current {
            self.rem_cid = current;
        }
        self.tx_destination = None;
        self.gso_pad_to = padding;
        queued
    }

    /// Answer PATH_CHALLENGEs (RFC 9000 section 8.2.2: a PATH_RESPONSE in a
    /// datagram of at least 1200 bytes, on the path it arrived on, which is
    /// the only path there is) and send due RETIRE_CONNECTION_ID frames.
    fn queue_path_and_cid_frames(&mut self, now: Instant) {
        if self.spaces[2].secrets.is_none() {
            return;
        }
        while let Some((data, to, local, received)) = self.pending_path_responses.pop_front() {
            let mut payload = Vec::new();
            writer::path_response(&mut payload, &data);
            // A client probing our preferred address: challenge it there in
            // the same datagram, the first we send from that address.
            if self.side == Side::Server && local != self.path.local {
                writer::path_challenge(&mut payload, &fresh_challenge());
            }
            // On the path the challenge came from, expanded to 1200 bytes
            // unless that path's amplification limit allows less. An address
            // we hold no path to gets three times what it just sent.
            let previous_cid = self
                .previous_path
                .as_ref()
                .filter(|p| p.path.remote == to && p.path.local == local)
                .map(|p| p.rem_cid.clone());
            let limit = if to == self.path.remote {
                self.path.amplification_budget()
            } else if previous_cid.is_some() || self.side == Side::Client {
                usize::MAX
            } else {
                3 * received
            };
            if !self.queue_probe((to, local), previous_cid, payload, limit, now) {
                self.pending_path_responses.push_front((data, to, local, received));
                break;
            }
        }
        if let Some(probe) = self.probe.clone().filter(|p| p.sent_at.is_none()) {
            if probe.ping_first {
                // A non-probing packet: the migration itself (section 9.6).
                let mut payload = Vec::new();
                writer::ping(&mut payload);
                if self.queue_packet(SpaceId::Data, payload, vec![RecoverableFrame::Ping], true, true, now) {
                    if let Some(p) = self.probe.as_mut() {
                        p.ping_first = false;
                    }
                }
            }
            let mut payload = Vec::new();
            writer::path_challenge(&mut payload, &probe.challenge);
            let limit = self.probe_pad_to();
            if self.queue_probe((probe.remote, self.path.local), None, payload, limit, now) {
                if let Some(p) = self.probe.as_mut() {
                    p.sent_at = Some(now);
                }
            }
        }
        // Challenge the path left behind too (section 9.3.3). Its answer
        // needs no matching: a client still there sends to us again.
        if let Some((to, cid)) = self.previous_path.as_ref().filter(|p| p.challenge_due).map(|p| ((p.path.remote, p.path.local), p.rem_cid.clone())) {
            let mut payload = Vec::new();
            writer::path_challenge(&mut payload, &fresh_challenge());
            if self.queue_probe(to, Some(cid), payload, usize::MAX, now) {
                if let Some(p) = self.previous_path.as_mut() {
                    p.challenge_due = false;
                }
            }
        }
        if !self.pending_new_tokens.is_empty() && self.spaces[2].secrets.is_some() {
            let mut payload = Vec::new();
            let mut frames = Vec::new();
            for token in &self.pending_new_tokens {
                writer::new_token(&mut payload, token);
                frames.push(RecoverableFrame::NewToken { token: token.clone() });
            }
            if self.queue_packet(SpaceId::Data, payload, frames, true, true, now) {
                self.pending_new_tokens.clear();
            }
        }
        if !self.pending_retire_cids.is_empty() {
            let mut payload = Vec::new();
            let mut frames = Vec::new();
            for seq in &self.pending_retire_cids {
                writer::retire_connection_id(&mut payload, *seq);
                frames.push(RecoverableFrame::RetireConnectionId { seq: *seq });
            }
            if self.queue_packet(SpaceId::Data, payload, frames, true, true, now) {
                self.pending_retire_cids.clear();
            }
        }
        if !self.pending_new_cids.is_empty() {
            let mut payload = Vec::new();
            let mut frames = Vec::new();
            self.pending_new_cids.sort_unstable();
            for seq in &self.pending_new_cids {
                let Some(entry) = self.local_cids.iter().find(|c| c.seq == *seq && !c.retired) else {
                    continue;
                };
                let token = entry.reset_token.unwrap_or([0; 16]);
                writer::new_connection_id(&mut payload, *seq, 0, &entry.cid, &token);
                frames.push(RecoverableFrame::NewConnectionId { seq: *seq });
            }
            if frames.is_empty() || self.queue_packet(SpaceId::Data, payload, frames, true, true, now) {
                self.pending_new_cids.clear();
            }
        }
        self.maybe_start_preferred_address_migration();
    }

    /// Send due RESET_STREAM and STOP_SENDING frames (new, or lost and
    /// still wanted), all in one packet.
    fn queue_stream_abort_frames(&mut self, now: Instant) {
        if self.spaces[2].secrets.is_none() && self.early_secret.is_none() {
            return;
        }
        let mut ids: Vec<StreamId> = self
            .streams
            .iter()
            .filter(|(_, st)| st.send.pending_reset || st.recv.pending_stop)
            .map(|(id, _)| *id)
            .collect();
        if ids.is_empty() {
            return;
        }
        ids.sort();
        let mut payload = Vec::new();
        let mut frames = Vec::new();
        for id in &ids {
            let st = &self.streams[id];
            if let (true, Some((error_code, final_size))) = (st.send.pending_reset, st.send.reset) {
                writer::reset_stream(&mut payload, *id, error_code, final_size);
                frames.push(RecoverableFrame::ResetStream { id: *id, error_code, final_size });
            }
            if let (true, Some(error_code)) = (st.recv.pending_stop, st.recv.stop_sending) {
                writer::stop_sending(&mut payload, *id, error_code);
                frames.push(RecoverableFrame::StopSending { id: *id, error_code });
            }
        }
        if !self.queue_packet(SpaceId::Data, payload, frames, true, true, now) {
            return;
        }
        for id in ids {
            if let Some(st) = self.streams.get_mut(&id) {
                st.send.pending_reset = false;
                st.recv.pending_stop = false;
            }
        }
    }

    /// Record what an acknowledged packet settled: a FIN or RESET_STREAM
    /// the peer now has.
    fn note_acknowledged_frames(&mut self, space: SpaceId, packet: &crate::transport::recovery::SentPacket) {
        for frame in &packet.frames {
            match frame {
                RecoverableFrame::Ack { largest } => {
                    self.space_mut(space).forget_received_up_to(*largest);
                }
                RecoverableFrame::HandshakeDone => {
                    // The client has the handshake confirmed, so it will
                    // send nothing more in the Handshake space; until now
                    // a client whose HANDSHAKE_DONE was lost might still be
                    // retransmitting its Finished and needed an answer.
                    self.discard_space(SpaceId::Initial);
                    self.discard_space(SpaceId::Handshake);
                }
                RecoverableFrame::Stream { id, fin: true, .. } => {
                    if let Some(st) = self.streams.get_mut(id) {
                        st.send.fin_acked = true;
                    }
                }
                RecoverableFrame::ResetStream { id, .. } => {
                    if let Some(st) = self.streams.get_mut(id) {
                        st.send.reset_acked = true;
                    }
                }
                _ => {}
            }
        }
    }

    /// Tell the peer which of its limits we are waiting on (RFC 9000
    /// section 4.1): DATA_BLOCKED when `conn_blocked`, STREAM_DATA_BLOCKED
    /// for each stream whose application is held at the stream limit. Each
    /// hint goes once per limit value; a lost one is sent again only while
    /// still blocked (section 13.3).
    fn queue_blocked_hints(&mut self, conn_blocked: bool, now: Instant) {
        if self.spaces[2].secrets.is_none() && self.early_secret.is_none() {
            return;
        }
        let mut payload = Vec::new();
        let mut frames = Vec::new();
        if conn_blocked && self.data_blocked_sent_at != Some(self.conn_max_data) {
            writer::data_blocked(&mut payload, self.conn_max_data);
            frames.push(RecoverableFrame::DataBlocked { max: self.conn_max_data });
        }
        let mut blocked: Vec<(StreamId, u64)> = self
            .streams
            .iter()
            .filter(|(_, st)| st.send.blocked_on_peer() && st.send.blocked_sent_at != Some(st.send.max_data))
            .map(|(id, st)| (*id, st.send.max_data))
            .collect();
        blocked.sort();
        for (id, max) in &blocked {
            writer::stream_data_blocked(&mut payload, *id, *max);
            frames.push(RecoverableFrame::StreamDataBlocked { id: *id, max: *max });
        }
        if frames.is_empty() {
            return;
        }
        if !self.queue_packet(SpaceId::Data, payload, frames, true, true, now) {
            // Congestion-blocked: try again on the next flush.
            return;
        }
        if conn_blocked {
            self.data_blocked_sent_at = Some(self.conn_max_data);
        }
        for (id, max) in blocked {
            if let Some(st) = self.streams.get_mut(&id) {
                st.send.blocked_sent_at = Some(max);
            }
        }
    }

    /// Largest datagram this endpoint will send on the current path: what
    /// path MTU discovery has shown it carries (RFC 9000 section 14), bounded
    /// by the peer's `max_udp_payload_size` (section 18.2).
    fn max_datagram_size(&self) -> usize {
        let path = self.path.mtu.current();
        self.peer_tp.as_ref().map_or(path, |tp| {
            usize::try_from(tp.max_udp_payload_size).map_or(path, |peer| path.min(peer))
        })
    }

    /// Whether a DATAGRAM frame of `len` payload bytes fits in one datagram.
    fn datagram_fits(&self, len: usize) -> bool {
        let frame = 1 + varint::encoded_length(len as u64) + len;
        1 + self.rem_cid.len() + MAX_PN_LEN + frame + TAG_LEN <= self.max_datagram_size()
    }

    /// Note a change of the path's datagram size.
    fn datagram_size_changed(&mut self, old: usize, new: usize) {
        if old == new {
            return;
        }
        self.path.set_datagram_size(new);
        if self.qlog_enabled() {
            let data = build_mtu_updated(old as u64, new as u64, self.path.mtu.is_done());
            self.qlog_emit(MTU_UPDATED, data);
        }
    }

    /// Learn from the packets of the current path that an acknowledgement or
    /// the loss timer settled.
    fn note_mtu_fates(&mut self, acked: &[SentPacket], lost: &[SentPacket]) {
        let old = self.path.mtu.current();
        let id = self.path.recovery.id();
        let mut largest_acked = None;
        for packet in acked.iter().filter(|p| p.path_id == id) {
            if packet.mtu_probe {
                if let Some(size) = self.path.mtu.on_probe_acked(packet.packet_number) {
                    self.datagram_size_changed(old, size);
                }
            } else {
                largest_acked = largest_acked.max(Some(packet.sent_bytes));
            }
        }
        let mut largest_lost = None;
        for packet in lost.iter().filter(|p| p.path_id == id) {
            if packet.mtu_probe {
                self.path.mtu.on_probe_lost(packet.packet_number);
            } else {
                largest_lost = largest_lost.max(Some(packet.sent_bytes));
            }
        }
        let marked_lost = lost.iter().filter(|p| p.path_id == id && p.ecn_marked).count() as u64;
        if marked_lost > 0 {
            self.path.ecn.on_marked_lost(marked_lost);
        }
        let old = self.path.mtu.current();
        if let Some(size) = self.path.mtu.on_packets(largest_acked, largest_lost) {
            self.datagram_size_changed(old, size);
        }
    }

    /// Send a path MTU probe if one is due: a PING padded to the size being
    /// tried (RFC 9000 section 14.4). It is not repeated if lost.
    fn queue_mtu_probe(&mut self, now: Instant) {
        if !self.mtu_discovery
            || !self.established
            || !self.loss.handshake_confirmed()
            || !self.path.validated
            || self.spaces[2].secrets.is_none()
        {
            return;
        }
        if !self.path.mtu.may_start(now) {
            return;
        }
        let Some(peer_max) = self.peer_tp.as_ref().map(|t| t.max_udp_payload_size) else {
            return;
        };
        let ceiling = mtu::ceiling(self.path.remote, peer_max);
        let Some(size) = self.path.mtu.next_probe(ceiling, now) else {
            return;
        };
        if !self.path.recovery.congestion().can_send(size) {
            return;
        }
        let mut payload = Vec::new();
        writer::ping(&mut payload);
        let padding = self.gso_pad_to.replace(size);
        // A Probe Timeout's allowance is for the data it repeats.
        let bypass = std::mem::take(&mut self.probe_bypass);
        self.tx_mtu_probe = true;
        let packet_number = self.space(SpaceId::Data).next_pn;
        if self.queue_packet(SpaceId::Data, payload, Vec::new(), true, true, now) {
            self.path.mtu.on_probe_sent(packet_number, size);
        }
        self.tx_mtu_probe = false;
        self.probe_bypass = bypass;
        self.gso_pad_to = padding;
    }

    /// Largest STREAM payload that keeps the next Data-space packet within
    /// [`Self::max_datagram_size`]: the datagram budget minus the header for
    /// the current connection ID and packet number lengths, the AEAD tag, and
    /// the STREAM frame header for this stream's next offset. `None` if the
    /// stream has nothing to send or the budget cannot fit any payload.
    fn stream_chunk_budget(&self, id: StreamId) -> Option<usize> {
        let send = &self.streams.get(&id)?.send;
        let offset = send.next_offset();
        let space = self.space(SpaceId::Data);
        let pn_len = pn::encoded_length(space.next_pn, space.largest_acked);
        let use_0rtt = space.secrets.is_none()
            && self.early_secret.is_some()
            && self.side == Side::Client;
        let budget = self.max_datagram_size();
        let header_len = if use_0rtt {
            // The Length field is at most two bytes at this size.
            long_header::build_0rtt(
self.version,
&self.rem_cid, &self.local_cid, 0, pn_len, budget).len()
        } else {
            1 + self.rem_cid.len() + pn_len
        };
        // Type + stream ID + offset + a two-byte length varint (payload < 16384).
        let frame_overhead = 1
            + varint::encoded_length(id.as_u64())
            + varint::encoded_length(offset)
            + 2;
        budget.checked_sub(header_len + TAG_LEN + frame_overhead)
            .filter(|n| *n > 0)
    }

    /// How much handshake data at `offset` the next packet in `space` can
    /// carry within [`Self::max_datagram_size`] (RFC 9000 section 14). A
    /// ClientHello or certificate chain is often several times that.
    fn crypto_room(&self, space: SpaceId, offset: u64) -> usize {
        // So that handshake data still moves where a huge token leaves next
        // to no room.
        const FLOOR: usize = 128;
        let sp = self.space(space);
        let pn_len = pn::encoded_length(sp.next_pn, sp.largest_acked);
        let long = 7 + self.rem_cid.len() + self.local_cid.len() + 2 + pn_len;
        let header = match space {
            SpaceId::Data => 1 + self.rem_cid.len() + pn_len,
            SpaceId::Initial => long + varint::encoded_length(self.token.len() as u64) + self.token.len(),
            SpaceId::Handshake => long,
        };
        // Frame type, offset and a two-octet length.
        let frame = 1 + varint::encoded_length(offset) + 2;
        self.max_datagram_size().saturating_sub(header + TAG_LEN + frame).max(FLOOR)
    }

    /// The length of a 1-RTT header for the next packet; 0 when data goes as
    /// 0-RTT, whose header depends on what it carries.
    fn short_header_len(&self) -> usize {
        let space = self.space(SpaceId::Data);
        if space.secrets.is_none() {
            return 0;
        }
        1 + self.rem_cid.len() + pn::encoded_length(space.next_pn, space.largest_acked)
    }

    /// Build and enqueue a protected packet. Returns false if congestion-blocked (Data only).
    fn queue_packet(
        &mut self,
        space: SpaceId,
        payload_frames: Vec<u8>,
        recoverable: Vec<RecoverableFrame>,
        ack_eliciting: bool,
        in_flight: bool,
        now: Instant,
    ) -> bool {
        self.queue_packet_behind(space, payload_frames, 0, recoverable, ack_eliciting, in_flight, now)
    }

    /// [`Self::queue_packet`] for frames that follow `headroom` bytes of
    /// room in `payload`: when the header is that long it is written there
    /// and the frames are encrypted in place, without being copied again.
    #[allow(clippy::too_many_arguments)]
    fn queue_packet_behind(
        &mut self,
        space: SpaceId,
        mut payload: Vec<u8>,
        headroom: usize,
        recoverable: Vec<RecoverableFrame>,
        ack_eliciting: bool,
        in_flight: bool,
        now: Instant,
    ) -> bool {
        let use_0rtt = space == SpaceId::Data
            && self.spaces[2].secrets.is_none()
            && self.early_secret.is_some()
            && self.side == Side::Client;
        let mut key_phase = false;
        let local_keys = if use_0rtt {
            Arc::new(PacketKeys::from_secret(self.version, self.early_aead, self.early_secret.as_ref().unwrap().as_bytes()))
        } else if space == SpaceId::Data {
            let next_pn = self.space(space).next_pn;
            let pto = self.probe_timeout();
            let confirmed = self.loss.handshake_confirmed();
            let interval = self.key_update_interval;
            let closed = self.closed;
            let Some(keys) = self.one_rtt_keys() else {
                return false;
            };
            if confirmed && !closed {
                keys.maybe_update(interval, next_pn, now, pto);
                // No update was possible: stop here. The CONNECTION_CLOSE
                // saying so is the one packet more.
                if keys.exhausted() {
                    self.fail_transport(AEAD_LIMIT_REACHED, "packet keys exhausted");
                    return false;
                }
            }
            key_phase = keys.key_phase();
            keys.local()
        } else {
            match self.space(space).keys(self.side, self.version) {
                Some(k) => Arc::new(k.local),
                None => return false,
            }
        };
        let tag_len = local_keys.tag_len();
        let pn = self.space(space).next_pn;
        let largest_acked = self.space(space).largest_acked;
        let pn_len = pn::encoded_length(pn, largest_acked);

        // RFC 9000 section 14.1: a client expands every datagram carrying an
        // Initial to at least 1200 bytes, a server every one carrying an
        // ack-eliciting Initial. A peer's anti-amplification allowance comes
        // from what it receives.
        let expand = space == SpaceId::Initial && (self.side == Side::Client || ack_eliciting);
        let pad_to = if expand {
            Some(self.gso_pad_to.unwrap_or(0).max(MIN_INITIAL_DATAGRAM_SIZE))
        } else {
            self.gso_pad_to
        };
        // Pad with PADDING frames before AEAD, for that or for a GSO batch.
        if let Some(target) = pad_to {
            // The padding is measured from the start of the frames.
            self.pad_payload_for_gso(space, pn_len, tag_len, target.saturating_add(headroom), &mut payload);
        }

        // RFC 9001 section 5.4.2: the header protection sample starts 4
        // octets after the packet number does, so number and frames are
        // padded to at least that (the tag is as long as the sample).
        let shortest = headroom + 4usize.saturating_sub(pn_len);
        if payload.len() < shortest {
            payload.resize(shortest, 0);
        }

        let protected_len = payload.len() - headroom + tag_len;
        // Rough final size estimate for congestion gating.
        let header_est = match space {
            SpaceId::Data if use_0rtt => 50,
            SpaceId::Data => 1 + self.rem_cid.len() + pn_len,
            _ => 50,
        };
        let est_len = header_est + protected_len;
        if space == SpaceId::Data && in_flight && !self.can_send_data(est_len) {
            return false;
        }
        // The anti-amplification limit covers every packet, so it is
        // checked against the exact size this packet will have.
        let exact_len = match space {
            SpaceId::Data if use_0rtt => header_est + protected_len,
            SpaceId::Data => 1 + self.rem_cid.len() + pn_len + protected_len,
            SpaceId::Initial => {
                7 + self.rem_cid.len() + self.local_cid.len()
                    + varint::encoded_length(self.token.len() as u64) + self.token.len()
                    + 2 + pn_len + protected_len
            }
            SpaceId::Handshake => 7 + self.rem_cid.len() + self.local_cid.len() + 2 + pn_len + protected_len,
        };
        let allowed = match self.tx_destination {
            None => self.amplification_allows(exact_len),
            Some(_) => exact_len <= self.tx_limit,
        };
        if !allowed {
            return false;
        }
        if space == SpaceId::Data && in_flight {
            // One packet past the window per Probe Timeout.
            self.probe_bypass = false;
        }

        self.space_mut(space).next_pn += 1;
        if space == SpaceId::Data && !use_0rtt {
            if let Some(keys) = self.one_rtt.as_deref_mut() {
                keys.on_sent();
            }
        }

        let header = match space {
            SpaceId::Initial => long_header::build_initial(
self.version,
&self.rem_cid,
                &self.local_cid,
                &self.token,
                pn,
                pn_len,
                protected_len,
            ),
            SpaceId::Handshake => long_header::build_handshake(
self.version,
&self.rem_cid,
                &self.local_cid,
                pn,
                pn_len,
                protected_len,
            ),
            SpaceId::Data if use_0rtt => long_header::build_0rtt(
self.version,
&self.rem_cid,
                &self.local_cid,
                pn,
                pn_len,
                protected_len,
            ),
            SpaceId::Data => short_header::build(&self.rem_cid, false, key_phase, pn, pn_len),
        };
        let pn_offset = header.len() - pn_len;
        let mut packet = if header.len() == headroom {
            payload[..headroom].copy_from_slice(&header);
            local_keys.encrypt_after(pn, &mut payload, headroom);
            payload
        } else {
            payload.drain(..headroom);
            local_keys.encrypt(pn, &header, &mut payload);
            let mut packet = header;
            packet.append(&mut payload);
            packet
        };
        local_keys.protect_header(pn_offset, &mut packet, true);

        // What goes elsewhere says nothing about the current path (RFC 9000
        // section 9.4), so it does not count against its congestion window.
        let on_path = self.tx_destination.is_none();
        self.loss.on_packet_sent(
            &mut self.path.recovery,
            space,
            pn,
            now,
            ack_eliciting,
            in_flight && on_path,
            packet.len(),
            recoverable.clone(),
        );
        if !on_path {
            self.loss.detach_from_path(space, pn);
        }
        if self.tx_mtu_probe {
            self.loss.mark_mtu_probe(space, pn);
        }
        let mark = on_path && self.path.ecn.marking();
        if mark {
            self.loss.mark_ecn(space, pn);
            self.space_mut(space).ecn.marked_sent += 1;
            self.path.ecn.on_marked_sent();
        }

        if self.qlog_enabled() {
            let long_header = space != SpaceId::Data || use_0rtt;
            let pt = space_packet_type(space, use_0rtt);
            let data = build_packet_sent(
                pt,
                pn,
                packet.len(),
                long_header,
                self.version,
                self.local_cid.as_slice(),
                self.rem_cid.as_slice(),
                &recoverable,
            );
            self.qlog_emit(PACKET_SENT, data);
        }

        let (destination, local) = self.tx_destination.unwrap_or((self.path.remote, self.path.local));
        let tx = Transmit {
            destination,
            ecn: mark.then_some(ecn::ECT0),
            size: packet.len(),
            segment_size: None,
            src_ip: None,
            local,
        };
        if on_path {
            self.path.on_datagram_sent(tx.size);
        }
        if on_path && in_flight {
            self.path.pacer.on_sent(tx.size);
        }
        self.transmits.push_back((tx, packet));
        // RFC 9001 section 4.9.1: a client discards Initial keys when it
        // first sends a Handshake packet.
        if space == SpaceId::Handshake && self.side == Side::Client {
            self.discard_space(SpaceId::Initial);
        }
        true
    }

    /// Expand plaintext with PADDING so `header + ciphertext+tag` equals `target`.
    fn pad_payload_for_gso(
        &self,
        space: SpaceId,
        pn_len: usize,
        tag_len: usize,
        target: usize,
        payload: &mut Vec<u8>,
    ) {
        match space {
            SpaceId::Data => {
                let header_len = 1 + self.rem_cid.len() + pn_len;
                let want = target.saturating_sub(header_len + tag_len);
                if payload.len() < want {
                    writer::pad_to(payload, want);
                }
            }
            SpaceId::Initial | SpaceId::Handshake => {
                // The header holds the length, whose own size depends on it:
                // size it for the padded packet, which is what will be sent.
                let header_len = match space {
                    SpaceId::Initial => long_header::build_initial(
                        self.version,
                        &self.rem_cid,
                        &self.local_cid,
                        &self.token,
                        0,
                        pn_len,
                        target,
                    )
                    .len(),
                    _ => long_header::build_handshake(self.version, &self.rem_cid, &self.local_cid, 0, pn_len, target).len(),
                };
                let want = target.saturating_sub(header_len + tag_len);
                if payload.len() < want {
                    writer::pad_to(payload, want);
                }
            }
        }
    }

    fn requeue_lost_packet(
        &mut self,
        space: SpaceId,
        lost: &crate::transport::recovery::SentPacket,
    ) {
        for frame in &lost.frames {
            match frame {
                RecoverableFrame::Crypto { offset, data } => {
                    self.space_mut(space)
                        .crypto_retransmit
                        .push_back((*offset, data.clone()));
                }
                RecoverableFrame::Stream {
                    id,
                    offset,
                    data,
                    fin,
                } => {
                    if let Some(st) = self.streams.get_mut(id) {
                        st.send.requeue(*offset, data.clone(), *fin);
                    }
                }
                RecoverableFrame::NewToken { token } => {
                    self.pending_new_tokens.push(token.clone());
                }
                RecoverableFrame::Ping => {
                    // PTO PINGs are not retransmitted as such; a later PTO
                    // will send a fresh probe if still needed.
                }
                RecoverableFrame::HandshakeDone => {
                    self.handshake_done_pending = true;
                }
                RecoverableFrame::DataBlocked { max } => {
                    // Sent again by the next flush if still blocked there.
                    if self.data_blocked_sent_at == Some(*max) {
                        self.data_blocked_sent_at = None;
                    }
                }
                RecoverableFrame::StreamDataBlocked { id, max } => {
                    if let Some(st) = self.streams.get_mut(id) {
                        if st.send.blocked_sent_at == Some(*max) {
                            st.send.blocked_sent_at = None;
                        }
                    }
                }
                RecoverableFrame::MaxData { max } => {
                    // Still the current limit: advertise it again.
                    if self.local_max_data == *max {
                        self.pending_max_data = true;
                    }
                }
                RecoverableFrame::MaxStreamsBidi { max } => {
                    if self.local_max_streams_bidi == *max {
                        self.pending_max_streams_bidi = Some(*max);
                    }
                }
                RecoverableFrame::MaxStreamData { id, max } => {
                    if let Some(st) = self.streams.get_mut(id) {
                        if st.recv.max_data == *max && !st.recv.fin && !st.recv.reset {
                            st.recv.pending_max = true;
                        }
                    }
                }
                RecoverableFrame::RetireConnectionId { seq } => {
                    self.pending_retire_cids.push(*seq);
                }
                RecoverableFrame::NewConnectionId { seq } => {
                    if self.local_cids.iter().any(|c| c.seq == *seq && !c.retired) {
                        self.pending_new_cids.push(*seq);
                    }
                }
                RecoverableFrame::ResetStream { id, .. } => {
                    if let Some(st) = self.streams.get_mut(id) {
                        if st.send.reset.is_some() && !st.send.reset_acked {
                            st.send.pending_reset = true;
                        }
                    }
                }
                RecoverableFrame::StopSending { id, .. } => {
                    if let Some(st) = self.streams.get_mut(id) {
                        if st.recv.stop_sending.is_some() && !st.recv.reset && !st.recv.all_data_received() {
                            st.recv.pending_stop = true;
                        }
                    }
                }
                RecoverableFrame::Ack { .. } => {
                    // A lost ACK is not resent: the next one reports the
                    // same ranges.
                }
            }
        }
    }

    /// Put the frames of the packet a Probe Timeout probe repeats back on
    /// the send queues, ahead of other pending data where the queue allows,
    /// so that the probe flushed next carries them.
    fn requeue_probe_frames(&mut self, space: SpaceId, frames: Vec<RecoverableFrame>) {
        let mut crypto = Vec::new();
        for frame in frames {
            match frame {
                RecoverableFrame::Crypto { offset, data } => crypto.push((offset, data)),
                RecoverableFrame::Stream { id, offset, data, fin } => {
                    if let Some(st) = self.streams.get_mut(&id) {
                        st.send.requeue(offset, data, fin);
                    }
                }
                RecoverableFrame::HandshakeDone => self.handshake_done_pending = true,
                RecoverableFrame::Ping => {}
                RecoverableFrame::NewToken { token } => self.pending_new_tokens.push(token),
                RecoverableFrame::DataBlocked { max } => {
                    if self.data_blocked_sent_at == Some(max) {
                        self.data_blocked_sent_at = None;
                    }
                }
                RecoverableFrame::StreamDataBlocked { id, max } => {
                    if let Some(st) = self.streams.get_mut(&id) {
                        if st.send.blocked_sent_at == Some(max) {
                            st.send.blocked_sent_at = None;
                        }
                    }
                }
                RecoverableFrame::MaxData { max } => {
                    if self.local_max_data == max {
                        self.pending_max_data = true;
                    }
                }
                RecoverableFrame::MaxStreamsBidi { max } => {
                    if self.local_max_streams_bidi == max {
                        self.pending_max_streams_bidi = Some(max);
                    }
                }
                RecoverableFrame::MaxStreamData { id, max } => {
                    if let Some(st) = self.streams.get_mut(&id) {
                        if st.recv.max_data == max && !st.recv.fin && !st.recv.reset {
                            st.recv.pending_max = true;
                        }
                    }
                }
                RecoverableFrame::RetireConnectionId { seq } => {
                    self.pending_retire_cids.push(seq);
                }
                RecoverableFrame::NewConnectionId { seq } => {
                    if self.local_cids.iter().any(|c| c.seq == seq && !c.retired) {
                        self.pending_new_cids.push(seq);
                    }
                }
                RecoverableFrame::ResetStream { id, .. } => {
                    if let Some(st) = self.streams.get_mut(&id) {
                        if st.send.reset.is_some() && !st.send.reset_acked {
                            st.send.pending_reset = true;
                        }
                    }
                }
                RecoverableFrame::StopSending { id, .. } => {
                    if let Some(st) = self.streams.get_mut(&id) {
                        if st.recv.stop_sending.is_some() && !st.recv.reset && !st.recv.all_data_received() {
                            st.recv.pending_stop = true;
                        }
                    }
                }
                RecoverableFrame::Ack { .. } => {}
            }
        }
        // Ahead of other lost CRYPTO, in their original order.
        for chunk in crypto.into_iter().rev() {
            self.space_mut(space).crypto_retransmit.push_front(chunk);
        }
    }

    /// Whether the peer is done validating our address (RFC 9002 section
    /// 6.2.2.1), so that no anti-amplification limit of theirs can leave us
    /// both waiting. A server never waits on a client for that.
    fn peer_address_validated(&self) -> bool {
        self.side == Side::Server || self.established || self.handshake_done || self.retry_processed
    }

    fn peer_max_ack_delay(&self) -> Duration {
        Duration::from_millis(
            self.peer_tp
                .as_ref()
                .map(|t| t.max_ack_delay.max(1))
                .unwrap_or(25),
        )
    }

    /// Apply remembered peer limits for 0-RTT (RFC 9000 §7.4.1) before EE arrives.
    fn apply_remembered_peer_limits(
        &mut self,
        limits: hopf_core::tls::RememberedTransportLimits,
    ) {
        self.conn_max_data = limits.initial_max_data;
        self.peer_max_streams_bidi = limits.initial_max_streams_bidi;
        self.peer_max_streams_uni = limits.initial_max_streams_uni;
        self.remembered_0rtt_stream_max = Some(limits.initial_max_stream_data_bidi_remote);
    }

    /// Make sure `id` has stream state, creating it for a peer-opened
    /// stream seen for the first time, along with any lower-numbered ones of
    /// its type. `false` for an id that was released already (a late frame,
    /// ignored), one past the limit we advertised (STREAM_LIMIT_ERROR), or
    /// one of ours the peer must not use (STREAM_STATE_ERROR).
    fn ensure_stream(&mut self, id: StreamId) -> bool {
        if self.streams.contains_key(&id) {
            return true;
        }
        if id.initiator() == self.side {
            let next = match id.dir() {
                Dir::Bi => self.next_local_bi,
                Dir::Uni => self.next_local_uni,
            };
            if id.index() >= next {
                self.fail_transport(STREAM_STATE_ERROR, "frame for a local stream not yet opened");
            }
            return false;
        }
        // RFC 9000 section 4.6, and before anything is allocated for it.
        let (opened, limit) = match id.dir() {
            Dir::Bi => (&mut self.peer_bi_opened, self.local_max_streams_bidi),
            Dir::Uni => (&mut self.peer_uni_opened, self.local_tp.initial_max_streams_uni),
        };
        if id.index() >= limit {
            self.fail_transport(STREAM_LIMIT_ERROR, "stream past the advertised limit");
            return false;
        }
        if id.index() < *opened {
            return false;
        }
        let first = *opened;
        *opened = id.index() + 1;
        // A peer-opened stream: our send limit on a bidirectional one is
        // the peer's `initial_max_stream_data_bidi_local` (RFC 9000 section
        // 18.2, the peer being the initiator); on a unidirectional one we
        // never send. Our receive window is what we advertised for
        // streams the peer opens.
        let send_max = match (id.dir(), &self.peer_tp) {
            (Dir::Bi, Some(tp)) => tp.initial_max_stream_data_bidi_local,
            (Dir::Bi, None) => 1 << 20,
            (Dir::Uni, _) => 0,
        };
        let recv_window = match id.dir() {
            Dir::Bi => self.local_tp.initial_max_stream_data_bidi_remote,
            Dir::Uni => self.local_tp.initial_max_stream_data_uni,
        };
        let now = self.last_activity;
        // Section 3.2: the lower-numbered streams of the type open with it.
        // Their frames may still be on the way.
        for index in first..=id.index() {
            self.streams.insert(
                StreamId::new(id.initiator(), id.dir(), index),
                StreamState {
                    send: SendStream {
                        max_data: send_max,
                        ..Default::default()
                    },
                    recv: RecvStream::new(recv_window, now),
                    bidi_credit_granted: false,
                    retire_requested: false,
                },
            );
        }
        self.events
            .push_back(Event::Stream(StreamEvent::Opened { dir: id.dir() }));
        true
    }

    /// After a peer-initiated bi stream finishes (peer FIN), raise the
    /// cumulative MAX_STREAMS limit so the peer can open another.
    fn maybe_grant_bidi_credit(&mut self, id: StreamId) {
        if id.dir() != Dir::Bi || id.initiator() == self.side {
            return;
        }
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        if st.bidi_credit_granted {
            return;
        }
        st.bidi_credit_granted = true;
        self.local_max_streams_bidi = self.local_max_streams_bidi.saturating_add(1);
        self.pending_max_streams_bidi = Some(self.local_max_streams_bidi);
    }

    // ── Stream API (driver-facing) ──────────────────────────────────────

    /// Open a local stream of the given direction.
    pub fn open(&mut self, dir: Dir) -> Option<StreamId> {
        match dir {
            Dir::Bi => self.open_bi(),
            Dir::Uni => self.open_uni(),
        }
    }

    /// Open a local bidirectional stream.
    pub fn open_bi(&mut self) -> Option<StreamId> {
        if self.next_local_bi >= self.peer_max_streams_bidi {
            return None;
        }
        let id = StreamId::new(self.side, Dir::Bi, self.next_local_bi);
        self.next_local_bi += 1;
        let max = self
            .peer_tp
            .as_ref()
            .map(|t| t.initial_max_stream_data_bidi_remote)
            .or(self.remembered_0rtt_stream_max)
            .unwrap_or(1 << 20);
        let recv_window = self.local_tp.initial_max_stream_data_bidi_local;
        let now = self.last_activity;
        self.streams.insert(
            id,
            StreamState {
                send: SendStream {
                    max_data: max,
                    ..Default::default()
                },
                recv: RecvStream::new(recv_window, now),
                bidi_credit_granted: false,
                retire_requested: false,
            },
        );
        Some(id)
    }

    /// Open a local unidirectional stream.
    pub fn open_uni(&mut self) -> Option<StreamId> {
        if self.next_local_uni >= self.peer_max_streams_uni {
            return None;
        }
        let index = self.next_local_uni;
        self.next_local_uni += 1;
        let id = StreamId::new(self.side, Dir::Uni, index);
        let max = self
            .peer_tp
            .as_ref()
            .map(|t| t.initial_max_stream_data_uni)
            .unwrap_or(1 << 20);
        self.streams.insert(
            id,
            StreamState {
                send: SendStream {
                    max_data: max,
                    ..Default::default()
                },
                recv: RecvStream::new(0, self.last_activity),
                bidi_credit_granted: false,
                retire_requested: false,
            },
        );
        Some(id)
    }

    /// Accept a peer-opened stream.
    pub fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        let peer_side = match self.side {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        };
        let expected = match dir {
            Dir::Bi => &mut self.next_remote_bi_expected,
            Dir::Uni => &mut self.next_remote_uni_expected,
        };
        let id = StreamId::new(peer_side, dir, *expected);
        if !self.streams.contains_key(&id) {
            return None;
        }
        *expected += 1;
        Some(id)
    }

    /// Write to a send stream.
    pub fn write_stream(&mut self, id: StreamId, data: &[u8]) -> Result<usize, WriteError> {
        let n = self.within_send_window(data.len())?;
        let st = self.streams.get_mut(&id).ok_or(WriteError::UnknownStream)?;
        let n = st.send.write(&data[..n]).map_err(|_| WriteError::Blocked)?;
        self.send_queued += n as u64;
        Ok(n)
    }

    /// [`Self::write_stream`] without the copy: what is taken of `data` is
    /// queued by reference.
    pub fn write_stream_bytes(&mut self, id: StreamId, data: Bytes) -> Result<usize, WriteError> {
        let n = self.within_send_window(data.len())?;
        let st = self.streams.get_mut(&id).ok_or(WriteError::UnknownStream)?;
        let n = st.send.write_bytes(data.slice(..n)).map_err(|_| WriteError::Blocked)?;
        self.send_queued += n as u64;
        Ok(n)
    }

    /// The send window caps what is queued but not yet sent, across all
    /// streams: a write past it is cut short like one at the peer's stream
    /// limit.
    fn within_send_window(&self, len: usize) -> Result<usize, WriteError> {
        let Some(window) = self.flow.send_window else {
            return Ok(len);
        };
        let room = usize::try_from(window.saturating_sub(self.send_queued)).unwrap_or(usize::MAX);
        if room == 0 && len > 0 {
            return Err(WriteError::Blocked);
        }
        Ok(len.min(room))
    }

    /// How much more stream `id` can usefully be given: what every limit in
    /// force leaves, being the peer's stream and connection credit and the
    /// send window, and no more than `high_water` waiting to be sent.
    pub fn send_room(&self, id: StreamId, high_water: usize) -> usize {
        let Some(send) = self.streams.get(&id).map(|st| &st.send) else {
            return 0;
        };
        if send.fin || send.reset.is_some() {
            return 0;
        }
        let mut room = (high_water as u64)
            .saturating_sub(send.queued)
            .min(send.max_data.saturating_sub(send.offset + send.queued))
            .min(self.conn_max_data.saturating_sub(self.conn_data_sent + self.send_queued));
        if let Some(window) = self.flow.send_window {
            room = room.min(window.saturating_sub(self.send_queued));
        }
        room as usize
    }

    /// The application is waiting to send on `id` and has no room: if the
    /// peer's limits are why, say so to it (STREAM_DATA_BLOCKED or
    /// DATA_BLOCKED) at the next flush.
    pub fn note_blocked(&mut self, id: StreamId) {
        if self.conn_max_data <= self.conn_data_sent + self.send_queued {
            self.conn_wants_more = true;
        }
        if let Some(st) = self.streams.get_mut(&id) {
            if st.send.max_data <= st.send.offset + st.send.queued {
                st.send.wants_more = true;
            }
        }
    }

    /// Where stream `id` has got to, for telling a peer that takes nothing
    /// from one that is slow.
    pub fn send_progress(&self, id: StreamId) -> Option<SendProgress> {
        let send = &self.streams.get(&id)?.send;
        // A stream the peer still allows data on may only be waiting its
        // turn behind others, so their progress counts for it too.
        let others = if send.max_data > send.offset {
            self.conn_data_sent
        } else {
            0
        };
        Some(SendProgress {
            queued: send.queued,
            fin: send.fin,
            marker: (send.offset, others),
        })
    }

    /// Finish a send stream.
    pub fn finish_stream(&mut self, id: StreamId) -> Result<(), ()> {
        let st = self.streams.get_mut(&id).ok_or(())?;
        st.send.finish();
        Ok(())
    }

    /// Read from a recv stream.
    pub fn read_stream(&mut self, id: StreamId, max: usize) -> Result<(Bytes, bool), ()> {
        let st = self.streams.get_mut(&id).ok_or(())?;
        let before = st.recv.consumed;
        let out = st.recv.read(max);
        self.conn_consumed += st.recv.consumed - before;
        Ok(out)
    }

    /// Abort the send side of a stream with RESET_STREAM (RFC 9000 section
    /// 3.1): queued data is dropped and the final size is what was sent.
    /// Nothing happens for an unknown stream, one already reset, or one
    /// whose FIN the peer has acknowledged.
    pub fn reset_stream(&mut self, id: StreamId, error_code: VarInt) {
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        if let Some(released) = st.send.reset(error_code.0) {
            self.send_queued = self.send_queued.saturating_sub(released);
        }
    }

    /// The driver is done with a stream: release its transport state once
    /// the wire is done with it too (queues empty, FIN or RESET_STREAM
    /// acknowledged, the peer's side finished, and no packet in flight
    /// carrying a frame for it). A send side the driver abandoned open is
    /// reset first, so the peer is not left waiting.
    pub fn retire_stream(&mut self, id: StreamId) {
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        st.retire_requested = true;
        let send_side_in_use = id.dir() == Dir::Bi || id.initiator() == self.side;
        if send_side_in_use && !st.send.fin && st.send.reset.is_none() {
            if let Some(released) = st.send.reset(0) {
                self.send_queued = self.send_queued.saturating_sub(released);
            }
        }
        if !self.try_release(id) && !self.retiring.contains(&id) {
            self.retiring.push(id);
        }
    }

    /// Release a retired stream if nothing on the wire still needs it.
    fn try_release(&mut self, id: StreamId) -> bool {
        let Some(st) = self.streams.get(&id) else {
            return true;
        };
        if !st.retire_requested {
            return false;
        }
        let we_send = id.dir() == Dir::Bi || id.initiator() == self.side;
        let peer_sends = id.dir() == Dir::Bi || id.initiator() != self.side;
        // An acknowledged FIN says nothing of the data sent before it: a
        // lost chunk still waiting to be sent again keeps the stream.
        let send_done = !we_send || st.send.reset_acked || (st.send.fin_acked && st.send.retransmit.is_empty());
        let recv = &st.recv;
        let recv_done = !peer_sends
            || recv.reset
            || (recv.fin && (recv.stop_sending.is_some() || recv.all_data_received()));
        let nothing_pending = !st.send.pending_reset && !recv.pending_stop && !recv.pending_max;
        if !(send_done && recv_done && nothing_pending) || self.loss.has_in_flight_stream(id) {
            return false;
        }
        // Whatever the application left unread is consumed as far as the
        // connection window is concerned, and a peer stream frees its
        // slot in our stream limit.
        self.maybe_grant_bidi_credit(id);
        if let Some(st) = self.streams.remove(&id) {
            self.conn_consumed += st.recv.highest.saturating_sub(st.recv.consumed);
        }
        self.retiring.retain(|r| *r != id);
        true
    }

    /// Release every retired stream the wire has finished with.
    fn release_retiring(&mut self) {
        if self.retiring.is_empty() {
            return;
        }
        let ids = self.retiring.clone();
        for id in ids {
            self.try_release(id);
        }
    }

    /// Ask the peer to stop sending on a stream with STOP_SENDING (RFC
    /// 9000 section 3.5); data already received but unread is discarded,
    /// and later data is counted for flow control but not delivered.
    /// Nothing happens once all data has arrived or the peer has reset.
    pub fn stop_stream(&mut self, id: StreamId, error_code: VarInt) {
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        let recv = &mut st.recv;
        if recv.reset || recv.stop_sending.is_some() || recv.all_data_received() || recv.window == 0 {
            return;
        }
        recv.stop_sending = Some(error_code.0);
        recv.pending_stop = true;
        recv.readable.clear();
    }

    /// Set stream priority (no-op for echo).
    pub fn set_priority(&mut self, _id: StreamId, _priority: i32) {}

    /// DATAGRAM send (RFC 9221).
    pub fn send_datagram(&mut self, payload: Bytes) -> Result<(), crate::transport::types::SendDatagramError> {
        use crate::transport::types::SendDatagramError;
        if self.local_tp.max_datagram_frame_size.is_none() {
            return Err(SendDatagramError::Disabled);
        }
        if self.peer_max_datagram == 0 {
            return Err(SendDatagramError::UnsupportedByPeer);
        }
        let len_vi = crate::transport::varint::encoded_length(payload.len() as u64);
        let encoded = 1 + len_vi + payload.len();
        if encoded as u64 > self.peer_max_datagram || !self.datagram_fits(payload.len()) {
            return Err(SendDatagramError::TooLarge);
        }
        self.datagram_tx.push_back(payload);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn is_handshake_confirmed_for_tests(&self) -> bool {
        self.loss.handshake_confirmed()
    }

    #[cfg(test)]
    pub(crate) fn key_generation_for_tests(&self) -> u64 {
        self.one_rtt.as_ref().map_or(0, |k| k.generation())
    }

    #[cfg(test)]
    pub(crate) fn path_mtu_reset_for_tests(&mut self) {
        self.path.forget_capabilities();
    }

    /// The largest datagram this connection is sending now.
    #[cfg(test)]
    pub(crate) fn datagram_size_for_tests(&self) -> usize {
        self.max_datagram_size()
    }

    /// The current path's congestion window.
    #[cfg(test)]
    pub(crate) fn congestion_window_for_tests(&self) -> u64 {
        self.path.recovery.congestion().congestion_window()
    }

    /// DATAGRAM recv.
    pub fn recv_datagram(&mut self) -> Option<Bytes> {
        self.datagram_rx.pop_front()
    }

    // ── Quinn-shaped adapters used by driver.rs ─────────────────────────

    /// Stream open/accept handle.
    pub fn streams(&mut self) -> StreamsApi<'_> {
        StreamsApi { conn: self }
    }

    /// Send half of a stream.
    pub fn send_stream(&mut self, id: StreamId) -> SendStreamApi<'_> {
        SendStreamApi { conn: self, id }
    }

    /// Receive half of a stream.
    pub fn recv_stream(&mut self, id: StreamId) -> RecvStreamApi<'_> {
        RecvStreamApi { conn: self, id }
    }

    /// DATAGRAM API.
    pub fn datagrams(&mut self) -> DatagramsApi<'_> {
        DatagramsApi { conn: self }
    }

    /// Poll transmit, coalescing up to `max_gso` same-destination datagrams for UDP GSO.
    ///
    /// When `max_gso > 1`, pending packets are padded with QUIC PADDING frames before
    /// encryption so all but the last segment share a common size. A single-segment
    /// batch returns `segment_size: None` (drivers dislike one-segment GSO).
    pub fn poll_transmit_gso(
        &mut self,
        now: Instant,
        max_gso: usize,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        if max_gso <= 1 {
            return self.poll_transmit(now, buf);
        }

        let max_udp = self.local_tp.max_udp_payload_size as usize;
        let pad_to = self.max_datagram_size().min(max_udp);
        self.batch_pad_to = Some(pad_to);
        self.flush_pending_packets(now);
        self.batch_pad_to = None;

        let (first_tx, first_data) = self.transmits.pop_front()?;
        let seg = first_data.len();
        // A packet that goes by itself is handed over; only a batch is
        // joined up.
        // A packet larger than the path is known to carry is a probe, which
        // must not set the segment size of a batch or join one.
        let size_limit = self.max_datagram_size().max(MIN_INITIAL_DATAGRAM_SIZE);
        let max_gso = if seg > size_limit { 1 } else { max_gso };
        let alone = max_gso == 1
            || self.transmits.front().is_none_or(|(next_tx, next)| {
                next_tx.destination != first_tx.destination || next_tx.ecn != first_tx.ecn || next_tx.local != first_tx.local || next.len() > seg
            });
        if alone {
            *buf = first_data;
        } else {
            buf.clear();
            buf.extend_from_slice(&first_data);
        }

        let mut count = 1usize;
        while count < max_gso {
            let Some((next_tx, next_data)) = self.transmits.front() else {
                break;
            };
            if next_tx.destination != first_tx.destination || next_tx.ecn != first_tx.ecn {
                break;
            }
            let next_len = next_data.len();
            if next_len == seg {
                let (_, data) = self.transmits.pop_front().unwrap();
                buf.extend_from_slice(&data);
                count += 1;
            } else if next_len < seg {
                // Last segment may be shorter.
                let (_, data) = self.transmits.pop_front().unwrap();
                buf.extend_from_slice(&data);
                count += 1;
                break;
            } else {
                // Larger than the first segment — leave for a later transmit.
                break;
            }
        }

        Some(Transmit {
            destination: first_tx.destination,
            ecn: first_tx.ecn,
            size: buf.len(),
            segment_size: if count > 1 { Some(seg) } else { None },
            src_ip: None,
            local: first_tx.local,
        })
    }

    /// Handle event without explicit now (uses Instant::now).
    pub fn handle_event_now(&mut self, ev: ConnectionEvent) {
        self.handle_event(Instant::now(), ev);
    }
}

/// `conn.streams()` facade.
pub struct StreamsApi<'a> {
    conn: &'a mut Connection,
}

impl StreamsApi<'_> {
    /// Open a stream.
    pub fn open(&mut self, dir: Dir) -> Option<StreamId> {
        self.conn.open(dir)
    }

    /// Accept a peer stream.
    pub fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        self.conn.accept(dir)
    }
}

/// `conn.send_stream(id)` facade.
pub struct SendStreamApi<'a> {
    conn: &'a mut Connection,
    id: StreamId,
}

impl SendStreamApi<'_> {
    /// Write bytes.
    pub fn write(&mut self, data: &[u8]) -> Result<usize, WriteError> {
        self.conn.write_stream(self.id, data)
    }

    /// Finish send half.
    pub fn finish(&mut self) -> Result<(), ()> {
        self.conn.finish_stream(self.id)
    }

    /// Reset send half.
    pub fn reset(&mut self, code: VarInt) -> Result<(), ()> {
        self.conn.reset_stream(self.id, code);
        Ok(())
    }

    /// Set priority (no-op).
    pub fn set_priority(&mut self, priority: i32) -> Result<(), ()> {
        self.conn.set_priority(self.id, priority);
        Ok(())
    }
}

/// `conn.recv_stream(id)` facade.
pub struct RecvStreamApi<'a> {
    conn: &'a mut Connection,
    id: StreamId,
}

impl RecvStreamApi<'_> {
    /// Begin reading (ordered chunks).
    pub fn read(&mut self, _ordered: bool) -> Result<StreamChunks<'_>, ()> {
        if !self.conn.streams.contains_key(&self.id) {
            return Err(());
        }
        Ok(StreamChunks { conn: &mut *self.conn, id: self.id })
    }

    /// STOP_SENDING.
    pub fn stop(&mut self, code: VarInt) -> Result<(), ()> {
        self.conn.stop_stream(self.id, code);
        Ok(())
    }
}

/// Chunks iterator matching quinn's recv read API.
pub struct StreamChunks<'a> {
    conn: &'a mut Connection,
    id: StreamId,
}

/// One stream chunk.
pub struct StreamChunk {
    /// Payload bytes.
    pub bytes: Bytes,
}

impl StreamChunks<'_> {
    /// The next chunk, of at most `max` bytes; `None` on FIN, and an error
    /// when there is nothing to read for now. What is not asked for stays
    /// in the stream, uncounted against flow control.
    pub fn next(&mut self, max: usize) -> Result<Option<StreamChunk>, ()> {
        let (data, fin) = self.conn.read_stream(self.id, max)?;
        if !data.is_empty() {
            Ok(Some(StreamChunk { bytes: data }))
        } else if fin {
            Ok(None)
        } else {
            Err(())
        }
    }

    /// Finalize read.
    pub fn finalize(self) -> Result<(), ()> {
        Ok(())
    }
}

/// `conn.datagrams()` facade.
pub struct DatagramsApi<'a> {
    conn: &'a mut Connection,
}

impl DatagramsApi<'_> {
    /// Send a DATAGRAM.
    pub fn send(
        &mut self,
        payload: Bytes,
        _drop: bool,
    ) -> Result<(), crate::transport::types::SendDatagramError> {
        self.conn.send_datagram(payload)
    }

    /// Receive a DATAGRAM.
    pub fn recv(&mut self) -> Option<Bytes> {
        self.conn.recv_datagram()
    }
}

fn space_index(id: SpaceId) -> usize {
    match id {
        SpaceId::Initial => 0,
        SpaceId::Handshake => 1,
        SpaceId::Data => 2,
    }
}

/// Convert a transport-parameter idle timeout (ms; 0 = infinite) to a [`Duration`].
fn idle_timeout_from_ms(ms: u64) -> Duration {
    if ms == 0 {
        // Effectively infinite for polling purposes.
        Duration::from_secs(365 * 24 * 3600)
    } else {
        Duration::from_millis(ms)
    }
}

/// Random PATH_CHALLENGE data (RFC 9000 section 8.2.1).
fn fresh_challenge() -> [u8; 8] {
    let mut data = [0u8; 8];
    data.copy_from_slice(ConnectionId::random(8).as_slice());
    data
}

/// Negotiate connection idle timeout: min of local and peer, treating 0 as infinite.
fn negotiate_idle_timeout(local_ms: u64, peer_ms: u64) -> Duration {
    let ms = match (local_ms, peer_ms) {
        (0, 0) => 0,
        (0, p) => p,
        (l, 0) => l,
        (l, p) => l.min(p),
    };
    idle_timeout_from_ms(ms)
}

/// Write error.
#[derive(Debug)]
pub enum WriteError {
    /// Unknown stream.
    UnknownStream,
    /// Blocked on flow control.
    Blocked,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qlog::QlogSink;
    use crate::qlog_transport::{PACKET_LOST, PACKET_SENT, RECOVERY_METRICS_UPDATED};
    use std::sync::{Arc, Mutex};
    use hopf_core::crypto::kx_policy::KxPolicy;
    use hopf_core::tls::{HandshakeMode, HandshakeRole};

    fn test_client(now: Instant) -> Connection {
        test_client_with_dcid_len(now, 8)
    }

    fn test_client_with_dcid_len(now: Instant, dcid_len: usize) -> Connection {
        let remote: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let local = ConnectionId::from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let dcid = ConnectionId::from_slice(&vec![9u8; dcid_len]);
        let hs = HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Quic,
            alpn: vec![Bytes::from_static(b"hq-interop")],
            server_name: Some("localhost".into()),
            server: None,
            kx_policy: KxPolicy::classical_only(),
            local_transport_parameters: None,
            trust_store: None,
            verify_override: None,
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: hopf_core::tls::DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        };
        let mut conn = Connection::new_client(
            now,
            remote,
            "localhost",
            hs,
            local,
            dcid,
            &[QuicVersion::V1],
            QuicVersion::V1,
            Some(65535),
            None,
            None,
            None,
            None,
            FlowControlLimits::default(),
            CongestionAlgorithm::default(),
        );
        // Drop handshake CRYPTO so flush only sees our Data packets.
        for sp in &mut conn.spaces {
            sp.crypto_pending.clear();
            sp.crypto_retransmit.clear();
            sp.pending_ack.clear();
        }
        conn.transmits.clear();
        let secrets = crate::transport::packet::protection::initial_secrets(QuicVersion::V1, &[1, 2, 3, 4]);
        conn.spaces[2].secrets = Some(secrets);
        conn.peer_max_datagram = 65535;
        conn
    }

    /// A Version Negotiation packet (RFC 9000 section 17.2.1) as a server
    /// would send it to a client whose SCID / DCID are given.
    fn version_negotiation_packet(client_scid: &[u8], client_dcid: &[u8], versions: &[u32]) -> Vec<u8> {
        let mut p = vec![0x80 | 0x2a];
        p.extend_from_slice(&0u32.to_be_bytes());
        p.push(client_scid.len() as u8);
        p.extend_from_slice(client_scid);
        p.push(client_dcid.len() as u8);
        p.extend_from_slice(client_dcid);
        for v in versions {
            p.extend_from_slice(&v.to_be_bytes());
        }
        p
    }

    fn lost_with(conn: &mut Connection) -> Option<ConnectionError> {
        while let Some(ev) = conn.poll() {
            if let Event::ConnectionLost { reason } = ev {
                return Some(reason);
            }
        }
        None
    }

    /// RFC 9000 section 14.1: a client MUST expand every datagram carrying an
    /// Initial packet to at least 1200 octets, or servers drop it. Regression:
    /// the padding used a fixed guess of the header size, which is longer than
    /// a real Initial header, so first flights were about 1180 octets.
    #[test]
    fn the_first_initial_datagram_is_at_least_1200_octets() {
        for version in [QuicVersion::V1, QuicVersion::V2] {
            for (scid_len, dcid_len) in [(8usize, 8usize), (4, 8), (20, 20), (1, 16)] {
                let mut conn = Connection::new_client(
                    Instant::now(),
                    "127.0.0.1:4433".parse().unwrap(),
                    "localhost",
                    HandshakeConfig {
                        role: HandshakeRole::Client,
                        mode: HandshakeMode::Quic,
                        alpn: vec![Bytes::from_static(b"hq-interop")],
                        kx_policy: KxPolicy::classical_only(),
                        ..Default::default()
                    },
                    ConnectionId::from_slice(&vec![1u8; scid_len]),
                    ConnectionId::from_slice(&vec![2u8; dcid_len]),
                    &[version],
                    version,
                    Some(1452),
                    None,
                    None,
                    None,
                    None,
                    FlowControlLimits::default(),
                    CongestionAlgorithm::default(),
                );
                let mut buf = Vec::new();
                conn.poll_transmit(Instant::now(), &mut buf).expect("a first flight");
                assert!(buf.len() >= 1200, "{version:?} scid {scid_len} dcid {dcid_len}: {} octets", buf.len());
                assert!(buf.len() <= 1252, "not wildly oversized: {}", buf.len());
            }
        }
    }

    /// A server whose client address counts as validated (as after a
    /// Retry), so the anti-amplification limit does not get in the way of
    /// tests about other things.
    fn test_server(version: QuicVersion, server_versions: &[QuicVersion]) -> Connection {
        let mut conn = test_server_unvalidated(version, server_versions);
        conn.path.validated = true;
        conn
    }

    /// A server accepted without a Retry: the client's address is not yet
    /// validated.
    fn test_server_unvalidated(version: QuicVersion, server_versions: &[QuicVersion]) -> Connection {
        Connection::new_server(
            Instant::now(),
            "127.0.0.1:50000".parse().unwrap(),
            HandshakeConfig {
                role: HandshakeRole::Server,
                mode: HandshakeMode::Quic,
                ..Default::default()
            },
            ConnectionId::from_slice(&[0xaa; 8]),
            ConnectionId::from_slice(&[0xbb; 8]),
            version,
            server_versions,
            ConnectionId::from_slice(&[0xcc; 8]),
            ConnectionId::from_slice(&[0xbb; 8]),
            None,
            None,
            None,
            None,
            None,
            None,
            FlowControlLimits::default(),
            CongestionAlgorithm::default(),
            true,
            None,
        )
    }

    /// Feed `conn` the peer's transport parameters as the TLS layer would.
    fn receive_peer_tp(conn: &mut Connection, tp: &TransportParameters) {
        conn.apply_tls_events(TlsBridgeEvents {
            peer_tp: Some(Bytes::from(tp.encode())),
            ..Default::default()
        });
    }

    fn tp_with(chosen: u32, available: &[u32]) -> TransportParameters {
        TransportParameters {
            version_information: Some(VersionInformation { chosen, available: available.to_vec() }),
            ..Default::default()
        }
    }

    /// The SCID of the client `test_server` accepted (RFC 9000 section 7.3:
    /// its `initial_source_connection_id` must repeat it).
    const CLIENT_SCID: [u8; 8] = [0xcc; 8];

    /// A client's transport parameters as `test_server` expects them.
    fn client_tp_with(chosen: u32, available: &[u32]) -> TransportParameters {
        TransportParameters { initial_src_cid: Some(ConnectionId::from_slice(&CLIENT_SCID)), ..tp_with(chosen, available) }
    }

    fn client_tp() -> TransportParameters {
        TransportParameters { initial_src_cid: Some(ConnectionId::from_slice(&CLIENT_SCID)), ..Default::default() }
    }

    /// The `TransportError` code a connection was closed with, if any.
    fn closed_with(conn: &mut Connection) -> Option<u64> {
        match lost_with(conn) {
            Some(ConnectionError::TransportError { code, .. }) => Some(code),
            _ => None,
        }
    }

    const V1: u32 = 1;
    const V2: u32 = 0x6b33_43cf;

    /// Decrypt a packet `conn` built, as its peer would: the long-header
    /// type (`None` for a short header) and the frames it carries.
    fn peer_decrypt(conn: &Connection, data: &[u8]) -> (Option<u8>, Vec<Frame>) {
        let peer = match conn.side {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        };
        let (ty, keys, pn_offset, len) = if data[0] & 0x80 != 0 {
            let prefix = long_header::parse_prefix(data).expect("long header");
            let keys = if prefix.packet_type == TYPE_0RTT {
                let early = conn.early_secret.as_ref().expect("0-RTT keys");
                PacketKeys::from_secret(conn.version, conn.early_aead, early.as_bytes())
            } else {
                let space = if prefix.packet_type == TYPE_INITIAL {
                    SpaceId::Initial
                } else {
                    SpaceId::Handshake
                };
                conn.space(space).keys(peer, conn.version).expect("keys").remote
            };
            let len = prefix.pn_offset + prefix.length as usize;
            (Some(prefix.packet_type), keys, prefix.pn_offset, len)
        } else {
            let keys = conn.space(SpaceId::Data).keys(peer, conn.version).expect("1-RTT keys").remote;
            (None, keys, 1 + conn.rem_cid.len(), data.len())
        };
        let mut packet = data[..len].to_vec();
        keys.protect_header(pn_offset, &mut packet, false);
        let pn_len = (packet[0] & 0x03) as usize + 1;
        let truncated = pn::read_truncated(&packet[pn_offset..pn_offset + pn_len]);
        let full_pn = pn::decode(None, truncated, pn_len);
        let header_len = pn_offset + pn_len;
        let mut payload = packet[header_len..].to_vec();
        let n = keys.decrypt(full_pn, &packet[..header_len], &mut payload).expect("decrypt");
        payload.truncate(n);
        (ty, parse_all(&payload).expect("frames"))
    }

    /// Drain `poll_transmit`, decrypting every packet as the peer would.
    fn drain_frames(conn: &mut Connection, now: Instant) -> Vec<(Option<u8>, Vec<Frame>)> {
        let mut out = Vec::new();
        let mut buf = Vec::new();
        while conn.poll_transmit(now, &mut buf).is_some() {
            out.push(peer_decrypt(conn, &buf));
        }
        out
    }

    fn carries(packets: &[(Option<u8>, Vec<Frame>)], pred: impl Fn(&Frame) -> bool) -> bool {
        packets.iter().any(|(_, frames)| frames.iter().any(&pred))
    }

    struct RecordingQlog {
        names: Arc<Mutex<Vec<String>>>,
    }

    impl QlogSink for RecordingQlog {
        fn is_qlog_enabled(&self) -> bool {
            true
        }

        fn emit_qlog(&self, _schema: &str, event_name: &str, _data_json: &str) {
            self.names.lock().unwrap().push(event_name.to_string());
        }
    }

    #[test]
    fn qlog_server_packets_emit_sent_and_received() {
        let now = Instant::now();
        let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        let names = Arc::new(Mutex::new(Vec::new()));
        server.attach_qlog(Arc::new(RecordingQlog {
            names: Arc::clone(&names),
        }));
        server.spaces[2].secrets = Some(crate::transport::packet::protection::initial_secrets(
            QuicVersion::V1,
            &[1, 2, 3, 4],
        ));
        server.handshake_done_pending = true;
        let _ = drain_frames(&mut server, now);
        let recorded = names.lock().unwrap();
        assert!(
            recorded.iter().any(|n| n == PACKET_SENT),
            "expected packet_sent, got {recorded:?}"
        );
        assert!(
            recorded.iter().any(|n| n == "quic:parameters_set"),
            "expected parameters_set, got {recorded:?}"
        );
    }

    #[test]
    fn qlog_names_a_received_0rtt_packet_as_0rtt() {
        struct Data(Arc<Mutex<Vec<String>>>);
        impl QlogSink for Data {
            fn is_qlog_enabled(&self) -> bool {
                true
            }

            fn emit_qlog(&self, _schema: &str, event_name: &str, data_json: &str) {
                if event_name == PACKET_RECEIVED {
                    self.0.lock().unwrap().push(data_json.to_string());
                }
            }
        }

        let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        let received = Arc::new(Mutex::new(Vec::new()));
        server.attach_qlog(Arc::new(Data(Arc::clone(&received))));
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        server.on_decrypted(SpaceId::Data, true, 0, &ping, Instant::now());
        let received = received.lock().unwrap();
        assert!(received[0].contains("\"0RTT\""), "{received:?}");
    }

    /// Hand `conn` a 1-RTT packet holding what `frame` writes.
    fn deliver(conn: &mut Connection, frame: impl FnOnce(&mut Vec<u8>)) {
        let mut payload = Vec::new();
        frame(&mut payload);
        conn.on_decrypted(SpaceId::Data, false, 0, &payload, Instant::now());
    }

    fn peer_stream(dir: Dir, index: u64) -> StreamId {
        StreamId::new(Side::Client, dir, index)
    }

    fn accept_all(conn: &mut Connection, dir: Dir) -> Vec<u64> {
        std::iter::from_fn(|| conn.accept(dir)).map(StreamId::index).collect()
    }

    fn opened_events(conn: &mut Connection) -> usize {
        std::iter::from_fn(|| conn.poll())
            .filter(|e| matches!(e, Event::Stream(StreamEvent::Opened { .. })))
            .count()
    }

    /// Packets may be reordered, and streams may be written in any order:
    /// every one is delivered whichever arrives first.
    #[test]
    fn a_stream_numbered_below_one_already_seen_is_not_lost() {
        let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        for index in [2u64, 0, 1] {
            deliver(&mut server, |p| writer::stream(p, peer_stream(Dir::Bi, index), 0, &[index as u8], true));
        }
        assert_eq!(accept_all(&mut server, Dir::Bi), [0, 1, 2]);
        for index in 0..3u64 {
            let mut recv = server.recv_stream(peer_stream(Dir::Bi, index));
            let chunk = recv.read(true).unwrap().next(16).unwrap().expect("its data");
            assert_eq!(chunk.bytes[..], [index as u8]);
        }
    }

    /// RFC 9000 section 3.2: opening a stream opens every lower-numbered one
    /// of its type.
    #[test]
    fn a_stream_opens_the_lower_numbered_ones_with_it() {
        let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        deliver(&mut server, |p| writer::stream(p, peer_stream(Dir::Uni, 2), 0, b"x", false));
        assert!(opened_events(&mut server) > 0);
        assert_eq!(accept_all(&mut server, Dir::Uni), [0, 1, 2]);
        assert_eq!(accept_all(&mut server, Dir::Bi), [0u64; 0]);
    }

    /// Section 3.2: RESET_STREAM, STOP_SENDING and MAX_STREAM_DATA can each
    /// be the first the receiver hears of a stream, and each opens it.
    #[test]
    fn a_control_frame_ahead_of_the_data_opens_the_stream() {
        let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        deliver(&mut server, |p| writer::reset_stream(p, peer_stream(Dir::Bi, 0), 7, 0));
        assert!(opened_events(&mut server) > 0, "a stream only reset is never offered");
        assert_eq!(server.accept(Dir::Bi).map(StreamId::index), Some(0));

        deliver(&mut server, |p| writer::stop_sending(p, peer_stream(Dir::Bi, 1), 9));
        assert_eq!(server.accept(Dir::Bi).map(StreamId::index), Some(1));
        assert!(server.write_stream(peer_stream(Dir::Bi, 1), b"unwanted").is_err(), "STOP_SENDING forgotten");

        deliver(&mut server, |p| writer::max_stream_data(p, peer_stream(Dir::Bi, 2), 5 << 20));
        assert_eq!(server.accept(Dir::Bi).map(StreamId::index), Some(2));
        assert_eq!(server.streams[&peer_stream(Dir::Bi, 2)].send.max_data, 5 << 20);
    }

    /// RFC 9000 section 4.6: a stream past the limit advertised closes the
    /// connection, whichever frame names it.
    #[test]
    fn a_stream_past_the_advertised_limit_is_refused() {
        type Write = fn(&mut Vec<u8>, StreamId);
        let both: [(&str, Write); 3] = [
            ("STREAM", |p, id| writer::stream(p, id, 0, b"x", false)),
            ("RESET_STREAM", |p, id| writer::reset_stream(p, id, 0, 0)),
            ("STREAM_DATA_BLOCKED", |p, id| writer::stream_data_blocked(p, id, 0)),
        ];
        let bi_only: [(&str, Write); 2] = [
            ("STOP_SENDING", |p, id| writer::stop_sending(p, id, 0)),
            ("MAX_STREAM_DATA", |p, id| writer::max_stream_data(p, id, 1)),
        ];
        let cases = both
            .iter()
            .flat_map(|c| [(Dir::Bi, c), (Dir::Uni, c)])
            .chain(bi_only.iter().map(|c| (Dir::Bi, c)));
        for (dir, (name, write)) in cases {
            let limit = |conn: &Connection| match dir {
                Dir::Bi => conn.local_max_streams_bidi,
                Dir::Uni => conn.local_tp.initial_max_streams_uni,
            };
            let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
            let last = limit(&server) - 1;
            deliver(&mut server, |p| write(p, peer_stream(dir, last)));
            assert!(!server.closed, "{name} {dir:?}: the last stream allowed");
            // A reset finishes the stream, which makes room for one more.
            let past = limit(&server);
            deliver(&mut server, |p| write(p, peer_stream(dir, past)));
            assert_eq!(closed_with(&mut server), Some(0x04), "{name} {dir:?}");
        }

        let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        deliver(&mut server, |p| writer::stream(p, peer_stream(Dir::Bi, 1 << 59), 0, b"x", false));
        assert_eq!(closed_with(&mut server), Some(0x04));
        assert!(server.streams.is_empty());
    }

    /// The limit follows the credit handed back as streams finish.
    #[test]
    fn a_finished_stream_makes_room_for_one_more() {
        let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        let next = server.local_tp.initial_max_streams_bidi;
        deliver(&mut server, |p| writer::stream(p, peer_stream(Dir::Bi, 0), 0, b"", true));
        deliver(&mut server, |p| writer::stream(p, peer_stream(Dir::Bi, next), 0, b"x", false));
        assert!(!server.closed);
    }

    /// Section 19.10: MAX_STREAM_DATA for a stream the peer only sends on.
    #[test]
    fn max_stream_data_for_a_receive_only_stream_is_refused() {
        let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        deliver(&mut server, |p| writer::max_stream_data(p, peer_stream(Dir::Uni, 0), 1));
        assert_eq!(closed_with(&mut server), Some(STREAM_STATE_ERROR));
    }

    /// RFC 9000 section 13.3: a lost MAX_STREAMS is sent again. Without it a
    /// peer at its limit never learns of the room.
    #[test]
    fn a_lost_max_streams_is_sent_again() {
        let now = Instant::now();
        let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        server.spaces[2].secrets = Some(crate::transport::packet::protection::initial_secrets(
            QuicVersion::V1,
            &[1, 2, 3, 4],
        ));
        server.path.recovery.congestion_mut().set_congestion_window_for_tests(u64::MAX / 2);
        deliver(&mut server, |p| writer::stream(p, peer_stream(Dir::Bi, 0), 0, b"", true));
        let max = server.local_max_streams_bidi;
        let grants = |packets: &[(Option<u8>, Vec<Frame>)]| {
            count(packets, |f| matches!(f, Frame::MaxStreamsBidi { max: m } if *m == max))
        };
        assert_eq!(grants(&drain_frames(&mut server, now)), 1);
        let granted_pn = server.space(SpaceId::Data).next_pn - 1;

        // Three more ack-eliciting packets, then an ACK of the last alone.
        for _ in 0..3 {
            server.pto_ping_pending[space_index(SpaceId::Data)] = true;
            server.flush_pending_packets(now);
        }
        let largest = server.space(SpaceId::Data).next_pn - 1;
        assert!(largest >= granted_pn + 3);
        drain_frames(&mut server, now);
        server.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest, delay: 0, ranges: vec![(largest, largest)], ecn: None },
            now + Duration::from_millis(20),
        );
        assert_eq!(grants(&drain_frames(&mut server, now)), 1, "not sent again");
    }

    /// A stream is not finished with while lost data waits to be sent again,
    /// though the FIN that followed it has been acknowledged.
    #[test]
    fn lost_data_outlives_an_acknowledged_fin() {
        let now = Instant::now();
        let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        server.spaces[2].secrets = Some(crate::transport::packet::protection::initial_secrets(
            QuicVersion::V1,
            &[1, 2, 3, 4],
        ));
        server.path.recovery.congestion_mut().set_congestion_window_for_tests(u64::MAX / 2);
        let id = peer_stream(Dir::Bi, 0);
        deliver(&mut server, |p| writer::stream(p, id, 0, b"request", true));
        server.write_stream(id, b"response").unwrap();
        drain_frames(&mut server, now);
        let data_pn = server.space(SpaceId::Data).next_pn - 1;
        server.finish_stream(id).unwrap();
        drain_frames(&mut server, now);
        let fin_pn = server.space(SpaceId::Data).next_pn - 1;
        server.retire_stream(id);

        // Two more packets, then an ACK of all but the one with the data.
        for _ in 0..2 {
            server.pto_ping_pending[space_index(SpaceId::Data)] = true;
            server.flush_pending_packets(now);
        }
        let largest = server.space(SpaceId::Data).next_pn - 1;
        assert!(largest >= data_pn + 3);
        drain_frames(&mut server, now);
        server.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest, delay: 0, ranges: vec![(fin_pn, largest)], ecn: None },
            now + Duration::from_millis(20),
        );
        let again = drain_frames(&mut server, now);
        assert!(
            carries(&again, |f| matches!(f, Frame::Stream { data, .. } if data.as_ref() == b"response")),
            "the data was dropped: {again:?}"
        );
    }

    #[test]
    fn qlog_disabled_attaches_nothing() {
        let mut client = test_client(Instant::now());
        client.attach_qlog(Arc::new(crate::qlog::NopQlogSink));
        let _ = drain_frames(&mut client, Instant::now());
    }

    #[test]
    fn qlog_loss_and_metrics_events() {
        let now = Instant::now();
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        let names = Arc::new(Mutex::new(Vec::new()));
        conn.attach_qlog(Arc::new(RecordingQlog {
            names: Arc::clone(&names),
        }));
        conn.spaces[2].secrets = Some(crate::transport::packet::protection::initial_secrets(
            QuicVersion::V1,
            &[1, 2, 3, 4],
        ));
        conn.handshake_done_pending = true;
        let first = drain_frames(&mut conn, now);
        assert!(carries(&first, |f| matches!(f, Frame::HandshakeDone)));
        for _ in 0..3 {
            conn.pto_ping_pending[space_index(SpaceId::Data)] = true;
            conn.flush_pending_packets(now);
        }
        assert_eq!(drain_frames(&mut conn, now).len(), 3);
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack {
                largest: 3,
                delay: 0,
                ranges: vec![(3, 3)],
                ecn: None,
            },
            now + Duration::from_millis(10),
        );
        let recorded = names.lock().unwrap();
        assert!(recorded.iter().any(|n| n == PACKET_LOST), "{recorded:?}");
        assert!(
            recorded.iter().any(|n| n == RECOVERY_METRICS_UPDATED),
            "{recorded:?}"
        );
    }

    /// RFC 9000 section 13.3: HANDSHAKE_DONE is sent until acknowledged.
    /// Regression: the frame was queued once with nothing to recover, so a
    /// lost packet never brought it back and the client kept its Handshake
    /// keys and retransmitting its Handshake flight.
    #[test]
    fn handshake_done_is_sent_again_when_its_packet_is_lost() {
        let now = Instant::now();
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        conn.spaces[2].secrets = Some(crate::transport::packet::protection::initial_secrets(QuicVersion::V1, &[1, 2, 3, 4]));
        conn.handshake_done_pending = true;
        let first = drain_frames(&mut conn, now);
        assert!(carries(&first, |f| matches!(f, Frame::HandshakeDone)), "HANDSHAKE_DONE sent once");
        // Three more ack-eliciting packets (pn 1..=3), then an ACK of pn 3
        // alone: pn 0 is K_PACKET_THRESHOLD below it and declared lost.
        for _ in 0..3 {
            conn.pto_ping_pending[space_index(SpaceId::Data)] = true;
            conn.flush_pending_packets(now);
        }
        assert_eq!(drain_frames(&mut conn, now).len(), 3);
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest: 3, delay: 0, ranges: vec![(3, 3)], ecn: None },
            now + Duration::from_millis(10),
        );
        let again = drain_frames(&mut conn, now + Duration::from_millis(10));
        assert!(
            carries(&again, |f| matches!(f, Frame::HandshakeDone)),
            "lost HANDSHAKE_DONE was not sent again: {again:?}"
        );
    }

    /// RFC 9369 section 4: every v2-capable endpoint sends version_information.
    /// A client lists only its chosen version as available (compatible version
    /// negotiation off); a server lists its whole deployment.
    #[test]
    fn both_roles_send_version_information() {
        let client = versioned_client(Instant::now(), &[QuicVersion::V2, QuicVersion::V1]);
        assert_eq!(client.local_tp.version_information, Some(VersionInformation { chosen: V1, available: vec![V1] }));
        let mut v2_client = Connection::new_client(
            Instant::now(),
            "127.0.0.1:4433".parse().unwrap(),
            "localhost",
            HandshakeConfig { role: HandshakeRole::Client, mode: HandshakeMode::Quic, ..Default::default() },
            ConnectionId::from_slice(&[1; 8]),
            ConnectionId::from_slice(&[2; 8]),
            &[QuicVersion::V2, QuicVersion::V1],
            QuicVersion::V2,
            None,
            None,
            None,
            None,
            None,
            FlowControlLimits::default(),
            CongestionAlgorithm::default(),
        );
        assert_eq!(v2_client.local_tp.version_information, Some(VersionInformation { chosen: V2, available: vec![V2] }));
        let _ = &mut v2_client;

        let server = test_server(QuicVersion::V1, &[QuicVersion::V2, QuicVersion::V1]);
        assert_eq!(server.local_tp.version_information, Some(VersionInformation { chosen: V1, available: vec![V2, V1] }));
    }

    #[test]
    fn client_accepts_consistent_server_version_information() {
        let mut conn = versioned_client(Instant::now(), &[QuicVersion::V1]);
        receive_peer_tp(&mut conn, &tp_with(V1, &[V1, V2]));
        assert_eq!(closed_with(&mut conn), None);
        // Absent is allowed when the client did not react to Version Negotiation.
        let mut conn = versioned_client(Instant::now(), &[QuicVersion::V1]);
        receive_peer_tp(&mut conn, &TransportParameters::default());
        assert_eq!(closed_with(&mut conn), None);
    }

    /// RFC 9368 section 4: the server's Chosen Version must be the version in
    /// use; anything else is a version negotiation error.
    #[test]
    fn client_closes_when_the_servers_chosen_version_is_not_the_one_in_use() {
        let mut conn = versioned_client(Instant::now(), &[QuicVersion::V1, QuicVersion::V2]);
        receive_peer_tp(&mut conn, &tp_with(V2, &[V1, V2]));
        assert_eq!(closed_with(&mut conn), Some(VERSION_NEGOTIATION_ERROR));
        assert!(conn.closed);
    }

    #[test]
    fn client_closes_on_malformed_version_information() {
        let mut conn = versioned_client(Instant::now(), &[QuicVersion::V1]);
        // (decode sets the flag; feed it through the wire form instead.)
        let mut raw = TransportParameters::default().encode();
        varint::encode(0x11, &mut raw);
        varint::encode(3, &mut raw);
        raw.extend_from_slice(&[0, 0, 1]);
        conn.apply_tls_events(TlsBridgeEvents { peer_tp: Some(Bytes::from(raw)), ..Default::default() });
        assert_eq!(closed_with(&mut conn), Some(TRANSPORT_PARAMETER_ERROR));
    }

    /// A client that restarted after Version Negotiation must not complete a
    /// handshake without the server's version information (RFC 9368 section 4).
    #[test]
    fn a_restarted_client_requires_the_servers_version_information() {
        let mut conn = versioned_client(Instant::now(), &[QuicVersion::V2, QuicVersion::V1]);
        conn.version = QuicVersion::V1;
        conn.reacted_to_version_negotiation = true;
        receive_peer_tp(&mut conn, &TransportParameters::default());
        assert_eq!(closed_with(&mut conn), Some(VERSION_NEGOTIATION_ERROR));
    }

    /// The downgrade check: steered to v1 by a Version Negotiation packet, the
    /// client learns from the server's own list whether v2 was on offer.
    #[test]
    fn a_restarted_client_detects_a_forged_downgrade() {
        let steered = |available: &[u32]| {
            let mut conn = versioned_client(Instant::now(), &[QuicVersion::V2, QuicVersion::V1]);
            conn.version = QuicVersion::V1;
            conn.reacted_to_version_negotiation = true;
            receive_peer_tp(&mut conn, &tp_with(V1, available));
            closed_with(&mut conn)
        };
        assert_eq!(steered(&[V1]), None, "a genuinely v1-only server");
        assert_eq!(steered(&[V1, V2]), Some(VERSION_NEGOTIATION_ERROR), "the server also speaks v2: downgrade");
        assert_eq!(steered(&[]), Some(VERSION_NEGOTIATION_ERROR), "an empty list never validates");
    }

    #[test]
    fn server_accepts_consistent_client_version_information() {
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1, QuicVersion::V2]);
        receive_peer_tp(&mut conn, &client_tp_with(V1, &[V1]));
        assert_eq!(closed_with(&mut conn), None);
        // A missing parameter is tolerated by a server.
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1, QuicVersion::V2]);
        receive_peer_tp(&mut conn, &client_tp());
        assert_eq!(closed_with(&mut conn), None);
    }

    /// RFC 9368 section 4: the client's Chosen Version must match the
    /// version its first flight used; and it must appear in its own list.
    #[test]
    fn server_closes_on_inconsistent_client_version_information() {
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1, QuicVersion::V2]);
        receive_peer_tp(&mut conn, &client_tp_with(V2, &[V2]));
        assert_eq!(closed_with(&mut conn), Some(VERSION_NEGOTIATION_ERROR), "chosen differs from the version in use");

        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1, QuicVersion::V2]);
        receive_peer_tp(&mut conn, &client_tp_with(V1, &[V2]));
        assert_eq!(closed_with(&mut conn), Some(TRANSPORT_PARAMETER_ERROR), "chosen not among available");

        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1, QuicVersion::V2]);
        let mut raw = client_tp().encode();
        varint::encode(0x11, &mut raw);
        varint::encode(4, &mut raw);
        raw.extend_from_slice(&[0, 0, 0, 0]);
        conn.apply_tls_events(TlsBridgeEvents { peer_tp: Some(Bytes::from(raw)), ..Default::default() });
        assert_eq!(closed_with(&mut conn), Some(TRANSPORT_PARAMETER_ERROR), "zero chosen version");
    }

    /// A client that speaks `versions` (first = first flight), as the endpoint
    /// builds it.
    fn versioned_client(now: Instant, versions: &[QuicVersion]) -> Connection {
        let mut conn = test_client(now);
        conn.version = versions[0];
        conn.client_versions = versions.to_vec();
        conn
    }

    fn first_initial_version(conn: &mut Connection, now: Instant) -> Option<u32> {
        let mut buf = Vec::new();
        conn.poll_transmit(now, &mut buf)?;
        (buf.len() >= 5 && buf[0] & 0x80 != 0).then(|| u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]))
    }

    /// RFC 9000 section 6.2: a client that speaks several versions restarts
    /// in the first the server offers, instead of abandoning the attempt.
    #[test]
    fn client_restarts_in_a_mutually_supported_version_after_version_negotiation() {
        let now = Instant::now();
        let mut conn = versioned_client(now, &[QuicVersion::V2, QuicVersion::V1]);
        let old_dcid = conn.initial_dcid.clone();
        let vn = version_negotiation_packet(conn.local_cid.as_slice(), old_dcid.as_slice(), &[0xff00_0020, 1]);
        conn.handle_packet(now, &vn);
        assert!(lost_with(&mut conn).is_none(), "not abandoned");
        assert!(!conn.closed);
        assert_eq!(conn.version, QuicVersion::V1);
        assert_ne!(conn.initial_dcid, old_dcid, "a fresh first flight uses a new destination CID");
        // Its Initial keys are the version 1 ones for the new DCID, and the
        // first datagram out is a version 1 Initial.
        assert_eq!(first_initial_version(&mut conn, now), Some(1));
    }

    /// What was set on a connection after it was built survives the restart.
    /// Regression: path MTU discovery came back on, and the qlog trace
    /// stopped at the Version Negotiation packet.
    #[test]
    fn a_restart_keeps_the_connections_settings() {
        let now = Instant::now();
        let mut conn = versioned_client(now, &[QuicVersion::V2, QuicVersion::V1]);
        let names = Arc::new(Mutex::new(Vec::new()));
        conn.set_path_mtu_discovery(false);
        conn.set_key_update_interval(Some(7));
        conn.attach_qlog(Arc::new(RecordingQlog { names: names.clone() }));
        let vn = version_negotiation_packet(conn.local_cid.as_slice(), conn.initial_dcid.as_slice(), &[1]);
        names.lock().unwrap().clear();
        conn.handle_packet(now, &vn);
        assert_eq!(conn.version, QuicVersion::V1, "restarted");

        assert!(!conn.mtu_discovery, "path MTU discovery came back on");
        assert_eq!(conn.key_update_interval, Some(7));
        assert!(first_initial_version(&mut conn, now).is_some());
        let names = names.lock().unwrap();
        assert!(names.iter().any(|n| n == PACKET_SENT), "the trace stopped: {names:?}");
    }

    /// The restart is single-shot: the version negotiation reply to the new
    /// attempt is ignored (RFC 9368 section 4), so a forged follow-up cannot
    /// bounce the client around.
    #[test]
    fn a_restarted_client_ignores_further_version_negotiation() {
        let now = Instant::now();
        let mut conn = versioned_client(now, &[QuicVersion::V2, QuicVersion::V1]);
        let vn = version_negotiation_packet(conn.local_cid.as_slice(), conn.initial_dcid.as_slice(), &[1]);
        conn.handle_packet(now, &vn);
        assert_eq!(conn.version, QuicVersion::V1);
        let again = version_negotiation_packet(conn.local_cid.as_slice(), conn.initial_dcid.as_slice(), &[QuicVersion::V2.wire()]);
        conn.handle_packet(now, &again);
        assert_eq!(conn.version, QuicVersion::V1);
        assert!(!conn.closed);
    }

    #[test]
    fn client_abandons_when_the_server_offers_none_of_its_versions() {
        let now = Instant::now();
        let mut conn = versioned_client(now, &[QuicVersion::V2]);
        let vn = version_negotiation_packet(conn.local_cid.as_slice(), conn.initial_dcid.as_slice(), &[1, 0xff00_0020]);
        conn.handle_packet(now, &vn);
        assert!(matches!(lost_with(&mut conn), Some(ConnectionError::VersionMismatch)));
    }

    /// A packet listing the version the client used is bogus whichever
    /// version that is (RFC 9000 section 6.2).
    #[test]
    fn client_discards_version_negotiation_listing_the_version_it_used() {
        let now = Instant::now();
        let mut conn = versioned_client(now, &[QuicVersion::V2, QuicVersion::V1]);
        let vn = version_negotiation_packet(conn.local_cid.as_slice(), conn.initial_dcid.as_slice(), &[QuicVersion::V2.wire(), 1]);
        conn.handle_packet(now, &vn);
        assert_eq!(conn.version, QuicVersion::V2);
        assert!(!conn.closed);
    }

    /// RFC 9000 section 6.2: a client that supports only version 1 abandons
    /// the attempt when the server offers no version it speaks.
    #[test]
    fn client_abandons_the_attempt_on_version_negotiation_offering_nothing_usable() {
        let mut conn = test_client(Instant::now());
        let vn = version_negotiation_packet(&[1, 2, 3, 4, 5, 6, 7, 8], &[9u8; 8], &[0xff00_0020, 0x6b33_43cf]);
        conn.handle_packet(Instant::now(), &vn);
        assert!(matches!(lost_with(&mut conn), Some(ConnectionError::VersionMismatch)));
        assert!(conn.closed);
    }

    /// A Version Negotiation packet listing the version the client already
    /// chose is bogus (RFC 9000 section 6.2) and must be discarded.
    #[test]
    fn client_discards_version_negotiation_that_lists_its_own_version() {
        let mut conn = test_client(Instant::now());
        let vn = version_negotiation_packet(&[1, 2, 3, 4, 5, 6, 7, 8], &[9u8; 8], &[0xff00_0020, QuicVersion::V1.wire()]);
        conn.handle_packet(Instant::now(), &vn);
        assert!(lost_with(&mut conn).is_none());
        assert!(!conn.closed);
    }

    /// Off-path attackers can't guess our connection IDs: the echoed IDs
    /// must match what we sent.
    #[test]
    fn client_discards_version_negotiation_with_wrong_connection_ids() {
        for (scid, dcid) in [([1u8, 2, 3, 4, 5, 6, 7, 9], [9u8; 8]), ([1, 2, 3, 4, 5, 6, 7, 8], [7u8; 8])] {
            let mut conn = test_client(Instant::now());
            let vn = version_negotiation_packet(&scid, &dcid, &[0xff00_0020]);
            conn.handle_packet(Instant::now(), &vn);
            assert!(lost_with(&mut conn).is_none(), "{scid:?} {dcid:?}");
            assert!(!conn.closed);
        }
    }

    /// Once the client has processed any other server packet (here a Retry),
    /// a later Version Negotiation packet must be ignored.
    #[test]
    fn client_discards_version_negotiation_after_processing_another_packet() {
        let mut conn = test_client(Instant::now());
        conn.retry_processed = true;
        let vn = version_negotiation_packet(&[1, 2, 3, 4, 5, 6, 7, 8], &[9u8; 8], &[0xff00_0020]);
        conn.handle_packet(Instant::now(), &vn);
        assert!(lost_with(&mut conn).is_none());
        assert!(!conn.closed);
    }

    /// A truncated or list-less Version Negotiation packet is just dropped.
    #[test]
    fn malformed_version_negotiation_is_ignored() {
        for len in [7usize, 12, 24] {
            let mut conn = test_client(Instant::now());
            let mut vn = version_negotiation_packet(&[1, 2, 3, 4, 5, 6, 7, 8], &[9u8; 8], &[0xff00_0020]);
            vn.truncate(len.min(vn.len() - 1));
            conn.handle_packet(Instant::now(), &vn);
            assert!(lost_with(&mut conn).is_none(), "len {len}");
        }
    }

    #[test]
    fn poll_transmit_gso_coalesces_padded_data_packets() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.send_datagram(Bytes::from_static(b"aaa")).unwrap();
        conn.send_datagram(Bytes::from_static(b"bbb")).unwrap();

        let mut buf = Vec::new();
        let tx = conn
            .poll_transmit_gso(now, 16, &mut buf)
            .expect("gso transmit");
        let seg = tx.segment_size.expect("multi-segment GSO");
        assert_eq!(seg, 1200);
        assert_eq!(buf.len(), 2 * seg);
        assert_eq!(tx.size, buf.len());

        // Single leftover should not advertise GSO.
        assert!(conn.poll_transmit_gso(now, 16, &mut buf).is_none());
    }

    /// Batching needs data packets of one size; a control packet queued in
    /// the same flush keeps its own.
    #[test]
    fn poll_transmit_gso_does_not_pad_control_packets() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        // The peer's connection limit leaves ten bytes to send, then a
        // DATA_BLOCKED to report it.
        conn.conn_max_data = 10;
        conn.write_stream(id, &[0xab; 100]).unwrap();

        let mut buf = Vec::new();
        let tx = conn.poll_transmit_gso(now, 16, &mut buf).expect("gso transmit");
        assert_eq!(tx.segment_size, Some(1200), "the data packet is padded");
        assert!(buf.len() < 1300, "DATA_BLOCKED padded: {} bytes sent", buf.len());

        // A control packet with no data beside it.
        conn.pto_ping_pending[space_index(SpaceId::Data)] = true;
        conn.poll_transmit_gso(now, 16, &mut buf).expect("ping");
        assert!(buf.len() < 100, "PING padded to {} bytes", buf.len());
    }

    fn ping_payload() -> Vec<u8> {
        let mut payload = Vec::new();
        writer::ping(&mut payload);
        payload
    }

    fn confirmed_client(now: Instant) -> Connection {
        let mut conn = test_client(now);
        conn.loss.set_handshake_confirmed(true);
        conn
    }

    fn is_ack(frame: &Frame) -> bool {
        matches!(frame, Frame::Ack { .. })
    }

    /// RFC 9000 sections 13.2.1 and 13.2.2: one ack-eliciting packet is
    /// acknowledged within max_ack_delay, a second one at once.
    #[test]
    fn ack_waits_for_a_second_packet_or_max_ack_delay() {
        let now = Instant::now();
        let mut conn = confirmed_client(now);
        let delay = Duration::from_millis(conn.local_tp.max_ack_delay);

        conn.on_decrypted(SpaceId::Data, false, 0, &ping_payload(), now);
        assert!(!carries(&drain_frames(&mut conn, now), is_ack), "acknowledged at once");
        assert!(conn.poll_timeout().is_some_and(|t| t <= now + delay), "no acknowledgement timer");
        conn.handle_timeout(now + delay);
        assert!(carries(&drain_frames(&mut conn, now + delay), is_ack), "not acknowledged in time");

        let later = now + delay * 2;
        conn.on_decrypted(SpaceId::Data, false, 1, &ping_payload(), later);
        assert!(!carries(&drain_frames(&mut conn, later), is_ack));
        conn.on_decrypted(SpaceId::Data, false, 2, &ping_payload(), later);
        assert!(carries(&drain_frames(&mut conn, later), is_ack), "second packet not acknowledged");
    }

    /// RFC 9000 section 13.2.1: a gap or a late packet tells the peer about
    /// loss or reordering, so it is acknowledged at once.
    #[test]
    fn ack_is_immediate_out_of_order() {
        let now = Instant::now();
        let mut conn = confirmed_client(now);
        conn.on_decrypted(SpaceId::Data, false, 3, &ping_payload(), now);
        assert!(carries(&drain_frames(&mut conn, now), is_ack), "a gap");
        conn.on_decrypted(SpaceId::Data, false, 1, &ping_payload(), now);
        assert!(carries(&drain_frames(&mut conn, now), is_ack), "a late packet");
    }

    /// The STREAM packet that reaches the peer's limit says so itself.
    #[test]
    fn stream_data_blocked_travels_with_the_data() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        conn.streams.get_mut(&id).unwrap().send.max_data = 10;
        conn.write_stream(id, &[0xab; 100]).unwrap();
        conn.flush_pending_packets(now);

        let packets = drain_frames(&mut conn, now);
        assert_eq!(packets.len(), 1, "{packets:?}");
        assert!(carries(&packets, |f| matches!(f, Frame::Stream { .. })), "{packets:?}");
        assert!(carries(&packets, |f| matches!(f, Frame::StreamDataBlocked { max: 10, .. })), "{packets:?}");
    }

    #[test]
    fn poll_transmit_keeps_segment_size_none() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.send_datagram(Bytes::from_static(b"x")).unwrap();
        let mut buf = Vec::new();
        let tx = conn.poll_transmit(now, &mut buf).expect("one datagram");
        assert!(tx.segment_size.is_none());
        assert_eq!(tx.size, buf.len());
        assert!(buf.len() < 1200); // not GSO-padded
    }

    #[test]
    fn reject_requeues_0rtt_stream_for_1rtt_retransmit() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.early_secret = Some(TrafficSecret::from_bytes([0x42; 32]));
        let id = conn.open_bi().expect("stream");
        conn.pending_0rtt_retransmit.push(Sent0Rtt {
            packet_number: 0,
            id,
            offset: 0,
            data: Bytes::from_static(b"early-payload"),
            fin: false,
        });
        let events = crate::transport::tls_bridge::TlsBridgeEvents {
            early_data_accepted: Some(false),
            ..Default::default()
        };
        conn.apply_tls_events(events);
        assert!(conn.early_secret.is_none());
        assert!(conn.pending_0rtt_retransmit.is_empty());
        let st = conn.streams.get(&id).unwrap();
        assert_eq!(st.send.retransmit.len(), 1);
        assert_eq!(&st.send.retransmit[0].1[..], b"early-payload");
    }

    /// RFC 9000 section 17.2.5.2: a client may send 0-RTT again after a
    /// Retry, to the Retry's connection ID. Regression: data sent as 0-RTT
    /// before the Retry (which the server discarded along with the
    /// connection) was only noticed as lost after the handshake and then
    /// went out at 1-RTT, and its packets kept counting against the window.
    #[test]
    fn zero_rtt_data_is_resent_as_zero_rtt_after_a_retry() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.spaces[2].secrets = None;
        conn.early_secret = Some(TrafficSecret::from_bytes([0x42; 32]));
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, b"early-payload").unwrap();
        let is_early_payload = |f: &Frame| {
            matches!(f, Frame::Stream { id: sid, offset: 0, data, .. } if *sid == id && &data[..] == b"early-payload")
        };
        let before = drain_frames(&mut conn, now);
        assert!(before.iter().any(|(ty, fr)| *ty == Some(TYPE_0RTT) && fr.iter().any(is_early_payload)));
        assert!(conn.path.recovery.congestion().bytes_in_flight() > 0);

        let retry_scid = ConnectionId::from_slice(&[0x5a; 8]);
        let retry = retry::build_packet(
            QuicVersion::V1,
            &conn.local_cid,
            &retry_scid,
            conn.initial_dcid.as_slice(),
            b"token",
        );
        conn.handle_packet(now, &retry);
        assert!(conn.retry_processed);

        let mut buf = Vec::new();
        let mut sent_after = 0usize;
        let mut after = Vec::new();
        while let Some(tx) = conn.poll_transmit(now, &mut buf) {
            sent_after += tx.size;
            after.push(peer_decrypt(&conn, &buf));
        }
        assert!(
            after.iter().any(|(ty, fr)| *ty == Some(TYPE_0RTT) && fr.iter().any(is_early_payload)),
            "stream data not resent as 0-RTT after the Retry: {after:?}"
        );
        // Only the packets sent after the Retry are still in flight.
        assert_eq!(conn.path.recovery.congestion().bytes_in_flight(), sent_after as u64);
    }

    /// RFC 9002 section 7.8: an acknowledgement must not grow the window
    /// while the sender is application-limited. Regression: the flag was
    /// hard-coded false, so the window grew on every acknowledgement.
    #[test]
    fn ack_of_app_limited_data_does_not_grow_the_window() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, b"tiny").unwrap();
        assert_eq!(drain_lens(&mut conn, now).len(), 1);
        let before = conn.path.recovery.congestion().congestion_window();
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest: 0, delay: 0, ranges: vec![(0, 0)], ecn: None },
            now + Duration::from_millis(20),
        );
        let after = conn.path.recovery.congestion().congestion_window();
        assert_eq!(after, before, "window grew from {before} to {after} while app-limited");
    }

    /// The other half of section 7.8: when the window itself held stream
    /// data back, the acknowledgement grows it.
    #[test]
    fn ack_of_window_limited_data_grows_the_window() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        conn.streams.get_mut(&id).unwrap().send.max_data = u64::MAX;
        conn.write_stream(id, &vec![0xab; 200_000]).unwrap();
        assert!(drain_lens(&mut conn, now).len() > 4);
        let before = conn.path.recovery.congestion().congestion_window();
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest: 0, delay: 0, ranges: vec![(0, 0)], ecn: None },
            now + Duration::from_millis(20),
        );
        assert!(conn.path.recovery.congestion().congestion_window() > before);
    }

    /// RFC 9002 section 6.2.4: a Probe Timeout probe carries unacknowledged
    /// data. Regression: it was a bare PING, so each loss cost an extra
    /// round trip before the data went out again, and a peer that never
    /// acknowledged anything never saw the data a second time.
    #[test]
    fn pto_probe_repeats_the_unacknowledged_crypto_data() {
        let now = Instant::now();
        let mut conn = Connection::new_client(
            now,
            "127.0.0.1:4433".parse().unwrap(),
            "localhost",
            HandshakeConfig {
                role: HandshakeRole::Client,
                mode: HandshakeMode::Quic,
                alpn: vec![Bytes::from_static(b"hq-interop")],
                kx_policy: KxPolicy::classical_only(),
                ..Default::default()
            },
            ConnectionId::from_slice(&[1; 8]),
            ConnectionId::from_slice(&[2; 8]),
            &[QuicVersion::V1],
            QuicVersion::V1,
            None,
            None,
            None,
            None,
            None,
            FlowControlLimits::default(),
            CongestionAlgorithm::default(),
        );
        let first = drain_frames(&mut conn, now);
        assert!(carries(&first, |f| matches!(f, Frame::Crypto { .. })), "first flight");
        // No reply: past the PTO the probe must carry the ClientHello again.
        let later = now + Duration::from_secs(2);
        conn.handle_timeout(later);
        let probe = drain_frames(&mut conn, later);
        assert!(!probe.is_empty(), "no probe was sent");
        assert!(
            probe.iter().any(|(ty, fr)| *ty == Some(TYPE_INITIAL) && fr.iter().any(|f| matches!(f, Frame::Crypto { offset: 0, .. }))),
            "probe does not repeat the CRYPTO data: {probe:?}"
        );
    }

    /// RFC 9002 section 6.2.4: a probe sent while the handshake is under way
    /// is two datagrams, so that one loss does not cost another, longer
    /// timeout: every doubling of the timeout is a wait of seconds, and at 30%
    /// loss four in a row are lost often enough to stall a handshake for
    /// longer than a peer waits for it.
    #[test]
    fn a_handshake_probe_is_two_datagrams() {
        let now = Instant::now();
        let mut conn = Connection::new_client(
            now,
            "127.0.0.1:4433".parse().unwrap(),
            "localhost",
            HandshakeConfig {
                role: HandshakeRole::Client,
                mode: HandshakeMode::Quic,
                alpn: vec![Bytes::from_static(b"hq-interop")],
                kx_policy: KxPolicy::classical_only(),
                ..Default::default()
            },
            ConnectionId::from_slice(&[1; 8]),
            ConnectionId::from_slice(&[2; 8]),
            &[QuicVersion::V1],
            QuicVersion::V1,
            None,
            None,
            None,
            None,
            None,
            FlowControlLimits::default(),
            CongestionAlgorithm::default(),
        );
        let first = drain_frames(&mut conn, now);
        assert!(carries(&first, |f| matches!(f, Frame::Crypto { .. })), "first flight");
        let later = now + Duration::from_secs(2);
        conn.handle_timeout(later);
        let probe = drain_frames(&mut conn, later);
        let copies = probe
            .iter()
            .filter(|(ty, fr)| *ty == Some(TYPE_INITIAL) && fr.iter().any(|f| matches!(f, Frame::Crypto { offset: 0, .. })))
            .count();
        assert_eq!(copies, 2, "the probe was {copies} datagram(s) carrying the ClientHello: {probe:?}");
    }

    /// RFC 9002 section 7.5: the one packet a Probe Timeout sends may exceed
    /// the congestion window, and it repeats the oldest 1-RTT data.
    #[test]
    fn pto_probe_repeats_the_oldest_stream_data_past_a_full_window() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.loss.set_handshake_confirmed(true);
        conn.handshake_done = true;
        let id = conn.open_bi().expect("stream");
        conn.streams.get_mut(&id).unwrap().send.max_data = u64::MAX;
        conn.write_stream(id, &vec![0xab; 200_000]).unwrap();
        assert!(drain_lens(&mut conn, now).len() > 4);
        assert!(!conn.path.recovery.congestion().can_send(MAX_DATAGRAM_SIZE), "window is full");
        let later = now + Duration::from_secs(2);
        conn.handle_timeout(later);
        let probe = drain_frames(&mut conn, later);
        assert_eq!(probe.len(), 1, "exactly one probe packet: {probe:?}");
        assert!(
            probe[0].1.iter().any(|f| matches!(f, Frame::Stream { id: sid, offset: 0, .. } if *sid == id)),
            "probe does not repeat the oldest stream data: {probe:?}"
        );
    }

    /// A server Initial (RFC 9000 section 17.2.2) addressed to `conn` with
    /// Source Connection ID `scid`, carrying `payload` under the Initial
    /// keys `conn` currently expects.
    fn server_initial(conn: &Connection, scid: &[u8], pn: u64, payload: &[u8]) -> Vec<u8> {
        let keys = conn.space(SpaceId::Initial).keys(Side::Server, conn.version).expect("Initial keys").local;
        let mut body = payload.to_vec();
        writer::pad_to(&mut body, 32);
        let pn_len = 1;
        let header = long_header::build_initial(
            conn.version,
            &conn.local_cid,
            &ConnectionId::from_slice(scid),
            &[],
            pn,
            pn_len,
            body.len() + keys.tag_len(),
        );
        let pn_offset = header.len() - pn_len;
        keys.encrypt(pn, &header, &mut body);
        let mut packet = header;
        packet.append(&mut body);
        keys.protect_header(pn_offset, &mut packet, true);
        packet
    }

    fn ack_only() -> Vec<u8> {
        let mut p = Vec::new();
        writer::ack_single(&mut p, 0);
        p
    }

    /// A CRYPTO frame beyond the next expected offset: settles the server's
    /// connection ID without feeding anything to TLS.
    fn crypto_ahead() -> Vec<u8> {
        let mut p = Vec::new();
        writer::crypto(&mut p, 100, b"later");
        p
    }

    /// The DCID of the next packet `conn` sends.
    fn next_dcid(conn: &mut Connection, now: Instant) -> ConnectionId {
        let mut buf = Vec::new();
        conn.poll_transmit(now, &mut buf).expect("a packet");
        long_header::parse_prefix(&buf).expect("long header").dst_cid
    }

    /// RFC 9000 section 7.2: the server's connection ID is the Source
    /// Connection ID of its Initial packets, settled by the first one that
    /// carries CRYPTO data. An acknowledgement-only Initial that comes first
    /// (a server holding half a ClientHello has been seen to echo the
    /// client's own first DCID as its source) is provisional.
    #[test]
    fn client_settles_on_the_scid_of_the_servers_first_crypto_initial() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let bogus = [0x9; 8];
        let real = [0xee; 8];
        let p0 = server_initial(&conn, &bogus, 0, &ack_only());
        conn.handle_packet(now, &p0);
        assert!(conn.peer_initial_scid.is_none(), "an ACK-only Initial does not settle");
        let p1 = server_initial(&conn, &real, 1, &crypto_ahead());
        conn.handle_packet(now, &p1);
        assert_eq!(conn.rem_cid, ConnectionId::from_slice(&real));
        assert_eq!(conn.peer_initial_scid, Some(ConnectionId::from_slice(&real)));
        assert_eq!(next_dcid(&mut conn, now), ConnectionId::from_slice(&real));
    }

    /// Once settled, an Initial with another Source Connection ID is not
    /// this server's and is discarded. Regression: every decrypted
    /// long-header packet moved the peer connection ID.
    #[test]
    fn client_keeps_the_settled_scid_against_later_initials() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let real = [0xee; 8];
        let p0 = server_initial(&conn, &real, 0, &crypto_ahead());
        conn.handle_packet(now, &p0);
        assert_eq!(next_dcid(&mut conn, now), ConnectionId::from_slice(&real));
        let p1 = server_initial(&conn, &[0x77; 8], 1, &crypto_ahead());
        conn.handle_packet(now, &p1);
        assert_eq!(conn.rem_cid, ConnectionId::from_slice(&real), "a later Initial moved the connection ID");
        assert_eq!(conn.spaces[0].largest_received, Some(0), "the stray Initial was processed");
    }

    /// RFC 9000 section 7.3: the server's initial_source_connection_id must
    /// repeat the settled Source Connection ID, and
    /// retry_source_connection_id is present exactly when a Retry was.
    #[test]
    fn client_closes_on_mismatched_connection_id_transport_parameters() {
        let now = Instant::now();
        let real = [0xee; 8];
        let settled = |now| {
            let mut conn = test_client(now);
            let p0 = server_initial(&conn, &real, 0, &crypto_ahead());
            conn.handle_packet(now, &p0);
            conn
        };
        let mut conn = settled(now);
        receive_peer_tp(&mut conn, &TransportParameters { initial_src_cid: Some(ConnectionId::from_slice(&real)), ..Default::default() });
        assert_eq!(closed_with(&mut conn), None, "matching initial_source_connection_id");

        let mut conn = settled(now);
        receive_peer_tp(&mut conn, &TransportParameters { initial_src_cid: Some(ConnectionId::from_slice(&[0x77; 8])), ..Default::default() });
        assert_eq!(closed_with(&mut conn), Some(TRANSPORT_PARAMETER_ERROR), "initial_source_connection_id mismatch");

        let mut conn = settled(now);
        receive_peer_tp(&mut conn, &TransportParameters { initial_src_cid: None, ..Default::default() });
        assert_eq!(closed_with(&mut conn), Some(TRANSPORT_PARAMETER_ERROR), "initial_source_connection_id missing");

        let mut conn = settled(now);
        receive_peer_tp(&mut conn, &TransportParameters {
            initial_src_cid: Some(ConnectionId::from_slice(&real)),
            retry_src_cid: Some(ConnectionId::from_slice(&[0x5a; 8])),
            ..Default::default()
        });
        assert_eq!(closed_with(&mut conn), Some(TRANSPORT_PARAMETER_ERROR), "retry_source_connection_id without a Retry");
    }

    /// RFC 9000 section 7.3: the client's initial_source_connection_id must
    /// repeat the Source Connection ID of its first Initial.
    #[test]
    fn server_closes_on_mismatched_initial_source_connection_id() {
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        receive_peer_tp(&mut conn, &TransportParameters { initial_src_cid: Some(ConnectionId::from_slice(&[0x77; 8])), ..Default::default() });
        assert_eq!(closed_with(&mut conn), Some(TRANSPORT_PARAMETER_ERROR), "mismatch");
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        receive_peer_tp(&mut conn, &TransportParameters::default());
        assert_eq!(closed_with(&mut conn), Some(TRANSPORT_PARAMETER_ERROR), "missing");
    }

    /// Drain `poll_transmit`, returning every datagram length.
    fn drain_lens(conn: &mut Connection, now: Instant) -> Vec<usize> {
        let mut lens = Vec::new();
        let mut buf = Vec::new();
        while let Some(tx) = conn.poll_transmit(now, &mut buf) {
            lens.push(tx.size);
        }
        lens
    }

    fn assert_within_max_datagram(lens: &[usize]) {
        assert!(lens.len() > 4, "expected several datagrams, got {}", lens.len());
        let max = *lens.iter().max().unwrap();
        assert!(max <= 1200, "datagram of {max} bytes exceeds 1200");
        // Chunks should still be sized to fill the budget, not shrink far below it.
        assert!(max >= 1150, "largest datagram only {max} bytes");
    }

    #[test]
    fn stream_datagrams_do_not_exceed_max_datagram_size() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        conn.streams.get_mut(&id).unwrap().send.max_data = u64::MAX;
        conn.write_stream(id, &vec![0xab; 200_000]).unwrap();
        assert_within_max_datagram(&drain_lens(&mut conn, now));
    }

    #[test]
    fn flush_sends_only_the_streams_with_something_to_send() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let mut ids = Vec::new();
        while ids.len() < 50 {
            let Some(id) = conn.open_bi() else { break };
            conn.streams.get_mut(&id).unwrap().send.max_data = u64::MAX;
            ids.push(id);
        }
        assert!(ids.len() >= 20, "only {} streams opened", ids.len());
        // Most streams are idle: a stream with data, one with only a FIN,
        // and the rest with nothing queued.
        conn.write_stream(ids[7], b"hello").unwrap();
        conn.finish_stream(ids[7]).unwrap();
        conn.finish_stream(ids[13]).unwrap();
        let packets = drain_frames(&mut conn, now);
        let mut sent = Vec::new();
        for (_, frames) in &packets {
            for frame in frames {
                if let Frame::Stream { id, data, fin, .. } = frame {
                    sent.push((*id, data.to_vec(), *fin));
                }
            }
        }
        sent.sort_by_key(|(id, _, _)| id.as_u64());
        let mut expected = vec![(ids[7], b"hello".to_vec(), true), (ids[13], Vec::new(), true)];
        expected.sort_by_key(|(id, _, _)| id.as_u64());
        assert_eq!(sent, expected);
    }

    #[test]
    fn stream_datagrams_fit_with_longest_cid_and_long_pn() {
        let now = Instant::now();
        let mut conn = test_client_with_dcid_len(now, 20);
        conn.spaces[2].next_pn = 1 << 30;
        let id = conn.open_bi().expect("stream");
        {
            let send = &mut conn.streams.get_mut(&id).unwrap().send;
            send.max_data = u64::MAX;
            send.offset = 1 << 40;
        }
        conn.write_stream(id, &vec![0xab; 200_000]).unwrap();
        assert_within_max_datagram(&drain_lens(&mut conn, now));
    }

    #[test]
    fn retransmitted_stream_chunk_fits_max_datagram_size() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        conn.streams.get_mut(&id).unwrap().send.requeue(
            1 << 40,
            Bytes::from(vec![0xcd; 100_000]),
            false,
        );
        assert_within_max_datagram(&drain_lens(&mut conn, now));
    }

    #[test]
    fn gso_stream_segments_do_not_exceed_max_datagram_size() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        conn.streams.get_mut(&id).unwrap().send.max_data = u64::MAX;
        conn.write_stream(id, &vec![0xab; 200_000]).unwrap();
        let mut buf = Vec::new();
        let tx = conn.poll_transmit_gso(now, 16, &mut buf).expect("gso");
        assert_eq!(tx.segment_size, Some(1200));
    }

    /// Total STREAM payload bytes across `packets`.
    fn stream_bytes(packets: &[(Option<u8>, Vec<Frame>)]) -> usize {
        packets
            .iter()
            .flat_map(|(_, frames)| frames.iter())
            .map(|f| match f {
                Frame::Stream { data, .. } => data.len(),
                _ => 0,
            })
            .sum()
    }

    fn count(packets: &[(Option<u8>, Vec<Frame>)], pred: impl Fn(&Frame) -> bool) -> usize {
        packets.iter().flat_map(|(_, frames)| frames.iter()).filter(|f| pred(f)).count()
    }

    /// RFC 9000 section 4.1: a sender MUST NOT send stream data beyond the
    /// peer's connection-level limit. Regression: only the per-stream limit
    /// was checked, so several streams together overran the peer's
    /// `initial_max_data` and it closed the connection with
    /// FLOW_CONTROL_ERROR.
    #[test]
    fn connection_level_send_limit_caps_stream_data_until_max_data_arrives() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.path.recovery.congestion_mut().set_congestion_window_for_tests(u64::MAX / 2);
        conn.conn_max_data = 65_536;
        let ids: Vec<StreamId> = (0..8).map(|_| conn.open_bi().expect("stream")).collect();
        for id in &ids {
            conn.write_stream(*id, &vec![0xab; 32 * 1024]).unwrap();
        }
        let first = drain_frames(&mut conn, now);
        assert_eq!(stream_bytes(&first), 65_536, "stream data sent past the connection limit");
        assert_eq!(
            count(&first, |f| matches!(f, Frame::DataBlocked { max: 65_536 })),
            1,
            "DATA_BLOCKED once at the limit: {first:?}"
        );
        // Nothing more leaves, and the blocked hint is not repeated, until
        // the peer raises the limit.
        let idle = drain_frames(&mut conn, now);
        assert_eq!(stream_bytes(&idle), 0);
        assert!(!carries(&idle, |f| matches!(f, Frame::DataBlocked { .. })));
        conn.handle_frame(SpaceId::Data, Frame::MaxData { max: 262_144 }, now);
        let rest = drain_frames(&mut conn, now);
        assert_eq!(stream_bytes(&rest), 262_144 - 65_536);
        assert!(
            !carries(&rest, |f| matches!(f, Frame::DataBlocked { .. })),
            "not blocked once everything fitted: {rest:?}"
        );
    }

    /// The per-stream limit was checked only when data was queued, and
    /// against the offset already sent rather than the bytes already
    /// queued, so two writes could queue more than the peer allowed and the
    /// flush sent all of it. A write now stops at the limit (a short write,
    /// then `Blocked`), and STREAM_DATA_BLOCKED tells the peer the stream
    /// is waiting on it.
    #[test]
    fn stream_level_send_limit_is_enforced_on_queued_data() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.path.recovery.congestion_mut().set_congestion_window_for_tests(u64::MAX / 2);
        let id = conn.open_bi().expect("stream");
        conn.streams.get_mut(&id).unwrap().send.max_data = 4096;
        assert_eq!(conn.write_stream(id, &[0xab; 4000]).unwrap(), 4000);
        assert_eq!(conn.write_stream(id, &[0xcd; 200]).unwrap(), 96, "short write at the limit");
        assert!(matches!(conn.write_stream(id, &[0xef; 10]), Err(WriteError::Blocked)));
        let sent = drain_frames(&mut conn, now);
        assert_eq!(stream_bytes(&sent), 4096);
        assert_eq!(
            count(&sent, |f| matches!(f, Frame::StreamDataBlocked { id: sid, max: 4096 } if *sid == id)),
            1,
            "STREAM_DATA_BLOCKED once at the limit: {sent:?}"
        );
        conn.handle_frame(SpaceId::Data, Frame::MaxStreamData { id, max: 8192 }, now);
        assert_eq!(conn.write_stream(id, &[0xef; 10]).unwrap(), 10);
        assert_eq!(stream_bytes(&drain_frames(&mut conn, now)), 10);
    }

    /// RFC 9000 section 13.3: a lost DATA_BLOCKED is sent again, but only
    /// while the sender is still blocked at that limit.
    #[test]
    fn lost_data_blocked_is_sent_again_only_while_still_blocked() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.path.recovery.congestion_mut().set_congestion_window_for_tests(u64::MAX / 2);
        conn.conn_max_data = 1024;
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, &[0xab; 2048]).unwrap();
        let first = drain_frames(&mut conn, now);
        assert_eq!(count(&first, |f| matches!(f, Frame::DataBlocked { max: 1024 })), 1, "{first:?}");
        let blocked_pn = conn.space(SpaceId::Data).next_pn - 1;
        // Three more ack-eliciting packets, then an ACK of the last alone:
        // the DATA_BLOCKED packet is K_PACKET_THRESHOLD below it and lost.
        for _ in 0..3 {
            conn.pto_ping_pending[space_index(SpaceId::Data)] = true;
            conn.flush_pending_packets(now);
        }
        let largest = conn.space(SpaceId::Data).next_pn - 1;
        drain_frames(&mut conn, now);
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest, delay: 0, ranges: vec![(largest, largest)], ecn: None },
            now + Duration::from_millis(20),
        );
        assert!(largest >= blocked_pn + 3);
        let again = drain_frames(&mut conn, now);
        assert_eq!(count(&again, |f| matches!(f, Frame::DataBlocked { max: 1024 })), 1, "resent: {again:?}");

        // Once the limit is raised and everything fits, a lost one is not.
        conn.handle_frame(SpaceId::Data, Frame::MaxData { max: 4096 }, now);
        drain_frames(&mut conn, now);
        let newer = conn.space(SpaceId::Data).next_pn - 1;
        for _ in 0..3 {
            conn.pto_ping_pending[space_index(SpaceId::Data)] = true;
            conn.flush_pending_packets(now);
        }
        let largest = conn.space(SpaceId::Data).next_pn - 1;
        drain_frames(&mut conn, now);
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest, delay: 0, ranges: vec![(largest, largest)], ecn: None },
            now + Duration::from_millis(40),
        );
        assert!(largest >= newer + 3);
        let quiet = drain_frames(&mut conn, now);
        assert!(!carries(&quiet, |f| matches!(f, Frame::DataBlocked { .. })), "{quiet:?}");
    }

    /// Feed `total` bytes of peer STREAM data on `id` in `chunk`-byte
    /// frames, as the peer's packets would.
    fn receive_stream_data(conn: &mut Connection, id: StreamId, total: usize, chunk: usize, now: Instant) {
        receive_stream_data_from(conn, id, 0, total, chunk, now);
    }

    /// As `receive_stream_data`, starting at stream offset `start`.
    fn receive_stream_data_from(conn: &mut Connection, id: StreamId, start: usize, len: usize, chunk: usize, now: Instant) {
        let mut offset = start;
        let total = start + len;
        while offset < total {
            let len = chunk.min(total - offset);
            conn.handle_frame(
                SpaceId::Data,
                Frame::Stream { id, offset: offset as u64, data: Bytes::from(vec![0x5a; len]), fin: false },
                now,
            );
            offset += len;
        }
    }

    /// Read everything the application can on `id`; returns the byte count.
    fn read_all(conn: &mut Connection, id: StreamId) -> usize {
        let mut total = 0;
        loop {
            let (data, _) = conn.read_stream(id, usize::MAX).expect("stream");
            if data.is_empty() {
                return total;
            }
            total += data.len();
        }
    }

    /// RFC 9000 section 4.1: a receiver raises its stream limit with
    /// MAX_STREAM_DATA as the application consumes data. Regression: the
    /// limit advertised in the transport parameters was never raised, so
    /// a peer with more than one window's worth to send on a stream
    /// blocked on it forever.
    #[test]
    fn max_stream_data_is_raised_as_the_application_reads() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        let window = 1 << 20;
        receive_stream_data(&mut conn, id, window, 1024, now);
        assert_eq!(read_all(&mut conn, id), window);
        let out = drain_frames(&mut conn, now);
        let raised: Vec<u64> = out
            .iter()
            .flat_map(|(_, frames)| frames.iter())
            .filter_map(|f| match f {
                Frame::MaxStreamData { id: sid, max } if *sid == id => Some(*max),
                _ => None,
            })
            .collect();
        assert_eq!(raised.len(), 1, "one MAX_STREAM_DATA after the window was consumed: {out:?}");
        assert!(raised[0] >= 2 * window as u64, "new limit {} leaves no room past the consumed {window}", raised[0]);
        // Not repeated while nothing more has been consumed.
        let again = drain_frames(&mut conn, now);
        assert!(!carries(&again, |f| matches!(f, Frame::MaxStreamData { .. })), "{again:?}");
    }

    /// The connection-level counterpart: MAX_DATA once the application has
    /// consumed half of the connection window across several streams.
    #[test]
    fn max_data_is_raised_as_the_application_reads() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let window = 1 << 20;
        // Six streams of one window each: more than half the 10 MiB
        // connection limit advertised by default.
        for _ in 0..6 {
            let id = conn.open_bi().expect("stream");
            receive_stream_data(&mut conn, id, window, 4096, now);
            assert_eq!(read_all(&mut conn, id), window);
        }
        let out = drain_frames(&mut conn, now);
        let raised: Vec<u64> = out
            .iter()
            .flat_map(|(_, frames)| frames.iter())
            .filter_map(|f| match f {
                Frame::MaxData { max } => Some(*max),
                _ => None,
            })
            .collect();
        assert_eq!(raised.len(), 1, "one MAX_DATA after half the window was consumed: {out:?}");
        assert!(raised[0] > 10 * window as u64, "new limit {} is not above the initial 10 MiB", raised[0]);
    }

    /// The MAX_STREAM_DATA limits `conn` sends for `id` on the next drain.
    fn stream_limits_sent(conn: &mut Connection, id: StreamId, now: Instant) -> Vec<u64> {
        drain_frames(conn, now)
            .iter()
            .flat_map(|(_, frames)| frames.iter())
            .filter_map(|f| match f {
                Frame::MaxStreamData { id: sid, max } if *sid == id => Some(*max),
                _ => None,
            })
            .collect()
    }

    /// A client whose stream receive window starts at `window` and may grow
    /// to `ceiling`.
    fn test_client_with_stream_window(now: Instant, window: u64, ceiling: u64) -> Connection {
        let mut conn = test_client(now);
        conn.local_tp.initial_max_stream_data_bidi_local = window;
        conn.local_tp.initial_max_stream_data_bidi_remote = window;
        conn.flow.stream_receive_window = window;
        conn.flow.stream_receive_window_ceiling = ceiling;
        conn
    }

    /// A stream window the peer fills within two smoothed round trips
    /// (333 ms until the first sample) doubles each time it is raised, and
    /// stops at the ceiling.
    #[test]
    fn a_window_filled_within_two_round_trips_doubles_up_to_the_ceiling() {
        let now = Instant::now();
        let mut conn = test_client_with_stream_window(now, 4096, 16384);
        let id = conn.open_bi().expect("stream");
        let mut t = now;
        let mut consumed = 0usize;
        let mut limit = 4096u64;
        for expected_window in [8192u64, 16384, 16384, 16384] {
            receive_stream_data_from(&mut conn, id, consumed, limit as usize - consumed, 1024, t);
            assert_eq!(read_all(&mut conn, id), limit as usize - consumed);
            consumed = limit as usize;
            t += Duration::from_millis(10);
            let sent = stream_limits_sent(&mut conn, id, t);
            assert_eq!(sent, vec![consumed as u64 + expected_window], "after consuming {consumed}");
            limit = sent[0];
        }
    }

    /// A window filled slowly keeps its size when raised.
    #[test]
    fn a_window_filled_slowly_is_not_doubled() {
        let now = Instant::now();
        let mut conn = test_client_with_stream_window(now, 4096, 16384);
        let id = conn.open_bi().expect("stream");
        receive_stream_data(&mut conn, id, 4096, 1024, now);
        assert_eq!(read_all(&mut conn, id), 4096);
        let later = now + Duration::from_secs(2);
        assert_eq!(stream_limits_sent(&mut conn, id, later), vec![4096 + 4096]);
    }

    /// The configured windows are what the transport parameters advertise
    /// and what a new stream starts with.
    #[test]
    fn configured_receive_windows_are_advertised() {
        let now = Instant::now();
        let flow = FlowControlLimits {
            stream_receive_window: 8192,
            stream_receive_window_ceiling: 8192,
            receive_window: 65_536,
            receive_window_ceiling: 65_536,
            send_window: None,
        };
        let mut conn = Connection::new_client(
            now,
            "127.0.0.1:4433".parse().unwrap(),
            "localhost",
            HandshakeConfig {
                role: HandshakeRole::Client,
                mode: HandshakeMode::Quic,
                alpn: vec![Bytes::from_static(b"hq-interop")],
                kx_policy: KxPolicy::classical_only(),
                ..Default::default()
            },
            ConnectionId::from_slice(&[1; 8]),
            ConnectionId::from_slice(&[2; 8]),
            &[QuicVersion::V1],
            QuicVersion::V1,
            None,
            None,
            None,
            None,
            None,
            flow,
            CongestionAlgorithm::default(),
        );
        assert_eq!(conn.local_tp.initial_max_data, 65_536);
        assert_eq!(conn.local_tp.initial_max_stream_data_bidi_local, 8192);
        assert_eq!(conn.local_tp.initial_max_stream_data_bidi_remote, 8192);
        assert_eq!(conn.local_tp.initial_max_stream_data_uni, 8192);
        assert_eq!(conn.local_max_data, 65_536);
        let id = conn.open_bi().expect("stream");
        assert_eq!(conn.streams[&id].recv.max_data, 8192);
    }

    /// RFC 9000 section 4.1: a peer that sends past the advertised stream
    /// limit is closed with FLOW_CONTROL_ERROR; likewise past the
    /// connection limit.
    #[test]
    fn data_past_the_advertised_limit_is_a_flow_control_error() {
        let now = Instant::now();
        let mut conn = test_client_with_stream_window(now, 4096, 4096);
        let id = conn.open_bi().expect("stream");
        receive_stream_data_from(&mut conn, id, 4090, 10, 10, now);
        assert_eq!(closed_with(&mut conn), Some(FLOW_CONTROL_ERROR), "stream limit");

        let mut conn = test_client_with_stream_window(now, 1 << 20, 1 << 20);
        conn.local_max_data = 6000;
        let a = conn.open_bi().expect("stream");
        let b = conn.open_bi().expect("stream");
        receive_stream_data(&mut conn, a, 4000, 4000, now);
        assert_eq!(closed_with(&mut conn), None);
        receive_stream_data(&mut conn, b, 2001, 2001, now);
        assert_eq!(closed_with(&mut conn), Some(FLOW_CONTROL_ERROR), "connection limit");
    }

    /// RFC 9000 section 13.3: a lost MAX_STREAM_DATA is sent again while
    /// it is still the current limit.
    #[test]
    fn lost_max_stream_data_is_sent_again() {
        let now = Instant::now();
        let mut conn = test_client_with_stream_window(now, 4096, 4096);
        let id = conn.open_bi().expect("stream");
        receive_stream_data(&mut conn, id, 4096, 1024, now);
        read_all(&mut conn, id);
        assert_eq!(stream_limits_sent(&mut conn, id, now), vec![8192]);
        for _ in 0..3 {
            conn.pto_ping_pending[space_index(SpaceId::Data)] = true;
            conn.flush_pending_packets(now);
        }
        let largest = conn.space(SpaceId::Data).next_pn - 1;
        drain_frames(&mut conn, now);
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest, delay: 0, ranges: vec![(largest, largest)], ecn: None },
            now + Duration::from_millis(20),
        );
        assert_eq!(stream_limits_sent(&mut conn, id, now), vec![8192], "sent again after loss");
        assert_eq!(stream_limits_sent(&mut conn, id, now), Vec::<u64>::new(), "but not twice");
    }

    /// The send window caps what is queued but unsent across all streams:
    /// a write past it is cut short and completes as data leaves.
    #[test]
    fn send_window_caps_queued_data_across_streams() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.flow.send_window = Some(3000);
        let a = conn.open_bi().expect("stream");
        let b = conn.open_bi().expect("stream");
        assert_eq!(conn.write_stream(a, &[1; 2000]).unwrap(), 2000);
        assert_eq!(conn.write_stream(b, &[2; 2000]).unwrap(), 1000, "short write at the send window");
        assert!(matches!(conn.write_stream(b, &[2; 1]), Err(WriteError::Blocked)));
        assert_eq!(stream_bytes(&drain_frames(&mut conn, now)), 3000);
        assert_eq!(conn.write_stream(b, &[2; 2000]).unwrap(), 2000, "room again once sent");
    }

    /// A frame header and its payload are queued apart, so as not to be
    /// joined first, and still go out together.
    #[test]
    fn a_header_and_its_payload_queued_apart_leave_as_one_stream_frame() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        drain_frames(&mut conn, now);
        conn.write_stream_bytes(id, Bytes::from_static(b"head:")).unwrap();
        conn.write_stream_bytes(id, Bytes::from_static(b"payload")).unwrap();
        let packets = drain_frames(&mut conn, now);
        assert_eq!(count(&packets, |f| matches!(f, Frame::Stream { .. })), 1, "{packets:?}");
        assert!(
            carries(&packets, |f| matches!(f, Frame::Stream { data, .. } if data.as_ref() == b"head:payload")),
            "{packets:?}"
        );
    }

    /// Pieces larger than a packet fill each packet across their joins.
    #[test]
    fn packets_are_filled_across_the_pieces_queued() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        drain_frames(&mut conn, now);
        for _ in 0..6 {
            conn.write_stream_bytes(id, Bytes::from(vec![7u8; 500])).unwrap();
        }
        let packets = drain_frames(&mut conn, now);
        assert_eq!(stream_bytes(&packets), 3000);
        assert_eq!(packets.len(), 3, "{packets:?}");
    }

    /// `count` streams of `len` bytes each, written and finished, waiting to
    /// be sent.
    fn queue_on_streams(conn: &mut Connection, count: usize, len: usize, now: Instant) -> Vec<StreamId> {
        let ids: Vec<StreamId> = (0..count).map(|_| conn.open_bi().expect("stream")).collect();
        drain_frames(conn, now);
        for (i, &id) in ids.iter().enumerate() {
            conn.write_stream_bytes(id, Bytes::from(vec![i as u8; len])).unwrap();
            conn.finish_stream(id).unwrap();
        }
        ids
    }

    /// What `packets` carry of stream `id`, in offset order, and whether its
    /// end is among it.
    fn carried_on(packets: &[(Option<u8>, Vec<Frame>)], id: StreamId) -> (Vec<u8>, bool) {
        let mut parts: Vec<(u64, Bytes, bool)> = packets
            .iter()
            .flat_map(|(_, frames)| frames.iter())
            .filter_map(|f| match f {
                Frame::Stream { id: of, offset, data, fin } if *of == id => Some((*offset, data.clone(), *fin)),
                _ => None,
            })
            .collect();
        parts.sort_by_key(|p| p.0);
        let fin = parts.iter().any(|p| p.2);
        (parts.iter().flat_map(|p| p.1.iter().copied()).collect(), fin)
    }

    /// RFC 9000 section 12.4: a packet may carry frames for several streams.
    #[test]
    fn short_data_on_several_streams_leaves_in_one_packet() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let ids = queue_on_streams(&mut conn, 5, 100, now);
        let packets = drain_frames(&mut conn, now);
        assert_eq!(packets.len(), 1, "{packets:?}");
        for (i, id) in ids.into_iter().enumerate() {
            assert_eq!(carried_on(&packets, id), (vec![i as u8; 100], true));
        }
    }

    /// What does not fit is split across packets, filling each.
    #[test]
    fn streams_that_outgrow_a_packet_fill_it_and_go_on_in_the_next() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let ids = queue_on_streams(&mut conn, 4, 700, now);
        let packets = drain_frames(&mut conn, now);
        assert_eq!(packets.len(), 3, "{packets:?}");
        for (i, id) in ids.into_iter().enumerate() {
            assert_eq!(carried_on(&packets, id), (vec![i as u8; 700], true));
        }
    }

    /// A lost packet carrying several streams has every one of them sent
    /// again.
    #[test]
    fn a_lost_packet_of_several_streams_is_sent_again_for_each() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.path.recovery.congestion_mut().set_congestion_window_for_tests(u64::MAX / 2);
        let ids = queue_on_streams(&mut conn, 3, 100, now);
        drain_frames(&mut conn, now);
        let lost = conn.space(SpaceId::Data).next_pn - 1;
        // Three more ack-eliciting packets, then an ACK of the last alone.
        for _ in 0..3 {
            conn.pto_ping_pending[space_index(SpaceId::Data)] = true;
            conn.flush_pending_packets(now);
        }
        let largest = conn.space(SpaceId::Data).next_pn - 1;
        assert!(largest >= lost + 3);
        drain_frames(&mut conn, now);
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest, delay: 0, ranges: vec![(largest, largest)], ecn: None },
            now + Duration::from_millis(20),
        );
        let again = drain_frames(&mut conn, now);
        for (i, id) in ids.into_iter().enumerate() {
            assert_eq!(carried_on(&again, id), (vec![i as u8; 100], true), "{again:?}");
        }
    }

    /// RFC 9000 section 13.2.1: an acknowledgement goes with data that is
    /// leaving anyway, whether or not it is due yet.
    #[test]
    fn an_acknowledgement_travels_with_stream_data() {
        // One packet received leaves the ACK waiting, a second makes it due.
        for received in [1u64, 2] {
            let now = Instant::now();
            let mut conn = confirmed_client(now);
            let id = conn.open_bi().expect("stream");
            drain_frames(&mut conn, now);
            for pn in 0..received {
                conn.on_decrypted(SpaceId::Data, false, pn, &ping_payload(), now);
            }
            conn.write_stream_bytes(id, Bytes::from_static(b"answer")).unwrap();
            let packets = drain_frames(&mut conn, now);
            assert_eq!(packets.len(), 1, "{received} received: {packets:?}");
            assert!(carries(&packets, is_ack), "{received} received: {packets:?}");
            assert_eq!(carried_on(&packets, id).0, b"answer");
            assert!(conn.spaces[2].pending_ack.is_empty());
        }
    }

    /// What a request calls for, an acknowledgement and new stream credit,
    /// waits for the application to answer and goes with the answer.
    #[test]
    fn max_streams_travels_with_the_response() {
        let now = Instant::now();
        let mut server = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        server.spaces[2].secrets = Some(crate::transport::packet::protection::initial_secrets(
            QuicVersion::V1,
            &[1, 2, 3, 4],
        ));
        server.path.recovery.congestion_mut().set_congestion_window_for_tests(u64::MAX / 2);
        let id = peer_stream(Dir::Bi, 0);
        server.loss.set_handshake_confirmed(true);
        let mut request = Vec::new();
        writer::stream(&mut request, id, 0, b"request", true);
        let packet = peer_1rtt_packet(&server, 0, &request, 100);
        server.handle_packet(now, &packet);
        let max = server.local_max_streams_bidi;
        server.conn_max_data = 1 << 20;
        server.streams.get_mut(&id).expect("the request's stream").send.max_data = 1 << 20;
        server.write_stream_bytes(id, Bytes::from_static(b"response")).unwrap();
        server.finish_stream(id).unwrap();
        let packets = drain_frames(&mut server, now);
        assert_eq!(packets.len(), 1, "{packets:?}");
        assert!(carries(&packets, is_ack), "{packets:?}");
        assert!(carries(&packets, |f| matches!(f, Frame::MaxStreamsBidi { max: m } if *m == max)), "{packets:?}");
        assert_eq!(carried_on(&packets, id).0, b"response");
    }

    /// A raw NEW_CONNECTION_ID frame (RFC 9000 section 19.15) as a peer
    /// would send it: sequence 1, nothing retired, an 8-byte ID and a
    /// 16-byte stateless reset token.
    fn raw_new_connection_id() -> Vec<u8> {
        let mut f = Vec::new();
        varint::encode(0x18, &mut f);
        varint::encode(1, &mut f);
        varint::encode(0, &mut f);
        f.push(8);
        f.extend_from_slice(&[7u8; 8]);
        f.extend_from_slice(&[9u8; 16]);
        f
    }

    /// A reader that asks for at most so many bytes gets no more, and the
    /// rest waits for its next read. Regression: the whole block that a
    /// late packet released was handed over at once, and what did not fit
    /// the reader's buffer was lost.
    #[test]
    fn a_stream_read_gives_no_more_than_asked_and_keeps_the_rest() {
        const ROOM: usize = 64 * 1024;
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        let sent: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        // Everything but the first 1000 bytes arrives, then the gap fills.
        for range in [1000..sent.len(), 0..1000] {
            let frame = Frame::Stream {
                id,
                offset: range.start as u64,
                data: Bytes::copy_from_slice(&sent[range]),
                fin: false,
            };
            conn.handle_frame(SpaceId::Data, frame, now);
        }
        let mut got = Vec::new();
        loop {
            let mut recv = conn.recv_stream(id);
            let mut chunks = recv.read(true).expect("stream");
            let Ok(Some(chunk)) = chunks.next(ROOM) else {
                break;
            };
            assert!(chunk.bytes.len() <= ROOM, "{} bytes for room of {ROOM}", chunk.bytes.len());
            got.extend_from_slice(&chunk.bytes);
        }
        assert_eq!(got.len(), sent.len());
        assert!(got == sent, "data out of order");
    }

    /// RFC 9000 section 12.4: a packet is processed frame by frame; one
    /// the parser does not know must not cost the frames around it.
    /// Regression: NEW_CONNECTION_ID, which most stacks send right after
    /// the handshake coalesced with stream data, was unknown, so the whole
    /// packet was dropped unacknowledged and the peer retransmitted it
    /// forever.
    #[test]
    fn stream_data_coalesced_with_new_connection_id_is_delivered_and_acknowledged() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        let mut payload = raw_new_connection_id();
        writer::stream(&mut payload, id, 0, b"hello", false);
        conn.on_decrypted(SpaceId::Data, false, 5, &payload, now);
        let (data, _) = conn.read_stream(id, usize::MAX).unwrap();
        assert_eq!(data.as_ref(), b"hello", "stream data lost with the packet");
        let out = drain_frames(&mut conn, now);
        assert!(carries(&out, |f| matches!(f, Frame::Ack { largest: 5, .. })), "not acknowledged: {out:?}");
    }

    /// RFC 9000 section 12.4: a frame type the endpoint does not know is a
    /// connection error of type FRAME_ENCODING_ERROR, not a silent drop.
    #[test]
    fn an_unknown_frame_type_is_a_frame_encoding_error() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let mut payload = Vec::new();
        varint::encode(0x21, &mut payload);
        conn.on_decrypted(SpaceId::Data, false, 1, &payload, now);
        assert_eq!(closed_with(&mut conn), Some(0x07), "FRAME_ENCODING_ERROR");
    }

    /// RFC 9000 section 8.2.2: a PATH_CHALLENGE is answered with a
    /// PATH_RESPONSE carrying the same data, in a datagram of at least
    /// 1200 bytes.
    #[test]
    fn path_challenge_is_answered_with_a_padded_path_response() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let data = [1, 2, 3, 4, 5, 6, 7, 8];
        conn.handle_frame(SpaceId::Data, Frame::PathChallenge { data }, now);
        let lens = drain_lens(&mut conn, now);
        assert!(lens.iter().all(|l| *l >= 1200), "PATH_RESPONSE datagram not expanded: {lens:?}");
        conn.handle_frame(SpaceId::Data, Frame::PathChallenge { data }, now);
        let out = drain_frames(&mut conn, now);
        assert!(carries(&out, |f| matches!(f, Frame::PathResponse { data: d } if *d == data)), "{out:?}");
    }

    /// RFC 9000 section 19.15: NEW_CONNECTION_ID is stored; a raised
    /// Retire Prior To retires earlier IDs with RETIRE_CONNECTION_ID, and
    /// a retired active destination ID is replaced.
    #[test]
    fn new_connection_ids_are_stored_and_retired_on_request() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let original = conn.rem_cid.clone();
        let first = ConnectionId::from_slice(&[0x11; 8]);
        let second = ConnectionId::from_slice(&[0x22; 8]);
        conn.handle_frame(SpaceId::Data, Frame::NewConnectionId { seq: 1, retire_prior_to: 0, cid: first.clone(), reset_token: [1; 16] }, now);
        assert_eq!(conn.peer_connection_ids().len(), 2);
        assert_eq!(conn.peer_connection_ids()[0].cid, original);
        assert_eq!(conn.rem_cid, original, "active ID unchanged");
        assert!(drain_frames(&mut conn, now).iter().all(|(_, fr)| fr.iter().all(|f| !matches!(f, Frame::RetireConnectionId { .. }))));

        conn.handle_frame(SpaceId::Data, Frame::NewConnectionId { seq: 2, retire_prior_to: 2, cid: second.clone(), reset_token: [2; 16] }, now);
        let out = drain_frames(&mut conn, now);
        let retired: Vec<u64> = out.iter().flat_map(|(_, fr)| fr.iter()).filter_map(|f| match f { Frame::RetireConnectionId { seq } => Some(*seq), _ => None }).collect();
        assert_eq!(retired, vec![0, 1], "{out:?}");
        assert_eq!(conn.peer_connection_ids(), &[PeerCid { seq: 2, cid: second.clone(), reset_token: Some([2; 16]) }]);
        assert_eq!(conn.rem_cid, second, "moved to the only remaining ID");
        assert_eq!(closed_with(&mut conn), None);
    }

    /// RFC 9000 section 5.1.1: the peer must not hold us to more active
    /// connection IDs than our active_connection_id_limit (2 by default).
    #[test]
    fn too_many_active_connection_ids_is_a_connection_id_limit_error() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.handle_frame(SpaceId::Data, Frame::NewConnectionId { seq: 1, retire_prior_to: 0, cid: ConnectionId::from_slice(&[1; 8]), reset_token: [0; 16] }, now);
        assert_eq!(closed_with(&mut conn), None);
        conn.handle_frame(SpaceId::Data, Frame::NewConnectionId { seq: 2, retire_prior_to: 0, cid: ConnectionId::from_slice(&[2; 8]), reset_token: [0; 16] }, now);
        assert_eq!(closed_with(&mut conn), Some(CONNECTION_ID_LIMIT_ERROR));
    }

    fn new_tokens_sent(packets: &[(SocketAddr, usize, Vec<Frame>)]) -> Vec<Bytes> {
        packets
            .iter()
            .flat_map(|(_, _, frames)| frames.iter())
            .filter_map(|f| match f {
                Frame::NewToken { token } => Some(token.clone()),
                _ => None,
            })
            .collect()
    }

    /// RFC 9000 section 13.3: a lost NEW_TOKEN is sent again.
    #[test]
    fn new_tokens_are_sent_and_sent_again_when_lost() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let tokens = vec![Bytes::from_static(b"one"), Bytes::from_static(b"two")];
        conn.handle_event(now, ConnectionEvent::NewTokens(tokens.clone()));
        assert_eq!(new_tokens_sent(&drain_to(&mut conn, now)), tokens);
        let lost = conn.spaces[2].next_pn - 1;
        // Three later packets, then an acknowledgement of the last alone.
        for _ in 0..3 {
            conn.pto_ping_pending[space_index(SpaceId::Data)] = true;
            drain_to(&mut conn, now);
        }
        let last = conn.spaces[2].next_pn - 1;
        let mut ack = Vec::new();
        writer::ack(&mut ack, 0, &[(last, last)]);
        let from = conn.remote_address();
        let later = now + Duration::from_millis(50);
        conn.handle_datagram_from(later, from, &peer_1rtt_packet(&conn, 1, &ack, 60));
        assert!(lost + 3 <= last);
        assert_eq!(new_tokens_sent(&drain_to(&mut conn, later)), tokens);
    }

    /// Section 8.1.3: tokens are good for one address, so a client that has
    /// proved a new one is sent more; a change of port needs none.
    #[test]
    fn a_validated_new_host_is_sent_new_tokens() {
        for (new_addr, expected) in [("192.0.2.7:50000", true), ("127.0.0.1:50120", false)] {
            let now = Instant::now();
            let mut conn = established_server(now);
            while conn.poll_endpoint_events().is_some() {}
            let new_addr = addr(new_addr);
            conn.handle_datagram_from(now, new_addr, &peer_1rtt_packet(&conn, 1, &ping_frame(), 1200));
            let challenge = challenge_sent_to(&drain_to(&mut conn, now), new_addr).expect("challenge");
            conn.handle_datagram_from(now, new_addr, &peer_1rtt_packet(&conn, 2, &response_frame(challenge), 1200));
            let mut asked = false;
            while let Some(event) = conn.poll_endpoint_events() {
                asked |= matches!(event, EndpointEvent::NeedNewTokens { client_ip, .. } if client_ip == new_addr.ip());
            }
            assert_eq!(asked, expected, "{new_addr}");
        }
    }

    /// An address proved by a token is not subject to the 3x limit.
    #[test]
    fn a_token_validated_connection_is_not_amplification_limited() {
        let mut conn = test_server_unvalidated(QuicVersion::V1, &[QuicVersion::V1]);
        assert!(!conn.amplification_allows(MAX_DATAGRAM_SIZE));
        conn.mark_address_validated();
        assert!(conn.amplification_allows(MAX_DATAGRAM_SIZE));
    }

    /// Handshake bytes are cut to fit the datagram, whatever the space and
    /// however much room a token takes from the header.
    #[test]
    fn crypto_data_is_split_to_fit_each_datagram() {
        let now = Instant::now();
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        for (space, token_len) in [(SpaceId::Initial, 0), (SpaceId::Initial, 900), (SpaceId::Handshake, 0), (SpaceId::Data, 0)] {
            let mut conn = test_client(now);
            conn.spaces[1].secrets = Some(test_secrets());
            conn.token = vec![7; token_len];
            conn.queue_crypto(space, Bytes::from(data.clone()));
            let sent = drain_to(&mut conn, now);
            let mut got = Vec::new();
            for (_, size, frames) in &sent {
                assert!(*size <= MAX_DATAGRAM_SIZE, "{space:?}, token {token_len}: a datagram of {size} bytes");
                for frame in frames {
                    if let Frame::Crypto { offset, data } = frame {
                        assert_eq!(*offset, got.len() as u64);
                        got.extend_from_slice(data);
                    }
                }
            }
            assert!(got == data, "{space:?}, token {token_len}: {} of {} bytes", got.len(), data.len());
        }
    }

    /// RFC 9000 section 14.1: every datagram in which a client sends an
    /// Initial is at least 1200 bytes, an acknowledgement or a probe too.
    /// A server at its anti-amplification limit can send three times what
    /// arrives, so a small probe leaves it unable to answer.
    #[test]
    fn a_client_pads_every_initial_datagram() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.pto_ping_pending[space_index(SpaceId::Initial)] = true;
        let probe = drain_to(&mut conn, now);
        assert!(!probe.is_empty(), "no probe");
        conn.on_decrypted(SpaceId::Initial, false, 0, &ping_frame(), now);
        let ack = drain_to(&mut conn, now);
        assert!(ack.iter().any(|(_, _, fr)| fr.iter().any(|f| matches!(f, Frame::Ack { .. }))), "no ACK: {ack:?}");
        for (_, size, _) in probe.iter().chain(&ack) {
            assert!(*size >= MIN_INITIAL_DATAGRAM_SIZE, "a datagram of {size} bytes");
        }
    }

    /// The same for a server's ack-eliciting Initials.
    #[test]
    fn a_server_pads_an_initial_probe() {
        let now = Instant::now();
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        conn.pto_ping_pending[space_index(SpaceId::Initial)] = true;
        let sent = drain_to(&mut conn, now);
        assert!(!sent.is_empty(), "no probe");
        for (_, size, _) in &sent {
            assert!(*size >= MIN_INITIAL_DATAGRAM_SIZE, "a datagram of {size} bytes");
        }
    }

    /// Send five bytes of handshake data and have them acknowledged, leaving
    /// nothing in flight. Then sleep until the connection's next deadline,
    /// as the driver does, and return what that makes it send.
    fn after_acknowledged_handshake_data(conn: &mut Connection, now: Instant) -> Vec<(SocketAddr, usize, Vec<Frame>)> {
        conn.queue_crypto(SpaceId::Initial, Bytes::from_static(b"hello"));
        drain_to(conn, now);
        let mut ack = Vec::new();
        writer::ack(&mut ack, 0, &[(0, conn.spaces[0].next_pn - 1)]);
        conn.on_decrypted(SpaceId::Initial, false, 0, &ack, now);
        assert!(drain_to(conn, now).is_empty());
        let deadline = conn.poll_timeout().expect("no timer");
        conn.handle_timeout(deadline);
        drain_to(conn, deadline)
    }

    /// RFC 9002 section 6.2.2.1: until the handshake is done a client probes
    /// even with nothing in flight, as the server may be waiting at its
    /// anti-amplification limit for more from it.
    #[test]
    fn a_client_probes_with_nothing_in_flight_during_the_handshake() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let sent = after_acknowledged_handshake_data(&mut conn, now);
        assert!(!sent.is_empty(), "no probe");
    }

    /// A server has no such reason to.
    #[test]
    fn a_server_with_nothing_in_flight_does_not_probe() {
        let now = Instant::now();
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        // Free to send, so only the choice not to probe can keep it quiet.
        conn.mark_address_validated();
        let sent = after_acknowledged_handshake_data(&mut conn, now);
        assert!(sent.is_empty(), "{sent:?}");
    }

    /// RFC 9002 section 6.3: the server discarded what was sent before its
    /// Retry, so none of it was lost on the path and the congestion window
    /// stays as it is.
    #[test]
    fn a_retry_is_not_a_congestion_event() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.queue_crypto(SpaceId::Initial, Bytes::from(vec![0; 4000]));
        drain_to(&mut conn, now);
        let window = conn.path.recovery.congestion().congestion_window();
        let retry = retry::build_packet(
            QuicVersion::V1,
            &conn.local_cid,
            &ConnectionId::from_slice(&[5; 8]),
            conn.initial_dcid.as_slice(),
            b"token",
        );
        let first_again = conn.spaces[0].next_pn;
        conn.handle_datagram_from(now, conn.path.remote, &retry);
        assert!(conn.retry_processed);
        let later = now + Duration::from_millis(100);
        drain_to(&mut conn, later);
        assert!(conn.spaces[0].next_pn - first_again >= 4, "not sent again");
        // The server acknowledges everything that was sent again.
        let mut ack = Vec::new();
        writer::ack(&mut ack, 0, &[(first_again, conn.spaces[0].next_pn - 1)]);
        conn.on_decrypted(SpaceId::Initial, false, 0, &ack, later + Duration::from_millis(100));
        assert!(conn.path.recovery.congestion().congestion_window() >= window);
    }

    /// RFC 9000 section 12.4, table 3: every frame type against every packet
    /// type.
    #[test]
    fn frames_are_accepted_only_in_the_packet_types_that_may_carry_them() {
        // Initial, Handshake, 0-RTT, 1-RTT.
        let packets = [(SpaceId::Initial, false), (SpaceId::Handshake, false), (SpaceId::Data, true), (SpaceId::Data, false)];
        let cases: &[(&str, &[u8], &str)] = &[
            ("PADDING", &[0x00], "IH01"),
            ("PING", &[0x01], "IH01"),
            ("ACK", &[0x02, 0, 0, 0, 0], "IH-1"),
            ("RESET_STREAM", &[0x04, 0, 0, 0], "--01"),
            ("STOP_SENDING", &[0x05, 0, 0], "--01"),
            ("CRYPTO", &[0x06, 0, 1, 0], "IH-1"),
            ("NEW_TOKEN", &[0x07, 1, 0], "---1"),
            ("STREAM", &[0x0f, 0, 0, 0], "--01"),
            ("MAX_DATA", &[0x10, 0], "--01"),
            ("MAX_STREAM_DATA", &[0x11, 0, 0], "--01"),
            ("MAX_STREAMS bidi", &[0x12, 0], "--01"),
            ("MAX_STREAMS uni", &[0x13, 0], "--01"),
            ("DATA_BLOCKED", &[0x14, 0], "--01"),
            ("STREAM_DATA_BLOCKED", &[0x15, 0, 0], "--01"),
            ("STREAMS_BLOCKED", &[0x16, 0], "--01"),
            ("NEW_CONNECTION_ID", &[0x18, 1, 0, 1, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], "--01"),
            ("RETIRE_CONNECTION_ID", &[0x19, 0], "---1"),
            ("PATH_CHALLENGE", &[0x1a, 0, 0, 0, 0, 0, 0, 0, 0], "--01"),
            ("PATH_RESPONSE", &[0x1b, 0, 0, 0, 0, 0, 0, 0, 0], "---1"),
            ("CONNECTION_CLOSE transport", &[0x1c, 0, 0, 0], "IH01"),
            ("CONNECTION_CLOSE application", &[0x1d, 0, 0], "--01"),
            ("HANDSHAKE_DONE", &[0x1e], "---1"),
            ("DATAGRAM", &[0x31, 0], "--01"),
        ];
        for (name, bytes, allowed) in cases {
            let frames = parse_all(bytes).unwrap_or_else(|_| panic!("{name} does not parse"));
            assert_eq!(frames.len(), 1, "{name}");
            for ((space, zero_rtt), may) in packets.iter().zip(allowed.chars()) {
                assert_eq!(
                    frame_permitted(&frames[0], *space, *zero_rtt),
                    may != '-',
                    "{name} in {space:?}, 0-RTT {zero_rtt}"
                );
            }
        }
    }

    /// RFC 9001 section 5.6: only a client sends 0-RTT, so one has no use for
    /// a 0-RTT packet. Its early key would open its own, so an echo of what it
    /// sent would read as the server's data.
    #[test]
    fn a_client_discards_0rtt_packets() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.spaces[2].secrets = None;
        conn.early_secret = Some(TrafficSecret::from_bytes([0x42; 32]));
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, b"early-payload").unwrap();
        let mut echo = None;
        let mut buf = Vec::new();
        while conn.poll_transmit(now, &mut buf).is_some() {
            if long_header::parse_prefix(&buf).is_some_and(|p| p.packet_type == TYPE_0RTT) {
                echo = Some(buf.clone());
            }
        }
        let echo = echo.expect("a 0-RTT packet");
        while conn.poll().is_some() {}

        conn.handle_datagram_from(now, conn.path.remote, &echo);
        assert!(conn.poll().is_none(), "the client acted on its own packet");
        assert!(conn.spaces[2].pending_ack.is_empty());
        assert!(!conn.closed);
    }

    fn store_holding(version: QuicVersion, token: &[u8]) -> Arc<crate::MemoryTokenStore> {
        let store = Arc::new(crate::MemoryTokenStore::new());
        store.insert("localhost", version, Bytes::copy_from_slice(token));
        store
    }

    /// Section 8.1.3: the token goes in the client's Initial, unless it is so
    /// large that the ClientHello would not fit beside it.
    #[test]
    fn a_client_sends_a_stored_token_that_leaves_room() {
        for (len, sent) in [(MAX_SENT_TOKEN_LEN, MAX_SENT_TOKEN_LEN), (MAX_SENT_TOKEN_LEN + 1, 0)] {
            let mut conn = test_client(Instant::now());
            conn.use_token_store(store_holding(QuicVersion::V1, &vec![7; len]));
            assert_eq!(conn.token.len(), sent);
        }
    }

    /// Section 19.7: a retransmitted NEW_TOKEN repeats a token, which must not
    /// then be presented twice.
    #[test]
    fn a_client_keeps_each_new_token_once() {
        let now = Instant::now();
        let store = Arc::new(crate::MemoryTokenStore::new());
        let mut conn = test_client(now);
        conn.use_token_store(store.clone());
        let frame = || Frame::NewToken { token: Bytes::from_static(b"one") };
        conn.handle_frame(SpaceId::Data, frame(), now);
        assert_eq!(store.take("localhost", QuicVersion::V1), Some(Bytes::from_static(b"one")));
        conn.handle_frame(SpaceId::Data, frame(), now);
        assert_eq!(store.take("localhost", QuicVersion::V1), None);
    }

    /// Section 12.4: Initial and Handshake keys do not prove who sent a
    /// packet, so a token in one is refused and not kept.
    #[test]
    fn a_new_token_outside_1rtt_is_refused() {
        for space in [SpaceId::Initial, SpaceId::Handshake] {
            let now = Instant::now();
            let store = Arc::new(crate::MemoryTokenStore::new());
            let mut conn = test_client(now);
            conn.use_token_store(store.clone());
            let mut frame = Vec::new();
            writer::new_token(&mut frame, b"planted");
            conn.on_decrypted(space, false, 0, &frame, now);
            assert!(conn.closed, "{space:?}");
            assert_eq!(store.take("localhost", QuicVersion::V1), None);
        }
    }

    /// RFC 9369 section 5: after Version Negotiation the new first flight
    /// carries a token of the new version, not the old one.
    #[test]
    fn a_restarted_client_presents_a_token_of_the_new_version() {
        let now = Instant::now();
        let store = store_holding(QuicVersion::V1, b"first");
        store.insert("localhost", QuicVersion::V2, Bytes::from_static(b"second"));
        let mut conn = test_client(now);
        conn.client_versions = vec![QuicVersion::V1, QuicVersion::V2];
        conn.use_token_store(store);
        assert_eq!(conn.token, b"first");
        let vn = version_negotiation_packet(conn.local_cid.as_slice(), conn.initial_dcid.as_slice(), &[QuicVersion::V2.wire()]);
        conn.handle_datagram_from(now, conn.path.remote, &vn);
        assert_eq!(conn.version, QuicVersion::V2);
        assert_eq!(conn.token, b"second");
    }

    /// RFC 9000 section 19.7: a client must not send NEW_TOKEN.
    #[test]
    fn new_token_from_a_client_is_a_protocol_violation() {
        let now = Instant::now();
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        conn.handle_frame(SpaceId::Data, Frame::NewToken { token: Bytes::from_static(b"t") }, now);
        assert_eq!(closed_with(&mut conn), Some(PROTOCOL_VIOLATION));
        let mut conn = test_client(now);
        conn.handle_frame(SpaceId::Data, Frame::NewToken { token: Bytes::from_static(b"t") }, now);
        assert_eq!(closed_with(&mut conn), None, "a client accepts one");
    }

    /// Acknowledge every packet `conn` has sent in the Data space so far.
    fn ack_everything(conn: &mut Connection, now: Instant) {
        let largest = conn.space(SpaceId::Data).next_pn.saturating_sub(1);
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest, delay: 0, ranges: vec![(0, largest)], ecn: None },
            now + Duration::from_millis(20),
        );
    }

    /// RFC 9000 section 3.5 and 19.4: resetting a stream sends RESET_STREAM
    /// with the final size being the bytes actually sent, drops what was
    /// queued, and sends no further STREAM frames. Regression: the abort
    /// path was a no-op, so a cancelled request left the peer waiting for
    /// the rest of the body forever.
    #[test]
    fn reset_stream_sends_reset_stream_with_the_real_final_size_and_no_more_data() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.path.recovery.congestion_mut().set_congestion_window_for_tests(u64::MAX / 2);
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, &[1; 5000]).unwrap();
        assert_eq!(stream_bytes(&drain_frames(&mut conn, now)), 5000);
        conn.write_stream(id, &[2; 3000]).unwrap();
        conn.reset_stream(id, VarInt(0x42));
        let out = drain_frames(&mut conn, now);
        assert!(
            carries(&out, |f| matches!(f, Frame::ResetStream { id: sid, error_code: 0x42, final_size: 5000 } if *sid == id)),
            "RESET_STREAM with final size 5000: {out:?}"
        );
        assert_eq!(stream_bytes(&out), 0, "queued data sent after the reset");
        assert!(matches!(conn.write_stream(id, &[3; 10]), Err(_)), "a reset stream accepts no more data");
    }

    /// RFC 9000 section 3.5: STOP_SENDING from the peer is answered with
    /// RESET_STREAM carrying its error code, unless the send side is
    /// already finished and acknowledged.
    #[test]
    fn peer_stop_sending_is_answered_with_reset_stream_unless_fin_is_acknowledged() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, b"partial").unwrap();
        drain_frames(&mut conn, now);
        conn.handle_frame(SpaceId::Data, Frame::StopSending { id, error_code: 0x77 }, now);
        let out = drain_frames(&mut conn, now);
        assert!(
            carries(&out, |f| matches!(f, Frame::ResetStream { id: sid, error_code: 0x77, final_size: 7 } if *sid == id)),
            "RESET_STREAM answering STOP_SENDING: {out:?}"
        );

        let done = conn.open_bi().expect("stream");
        conn.write_stream(done, b"all").unwrap();
        conn.finish_stream(done).unwrap();
        drain_frames(&mut conn, now);
        ack_everything(&mut conn, now);
        conn.handle_frame(SpaceId::Data, Frame::StopSending { id: done, error_code: 0x77 }, now);
        let out = drain_frames(&mut conn, now);
        assert!(
            !carries(&out, |f| matches!(f, Frame::ResetStream { id: sid, .. } if *sid == done)),
            "no RESET_STREAM once the FIN is acknowledged: {out:?}"
        );
    }

    /// RFC 9000 section 3.5: `stop_stream` sends STOP_SENDING, discards
    /// what was received but unread, and delivers nothing that arrives
    /// afterwards, while still counting it for flow control.
    #[test]
    fn stop_stream_sends_stop_sending_and_discards_later_data() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        receive_stream_data(&mut conn, id, 100, 100, now);
        conn.stop_stream(id, VarInt(0x99));
        let out = drain_frames(&mut conn, now);
        assert!(carries(&out, |f| matches!(f, Frame::StopSending { id: sid, error_code: 0x99 } if *sid == id)), "{out:?}");
        assert_eq!(read_all(&mut conn, id), 0, "unread data was not discarded");
        receive_stream_data_from(&mut conn, id, 100, 100, 100, now);
        assert_eq!(read_all(&mut conn, id), 0, "data after STOP_SENDING was delivered");
        assert_eq!(conn.streams[&id].recv.highest, 200, "still counted for flow control");
        assert_eq!(closed_with(&mut conn), None);
    }

    /// RFC 9000 section 13.3: a lost RESET_STREAM is sent again, until
    /// one is acknowledged.
    #[test]
    fn lost_reset_stream_is_sent_again_until_acknowledged() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, b"abc").unwrap();
        drain_frames(&mut conn, now);
        conn.reset_stream(id, VarInt(1));
        let first = drain_frames(&mut conn, now);
        assert_eq!(count(&first, |f| matches!(f, Frame::ResetStream { .. })), 1);
        for _ in 0..3 {
            conn.pto_ping_pending[space_index(SpaceId::Data)] = true;
            conn.flush_pending_packets(now);
        }
        let largest = conn.space(SpaceId::Data).next_pn - 1;
        drain_frames(&mut conn, now);
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest, delay: 0, ranges: vec![(largest, largest)], ecn: None },
            now + Duration::from_millis(20),
        );
        let again = drain_frames(&mut conn, now);
        assert_eq!(count(&again, |f| matches!(f, Frame::ResetStream { id: sid, error_code: 1, final_size: 3 } if *sid == id)), 1, "{again:?}");
        ack_everything(&mut conn, now);
        assert!(conn.streams[&id].send.reset_acked);
        assert!(!carries(&drain_frames(&mut conn, now), |f| matches!(f, Frame::ResetStream { .. })));
    }

    /// RFC 9000 section 19.5: STOP_SENDING for a stream the peer can only
    /// receive on is a STREAM_STATE_ERROR.
    #[test]
    fn stop_sending_for_a_receive_only_stream_is_a_stream_state_error() {
        let now = Instant::now();
        let mut conn = test_client(now);
        // A server-initiated unidirectional stream: we only receive on it.
        let id = StreamId::new(Side::Server, Dir::Uni, 0);
        conn.handle_frame(SpaceId::Data, Frame::StopSending { id, error_code: 1 }, now);
        assert_eq!(closed_with(&mut conn), Some(STREAM_STATE_ERROR));
    }

    /// One request/response exchange on a fresh bidirectional stream, as
    /// the driver drives it: our data and FIN out, the peer's data and FIN
    /// in and read, then the driver retires the stream.
    fn exchange_and_retire(conn: &mut Connection, now: Instant) -> StreamId {
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, b"request").unwrap();
        conn.finish_stream(id).unwrap();
        conn.handle_frame(
            SpaceId::Data,
            Frame::Stream { id, offset: 0, data: Bytes::from_static(b"response"), fin: true },
            now,
        );
        assert_eq!(read_all(conn, id), 8);
        drain_frames(conn, now);
        conn.retire_stream(id);
        id
    }

    /// Stream state must not outlive the stream. Regression: nothing ever
    /// removed a `StreamState`, so a long-lived connection grew without
    /// bound and every flush walked every stream ever opened.
    #[test]
    fn finished_streams_are_released_once_acknowledged() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.path.recovery.congestion_mut().set_congestion_window_for_tests(u64::MAX / 2);
        conn.peer_max_streams_bidi = u64::MAX;
        for _ in 0..1000 {
            exchange_and_retire(&mut conn, now);
        }
        // Retired by the driver, but our FINs are not yet acknowledged.
        assert_eq!(conn.streams.len(), 1000, "released before the FIN was acknowledged");
        ack_everything(&mut conn, now);
        assert_eq!(conn.streams.len(), 0, "stream state leaked");
    }

    /// A stream whose data is still in flight waits for the acknowledgement
    /// (a loss would need it to retransmit), then goes.
    #[test]
    fn a_stream_with_unacknowledged_data_is_released_only_after_the_ack() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = exchange_and_retire(&mut conn, now);
        assert!(conn.streams.contains_key(&id));
        // Acknowledge everything but the packet carrying the stream data.
        let data_pn = conn.space(SpaceId::Data).next_pn - 1;
        conn.pto_ping_pending[space_index(SpaceId::Data)] = true;
        drain_frames(&mut conn, now);
        let ping_pn = conn.space(SpaceId::Data).next_pn - 1;
        // (20 ms on: well inside the time threshold, so the unacknowledged
        // data packet is not declared lost by this acknowledgement.)
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest: ping_pn, delay: 0, ranges: vec![(ping_pn, ping_pn)], ecn: None },
            now + Duration::from_millis(20),
        );
        assert!(conn.streams.contains_key(&id), "released with data in flight");
        conn.handle_frame(
            SpaceId::Data,
            Frame::Ack { largest: ping_pn, delay: 0, ranges: vec![(data_pn, ping_pn)], ecn: None },
            now + Duration::from_millis(21),
        );
        assert!(!conn.streams.contains_key(&id), "not released after the ack");
    }

    /// A late frame for a released stream (a retransmission that crossed
    /// the acknowledgement, or a MAX_STREAM_DATA) is ignored, not turned
    /// into a new stream.
    #[test]
    fn late_frames_for_a_retired_stream_do_not_recreate_it() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let id = exchange_and_retire(&mut conn, now);
        ack_everything(&mut conn, now);
        assert!(conn.streams.is_empty());
        conn.handle_frame(SpaceId::Data, Frame::MaxStreamData { id, max: 1 << 30 }, now);
        conn.handle_frame(
            SpaceId::Data,
            Frame::Stream { id, offset: 0, data: Bytes::from_static(b"response"), fin: true },
            now,
        );
        assert!(conn.streams.is_empty(), "a late frame recreated the stream");
        assert_eq!(closed_with(&mut conn), None);
        // A peer-opened stream likewise. The driver gives it up without
        // ever finishing our side, so retiring resets it first and the
        // release waits for that RESET_STREAM to be acknowledged.
        let peer = StreamId::new(Side::Server, Dir::Bi, 0);
        conn.handle_frame(SpaceId::Data, Frame::Stream { id: peer, offset: 0, data: Bytes::from_static(b"hi"), fin: true }, now);
        assert_eq!(read_all(&mut conn, peer), 2);
        conn.retire_stream(peer);
        let out = drain_frames(&mut conn, now);
        assert!(carries(&out, |f| matches!(f, Frame::ResetStream { id: sid, error_code: 0, final_size: 0 } if *sid == peer)), "{out:?}");
        assert!(conn.streams.contains_key(&peer), "released before the reset was acknowledged");
        ack_everything(&mut conn, now);
        assert!(conn.streams.is_empty(), "not released after the reset was acknowledged");
        conn.handle_frame(SpaceId::Data, Frame::Stream { id: peer, offset: 0, data: Bytes::from_static(b"hi"), fin: true }, now);
        assert!(conn.streams.is_empty(), "a late peer frame recreated the stream");
        assert_eq!(closed_with(&mut conn), None);
    }

    /// RFC 9000 section 13.2.3: an ACK frame reports every received packet
    /// still being tracked, as ranges. Regression: every ACK carried only
    /// the largest packet number, so any reordering on the path made the
    /// peer treat the lower packets as lost and retransmit them.
    #[test]
    fn ack_frames_carry_every_received_range() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        for pn in [1u64, 2, 4, 5, 7] {
            conn.on_decrypted(SpaceId::Data, false, pn, &ping, now);
        }
        let out = drain_frames(&mut conn, now);
        let last_ack = out
            .iter()
            .flat_map(|(_, frames)| frames.iter())
            .filter_map(|f| match f {
                Frame::Ack { largest, ranges, .. } => Some((*largest, ranges.clone())),
                _ => None,
            })
            .last()
            .expect("an ACK");
        assert_eq!(last_ack.0, 7);
        assert_eq!(last_ack.1, vec![(7, 7), (4, 5), (1, 2)], "ranges: {out:?}");
    }

    /// RFC 9000 section 18.2: the peer's ACK Delay is scaled by its own
    /// ack_delay_exponent, not a fixed 3. Observed through the RTT
    /// estimate: the second sample is adjusted by the decoded delay.
    #[test]
    fn peer_ack_delay_is_decoded_with_its_ack_delay_exponent() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.peer_tp = Some(TransportParameters { ack_delay_exponent: 5, ..Default::default() });
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, b"one").unwrap();
        drain_frames(&mut conn, now);
        conn.handle_frame(SpaceId::Data, Frame::Ack { largest: 0, delay: 0, ranges: vec![(0, 0)], ecn: None }, now + Duration::from_millis(100));
        let t1 = now + Duration::from_millis(100);
        conn.write_stream(id, b"two").unwrap();
        drain_frames(&mut conn, t1);
        // A delay field of 1000: 32 ms at exponent 5, 8 ms at exponent 3.
        conn.handle_frame(SpaceId::Data, Frame::Ack { largest: 1, delay: 1000, ranges: vec![(1, 1)], ecn: None }, t1 + Duration::from_millis(200));
        assert_eq!(conn.path.recovery.rtt().smoothed_rtt(), Duration::from_millis(108), "latest 200 ms less a 32 ms ack delay, smoothed from 100 ms");
    }

    /// RFC 9000 section 13.2.4: once the peer acknowledges a packet that
    /// carried one of our ACKs, the packets that ACK covered are no longer
    /// reported; later ones still are.
    #[test]
    fn acknowledged_acks_prune_the_reported_ranges() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        for pn in [1u64, 2, 4] {
            conn.on_decrypted(SpaceId::Data, false, pn, &ping, now);
        }
        drain_frames(&mut conn, now);
        // The peer acknowledges every packet we sent so far: our ACKs.
        ack_everything(&mut conn, now);
        conn.on_decrypted(SpaceId::Data, false, 7, &ping, now);
        let out = drain_frames(&mut conn, now);
        let ranges = out
            .iter()
            .flat_map(|(_, frames)| frames.iter())
            .find_map(|f| match f {
                Frame::Ack { ranges, .. } => Some(ranges.clone()),
                _ => None,
            })
            .expect("an ACK");
        assert_eq!(ranges, vec![(7, 7)], "{out:?}");
    }

    /// RFC 9000 section 19.3: ACK Delay is the time since the largest
    /// acknowledged packet arrived, scaled by our ack_delay_exponent (3).
    #[test]
    fn ack_delay_reports_the_time_since_the_largest_packet_arrived() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        conn.space_mut(SpaceId::Data).pending_ack.clear();
        conn.on_decrypted(SpaceId::Data, false, 3, &ping, now);
        // Already queued at `now` with no delay; a second packet 40 ms on is
        // acknowledged 8 ms after it arrived.
        drain_frames(&mut conn, now);
        let t1 = now + Duration::from_millis(40);
        conn.on_decrypted(SpaceId::Data, false, 4, &ping, t1);
        conn.transmits.clear();
        conn.space_mut(SpaceId::Data).pending_ack.insert(4);
        conn.queue_acks(SpaceId::Data, t1 + Duration::from_millis(8));
        let out = drain_frames(&mut conn, t1);
        let delay = out
            .iter()
            .flat_map(|(_, frames)| frames.iter())
            .find_map(|f| match f {
                Frame::Ack { largest: 4, delay, .. } => Some(*delay),
                _ => None,
            })
            .expect("an ACK");
        assert_eq!(delay, 8000 >> 3, "{out:?}");
    }

    /// A Handshake packet (RFC 9000 section 17.2.4) from the peer to `conn`,
    /// carrying `payload` under the Handshake keys `conn` currently holds.
    fn peer_handshake_packet(conn: &Connection, pn: u64, payload: &[u8]) -> Vec<u8> {
        let peer = match conn.side {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        };
        let keys = conn.space(SpaceId::Handshake).keys(peer, conn.version).expect("Handshake keys").local;
        let mut body = payload.to_vec();
        writer::pad_to(&mut body, 16);
        let pn_len = 1;
        let header = long_header::build_handshake(
            conn.version,
            &conn.local_cid,
            &conn.rem_cid,
            pn,
            pn_len,
            body.len() + keys.tag_len(),
        );
        let pn_offset = header.len() - pn_len;
        keys.encrypt(pn, &header, &mut body);
        let mut packet = header;
        packet.append(&mut body);
        keys.protect_header(pn_offset, &mut packet, true);
        packet
    }

    fn test_secrets() -> (TrafficSecret, TrafficSecret) {
        crate::transport::packet::protection::initial_secrets(QuicVersion::V1, &[5, 6, 7, 8])
    }

    /// RFC 9001 sections 4.9.1 and 4.9.2: a client discards Initial keys
    /// when it first sends a Handshake packet and Handshake keys when the
    /// handshake is confirmed (HANDSHAKE_DONE), and no probe is armed for
    /// a discarded space. Regression: no keys were ever discarded, so the
    /// Initial and Handshake probe timers and sent-packet records lived on
    /// for the whole connection.
    #[test]
    fn client_discards_initial_and_handshake_keys() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.spaces[1].secrets = Some(test_secrets());
        assert!(conn.spaces[0].secrets.is_some());
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        // Acknowledging a Handshake packet is the first Handshake packet sent.
        conn.on_decrypted(SpaceId::Handshake, false, 0, &ping, now);
        drain_frames(&mut conn, now);
        assert!(conn.spaces[0].secrets.is_none(), "Initial keys kept after the first Handshake packet");
        conn.handle_frame(SpaceId::Data, Frame::HandshakeDone, now);
        assert!(conn.spaces[1].secrets.is_none(), "Handshake keys kept after HANDSHAKE_DONE");
        // No probe for the discarded spaces: well past a probe timeout
        // nothing leaves in either (the ClientHello was never acknowledged).
        conn.handle_timeout(now + Duration::from_secs(3));
        let out = drain_frames(&mut conn, now + Duration::from_secs(3));
        assert!(
            out.iter().all(|(ty, _)| *ty != Some(TYPE_INITIAL) && *ty != Some(TYPE_HANDSHAKE)),
            "a probe went out in a discarded space: {out:?}"
        );
    }

    /// A server keeps its Handshake keys until the packet carrying
    /// HANDSHAKE_DONE is acknowledged, so a client whose HANDSHAKE_DONE was
    /// lost and is still sending Handshake packets is answered, not met
    /// with undecryptable silence; after the acknowledgement they go.
    #[test]
    fn server_keeps_handshake_keys_until_handshake_done_is_acknowledged() {
        let now = Instant::now();
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        conn.spaces[1].secrets = Some(test_secrets());
        conn.spaces[2].secrets = Some(test_secrets());
        conn.handshake_done_pending = true;
        let sent = drain_frames(&mut conn, now);
        assert!(carries(&sent, |f| matches!(f, Frame::HandshakeDone)));
        let done_pn = conn.space(SpaceId::Data).next_pn - 1;
        assert!(conn.spaces[1].secrets.is_some(), "Handshake keys discarded before HANDSHAKE_DONE was acknowledged");

        // A retransmitted client Handshake packet is still decrypted and
        // acknowledged in the Handshake space.
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        let packet = peer_handshake_packet(&conn, 7, &ping);
        conn.handle_packet(now, &packet);
        let out = drain_frames(&mut conn, now);
        assert!(out.iter().any(|(ty, fr)| *ty == Some(TYPE_HANDSHAKE) && fr.iter().any(|f| matches!(f, Frame::Ack { largest: 7, .. }))), "{out:?}");

        conn.handle_frame(SpaceId::Data, Frame::Ack { largest: done_pn, delay: 0, ranges: vec![(done_pn, done_pn)], ecn: None }, now + Duration::from_millis(20));
        assert!(conn.spaces[1].secrets.is_none(), "Handshake keys kept after HANDSHAKE_DONE was acknowledged");
        assert!(conn.spaces[0].secrets.is_none(), "Initial keys kept after the handshake");
    }

    /// RFC 9001 section 4.9: a packet for a discarded space is dropped.
    #[test]
    fn packets_for_a_discarded_space_are_dropped() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.spaces[1].secrets = Some(test_secrets());
        let scid: Vec<u8> = conn.rem_cid.as_slice().to_vec();
        let initial = server_initial(&conn, &scid, 9, &ack_only());
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        conn.on_decrypted(SpaceId::Handshake, false, 0, &ping, now);
        drain_frames(&mut conn, now);
        assert!(conn.spaces[0].secrets.is_none());
        conn.handle_packet(now, &initial);
        assert_ne!(conn.spaces[0].largest_received, Some(9), "an Initial was processed after the keys were discarded");
    }

    /// A server ready to send 1-RTT stream data, with an open congestion
    /// window, and a datagram of `len` bytes from the client.
    fn server_with_data_to_send(validated: bool, now: Instant) -> (Connection, StreamId) {
        let mut conn = if validated {
            test_server(QuicVersion::V1, &[QuicVersion::V1])
        } else {
            test_server_unvalidated(QuicVersion::V1, &[QuicVersion::V1])
        };
        conn.spaces[2].secrets = Some(test_secrets());
        conn.path.recovery.congestion_mut().set_congestion_window_for_tests(u64::MAX / 2);
        conn.loss.set_handshake_confirmed(true);
        conn.handshake_done = true;
        conn.peer_max_datagram = 0;
        let id = conn.open_bi().expect("stream");
        conn.streams.get_mut(&id).unwrap().send.max_data = u64::MAX;
        conn.conn_max_data = u64::MAX;
        conn.write_stream(id, &vec![0xab; 20_000]).unwrap();
        let _ = now;
        (conn, id)
    }

    /// RFC 9000 section 8.1: before the client's address is validated a
    /// server sends at most three times the bytes it has received from it.
    /// Regression: nothing counted bytes either way, so one spoofed
    /// 1200-byte Initial could draw an unbounded flight at its victim.
    #[test]
    fn an_unvalidated_server_sends_at_most_three_times_what_it_received() {
        let now = Instant::now();
        let (mut conn, _) = server_with_data_to_send(false, now);
        conn.handle_packet(now, &[0u8; 1200]);
        let first: usize = drain_lens(&mut conn, now).iter().sum();
        assert!(first <= 3600, "{first} bytes sent after receiving 1200");
        assert!(first > 2400, "limit not used: only {first} bytes sent");
        // Nothing more until the client sends again, and then at once:
        // no probe timeout is waited for.
        assert_eq!(drain_lens(&mut conn, now).iter().sum::<usize>(), 0);
        conn.handle_packet(now, &[0u8; 1000]);
        let second: usize = drain_lens(&mut conn, now).iter().sum();
        assert!(second > 0 && first + second <= 3 * 2200, "{first} + {second} after receiving 2200");
    }

    /// While the limit holds, no probe timer is armed (RFC 9002 section
    /// 6.2.2.1); one is again once more bytes arrive.
    #[test]
    fn no_probe_timer_while_at_the_amplification_limit() {
        let now = Instant::now();
        let (mut conn, _) = server_with_data_to_send(false, now);
        conn.handle_packet(now, &[0u8; 1200]);
        drain_lens(&mut conn, now);
        let blocked = conn.poll_timeout().expect("idle timeout at least");
        assert!(blocked > now + Duration::from_secs(10), "a probe is armed while at the limit");
        // Enough from the client for the rest to leave: no longer at the
        // limit, data in flight, so a probe is armed again.
        conn.handle_packet(now, &[0u8; 8000]);
        assert!(drain_lens(&mut conn, now).iter().sum::<usize>() > 15_000);
        let armed = conn.poll_timeout().expect("a probe");
        assert!(armed < now + Duration::from_secs(5), "no probe armed once bytes arrived");
    }

    /// A Retry token, or a packet protected with Handshake keys, validates
    /// the address and lifts the limit.
    #[test]
    fn a_retry_token_or_a_handshake_packet_lifts_the_limit() {
        let now = Instant::now();
        let mut conn = Connection::new_server(
            now,
            "127.0.0.1:50000".parse().unwrap(),
            HandshakeConfig { role: HandshakeRole::Server, mode: HandshakeMode::Quic, ..Default::default() },
            ConnectionId::from_slice(&[0xaa; 8]),
            ConnectionId::from_slice(&[0xbb; 8]),
            QuicVersion::V1,
            &[QuicVersion::V1],
            ConnectionId::from_slice(&[0xcc; 8]),
            ConnectionId::from_slice(&[0xbb; 8]),
            Some(ConnectionId::from_slice(&[0xdd; 8])),
            None,
            None,
            None,
            None,
            None,
            FlowControlLimits::default(),
            CongestionAlgorithm::default(),
            true,
            None,
        );
        conn.spaces[2].secrets = Some(test_secrets());
        conn.path.recovery.congestion_mut().set_congestion_window_for_tests(u64::MAX / 2);
        let id = conn.open_bi().expect("stream");
        conn.streams.get_mut(&id).unwrap().send.max_data = u64::MAX;
        conn.conn_max_data = u64::MAX;
        conn.write_stream(id, &vec![0xab; 20_000]).unwrap();
        assert!(drain_lens(&mut conn, now).iter().sum::<usize>() > 20_000, "a Retry-validated client is limited");

        let (mut conn, _) = server_with_data_to_send(false, now);
        conn.spaces[1].secrets = Some(test_secrets());
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        let packet = peer_handshake_packet(&conn, 0, &ping);
        conn.handle_packet(now, &packet);
        assert!(drain_lens(&mut conn, now).iter().sum::<usize>() > 20_000, "a Handshake packet did not validate the address");
    }

    /// A client with one RTT sample of 100 ms, a wide-open congestion
    /// window and 200 KB queued on a stream, idle at `t0`.
    fn paced_sender(now: Instant) -> (Connection, Instant) {
        let mut conn = test_client(now);
        conn.loss.set_handshake_confirmed(true);
        conn.handshake_done = true;
        let id = conn.open_bi().expect("stream");
        conn.streams.get_mut(&id).unwrap().send.max_data = u64::MAX;
        conn.conn_max_data = u64::MAX;
        conn.write_stream(id, b"x").unwrap();
        drain_frames(&mut conn, now);
        let t0 = now + Duration::from_millis(100);
        ack_everything(&mut conn, t0);
        assert!(conn.path.recovery.rtt().has_rtt_sample());
        conn.path.recovery.congestion_mut().set_congestion_window_for_tests(240_000);
        conn.write_stream(id, &vec![0xab; 200_000]).unwrap();
        (conn, t0)
    }

    /// RFC 9002 section 7.7: a sender paces stream data over the round
    /// trip instead of releasing a whole window at once. Regression: the
    /// flush emitted packets until the congestion window was full, so a
    /// bulk sender burst up to a full window into the path.
    #[test]
    fn stream_data_is_paced_after_an_initial_burst() {
        let now = Instant::now();
        let (mut conn, t0) = paced_sender(now);
        let burst: usize = drain_lens(&mut conn, t0).iter().sum();
        assert!(burst > 0 && burst <= 12_000, "first burst from idle was {burst} bytes, not within the initial window");
        // While data is in flight each wake-up releases at most a datagram
        // plus one millisecond of credit, never a batch, so the rest is
        // spread over the round trip: 2 x 240 KB per 100 ms is 4800 bytes
        // per millisecond.
        let mut total = burst;
        for step in 1..=20u64 {
            let lens = drain_lens(&mut conn, t0 + Duration::from_millis(step));
            assert!(lens.len() <= 5, "{} datagrams released at once at step {step}", lens.len());
            total += lens.iter().sum::<usize>();
        }
        assert!(total <= 12_000 + 20 * 6000, "{total} bytes within 20 ms of a 100 ms round trip");
        assert!(conn.poll_timeout().is_some_and(|t| t <= t0 + Duration::from_millis(25)), "no pacing deadline armed");
    }

    /// RFC 9221 section 5.4: DATAGRAM frames are subject to congestion
    /// control, pacing included, like any other data.
    #[test]
    fn datagrams_are_paced_after_an_initial_burst() {
        let now = Instant::now();
        let (mut conn, t0) = paced_sender(now);
        conn.streams.clear();
        for _ in 0..200 {
            conn.datagram_tx.push_back(Bytes::from(vec![0xcd; 1000]));
        }
        let burst: usize = drain_lens(&mut conn, t0).iter().sum();
        assert!(burst > 0 && burst <= 12_000, "first burst from idle was {burst} bytes, not within the initial window");
        for step in 1..=5u64 {
            let lens = drain_lens(&mut conn, t0 + Duration::from_millis(step));
            assert!(lens.len() <= 7, "{} datagrams released at once at step {step}", lens.len());
        }
        assert!(!conn.datagram_tx.is_empty(), "all sent within 5 ms of a 100 ms round trip");
        assert!(conn.poll_timeout().is_some_and(|t| t <= t0 + Duration::from_millis(10)), "no pacing deadline armed");
    }

    /// Acknowledgements and probe packets are not held by the pacer.
    #[test]
    fn acks_and_probes_are_not_paced() {
        let now = Instant::now();
        let (mut conn, t0) = paced_sender(now);
        drain_lens(&mut conn, t0);
        // Pacing credit is spent; a packet from the peer is still
        // acknowledged at once.
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        conn.on_decrypted(SpaceId::Data, false, 50, &ping, t0);
        let out = drain_frames(&mut conn, t0);
        assert!(carries(&out, |f| matches!(f, Frame::Ack { largest: 50, .. })), "ACK held back by the pacer: {out:?}");
        // A probe timeout likewise sends its probe.
        let later = t0 + Duration::from_secs(3);
        conn.handle_timeout(later);
        assert!(!drain_frames(&mut conn, later).is_empty(), "probe held back by the pacer");
    }

    /// A connection runs CUBIC unless told otherwise.
    #[test]
    fn connections_run_cubic_by_default() {
        let conn = test_client(Instant::now());
        assert_eq!(conn.path.recovery.congestion().algorithm(), CongestionAlgorithm::Cubic);
    }

    /// An established server whose client allows four active connection
    /// IDs, with the endpoint's reply to its request for spare IDs applied.
    fn server_with_spare_cids(now: Instant) -> (Connection, Vec<(ConnectionId, [u8; 16])>) {
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        conn.spaces[1].secrets = Some(test_secrets());
        conn.spaces[2].secrets = Some(test_secrets());
        receive_peer_tp(&mut conn, &TransportParameters { active_connection_id_limit: 4, ..client_tp() });
        conn.maybe_establish();
        assert!(conn.established);
        let issued: Vec<(ConnectionId, [u8; 16])> = (1u8..=3)
            .map(|i| (ConnectionId::from_slice(&[i; 8]), [i; 16]))
            .collect();
        assert_eq!(conn.poll_endpoint_events(), Some(EndpointEvent::NeedConnectionIds(3)), "no request for spare IDs");
        conn.handle_event(now, ConnectionEvent::LocalConnectionIds(issued.clone()));
        (conn, issued)
    }

    fn new_cids_sent(packets: &[(Option<u8>, Vec<Frame>)]) -> Vec<(u64, u64, ConnectionId, [u8; 16])> {
        packets
            .iter()
            .flat_map(|(_, fr)| fr.iter())
            .filter_map(|f| match f {
                Frame::NewConnectionId { seq, retire_prior_to, cid, reset_token } => Some((*seq, *retire_prior_to, cid.clone(), *reset_token)),
                _ => None,
            })
            .collect()
    }

    /// RFC 9000 section 5.1.1: after the handshake an endpoint issues spare
    /// connection IDs, up to the peer's active_connection_id_limit, each
    /// with its own sequence number and stateless reset token; a lost
    /// NEW_CONNECTION_ID is sent again. Regression: nothing was ever
    /// issued, so a peer could not migrate or rebind without linkability.
    #[test]
    fn server_issues_spare_connection_ids_after_the_handshake() {
        let now = Instant::now();
        let (mut conn, issued) = server_with_spare_cids(now);
        let sent = new_cids_sent(&drain_frames(&mut conn, now));
        let expected: Vec<(u64, u64, ConnectionId, [u8; 16])> = issued
            .iter()
            .enumerate()
            .map(|(i, (cid, tok))| (i as u64 + 1, 0, cid.clone(), *tok))
            .collect();
        assert_eq!(sent, expected, "NEW_CONNECTION_ID frames for the three spare IDs");
        assert_eq!(conn.poll_endpoint_events(), None, "asked again although the peer's limit is met");

        // Lose the packet that carried them: they are sent again.
        for _ in 0..3 {
            conn.pto_ping_pending[space_index(SpaceId::Data)] = true;
            conn.flush_pending_packets(now);
        }
        let largest = conn.space(SpaceId::Data).next_pn - 1;
        drain_frames(&mut conn, now);
        conn.handle_frame(SpaceId::Data, Frame::Ack { largest, delay: 0, ranges: vec![(largest, largest)], ecn: None }, now + Duration::from_millis(20));
        let again = new_cids_sent(&drain_frames(&mut conn, now));
        assert_eq!(again, expected, "lost NEW_CONNECTION_ID frames not sent again");
    }

    /// RFC 9000 section 5.1.2: when the peer retires one of our IDs, the
    /// endpoint stops routing on it and a replacement is issued; retiring
    /// an ID we never issued is a PROTOCOL_VIOLATION.
    #[test]
    fn a_retired_local_connection_id_is_replaced() {
        let now = Instant::now();
        let (mut conn, issued) = server_with_spare_cids(now);
        drain_frames(&mut conn, now);
        conn.handle_frame(SpaceId::Data, Frame::RetireConnectionId { seq: 1 }, now);
        assert_eq!(conn.poll_endpoint_events(), Some(EndpointEvent::RetireConnectionId(issued[0].0.clone())));
        assert_eq!(conn.poll_endpoint_events(), Some(EndpointEvent::NeedConnectionIds(1)));
        let fresh = (ConnectionId::from_slice(&[9; 8]), [9; 16]);
        conn.handle_event(now, ConnectionEvent::LocalConnectionIds(vec![fresh.clone()]));
        let sent = new_cids_sent(&drain_frames(&mut conn, now));
        assert_eq!(sent, vec![(4, 0, fresh.0, fresh.1)], "replacement with the next sequence number");
        assert_eq!(closed_with(&mut conn), None);
        conn.handle_frame(SpaceId::Data, Frame::RetireConnectionId { seq: 9 }, now);
        assert_eq!(closed_with(&mut conn), Some(PROTOCOL_VIOLATION));
    }

    /// A 1-RTT packet (short header) from the peer to `conn`, carrying
    /// `payload` under the Data keys `conn` holds, padded to `size`.
    fn peer_1rtt_packet(conn: &Connection, pn: u64, payload: &[u8], size: usize) -> Vec<u8> {
        peer_1rtt_packet_to(conn, &conn.local_cid, pn, payload, size)
    }

    fn peer_1rtt_packet_to(conn: &Connection, dcid: &ConnectionId, pn: u64, payload: &[u8], size: usize) -> Vec<u8> {
        let peer = match conn.side {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        };
        let keys = conn.space(SpaceId::Data).keys(peer, conn.version).expect("Data keys").local;
        let pn_len = 2;
        let header = short_header::build(dcid, false, false, pn, pn_len);
        let mut body = payload.to_vec();
        writer::pad_to(&mut body, size.saturating_sub(header.len() + keys.tag_len()).max(4));
        let pn_offset = header.len() - pn_len;
        keys.encrypt(pn, &header, &mut body);
        let mut packet = header;
        packet.append(&mut body);
        keys.protect_header(pn_offset, &mut packet, true);
        packet
    }

    /// Every datagram `conn` sends: destination, size and frames.
    fn drain_to(conn: &mut Connection, now: Instant) -> Vec<(SocketAddr, usize, Vec<Frame>)> {
        let mut out = Vec::new();
        let mut buf = Vec::new();
        while let Some(tx) = conn.poll_transmit(now, &mut buf) {
            let (_, frames) = peer_decrypt(conn, &buf);
            out.push((tx.destination, tx.size, frames));
        }
        out
    }

    fn challenge_sent_to(out: &[(SocketAddr, usize, Vec<Frame>)], addr: SocketAddr) -> Option<[u8; 8]> {
        out.iter().filter(|(d, _, _)| *d == addr).flat_map(|(_, _, fr)| fr.iter()).find_map(|f| match f {
            Frame::PathChallenge { data } => Some(*data),
            _ => None,
        })
    }

    /// An established server with 1-RTT keys, as after the handshake.
    fn established_server(now: Instant) -> Connection {
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        // Its probes would take window the tests reason about.
        conn.set_path_mtu_discovery(false);
        conn.spaces[2].secrets = Some(test_secrets());
        receive_peer_tp(&mut conn, &client_tp());
        conn.maybe_establish();
        assert!(conn.established);
        conn.loss.set_handshake_confirmed(true);
        conn.handshake_done = true;
        drain_to(&mut conn, now);
        conn
    }

    const ECT0: u8 = 0b10;
    const ECT1: u8 = 0b01;
    const CE: u8 = 0b11;

    /// The codepoints of everything `conn` sends.
    fn drain_marks(conn: &mut Connection, now: Instant) -> Vec<Option<u8>> {
        let mut buf = Vec::new();
        std::iter::from_fn(|| conn.poll_transmit(now, &mut buf).map(|tx| tx.ecn)).collect()
    }

    /// A server that marks, as `established_server` leaves it.
    fn ecn_server(now: Instant) -> Connection {
        let mut conn = established_server(now);
        conn.peer_max_datagram = 65535;
        conn.local_tp.max_datagram_frame_size = Some(65535);
        conn
    }

    /// Send one DATAGRAM frame and return its packet number and codepoint.
    fn send_one(conn: &mut Connection, now: Instant) -> (u64, Option<u8>) {
        let pn = conn.spaces[2].next_pn;
        conn.send_datagram(Bytes::from_static(b"x")).unwrap();
        conn.flush_pending_packets(now);
        let marks = drain_marks(conn, now);
        assert_eq!(marks.len(), 1);
        (pn, marks[0])
    }

    /// Acknowledge `ranges` to `conn`, with ECN counts if given.
    fn peer_ack(conn: &mut Connection, now: Instant, pn: u64, ranges: &[(u64, u64)], counts: Option<(u64, u64, u64)>) {
        let mut payload = Vec::new();
        writer::ack(&mut payload, 0, ranges);
        if let Some((ect0, ect1, ce)) = counts {
            payload[0] = 0x03;
            for count in [ect0, ect1, ce] {
                crate::transport::varint::encode(count, &mut payload);
            }
        }
        let packet = peer_1rtt_packet(conn, pn, &payload, 60);
        let from = conn.remote_address();
        conn.handle_datagram_from(now, from, &packet);
    }

    #[test]
    fn outgoing_packets_are_marked_ect0() {
        if !cfg!(any(target_os = "linux", target_os = "macos")) {
            return;
        }
        let now = Instant::now();
        let mut conn = ecn_server(now);
        assert_eq!(send_one(&mut conn, now).1, Some(ECT0));
    }

    /// RFC 9000 section 13.4.1: each packet is counted once, by codepoint.
    #[test]
    fn received_codepoints_are_reported_in_ack_ecn() {
        let now = Instant::now();
        let mut conn = ecn_server(now);
        let from = conn.remote_address();
        for (pn, mark) in [(1, ECT0), (2, ECT0), (3, ECT1), (4, CE), (4, CE)] {
            let packet = peer_1rtt_packet(&conn, pn, &ping_frame(), 60);
            conn.handle_datagram_ecn(now, from, Some(mark), &packet);
        }
        let counts = drain_to(&mut conn, now)
            .iter()
            .flat_map(|(_, _, frames)| frames.iter())
            .filter_map(|f| match f {
                Frame::Ack { ecn, .. } => Some(*ecn),
                _ => None,
            })
            .next_back()
            .expect("an ACK");
        let counts = counts.expect("ECN counts");
        assert_eq!((counts.ect0, counts.ect1, counts.ce), (2, 1, 1));
    }

    /// Marking goes on for as long as the counts account for what was sent,
    /// past the packets used to test the path (RFC 9000 appendix A.4).
    #[test]
    fn a_path_that_reports_counts_stays_marked() {
        if !cfg!(any(target_os = "linux", target_os = "macos")) {
            return;
        }
        let now = Instant::now();
        let mut conn = ecn_server(now);
        let mut acked = 0;
        for i in 1..=30 {
            let (pn, mark) = send_one(&mut conn, now);
            assert_eq!(mark, Some(ECT0), "packet {i}");
            acked += 1;
            peer_ack(&mut conn, now, i, &[(pn, pn)], Some((acked, 0, 0)));
            drain_marks(&mut conn, now);
        }
    }

    /// RFC 9000 section 13.4.2: counts that do not add up end marking.
    #[test]
    fn inconsistent_counts_end_marking() {
        for (what, counts) in [
            ("no counts", None),
            ("too few", Some((0, 0, 0))),
            ("remarked to ECT(1)", Some((0, 1, 0))),
            ("more than were sent", Some((1000, 0, 0))),
        ] {
            let now = Instant::now();
            let mut conn = ecn_server(now);
            let (pn, _) = send_one(&mut conn, now);
            peer_ack(&mut conn, now, 1, &[(pn, pn)], counts);
            drain_marks(&mut conn, now);
            assert_eq!(send_one(&mut conn, now).1, None, "{what}");
        }
    }

    /// A path that drops marked packets must not stop the connection.
    #[test]
    fn a_path_that_loses_every_marked_packet_is_no_longer_marked() {
        let now = Instant::now();
        let mut conn = ecn_server(now);
        conn.datagram_tx.push_back(Bytes::from_static(b"x"));
        conn.flush_pending_packets(now);
        let mut later = now;
        for _ in 0..4 {
            later += Duration::from_secs(5);
            drain_marks(&mut conn, later);
            conn.handle_timeout(later);
        }
        drain_marks(&mut conn, later);
        assert_eq!(send_one(&mut conn, later).1, None);
    }

    /// RFC 9002 section 7.1: a new CE mark is a congestion event.
    #[test]
    fn a_new_ce_mark_reduces_the_window() {
        if !cfg!(any(target_os = "linux", target_os = "macos")) {
            return;
        }
        let now = Instant::now();
        let mut conn = ecn_server(now);
        let (first, _) = send_one(&mut conn, now);
        peer_ack(&mut conn, now, 1, &[(first, first)], Some((1, 0, 0)));
        drain_marks(&mut conn, now);
        let before = conn.congestion_window_for_tests();
        let (second, _) = send_one(&mut conn, now);
        peer_ack(&mut conn, now, 2, &[(second, second)], Some((1, 0, 1)));
        let after = conn.congestion_window_for_tests();
        assert!(after < before, "{after} not below {before}");
        // The same count again is not another mark.
        drain_marks(&mut conn, now);
        let (third, _) = send_one(&mut conn, now);
        peer_ack(&mut conn, now, 3, &[(third, third)], Some((2, 0, 1)));
        assert!(conn.congestion_window_for_tests() >= after);
    }

    /// Every datagram `conn` sends: the socket it goes out of and its frames.
    fn drain_by_socket(conn: &mut Connection, now: Instant) -> Vec<(usize, Vec<Frame>)> {
        let mut out = Vec::new();
        let mut buf = Vec::new();
        while let Some(tx) = conn.poll_transmit(now, &mut buf) {
            out.push((tx.local, peer_decrypt(conn, &buf).1));
        }
        out
    }

    fn challenged(frames: &[Frame]) -> bool {
        frames.iter().any(|f| matches!(f, Frame::PathChallenge { .. }))
    }

    /// The client keeps its address and sends to another of ours: the first
    /// datagram we send from there carries a PATH_CHALLENGE, whether the
    /// client probes it first or just moves (RFC 9000 section 9.6).
    #[test]
    fn a_server_challenges_a_preferred_address_in_its_first_datagram_from_it() {
        let now = Instant::now();
        let mut probe = Vec::new();
        writer::path_challenge(&mut probe, &[7; 8]);
        for (what, payload, moves) in [("probe", probe, false), ("move", ping_frame(), true)] {
            let mut conn = established_server(now);
            let from = conn.remote_address();
            let packet = peer_1rtt_packet(&conn, 1, &payload, 1200);
            conn.set_receiving_local(1);
            conn.handle_datagram_from(now, from, &packet);
            conn.set_receiving_local(0);
            let out = drain_by_socket(&mut conn, now);
            let (_, first) = out.iter().find(|(socket, _)| *socket == 1).expect("a datagram from the new address");
            assert!(challenged(first), "{what}: {first:?}");
            assert_eq!(conn.local_socket(), usize::from(moves), "{what}");
        }
    }

    /// A client that goes back to the address it had is followed there.
    #[test]
    fn a_server_follows_a_client_back_from_the_preferred_address() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let from = conn.remote_address();
        for (pn, socket) in [(1, 1), (2, 0)] {
            let packet = peer_1rtt_packet(&conn, pn, &ping_frame(), 1200);
            conn.set_receiving_local(socket);
            conn.handle_datagram_from(now, from, &packet);
            conn.set_receiving_local(0);
            drain_by_socket(&mut conn, now);
            assert_eq!(conn.local_socket(), socket);
        }
    }

    /// A client with a confirmed handshake, the server's transport
    /// parameters, and `spares` connection IDs of the server's to use.
    fn migratable_client(now: Instant, tp: TransportParameters, spares: u64) -> Connection {
        let mut conn = test_client(now);
        // Room for the handshake's ID and three more.
        conn.local_tp.active_connection_id_limit = 4;
        receive_peer_tp(&mut conn, &tp);
        assert_eq!(closed_with(&mut conn), None);
        conn.loss.set_handshake_confirmed(true);
        conn.handshake_done = true;
        for seq in 1..=spares {
            conn.on_new_connection_id(seq, 0, ConnectionId::from_slice(&[seq as u8 + 0x40; 8]), [seq as u8; 16]);
        }
        drain_to(&mut conn, now);
        conn
    }

    /// RFC 9000 section 9.2 and 9.5: a client moves with a PING and a
    /// PATH_CHALLENGE from the new address, on a connection ID not used
    /// before, and retires the old one once the path answers.
    #[test]
    fn a_client_migrates_to_a_new_local_address() {
        let now = Instant::now();
        let mut conn = migratable_client(now, tp_with(V1, &[V1]), 2);
        let server = conn.remote_address();
        let old_cid = conn.rem_cid.clone();
        assert_eq!(conn.migrate_to_local(1, now), Ok(()));
        assert!(conn.migration_pending());
        assert_ne!(conn.rem_cid, old_cid);
        let out = drain_by_socket(&mut conn, now);
        let new: Vec<&Frame> = out.iter().filter(|(socket, _)| *socket == 1).flat_map(|(_, f)| f).collect();
        assert!(new.iter().any(|f| matches!(f, Frame::Ping)), "{out:?}");
        let challenge = new
            .iter()
            .find_map(|f| match f {
                Frame::PathChallenge { data } => Some(*data),
                _ => None,
            })
            .expect("PATH_CHALLENGE from the new address");
        assert_eq!(conn.take_migration_outcome(), None);
        let mut response = Vec::new();
        writer::path_response(&mut response, &challenge);
        let packet = peer_1rtt_packet(&conn, 5, &response, 1200);
        conn.set_receiving_local(1);
        conn.handle_datagram_from(now, server, &packet);
        conn.set_receiving_local(0);
        assert_eq!(conn.take_migration_outcome(), Some(true));
        assert_eq!(conn.take_migration_outcome(), None);
        assert!(!conn.migration_pending());
        assert_eq!(conn.local_socket(), 1);
        let out = drain_by_socket(&mut conn, now);
        assert!(out.iter().flat_map(|(_, f)| f).any(|f| matches!(f, Frame::RetireConnectionId { seq: 0 })), "{out:?}");
    }

    /// An unanswered migration returns to the old address and connection ID.
    #[test]
    fn a_failed_client_migration_returns_to_the_old_address() {
        let now = Instant::now();
        let mut conn = migratable_client(now, tp_with(V1, &[V1]), 2);
        let old_cid = conn.rem_cid.clone();
        assert_eq!(conn.migrate_to_local(1, now), Ok(()));
        drain_by_socket(&mut conn, now);
        let mut t = now;
        for _ in 0..3 {
            t += Duration::from_secs(5);
            conn.handle_timeout(t);
            drain_by_socket(&mut conn, t);
        }
        assert_eq!(conn.take_migration_outcome(), Some(false));
        assert!(!conn.migration_pending());
        assert_eq!(conn.local_socket(), 0);
        assert_eq!(conn.rem_cid, old_cid);
        assert!(!conn.closed);
    }

    #[test]
    fn a_client_refuses_to_migrate_when_it_must_not() {
        let now = Instant::now();
        let refused = |conn: &mut Connection| conn.migrate_to_local(1, now).err();
        let plain = || tp_with(V1, &[V1]);
        let disabled = || TransportParameters { disable_active_migration: true, ..tp_with(V1, &[V1]) };

        let mut conn = migratable_client(now, plain(), 2);
        conn.handshake_done = false;
        assert_eq!(refused(&mut conn), Some(MigrationRefused::NotConfirmed));
        assert_eq!(refused(&mut migratable_client(now, disabled(), 2)), Some(MigrationRefused::DisabledByPeer));
        assert_eq!(refused(&mut migratable_client(now, plain(), 0)), Some(MigrationRefused::NoSpareConnectionId));
        let mut conn = migratable_client(now, plain(), 2);
        assert_eq!(conn.migrate_to_local(1, now), Ok(()));
        assert_eq!(refused(&mut conn), Some(MigrationRefused::Busy));
        let mut conn = migratable_client(now, plain(), 2);
        conn.close(now, VarInt::from_u32(0), Bytes::new());
        assert_eq!(refused(&mut conn), Some(MigrationRefused::Closed));
        assert_eq!(refused(&mut established_server(now)), Some(MigrationRefused::Server));
    }

    /// RFC 9000 section 18.2: disable_active_migration covers the address
    /// used in the handshake, not the preferred one.
    #[test]
    fn a_client_may_migrate_from_the_preferred_address() {
        let now = Instant::now();
        let preferred = PreferredAddress {
            v4: Some("127.0.0.1:50011".parse().unwrap()),
            v6: None,
            cid: ConnectionId::from_slice(&[0x55; 8]),
            reset_token: [5; 16],
        };
        let tp = TransportParameters {
            disable_active_migration: true,
            preferred_address: Some(preferred),
            ..tp_with(V1, &[V1])
        };
        let mut conn = migratable_client(now, tp, 0);
        for seq in 2..=3u64 {
            conn.on_new_connection_id(seq, 0, ConnectionId::from_slice(&[seq as u8 + 0x40; 8]), [seq as u8; 16]);
        }
        conn.start_preferred_address_migration();
        let out = drain_to(&mut conn, now);
        let at = conn.remote_address();
        let mut response = Vec::new();
        writer::path_response(&mut response, &challenge_sent_to(&out, at).unwrap());
        let packet = peer_1rtt_packet(&conn, 5, &response, 1200);
        conn.handle_datagram_from(now, at, &packet);
        assert_eq!(conn.migrate_to_local(1, now), Ok(()));
    }

    /// RFC 9000 section 9.3: a 1-RTT packet from a new address starts path
    /// validation with a PATH_CHALLENGE to that address, and the peer's
    /// address changes only once the PATH_RESPONSE arrives. Regression:
    /// `remote` was set at construction and never changed, so a client
    /// behind a NAT that rebound lost its connection.
    #[test]
    fn server_validates_a_new_client_address_before_migrating_to_it() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let old = conn.remote_address();
        let new_addr: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        let packet = peer_1rtt_packet(&conn, 1, &ping, 1200);
        conn.handle_datagram_from(now, new_addr, &packet);
        let out = drain_to(&mut conn, now);
        let challenge = challenge_sent_to(&out, new_addr).expect("PATH_CHALLENGE to the new address");
        assert_eq!(conn.remote_address(), old, "migrated before the path was validated");
        let mut response = Vec::new();
        writer::path_response(&mut response, &challenge);
        let packet = peer_1rtt_packet(&conn, 2, &response, 1200);
        conn.handle_datagram_from(now, new_addr, &packet);
        drain_to(&mut conn, now);
        assert_eq!(conn.remote_address(), new_addr, "not migrated after the path was validated");
        // A wrong response does not count.
        let mut conn = established_server(now);
        let packet = peer_1rtt_packet(&conn, 1, &ping, 1200);
        conn.handle_datagram_from(now, new_addr, &packet);
        drain_to(&mut conn, now);
        let mut wrong = Vec::new();
        writer::path_response(&mut wrong, &[0xff; 8]);
        let packet = peer_1rtt_packet(&conn, 2, &wrong, 1200);
        conn.handle_datagram_from(now, new_addr, &packet);
        assert_eq!(conn.remote_address(), old, "migrated on a response to no challenge of ours");
    }

    /// RFC 9000 section 8.1 on the new path: until it is validated the
    /// server sends it at most three times what it received there (the
    /// challenge is padded only as far as that allows).
    #[test]
    fn an_unvalidated_new_path_is_amplification_limited() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let new_addr: SocketAddr = "127.0.0.1:50002".parse().unwrap();
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        let small = peer_1rtt_packet(&conn, 1, &ping, 100);
        conn.handle_datagram_from(now, new_addr, &small);
        let out = drain_to(&mut conn, now);
        let to_new: usize = out.iter().filter(|(d, _, _)| *d == new_addr).map(|(_, n, _)| *n).sum();
        assert!(to_new > 0, "no probe sent to the new address");
        assert!(to_new <= 3 * small.len(), "{to_new} bytes sent to a path that sent {}", small.len());
        assert!(challenge_sent_to(&out, new_addr).is_some());
    }

    /// A peer that sends no limits has granted nothing: no streams, and no
    /// connection-level data.
    #[test]
    fn a_peer_that_omits_its_limits_grants_no_streams_or_data() {
        let mut conn = test_server(QuicVersion::V1, &[QuicVersion::V1]);
        conn.spaces[2].secrets = Some(test_secrets());
        // Only initial_source_connection_id (0x0f), which is mandatory.
        let mut encoded = vec![0x0f, CLIENT_SCID.len() as u8];
        encoded.extend_from_slice(&CLIENT_SCID);
        receive_peer_tp(&mut conn, &TransportParameters::decode(&encoded).unwrap());
        conn.maybe_establish();
        assert_eq!(closed_with(&mut conn), None);
        assert_eq!(conn.conn_max_data, 0);
        assert!(conn.open_bi().is_none());
        assert!(conn.open_uni().is_none());
    }

    /// disable_active_migration restricts the peer's migration to the
    /// address used in the handshake; a client has no reason to send it.
    #[test]
    fn a_client_does_not_disable_active_migration() {
        assert!(!test_client(Instant::now()).local_transport_parameters().disable_active_migration);
    }

    fn ping_frame() -> Vec<u8> {
        let mut p = Vec::new();
        writer::ping(&mut p);
        p
    }

    fn challenge_frame(data: [u8; 8]) -> Vec<u8> {
        let mut p = Vec::new();
        writer::path_challenge(&mut p, &data);
        p
    }

    fn response_frame(data: [u8; 8]) -> Vec<u8> {
        let mut p = Vec::new();
        writer::path_response(&mut p, &data);
        p
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// Queue plenty of stream data and report where it goes.
    fn stream_destinations(conn: &mut Connection, now: Instant) -> Vec<SocketAddr> {
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, &[0x5a; 20_000]).unwrap();
        drain_to(conn, now)
            .into_iter()
            .filter(|(_, _, fr)| fr.iter().any(|f| matches!(f, Frame::Stream { .. })))
            .map(|(d, _, _)| d)
            .collect()
    }

    fn bytes_to(out: &[(SocketAddr, usize, Vec<Frame>)], to: SocketAddr) -> usize {
        out.iter().filter(|(d, _, _)| *d == to).map(|(_, n, _)| *n).sum()
    }

    /// Run the path probe out: three challenges, a probe timeout apart.
    /// Returns what was sent as the path was given up.
    fn expire_path_probe(conn: &mut Connection, now: Instant) -> (Instant, Vec<(SocketAddr, usize, Vec<Frame>)>) {
        let mut t = now;
        let mut last = Vec::new();
        for _ in 0..3 {
            t += Duration::from_secs(5);
            conn.handle_timeout(t);
            last = drain_to(conn, t);
        }
        assert!(conn.probe.is_none(), "probe not abandoned");
        (t, last)
    }

    /// RFC 9000 sections 9.1 and 9.2: probing frames test a path; only a
    /// non-probing packet migrates to it. The probe is still answered.
    #[test]
    fn a_probing_packet_from_a_new_address_does_not_move_the_path() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let old = conn.remote_address();
        let new_addr = addr("127.0.0.1:50101");
        conn.handle_datagram_from(now, new_addr, &peer_1rtt_packet(&conn, 1, &challenge_frame([7; 8]), 1200));
        let out = drain_to(&mut conn, now);
        assert!(
            out.iter().any(|(d, _, fr)| *d == new_addr && fr.iter().any(|f| matches!(f, Frame::PathResponse { data } if *data == [7; 8]))),
            "probe not answered on its path: {out:?}"
        );
        assert_eq!(challenge_sent_to(&out, new_addr), None, "a probe was taken for a migration");
        assert_eq!(stream_destinations(&mut conn, now).into_iter().find(|d| *d != old), None);
    }

    /// RFC 9000 section 9.3: only the highest-numbered non-probing packet
    /// moves the path, so one delayed from an earlier address does not.
    #[test]
    fn a_reordered_packet_from_another_address_does_not_move_the_path() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let old = conn.remote_address();
        let other = addr("127.0.0.1:50102");
        conn.handle_datagram_from(now, old, &peer_1rtt_packet(&conn, 5, &ping_frame(), 1200));
        drain_to(&mut conn, now);
        conn.handle_datagram_from(now, other, &peer_1rtt_packet(&conn, 3, &ping_frame(), 1200));
        let out = drain_to(&mut conn, now);
        assert_eq!(challenge_sent_to(&out, other), None);
        assert_eq!(stream_destinations(&mut conn, now).into_iter().find(|d| *d != old), None);
    }

    /// RFC 9000 section 9.3: data follows the peer to its new address while
    /// that is validated, within three times what arrived from it.
    #[test]
    fn data_follows_a_migrating_client_at_once_within_the_amplification_limit() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let old = conn.remote_address();
        let new_addr = addr("127.0.0.1:50103");
        conn.handle_datagram_from(now, new_addr, &peer_1rtt_packet(&conn, 1, &ping_frame(), 1200));
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, &[0x5a; 20_000]).unwrap();
        let out = drain_to(&mut conn, now);
        assert!(
            out.iter().any(|(d, _, fr)| *d == new_addr && fr.iter().any(|f| matches!(f, Frame::Stream { .. }))),
            "no data to the new address: {out:?}"
        );
        assert!(!out.iter().any(|(d, _, fr)| *d == old && fr.iter().any(|f| matches!(f, Frame::Stream { .. }))));
        assert!(bytes_to(&out, new_addr) <= 3 * 1200, "{} bytes to an unvalidated address", bytes_to(&out, new_addr));
        // The application is told of the new address only once validated.
        assert_eq!(conn.remote_address(), old);
    }

    /// RFC 9000 section 9.3.3: the path left behind is challenged too, so
    /// that a peer still on it can show that it is.
    #[test]
    fn the_previous_path_is_challenged_after_a_migration() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let old = conn.remote_address();
        let new_addr = addr("127.0.0.1:50104");
        conn.handle_datagram_from(now, new_addr, &peer_1rtt_packet(&conn, 1, &ping_frame(), 1200));
        let out = drain_to(&mut conn, now);
        let new_challenge = challenge_sent_to(&out, new_addr).expect("challenge to the new address");
        let old_challenge = challenge_sent_to(&out, old).expect("no challenge to the previous address");
        assert_ne!(new_challenge, old_challenge);
    }

    /// RFC 9000 section 9.3.2: if the new address never validates, sending
    /// returns to the last validated one.
    #[test]
    fn a_failed_validation_returns_to_the_validated_address() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let old = conn.remote_address();
        let new_addr = addr("127.0.0.1:50105");
        conn.handle_datagram_from(now, new_addr, &peer_1rtt_packet(&conn, 1, &ping_frame(), 1200));
        assert!(stream_destinations(&mut conn, now).contains(&new_addr));
        let (_, after) = expire_path_probe(&mut conn, now);
        assert_eq!(conn.path.remote, old);
        assert_eq!(conn.remote_address(), old);
        let data: Vec<SocketAddr> = after
            .iter()
            .filter(|(_, _, fr)| fr.iter().any(|f| matches!(f, Frame::Stream { .. })))
            .map(|(d, _, _)| *d)
            .collect();
        assert!(!data.is_empty() && data.iter().all(|d| *d == old), "{after:?}");
    }

    /// A peer back on its validated address is used there again at once.
    #[test]
    fn a_return_to_the_previous_address_needs_no_new_validation() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let old = conn.remote_address();
        conn.handle_datagram_from(now, addr("127.0.0.1:50106"), &peer_1rtt_packet(&conn, 1, &ping_frame(), 1200));
        drain_to(&mut conn, now);
        conn.handle_datagram_from(now, old, &peer_1rtt_packet(&conn, 2, &ping_frame(), 1200));
        drain_to(&mut conn, now);
        let after = stream_destinations(&mut conn, now);
        assert!(!after.is_empty() && after.iter().all(|d| *d == old), "{after:?}");
        assert!(conn.probe.is_none());
    }

    /// Send data and have it acknowledged 50 ms later, giving the current
    /// path an RTT sample. Returns the later time.
    fn take_rtt_sample(conn: &mut Connection, now: Instant) -> Instant {
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, &[0x5a; 4000]).unwrap();
        drain_to(conn, now);
        let later = now + Duration::from_millis(50);
        let mut ack = Vec::new();
        writer::ack(&mut ack, 0, &[(0, conn.spaces[2].next_pn - 1)]);
        let from = conn.path.remote;
        conn.handle_datagram_from(later, from, &peer_1rtt_packet(conn, 1, &ack, 60));
        drain_to(conn, later);
        assert!(conn.path.recovery.rtt().has_rtt_sample());
        later
    }

    /// RFC 9000 section 9.4: a new host starts with a fresh RTT estimate and
    /// congestion window, which packets sent to the old one must not feed.
    #[test]
    fn a_new_host_starts_with_fresh_rtt_and_congestion_state() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let t = take_rtt_sample(&mut conn, now);
        // Data still in flight on the old path as the client moves.
        let id = conn.open_bi().expect("stream");
        conn.write_stream(id, &[0x5a; 4000]).unwrap();
        drain_to(&mut conn, t);
        let in_flight_to_old = conn.spaces[2].next_pn - 1;
        let new_addr = addr("192.0.2.7:50000");
        conn.handle_datagram_from(t, new_addr, &peer_1rtt_packet(&conn, 2, &ping_frame(), 1200));
        assert_eq!(conn.path.remote, new_addr);
        assert!(!conn.path.recovery.rtt().has_rtt_sample(), "the old path's RTT was kept");
        let initial = crate::transport::recovery::CongestionController::initial_window(MAX_DATAGRAM_SIZE);
        assert_eq!(conn.path.recovery.congestion().congestion_window(), initial);
        let mut ack = Vec::new();
        writer::ack(&mut ack, 0, &[(0, in_flight_to_old)]);
        conn.handle_datagram_from(t + Duration::from_millis(20), new_addr, &peer_1rtt_packet(&conn, 3, &ack, 60));
        assert!(!conn.path.recovery.rtt().has_rtt_sample(), "an old-path packet gave the new path its RTT");
        assert_eq!(conn.path.recovery.congestion().congestion_window(), initial);
    }

    /// RFC 9000 section 9.4: where only the port changed, as after a NAT
    /// rebinding, the estimates still describe the path and are kept.
    #[test]
    fn a_change_of_port_alone_keeps_rtt_and_congestion_state() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let t = take_rtt_sample(&mut conn, now);
        let window = conn.path.recovery.congestion().congestion_window();
        let rebound = SocketAddr::new(conn.remote_address().ip(), 50107);
        conn.handle_datagram_from(t, rebound, &peer_1rtt_packet(&conn, 2, &ping_frame(), 1200));
        assert_eq!(conn.path.remote, rebound);
        assert!(conn.path.recovery.rtt().has_rtt_sample());
        assert_eq!(conn.path.recovery.congestion().congestion_window(), window);
    }

    /// DATAGRAMs the amplification limit holds back wait; they are not lost.
    #[test]
    fn datagrams_held_by_the_amplification_limit_are_sent_later() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let new_addr = addr("127.0.0.1:50111");
        conn.handle_datagram_from(now, new_addr, &peer_1rtt_packet(&conn, 1, &ping_frame(), 1200));
        for _ in 0..10 {
            conn.datagram_tx.push_back(vec![0x42; 1000].into());
        }
        let count = |out: &[(SocketAddr, usize, Vec<Frame>)]| {
            out.iter().flat_map(|(_, _, fr)| fr.iter()).filter(|f| matches!(f, Frame::Datagram { .. })).count()
        };
        let out = drain_to(&mut conn, now);
        let challenge = challenge_sent_to(&out, new_addr).expect("challenge");
        let early = count(&out);
        assert!(early < 10, "the limit did not bite");
        conn.handle_datagram_from(now, new_addr, &peer_1rtt_packet(&conn, 2, &response_frame(challenge), 1200));
        assert_eq!(early + count(&drain_to(&mut conn, now)), 10);
    }

    /// RFC 9000 section 9.4: a packet sent to the address left behind gives
    /// the new path no RTT sample.
    #[test]
    fn an_off_path_packet_gives_the_current_path_no_rtt_sample() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let new_addr = addr("192.0.2.7:50000");
        let old = conn.remote_address();
        conn.handle_datagram_from(now, new_addr, &peer_1rtt_packet(&conn, 1, &ping_frame(), 1200));
        let out = drain_to(&mut conn, now);
        let at = out
            .iter()
            .position(|(to, _, frames)| *to == old && frames.iter().any(|f| matches!(f, Frame::PathChallenge { .. })))
            .unwrap_or_else(|| panic!("{out:?}"));
        // Numbered consecutively, the last of them one short of the next.
        let to_old = conn.spaces[2].next_pn - (out.len() - at) as u64;
        let mut ack = Vec::new();
        writer::ack(&mut ack, 0, &[(to_old, to_old)]);
        conn.handle_datagram_from(now + Duration::from_millis(20), new_addr, &peer_1rtt_packet(&conn, 2, &ack, 60));
        assert!(!conn.path.recovery.rtt().has_rtt_sample());
    }

    /// Answering a probe from an address we are not using must not amplify.
    #[test]
    fn a_probe_response_is_no_more_than_three_times_the_probe() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let new_addr = addr("127.0.0.1:50108");
        let probe = peer_1rtt_packet(&conn, 1, &challenge_frame([9; 8]), 100);
        conn.handle_datagram_from(now, new_addr, &probe);
        let out = drain_to(&mut conn, now);
        let sent = bytes_to(&out, new_addr);
        assert!(sent > 0 && sent <= 3 * probe.len(), "{sent} bytes for a probe of {}", probe.len());
    }

    /// Give the server one spare connection ID of the client's to use.
    fn give_peer_cid(conn: &mut Connection, now: Instant, pn: u64) -> ConnectionId {
        let cid = ConnectionId::from_slice(&[0x33; 8]);
        let mut p = Vec::new();
        writer::new_connection_id(&mut p, 1, 0, &cid, &[4; 16]);
        let from = conn.path.remote;
        conn.handle_datagram_from(now, from, &peer_1rtt_packet(conn, pn, &p, 100));
        drain_to(conn, now);
        cid
    }

    /// RFC 9000 section 9.5: a client that migrates on purpose does so on a
    /// new connection ID, and must be answered there on a new one of its own
    /// from the first packet, not only once the path is validated.
    #[test]
    fn a_deliberate_migration_changes_the_connection_id_at_once() {
        let now = Instant::now();
        let (mut conn, ours) = server_with_spare_cids(now);
        conn.loss.set_handshake_confirmed(true);
        conn.handshake_done = true;
        drain_to(&mut conn, now);
        let theirs = give_peer_cid(&mut conn, now, 1);
        let original = conn.rem_cid.clone();
        let new_addr = addr("127.0.0.1:50109");
        conn.handle_datagram_from(now, new_addr, &peer_1rtt_packet_to(&conn, &ours[0].0, 2, &ping_frame(), 1200));
        assert_eq!(conn.rem_cid, theirs, "the old connection ID was used on the new path");
        drain_to(&mut conn, now);
        // Abandoned: back to the old ID, and the one spent is retired.
        let (_, after) = expire_path_probe(&mut conn, now);
        assert_eq!(conn.rem_cid, original);
        assert!(!conn.peer_connection_ids().iter().any(|c| c.cid == theirs));
        assert!(
            after.iter().any(|(_, _, fr)| fr.iter().any(|f| matches!(f, Frame::RetireConnectionId { seq: 1 }))),
            "{after:?}"
        );
    }

    /// RFC 9000 section 9.5: where the client's address changed under it (the
    /// connection ID it sends to did not), the server may keep its own.
    #[test]
    fn a_rebinding_keeps_the_connection_id_while_validating() {
        let now = Instant::now();
        let (mut conn, _) = server_with_spare_cids(now);
        conn.loss.set_handshake_confirmed(true);
        conn.handshake_done = true;
        drain_to(&mut conn, now);
        give_peer_cid(&mut conn, now, 1);
        let original = conn.rem_cid.clone();
        conn.handle_datagram_from(now, addr("127.0.0.1:50110"), &peer_1rtt_packet(&conn, 2, &ping_frame(), 1200));
        assert_eq!(conn.rem_cid, original);
    }

    /// RFC 9000 section 9.6: a client offered a preferred_address moves to
    /// it after the handshake, on the connection ID the server gave for it,
    /// with a non-probing PING and a PATH_CHALLENGE; once validated the old
    /// path's connection ID is retired.
    #[test]
    fn client_migrates_to_the_servers_preferred_address() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let old = conn.remote_address();
        let preferred: SocketAddr = "127.0.0.1:50009".parse().unwrap();
        let pa = PreferredAddress {
            v4: match preferred { SocketAddr::V4(a) => Some(a), _ => None },
            v6: None,
            cid: ConnectionId::from_slice(&[0x77; 8]),
            reset_token: [3; 16],
        };
        receive_peer_tp(&mut conn, &TransportParameters { preferred_address: Some(pa.clone()), ..tp_with(V1, &[V1]) });
        assert_eq!(closed_with(&mut conn), None);
        conn.loss.set_handshake_confirmed(true);
        conn.handshake_done = true;
        conn.start_preferred_address_migration();
        let out = drain_to(&mut conn, now);
        let to_preferred: Vec<&(SocketAddr, usize, Vec<Frame>)> = out.iter().filter(|(d, _, _)| *d == preferred).collect();
        assert!(to_preferred.iter().any(|(_, _, fr)| fr.iter().any(|f| matches!(f, Frame::Ping))), "no PING to the preferred address: {out:?}");
        let challenge = challenge_sent_to(&out, preferred).expect("PATH_CHALLENGE to the preferred address");
        assert_eq!(conn.rem_cid, pa.cid, "not using the preferred address's connection ID");
        let mut response = Vec::new();
        writer::path_response(&mut response, &challenge);
        let packet = peer_1rtt_packet(&conn, 5, &response, 1200);
        conn.handle_datagram_from(now, preferred, &packet);
        let out = drain_to(&mut conn, now);
        assert_eq!(conn.remote_address(), preferred);
        assert_ne!(conn.remote_address(), old);
        assert!(out.iter().flat_map(|(_, _, fr)| fr.iter()).any(|f| matches!(f, Frame::RetireConnectionId { seq: 0 })), "old connection ID not retired: {out:?}");
    }

    /// RFC 9000 section 9.5: a peer that follows a migrating client needs a
    /// connection ID of the client's to use on the new path, so the spare
    /// IDs go out on the handshake path first, and the move to the preferred
    /// address waits for them.
    #[test]
    fn client_issues_spare_cids_before_moving_to_the_preferred_address() {
        let now = Instant::now();
        let mut conn = test_client(now);
        let preferred: SocketAddr = "127.0.0.1:50009".parse().unwrap();
        let pa = PreferredAddress {
            v4: match preferred { SocketAddr::V4(a) => Some(a), _ => None },
            v6: None,
            cid: ConnectionId::from_slice(&[0x77; 8]),
            reset_token: [3; 16],
        };
        conn.spaces[1].secrets = Some(test_secrets());
        conn.spaces[2].secrets = Some(test_secrets());
        conn.security_info = Some(SecurityInfo::plaintext());
        receive_peer_tp(&mut conn, &TransportParameters { preferred_address: Some(pa), active_connection_id_limit: 4, ..tp_with(V1, &[V1]) });
        conn.loss.set_handshake_confirmed(true);
        conn.handshake_done = true;
        conn.maybe_establish();
        assert!(conn.established);
        let early = drain_to(&mut conn, now);
        assert!(early.iter().all(|(d, _, _)| *d != preferred), "moved before the spare connection IDs were issued: {early:?}");
        assert_eq!(conn.poll_endpoint_events(), Some(EndpointEvent::NeedConnectionIds(3)));
        let issued: Vec<(ConnectionId, [u8; 16])> = (1u8..=3).map(|i| (ConnectionId::from_slice(&[i; 8]), [i; 16])).collect();
        conn.handle_event(now, ConnectionEvent::LocalConnectionIds(issued));
        let out = drain_to(&mut conn, now);
        let first_new_cid = out.iter().position(|(_, _, fr)| fr.iter().any(|f| matches!(f, Frame::NewConnectionId { .. }))).expect("no NEW_CONNECTION_ID sent");
        let first_to_preferred = out.iter().position(|(d, _, _)| *d == preferred).expect("never moved to the preferred address");
        assert!(first_new_cid < first_to_preferred, "NEW_CONNECTION_ID came after the first packet to the preferred address: {out:?}");
        assert_ne!(out[first_new_cid].0, preferred, "the spare connection IDs were sent on the new path");
    }

    /// RFC 9000 section 8.2.4: an unanswered challenge is sent again after
    /// a probe timeout, and after three the path is given up: a server
    /// keeps its current path, a client returns to the one it left.
    #[test]
    fn unanswered_path_probes_are_retried_then_abandoned() {
        let now = Instant::now();
        let mut conn = established_server(now);
        let old = conn.remote_address();
        let new_addr: SocketAddr = "127.0.0.1:50003".parse().unwrap();
        let mut ping = Vec::new();
        writer::ping(&mut ping);
        conn.handle_datagram_from(now, new_addr, &peer_1rtt_packet(&conn, 1, &ping, 1200));
        let first = challenge_sent_to(&drain_to(&mut conn, now), new_addr).expect("challenge");
        let mut t = now;
        let mut challenges = 1;
        for _ in 0..3 {
            t += Duration::from_secs(2);
            conn.handle_timeout(t);
            if let Some(c) = challenge_sent_to(&drain_to(&mut conn, t), new_addr) {
                assert_ne!(c, first, "a retry must carry fresh challenge data");
                challenges += 1;
            }
        }
        assert_eq!(challenges, 3, "three challenges in all");
        assert!(conn.probe.is_none(), "probe not abandoned");
        assert_eq!(conn.remote_address(), old);

        // A client that migrated to a preferred address and got no answer
        // returns to the handshake address and connection ID.
        let mut conn = test_client(now);
        let old = conn.remote_address();
        let old_cid = conn.rem_cid.clone();
        let pa = PreferredAddress {
            v4: Some("127.0.0.1:50010".parse().unwrap()),
            v6: None,
            cid: ConnectionId::from_slice(&[0x66; 8]),
            reset_token: [4; 16],
        };
        receive_peer_tp(&mut conn, &TransportParameters { preferred_address: Some(pa), ..tp_with(V1, &[V1]) });
        conn.start_preferred_address_migration();
        drain_to(&mut conn, now);
        assert_ne!(conn.remote_address(), old);
        let mut t = now;
        for _ in 0..3 {
            t += Duration::from_secs(2);
            conn.handle_timeout(t);
            drain_to(&mut conn, t);
        }
        assert_eq!(conn.remote_address(), old, "client did not return to its old path");
        assert_eq!(conn.rem_cid, old_cid);
        assert!(conn.probe.is_none());
    }

    /// RFC 9000 section 10.2.1: a closed connection answers further packets
    /// with its CONNECTION_CLOSE, less and less often, until the closing
    /// period of three probe timeouts is over.
    #[test]
    fn a_closed_connection_repeats_its_close_until_the_closing_period_ends() {
        let now = Instant::now();
        let mut conn = test_client(now);
        conn.handshake_done = true;
        let mut buf = Vec::new();
        while conn.poll_transmit(now, &mut buf).is_some() {}
        conn.close(now, VarInt::from_u32(7), Bytes::new());
        assert!(conn.poll_transmit(now, &mut buf).is_some(), "the close itself");
        let close = buf.clone();
        assert!(conn.poll_transmit(now, &mut buf).is_none());

        let remote = conn.path.remote;
        let mut repeats = 0;
        for _ in 0..16 {
            conn.handle_datagram_from(now, remote, &[0x40; 64]);
            while conn.poll_transmit(now, &mut buf).is_some() {
                assert_eq!(buf, close);
                repeats += 1;
            }
        }
        assert_eq!(repeats, 5, "after datagrams 1, 2, 4, 8 and 16");

        let end = conn.poll_timeout().expect("the end of the closing period");
        assert!(end > now && end <= now + Duration::from_secs(10), "{:?}", end - now);
        conn.handle_timeout(end);
        assert_eq!(conn.poll_timeout(), None);
        conn.handle_datagram_from(end, remote, &[0x40; 64]);
        assert!(conn.poll_transmit(end, &mut buf).is_none(), "answered after the closing period");
    }

    /// The traffic secret of the next key generation, as the peer derives it
    /// (RFC 9001 section 6.1, RFC 9369 section 3.3.2).
    fn next_generation(version: QuicVersion, secret: &[u8]) -> Vec<u8> {
        hopf_core::crypto::quic_expand_label_with_prefix(
            hopf_core::crypto::Tls13Hash::Sha256,
            version.label_prefix(),
            secret,
            "ku",
            &[],
            32,
        )
        .as_ref()
        .to_vec()
    }

    /// The client's packet keys `generation` key updates in. Only the AEAD
    /// key and IV change: header protection keeps the first key.
    fn client_keys(version: QuicVersion, generation: usize) -> PacketKeys {
        let mut secret = test_secrets().0.as_bytes().to_vec();
        for _ in 0..generation {
            secret = next_generation(version, &secret);
        }
        PacketKeys::from_secret(version, Tls13Aead::Aes128GcmSha256, &secret)
    }

    /// The server's, likewise.
    fn server_keys(version: QuicVersion, generation: usize) -> PacketKeys {
        let mut secret = test_secrets().1.as_bytes().to_vec();
        for _ in 0..generation {
            secret = next_generation(version, &secret);
        }
        PacketKeys::from_secret(version, Tls13Aead::Aes128GcmSha256, &secret)
    }

    /// A 1-RTT packet from the client of `conn` under its keys of `generation`.
    fn client_packet(conn: &Connection, generation: usize, pn: u64, payload: &[u8]) -> Vec<u8> {
        let keys = client_keys(conn.version, generation);
        let header = short_header::build(&conn.local_cid, false, generation % 2 == 1, pn, 2);
        let pn_offset = header.len() - 2;
        let mut body = payload.to_vec();
        writer::pad_to(&mut body, 40);
        keys.encrypt(pn, &header, &mut body);
        let mut packet = header;
        packet.append(&mut body);
        client_keys(conn.version, 0).protect_header(pn_offset, &mut packet, true);
        packet
    }

    /// Open a 1-RTT packet `conn` sent, which must be under its keys of
    /// `generation`.
    fn open_from_server(conn: &Connection, generation: usize, data: &[u8]) -> Vec<Frame> {
        let pn_offset = 1 + conn.rem_cid.len();
        let mut packet = data.to_vec();
        server_keys(conn.version, 0).protect_header(pn_offset, &mut packet, false);
        assert_eq!(packet[0] & 0x04 != 0, generation % 2 == 1, "Key Phase bit");
        let pn_len = (packet[0] & 0x03) as usize + 1;
        let truncated = pn::read_truncated(&packet[pn_offset..pn_offset + pn_len]);
        let header_len = pn_offset + pn_len;
        let mut payload = packet[header_len..].to_vec();
        let n = server_keys(conn.version, generation)
            .decrypt(pn::decode(None, truncated, pn_len), &packet[..header_len], &mut payload)
            .expect("sent under the expected keys");
        payload.truncate(n);
        parse_all(&payload).expect("frames")
    }

    /// Deliver a PING from the client and return the packet numbers the
    /// server's answering ACK covers, `None` if it did not answer.
    fn ping_server(conn: &mut Connection, now: Instant, generation: usize, pn: u64, reply_generation: usize) -> Option<Vec<(u64, u64)>> {
        let packet = client_packet(conn, generation, pn, &ping_frame());
        let from = conn.remote_address();
        conn.handle_datagram_from(now, from, &packet);
        // A lone packet is acknowledged when max_ack_delay is up.
        conn.handle_timeout(now + Duration::from_millis(conn.local_tp.max_ack_delay));
        let mut acked = None;
        let mut buf = Vec::new();
        while conn.poll_transmit(now, &mut buf).is_some() {
            for frame in open_from_server(conn, reply_generation, &buf) {
                if let Frame::Ack { ranges, .. } = frame {
                    acked = Some(ranges);
                }
            }
        }
        acked
    }

    fn server_of(version: QuicVersion, now: Instant) -> Connection {
        let mut conn = test_server(version, &[version]);
        conn.set_path_mtu_discovery(false);
        conn.spaces[2].secrets = Some(test_secrets());
        receive_peer_tp(&mut conn, &client_tp_with(version.wire(), &[version.wire()]));
        conn.maybe_establish();
        assert!(conn.established);
        conn.loss.set_handshake_confirmed(true);
        conn.handshake_done = true;
        let mut buf = Vec::new();
        while conn.poll_transmit(now, &mut buf).is_some() {}
        conn
    }

    /// RFC 9001 section 6.2: a peer's key update is followed. Its packet is
    /// opened with the next generation of keys and acknowledged under ours,
    /// and a reordered packet of the old keys is still read (section 6.5).
    /// Regression: the Key Phase bit was ignored, so every packet after a
    /// peer's update failed to decrypt and the connection stalled.
    #[test]
    fn a_key_update_by_the_peer_is_followed() {
        for version in [QuicVersion::V1, QuicVersion::V2] {
            let now = Instant::now();
            let mut conn = server_of(version, now);
            assert!(ping_server(&mut conn, now, 0, 0, 0).is_some(), "{version:?}: before the update");
            let acked = ping_server(&mut conn, now, 1, 2, 1).expect("the updated packet is acknowledged");
            assert_eq!(acked, vec![(2, 2), (0, 0)], "{version:?}");
            let acked = ping_server(&mut conn, now, 0, 1, 1).expect("the reordered packet is acknowledged");
            assert_eq!(acked, vec![(0, 2)], "{version:?}");
            assert!(ping_server(&mut conn, now, 1, 3, 1).is_some(), "{version:?}: after it");
            assert_eq!(closed_with(&mut conn), None, "{version:?}");
        }
    }

    /// Deliver `payload` from the client under its keys of `generation`.
    fn from_client(conn: &mut Connection, now: Instant, generation: usize, pn: u64, payload: &[u8]) {
        let packet = client_packet(conn, generation, pn, payload);
        let from = conn.remote_address();
        conn.handle_datagram_from(now, from, &packet);
    }

    /// The error code of the CONNECTION_CLOSE that ended `conn`, if any.
    fn key_error(conn: &mut Connection) -> Option<u64> {
        closed_with(conn)
    }

    /// RFC 9001 section 6.2: a second update before we have acknowledged
    /// anything since the first is KEY_UPDATE_ERROR.
    #[test]
    fn consecutive_key_updates_are_refused() {
        let now = Instant::now();
        let mut conn = server_of(QuicVersion::V1, now);
        // PADDING alone asks for no acknowledgement.
        from_client(&mut conn, now, 1, 0, &[0]);
        assert!(!conn.is_closed());
        from_client(&mut conn, now, 2, 1, &ping_frame());
        assert_eq!(key_error(&mut conn), Some(KEY_UPDATE_ERROR));
    }

    /// Once acknowledged, the peer may update again, and again.
    #[test]
    fn acknowledged_key_updates_may_follow_each_other() {
        let now = Instant::now();
        let mut conn = server_of(QuicVersion::V1, now);
        for (pn, generation) in [0, 1, 2, 3, 4].into_iter().enumerate() {
            assert!(ping_server(&mut conn, now, generation, pn as u64, generation).is_some(), "generation {generation}");
        }
        assert_eq!(closed_with(&mut conn), None);
    }

    /// RFC 9001 section 6.4: the old keys on a packet numbered above one
    /// protected with the new keys are KEY_UPDATE_ERROR.
    #[test]
    fn old_keys_after_new_ones_are_refused() {
        let now = Instant::now();
        let mut conn = server_of(QuicVersion::V1, now);
        ping_server(&mut conn, now, 1, 5, 1).expect("updated");
        from_client(&mut conn, now, 0, 7, &ping_frame());
        assert_eq!(key_error(&mut conn), Some(KEY_UPDATE_ERROR));
    }

    /// The same, the old packet arriving first.
    #[test]
    fn new_keys_below_old_ones_are_refused() {
        let now = Instant::now();
        let mut conn = server_of(QuicVersion::V1, now);
        ping_server(&mut conn, now, 0, 7, 0).expect("before the update");
        from_client(&mut conn, now, 1, 5, &ping_frame());
        assert_eq!(key_error(&mut conn), Some(KEY_UPDATE_ERROR));
    }

    /// RFC 9001 section 6.5: old read keys go after three probe timeouts.
    #[test]
    fn previous_keys_are_discarded() {
        let now = Instant::now();
        let mut conn = server_of(QuicVersion::V1, now);
        ping_server(&mut conn, now, 1, 2, 1).expect("updated");
        let later = now + Duration::from_secs(60);
        assert_eq!(ping_server(&mut conn, later, 0, 1, 1), None);
        assert_eq!(closed_with(&mut conn), None);
    }

    /// A packet that does not authenticate changes no keys.
    #[test]
    fn a_forged_key_phase_bit_changes_nothing() {
        let now = Instant::now();
        let mut conn = server_of(QuicVersion::V1, now);
        let mut forged = client_packet(&conn, 1, 0, &ping_frame());
        *forged.last_mut().unwrap() ^= 1;
        let from = conn.remote_address();
        conn.handle_datagram_from(now, from, &forged);
        assert_eq!(conn.key_generation_for_tests(), 0);
        assert!(ping_server(&mut conn, now, 0, 1, 0).is_some());
    }

    /// RFC 9001 sections 6.1 and 6.5: we update, then wait for the peer to
    /// acknowledge and three probe timeouts before updating again.
    #[test]
    fn our_own_key_updates_wait_for_an_acknowledgement() {
        let now = Instant::now();
        let mut conn = server_of(QuicVersion::V1, now);
        conn.set_key_update_interval(Some(1));
        ping_server(&mut conn, now, 0, 0, 0).expect("nothing sent yet");
        ping_server(&mut conn, now, 0, 1, 1).expect("updated");
        // The peer has not followed: its old keys still open.
        ping_server(&mut conn, now, 0, 2, 1).expect("still on its old keys");
        assert_eq!(conn.key_generation_for_tests(), 1, "nothing acknowledged yet");

        let mut ack = Vec::new();
        writer::ack(&mut ack, 0, &[(0, conn.spaces[2].next_pn - 1)]);
        writer::ping(&mut ack);
        from_client(&mut conn, now, 1, 3, &ack);
        let mut buf = Vec::new();
        while conn.poll_transmit(now, &mut buf).is_some() {
            open_from_server(&conn, 1, &buf);
        }
        ping_server(&mut conn, now, 1, 4, 1).expect("three probe timeouts have not passed");

        let later = now + Duration::from_secs(60);
        ping_server(&mut conn, later, 1, 5, 2).expect("updated again");
        assert_eq!(closed_with(&mut conn), None);
    }

    /// RFC 9001 section 6.2: acknowledging a packet of our new keys under the
    /// old ones is KEY_UPDATE_ERROR.
    #[test]
    fn new_keys_acknowledged_under_old_ones_are_refused() {
        let now = Instant::now();
        let mut conn = server_of(QuicVersion::V1, now);
        conn.set_key_update_interval(Some(1));
        ping_server(&mut conn, now, 0, 0, 0).expect("nothing sent yet");
        ping_server(&mut conn, now, 0, 1, 1).expect("updated");
        let mut ack = Vec::new();
        writer::ack(&mut ack, 0, &[(0, conn.spaces[2].next_pn - 1)]);
        from_client(&mut conn, now, 0, 2, &ack);
        assert_eq!(key_error(&mut conn), Some(KEY_UPDATE_ERROR));
    }

    /// RFC 9001 section 6.6: keys that have protected all the packets their
    /// AEAD allows, and cannot be updated, end the connection.
    #[test]
    fn exhausted_keys_close_the_connection() {
        let now = Instant::now();
        let mut conn = server_of(QuicVersion::V1, now);
        // Far past the limit, the first update is simply made...
        conn.one_rtt_keys().unwrap().set_sent(1 << 23);
        ping_server(&mut conn, now, 0, 0, 1).expect("updated instead");
        assert_eq!(conn.key_generation_for_tests(), 1);
        // ...but not a second one that nothing has acknowledged.
        conn.one_rtt_keys().unwrap().set_sent(1 << 23);
        from_client(&mut conn, now, 0, 1, &ping_frame());
        // The limit is met when the acknowledgement is sent.
        conn.handle_timeout(now + Duration::from_millis(conn.local_tp.max_ack_delay));
        assert_eq!(closed_with(&mut conn), Some(AEAD_LIMIT_REACHED));
    }

    /// RFC 9001 section 5.4.2: a packet number and frames shorter than 4
    /// octets leave no header protection sample, so the packet is padded.
    /// Regression: a HANDSHAKE_DONE packet went out unprotected, which no
    /// other implementation could read, and was retransmitted for ever.
    #[test]
    fn a_short_packet_is_padded_so_its_header_can_be_protected() {
        let now = Instant::now();
        let mut conn = server_of(QuicVersion::V1, now);
        conn.handshake_done_pending = true;
        conn.flush_pending_packets(now);
        let mut buf = Vec::new();
        assert!(conn.poll_transmit(now, &mut buf).is_some(), "HANDSHAKE_DONE");
        let sample_end = 1 + conn.rem_cid.len() + 4 + 16;
        assert!(buf.len() >= sample_end, "{} octets cannot be sampled at {sample_end}", buf.len());
        let frames = open_from_server(&conn, 0, &buf);
        assert!(frames.iter().any(|f| matches!(f, Frame::HandshakeDone)), "{frames:?}");
    }

    /// The same section: a packet too short to be sampled is discarded.
    #[test]
    fn a_packet_too_short_to_unprotect_is_discarded() {
        let now = Instant::now();
        let mut conn = server_of(QuicVersion::V1, now);
        // A PING behind a 1-octet packet number, never header protected.
        let header = short_header::build(&conn.local_cid, false, false, 0, 1);
        let mut body = ping_frame();
        client_keys(conn.version, 0).encrypt(0, &header, &mut body);
        let mut packet = header;
        packet.append(&mut body);
        let from = conn.remote_address();
        conn.handle_datagram_from(now, from, &packet);
        assert!(conn.spaces[2].largest_received.is_none(), "it was accepted");
    }
}

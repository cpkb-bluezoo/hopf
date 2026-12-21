// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! QUIC endpoint: CID demux, connect, accept, Retry.

use crate::token_store::{MemoryTokenStore, TokenStore};
use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use hopf_core::tls::HandshakeConfig;

use crate::transport::packet::transport_params::PreferredAddress;
use crate::transport::cid::{CidMap, CidRouter};
use crate::transport::connection::Connection;
use crate::transport::packet::long_header::{self, TYPE_INITIAL};
use crate::transport::frame::writer;
use crate::transport::packet::protection;
use crate::transport::packet::retry;
use crate::transport::token::{self, TokenKind, UsedTokens};
use crate::transport::packet::version_negotiation as vn;
use crate::transport::version::QuicVersion;
use crate::transport::quic_lb::{ConnectionIdGenerator, RandomConnectionIdGenerator};
use crate::transport::recovery::CongestionAlgorithm;
use crate::transport::types::{
    ConnectionEvent, ConnectionHandle, ConnectionId, DatagramEvent, EndpointConfig, EndpointEvent,
    FlowControlLimits, Incoming, Side, Transmit,
};

/// RFC 9000 section 20.1.
const INVALID_TOKEN: u64 = 0x0b;

/// What the token on a client's first Initial amounts to.
enum InitialToken {
    /// No token, or one that counts for nothing.
    Unvalidated,
    /// A NEW_TOKEN token proved the address.
    NewToken,
    /// A Retry token did, naming the original Destination Connection ID.
    Retry(ConnectionId),
    /// A Retry token that cannot be accepted.
    InvalidRetry,
}

/// Server crypto + transport settings.
#[derive(Clone)]
pub struct ServerConfig {
    /// TLS handshake config.
    pub handshake: HandshakeConfig,
    /// Transport options (idle timeout etc. — applied as defaults for now).
    pub transport: Arc<()>,
    /// AES-256 key for sealing address validation tokens. Servers that
    /// share it accept each other's.
    pub token_key: [u8; 32],
    /// Maximum age of a Retry Token.
    pub retry_token_lifetime: Duration,
    /// Maximum age of a NEW_TOKEN token.
    pub validation_token_lifetime: Duration,
    /// How many NEW_TOKEN tokens to send a client. 0 sends none.
    pub validation_tokens_sent: u32,
    /// NEW_TOKEN tokens already used, shared by clones of this config.
    pub(crate) used_tokens: Arc<UsedTokens>,
    /// Local `max_datagram_frame_size` (`None` = DATAGRAM disabled).
    pub max_datagram_frame_size: Option<u64>,
    /// Local `max_idle_timeout` override (`None` = transport default).
    pub max_idle_timeout: Option<Duration>,
    /// Local `initial_max_streams_bidi` override.
    pub initial_max_streams_bidi: Option<u64>,
    /// Local `initial_max_streams_uni` override.
    pub initial_max_streams_uni: Option<u64>,
    /// Keep-alive PING interval (`None` = disabled).
    pub keep_alive_interval: Option<Duration>,
    /// Receive windows and send buffer cap.
    pub flow: FlowControlLimits,
    /// Congestion control algorithm (CUBIC by default).
    pub congestion: CongestionAlgorithm,
    /// Whether to search for a path MTU above 1200 bytes (RFC 8899).
    /// Default: `true`.
    pub path_mtu_discovery: bool,
    /// Packets sent under one set of 1-RTT keys before they are updated
    /// (`None` = only as the AEAD's limit requires).
    pub key_update_interval: Option<u64>,
    /// How long a stream waits on a peer that takes nothing before it is
    /// reset; `None` for no limit.
    pub write_stall_timeout: Option<Duration>,
    /// How many threads serve a listener (`None` = one for each processor,
    /// up to 16).
    pub threads: Option<usize>,
    /// Where server-issued connection IDs come from. `None` = 8 random
    /// octets; set it to issue QUIC-LB IDs (see [`crate::transport::quic_lb`]).
    pub cid_generator: Option<Arc<dyn ConnectionIdGenerator>>,
    /// QUIC versions this listener accepts; also what a Version Negotiation
    /// packet offers. Default: every version this stack speaks.
    pub versions: Vec<QuicVersion>,
    /// Whether clients may actively migrate (RFC 9000 section 9). `false`
    /// sends the disable_active_migration transport parameter. Default:
    /// `true`.
    pub allow_migration: bool,
    /// The addresses to offer in the `preferred_address` transport
    /// parameter, served by the listener's other sockets.
    pub(crate) preferred_address: Option<(Option<SocketAddrV4>, Option<SocketAddrV6>)>,
}

impl ServerConfig {
    /// Build with handshake config: a fresh random token key, Retry tokens
    /// good for 10 s, and two NEW_TOKEN tokens good for a day.
    pub fn new(handshake: HandshakeConfig) -> Self {
        Self {
            handshake,
            transport: Arc::new(()),
            token_key: token::generate_key(),
            retry_token_lifetime: Duration::from_secs(10),
            validation_token_lifetime: Duration::from_secs(24 * 60 * 60),
            validation_tokens_sent: 2,
            used_tokens: Arc::new(UsedTokens::default()),
            max_datagram_frame_size: Some(1452),
            max_idle_timeout: None,
            initial_max_streams_bidi: None,
            initial_max_streams_uni: None,
            keep_alive_interval: None,
            flow: FlowControlLimits::default(),
            congestion: CongestionAlgorithm::default(),
            path_mtu_discovery: true,
            key_update_interval: None,
            write_stall_timeout: Some(hopf_core::DEFAULT_WRITE_STALL_TIMEOUT),
            threads: None,
            cid_generator: None,
            versions: QuicVersion::ALL.to_vec(),
            allow_migration: true,
            preferred_address: None,
        }
    }
}

/// Client crypto + transport settings.
#[derive(Clone)]
pub struct ClientConfig {
    /// TLS handshake config.
    pub handshake: HandshakeConfig,
    /// QUIC versions this client speaks, most preferred first. The first is
    /// used for the first flight; after a Version Negotiation packet the
    /// client restarts in the first of these the server offers.
    pub versions: Vec<QuicVersion>,
    /// Transport placeholder.
    pub transport: Arc<()>,
    /// Local `max_datagram_frame_size` (`None` = DATAGRAM disabled).
    pub max_datagram_frame_size: Option<u64>,
    /// Local `max_idle_timeout` override (`None` = transport default).
    pub max_idle_timeout: Option<Duration>,
    /// Local `initial_max_streams_bidi` override.
    pub initial_max_streams_bidi: Option<u64>,
    /// Local `initial_max_streams_uni` override.
    pub initial_max_streams_uni: Option<u64>,
    /// Keep-alive PING interval (`None` = disabled).
    pub keep_alive_interval: Option<Duration>,
    /// Receive windows and send buffer cap.
    pub flow: FlowControlLimits,
    /// Congestion control algorithm (CUBIC by default).
    pub congestion: CongestionAlgorithm,
    /// Whether to search for a path MTU above 1200 bytes (RFC 8899).
    /// Default: `true`.
    pub path_mtu_discovery: bool,
    /// Packets sent under one set of 1-RTT keys before they are updated
    /// (`None` = only as the AEAD's limit requires).
    pub key_update_interval: Option<u64>,
    /// How long a stream waits on a peer that takes nothing before it is
    /// reset; `None` for no limit.
    pub write_stall_timeout: Option<Duration>,
    /// Where address validation tokens are kept between connections
    /// (`None` = none are kept or sent).
    pub token_store: Option<Arc<dyn TokenStore>>,
}

impl ClientConfig {
    /// Build with handshake config.
    pub fn new(handshake: HandshakeConfig) -> Self {
        Self {
            handshake,
            versions: vec![QuicVersion::V1],
            transport: Arc::new(()),
            max_datagram_frame_size: Some(1452),
            max_idle_timeout: None,
            initial_max_streams_bidi: None,
            initial_max_streams_uni: None,
            keep_alive_interval: None,
            flow: FlowControlLimits::default(),
            congestion: CongestionAlgorithm::default(),
            path_mtu_discovery: true,
            key_update_interval: None,
            write_stall_timeout: Some(hopf_core::DEFAULT_WRITE_STALL_TIMEOUT),
            token_store: Some(Arc::new(MemoryTokenStore::new())),
        }
    }
}

/// QUIC endpoint multiplexer.
pub struct Endpoint {
    config: EndpointConfig,
    server: Option<ServerConfig>,
    /// Source of every connection ID this endpoint issues.
    cid_generator: Arc<dyn ConnectionIdGenerator>,
    cids: CidMap,
    connections: HashMap<ConnectionHandle, Connection>,
    next_handle: usize,
    /// Client-only: the single outbound connection handle.
    client_handle: Option<ConnectionHandle>,
    /// Key the stateless reset tokens of issued connection IDs are derived
    /// from (RFC 9000 section 10.3.2): the Retry token key on a server, a
    /// random key on a client.
    reset_token_key: [u8; 32],
}

impl Endpoint {
    /// Create an endpoint. `server` is `Some` for listeners.
    pub fn new(
        config: EndpointConfig,
        server: Option<ServerConfig>,
        _enable_client: bool,
        _reset_token_key: Option<()>,
    ) -> Self {
        // A configured generator (QUIC-LB) fixes the CID length, which the
        // short-header demux below depends on; otherwise 8 random octets.
        let cid_generator = server
            .as_ref()
            .and_then(|s| s.cid_generator.clone())
            .unwrap_or_else(|| Arc::new(RandomConnectionIdGenerator::new(if config.cid_len == 0 { 8 } else { config.cid_len })));
        let reset_token_key = server
            .as_ref()
            .map(|s| s.token_key)
            .unwrap_or_else(token::generate_key);
        Self {
            config: EndpointConfig { cid_len: cid_generator.cid_len() },
            cid_generator,
            server,
            cids: CidMap::default(),
            connections: HashMap::new(),
            next_handle: 0,
            client_handle: None,
            reset_token_key,
        }
    }

    /// Serve as thread number `thread` of several that share `router`.
    pub fn share_cids(&mut self, router: Arc<CidRouter>, thread: usize) {
        self.cids.share(router, thread);
    }

    /// Whether another thread has the connection `datagram` is addressed to,
    /// and which.
    pub fn owner_elsewhere(&self, datagram: &[u8]) -> Option<usize> {
        let first = *datagram.first()?;
        let cid = if first & 0x80 != 0 {
            // The invariant header of RFC 8999 names it in every version.
            ConnectionId::from_slice(vn::parse_invariants(datagram)?.1)
        } else {
            ConnectionId::from_slice(datagram.get(1..1 + self.config.cid_len)?)
        };
        self.cids.owner_elsewhere(&cid)
    }

    /// Whether this endpoint's connection IDs tell its connections apart.
    pub fn has_connection_ids(&self) -> bool {
        self.config.cid_len > 0
    }

    /// The stateless reset token for `cid`: the first 16 bytes of an
    /// HMAC-SHA256 of the ID under the endpoint's key, so the token can be
    /// recomputed without per-connection state.
    fn reset_token(&self, cid: &ConnectionId) -> [u8; 16] {
        use aws_lc_rs::hmac;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.reset_token_key);
        let tag = hmac::sign(&key, cid.as_slice());
        let mut token = [0u8; 16];
        token.copy_from_slice(&tag.as_ref()[..16]);
        token
    }

    /// A new local connection ID from the generator that no live connection
    /// already uses. Collisions are only possible for a generator with a
    /// random component (e.g. QUIC-LB's plaintext nonce), and are rare, so a
    /// few retries suffice.
    fn new_local_cid(&self) -> ConnectionId {
        let mut cid = self.cid_generator.generate();
        for _ in 0..16 {
            if self.cids.get(&cid).is_none() {
                break;
            }
            cid = self.cid_generator.generate();
        }
        cid
    }

    fn alloc_handle(&mut self) -> ConnectionHandle {
        let h = ConnectionHandle(self.next_handle);
        self.next_handle += 1;
        h
    }

    /// Client connect.
    pub fn connect(
        &mut self,
        now: Instant,
        config: ClientConfig,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<(ConnectionHandle, Connection), ConnectError> {
        let local_cid = self.new_local_cid();
        let initial_dcid = ConnectionId::random(8);
        let mut conn = Connection::new_client(
            now,
            remote,
            server_name,
            config.handshake,
            local_cid.clone(),
            initial_dcid,
            &config.versions,
            config.versions.first().copied().unwrap_or(QuicVersion::V1),
            config.max_datagram_frame_size,
            config.max_idle_timeout,
            config.initial_max_streams_bidi,
            config.initial_max_streams_uni,
            config.keep_alive_interval,
            config.flow.clone(),
            config.congestion,
        );
        conn.set_path_mtu_discovery(config.path_mtu_discovery);
        conn.set_key_update_interval(config.key_update_interval);
        if let Some(store) = config.token_store {
            conn.use_token_store(store);
        }
        let handle = self.alloc_handle();
        self.cids.insert(local_cid, handle);
        self.client_handle = Some(handle);
        let _ = now;
        Ok((handle, conn))
    }

    /// Handle an inbound datagram.
    pub fn handle(
        &mut self,
        _now: Instant,
        remote: SocketAddr,
        _local: Option<std::net::IpAddr>,
        ecn: Option<u8>,
        data: Bytes,
        send_buf: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        if data.is_empty() {
            return None;
        }
        if data[0] & 0x80 != 0 {
            // A version we don't speak can't be parsed past the RFC 8999
            // invariants, so it never reaches the header parsers below.
            if let Some((wire, dcid, scid)) = vn::parse_invariants(&data) {
                let usable = QuicVersion::from_wire(wire).is_some_and(|v| self.speaks(v));
                if !usable {
                    return self.unsupported_version(wire, dcid, scid, &data, remote, send_buf);
                }
            }
            // Retry has no Length; demux by DCID only. (Its type bits are
            // version-specific, so this reads the version first.)
            if long_header::is_retry(&data) {
                let parsed = retry::parse(&data)?;
                let handle = self.cids.get(&parsed.dst_cid)?;
                return Some(DatagramEvent::ConnectionEvent(
                    handle,
                    ConnectionEvent::Datagram { datagram: data, remote, ecn },
                ));
            }
            let prefix = long_header::parse_prefix(&data)?;
            if let Some(handle) = self.cids.get(&prefix.dst_cid) {
                return Some(DatagramEvent::ConnectionEvent(
                    handle,
                    ConnectionEvent::Datagram { datagram: data, remote, ecn },
                ));
            }
            if prefix.packet_type == TYPE_INITIAL {
                self.server.as_ref()?;
                let (address_validated, orig_dst_cid, retry_local_cid) =
                    match self.check_initial_token(&prefix.token, remote, prefix.version) {
                        InitialToken::Unvalidated => (false, prefix.dst_cid.clone(), None),
                        InitialToken::NewToken => (true, prefix.dst_cid.clone(), None),
                        InitialToken::Retry(original) => (true, original, Some(prefix.dst_cid.clone())),
                        InitialToken::InvalidRetry => {
                            if data.len() < vn::MIN_INITIAL_DATAGRAM_LEN {
                                return None;
                            }
                            let tx = self.close_invalid_token(prefix.version, &prefix.dst_cid, &prefix.src_cid, remote, send_buf);
                            return Some(DatagramEvent::Response(tx));
                        }
                    };
                return Some(DatagramEvent::NewConnection(Incoming {
                    remote,
                    dst_cid: prefix.dst_cid.clone(),
                    src_cid: prefix.src_cid,
                    orig_dst_cid,
                    version: prefix.version,
                    packet: data,
                    ecn,
                    local: 0,
                    address_validated,
                    retry_local_cid,
                }));
            }
            return None;
        }
        let cid_len = self.config.cid_len;
        if data.len() > 1 + cid_len {
            let cid = ConnectionId::from_slice(&data[1..1 + cid_len]);
            if let Some(handle) = self.cids.get(&cid) {
                return Some(DatagramEvent::ConnectionEvent(
                    handle,
                    ConnectionEvent::Datagram { datagram: data, remote, ecn },
                ));
            }
        }
        None
    }

    /// A long-header packet in a version other than 1 (RFC 9000 section
    /// 5.2.2): a Version Negotiation packet is handed to the outbound
    /// connection it echoes (and never answered, section 6), a big-enough
    /// datagram to a server gets a Version Negotiation packet, and anything
    /// else - too small, for a connection we already have, or arriving at a
    /// client-only endpoint - is dropped.
    fn unsupported_version(
        &mut self,
        version: u32,
        dcid: &[u8],
        scid: &[u8],
        data: &Bytes,
        remote: SocketAddr,
        send_buf: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        if version == 0 {
            // A Version Negotiation packet: only ever for one of our own
            // outbound connections, demultiplexed on its DCID (our SCID).
            let handle = self.cids.get(&ConnectionId::from_slice(dcid))?;
            return Some(DatagramEvent::ConnectionEvent(handle, ConnectionEvent::Datagram { datagram: data.clone(), remote, ecn: None }));
        }
        let server = self.server.as_ref()?;
        if data.len() < vn::MIN_INITIAL_DATAGRAM_LEN
            || self.cids.get(&ConnectionId::from_slice(dcid)).is_some()
        {
            return None;
        }
        let packet = vn::build(scid, dcid, &server.versions.iter().map(|v| v.wire()).collect::<Vec<_>>());
        send_buf.clear();
        send_buf.extend_from_slice(&packet);
        Some(DatagramEvent::Response(Transmit {
            destination: remote,
            ecn: None,
            size: packet.len(),
            segment_size: None,
            src_ip: None,
            local: 0,
        }))
    }

    /// Whether this endpoint speaks `version`: a listener only the versions
    /// it is configured for, a client-only endpoint any (each of its
    /// connections filters to the one it uses).
    fn speaks(&self, version: QuicVersion) -> bool {
        self.server.as_ref().is_none_or(|s| s.versions.contains(&version))
    }

    /// What the token on a client's first Initial proves.
    fn check_initial_token(&self, token: &[u8], remote: SocketAddr, version: QuicVersion) -> InitialToken {
        let Some(server) = self.server.as_ref() else {
            return InitialToken::Unvalidated;
        };
        let open = |kind, max_age| token::open(&server.token_key, kind, version, token, remote.ip(), max_age);
        match token::kind_of(token) {
            // RFC 9000 section 8.1.2: the client followed a Retry and will
            // not follow another, so a bad token ends the attempt.
            Some(TokenKind::Retry) => match open(TokenKind::Retry, server.retry_token_lifetime) {
                Some(opened) => InitialToken::Retry(ConnectionId::from_slice(&opened.original_dst_cid)),
                None => InitialToken::InvalidRetry,
            },
            // Section 8.1.3: a bad one is as good as none.
            Some(TokenKind::NewToken) => match open(TokenKind::NewToken, server.validation_token_lifetime) {
                Some(opened) if server.used_tokens.claim(&opened) => InitialToken::NewToken,
                _ => InitialToken::Unvalidated,
            },
            None => InitialToken::Unvalidated,
        }
    }

    /// An Initial packet closing with INVALID_TOKEN, sent without keeping
    /// any state for the client that provoked it.
    fn close_invalid_token(
        &self,
        version: QuicVersion,
        dst_cid: &ConnectionId,
        client_cid: &ConnectionId,
        remote: SocketAddr,
        send_buf: &mut Vec<u8>,
    ) -> Transmit {
        const PN_LEN: usize = 2;
        let keys = protection::initial_keys(version, dst_cid.as_slice(), Side::Server).local;
        let mut payload = Vec::new();
        writer::connection_close(&mut payload, INVALID_TOKEN, b"");
        let header = long_header::build_initial(version, client_cid, dst_cid, &[], 0, PN_LEN, payload.len() + keys.tag_len());
        let pn_offset = header.len() - PN_LEN;
        keys.encrypt(0, &header, &mut payload);
        send_buf.clear();
        send_buf.extend_from_slice(&header);
        send_buf.append(&mut payload);
        keys.protect_header(pn_offset, send_buf, true);
        Transmit {
            destination: remote,
            ecn: None,
            size: send_buf.len(),
            segment_size: None,
            src_ip: None,
            local: 0,
        }
    }

    /// Accept an Incoming connection.
    pub fn accept(
        &mut self,
        incoming: Incoming,
        now: Instant,
        _send_buf: &mut Vec<u8>,
        _server_config: Option<Arc<ServerConfig>>,
    ) -> Result<(ConnectionHandle, Connection), AcceptError> {
        let server = self.server.clone().ok_or(AcceptError::NoServerConfig)?;
        let via_retry = incoming.retry_local_cid.is_some();
        // The Retry source CID was chosen statelessly, before this connection
        // existed; if a live connection has since been given the same one,
        // taking it would overwrite that connection's routing entry.
        if let Some(cid) = &incoming.retry_local_cid {
            if self.cids.get(cid).is_some() {
                return Err(AcceptError::CidInUse);
            }
        }
        let local_cid = incoming
            .retry_local_cid
            .clone()
            .unwrap_or_else(|| self.new_local_cid());
        // Initial keys use the DCID the client addressed (post-Retry: Retry SCID).
        let initial_dcid = if via_retry {
            incoming.dst_cid.clone()
        } else {
            incoming.orig_dst_cid.clone()
        };
        // RFC 9000 section 5.1.1: the preferred address comes with the
        // connection ID of sequence number 1. A zero-length ID could not
        // tell its packets apart, so there is none to give then.
        let preferred = server
            .preferred_address
            .filter(|_| self.cid_generator.cid_len() > 0)
            .map(|(v4, v6)| {
                let mut cid = self.new_local_cid();
                while cid == local_cid {
                    cid = self.new_local_cid();
                }
                let reset_token = self.reset_token(&cid);
                PreferredAddress { v4, v6, cid, reset_token }
            });
        let mut conn = Connection::new_server(
            now,
            incoming.remote,
            server.handshake,
            local_cid.clone(),
            initial_dcid,
            incoming.version,
            &server.versions,
            incoming.src_cid,
            incoming.orig_dst_cid,
            incoming.retry_local_cid.clone(),
            server.max_datagram_frame_size,
            server.max_idle_timeout,
            server.initial_max_streams_bidi,
            server.initial_max_streams_uni,
            server.keep_alive_interval,
            server.flow.clone(),
            server.congestion,
            server.allow_migration,
            preferred.clone(),
        );
        if incoming.address_validated {
            conn.mark_address_validated();
        }
        let handle = self.alloc_handle();
        self.cids.insert(local_cid, handle);
        if let Some(preferred) = preferred {
            self.cids.insert(preferred.cid, handle);
        }
        // RFC 9000 section 7.2: the client addresses the ID it chose until
        // it hears from us, so the rest of its first flight, and any
        // retransmission of it, must find this connection.
        if self.cids.get(&incoming.dst_cid).is_none() {
            self.cids.insert(incoming.dst_cid.clone(), handle);
        }
        conn.set_path_mtu_discovery(server.path_mtu_discovery);
        conn.set_key_update_interval(server.key_update_interval);
        conn.set_receiving_local(incoming.local);
        conn.use_local(incoming.local);
        conn.handle_packet_ecn(now, incoming.ecn, &incoming.packet);
        conn.set_receiving_local(0);
        Ok((handle, conn))
    }

    /// Build a stateless Retry packet (RFC 9000 §8.1.2).
    pub fn retry(
        &mut self,
        incoming: Incoming,
        send_buf: &mut Vec<u8>,
    ) -> Result<Transmit, ()> {
        let server = self.server.as_ref().ok_or(())?;
        let retry_scid = self.new_local_cid();
        let token = token::seal_retry(
            &server.token_key,
            incoming.version,
            incoming.orig_dst_cid.as_slice(),
            incoming.remote.ip(),
            SystemTime::now(),
        );
        let packet = retry::build_packet(
            incoming.version,
            &incoming.src_cid,
            &retry_scid,
            incoming.orig_dst_cid.as_slice(),
            &token,
        );
        send_buf.clear();
        send_buf.extend_from_slice(&packet);
        Ok(Transmit {
            destination: incoming.remote,
            ecn: None,
            size: packet.len(),
            segment_size: None,
            src_ip: None,
            local: 0,
        })
    }

    /// Refuse an Incoming.
    pub fn refuse(&mut self, _incoming: Incoming, _send_buf: &mut Vec<u8>) {}

    /// Handle endpoint event from a connection (no-op).
    pub fn handle_event(
        &mut self,
        handle: ConnectionHandle,
        ev: EndpointEvent,
    ) -> Option<ConnectionEvent> {
        match ev {
            EndpointEvent::NeedConnectionIds(n) => {
                let issued: Vec<(ConnectionId, [u8; 16])> = (0..n)
                    .map(|_| {
                        let cid = self.new_local_cid();
                        self.cids.insert(cid.clone(), handle);
                        let token = self.reset_token(&cid);
                        (cid, token)
                    })
                    .collect();
                Some(ConnectionEvent::LocalConnectionIds(issued))
            }
            EndpointEvent::NeedNewTokens { client_ip, version } => {
                let server = self.server.as_ref()?;
                let tokens: Vec<Bytes> = (0..server.validation_tokens_sent)
                    .map(|_| Bytes::from(token::seal_new_token(&server.token_key, version, client_ip, SystemTime::now())))
                    .collect();
                (!tokens.is_empty()).then_some(ConnectionEvent::NewTokens(tokens))
            }
            EndpointEvent::RetireConnectionId(cid) => {
                if self.cids.get(&cid) == Some(handle) {
                    self.cids.remove(&cid);
                }
                None
            }
        }
    }

    /// Register an additional CID for an existing handle.
    pub fn register_cid(&mut self, cid: ConnectionId, handle: ConnectionHandle) {
        self.cids.insert(cid, handle);
    }

    /// Forget a connection's CIDs.
    pub fn forget(&mut self, handle: ConnectionHandle) {
        self.cids.remove_handle(handle);
    }
}

/// Connect error.
#[derive(Debug)]
pub enum ConnectError {
    /// Invalid server name.
    InvalidServerName(String),
    /// Unsupported version.
    UnsupportedVersion,
    /// Invalid remote address.
    InvalidRemoteAddress(SocketAddr),
    /// CIDs exhausted.
    CidsExhausted,
}

/// Accept error.
#[derive(Debug)]
pub enum AcceptError {
    /// No server config.
    NoServerConfig,
    /// The post-Retry local connection ID (fixed by the Retry already sent)
    /// is already held by a live connection.
    CidInUse,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::packet::long_header;
    use crate::transport::types::Event;
    use hopf_core::tls::{HandshakeMode, HandshakeRole};

    const UNKNOWN_VERSION: u32 = 0xbabababa;
    const MIN_INITIAL_DATAGRAM: usize = 1200;

    fn endpoint(server: bool) -> Endpoint {
        let server = server.then(|| {
            ServerConfig::new(HandshakeConfig {
                role: HandshakeRole::Server,
                mode: HandshakeMode::Quic,
                ..Default::default()
            })
        });
        Endpoint::new(EndpointConfig::default(), server, false, None)
    }

    /// A long-header datagram of `total` bytes in a version-invariant shape
    /// (RFC 8999): first byte, version, DCID, SCID, then filler.
    fn long_header_datagram(version: u32, dcid: &[u8], scid: &[u8], total: usize) -> Bytes {
        let mut d = vec![0xc0u8];
        d.extend_from_slice(&version.to_be_bytes());
        d.push(dcid.len() as u8);
        d.extend_from_slice(dcid);
        d.push(scid.len() as u8);
        d.extend_from_slice(scid);
        d.resize(total, 0x55);
        Bytes::from(d)
    }

    fn remote() -> SocketAddr {
        "192.0.2.7:4433".parse().unwrap()
    }

    /// Feed a datagram; return the Version Negotiation bytes if the
    /// endpoint answered with one.
    fn response_to(ep: &mut Endpoint, datagram: Bytes) -> Option<Vec<u8>> {
        let mut send_buf = Vec::new();
        match ep.handle(Instant::now(), remote(), None, None, datagram, &mut send_buf) {
            Some(DatagramEvent::Response(tx)) => {
                assert_eq!(tx.destination, remote());
                assert_eq!(tx.size, send_buf.len());
                Some(send_buf)
            }
            _ => None,
        }
    }

    /// Split a Version Negotiation packet (RFC 9000 section 17.2.1) into
    /// (first byte, version, DCID, SCID, supported versions).
    fn split_vn(p: &[u8]) -> (u8, u32, Vec<u8>, Vec<u8>, Vec<u32>) {
        let version = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
        let dl = p[5] as usize;
        let dcid = p[6..6 + dl].to_vec();
        let sl = p[6 + dl] as usize;
        let scid = p[7 + dl..7 + dl + sl].to_vec();
        let list = &p[7 + dl + sl..];
        assert_eq!(list.len() % 4, 0, "version list is whole 32-bit values");
        let versions = list.chunks(4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect();
        (p[0], version, dcid, scid, versions)
    }

    /// RFC 9000 section 5.2.2: an unsupported version in a datagram big
    /// enough to be an Initial gets a Version Negotiation packet echoing the
    /// client's connection IDs (swapped) and listing what we support.
    #[test]
    fn server_answers_an_unsupported_version_with_version_negotiation() {
        let mut ep = endpoint(true);
        let dcid = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let scid = [9u8, 10, 11, 12, 13];
        let vn = response_to(&mut ep, long_header_datagram(UNKNOWN_VERSION, &dcid, &scid, MIN_INITIAL_DATAGRAM))
            .expect("Version Negotiation response");
        let (first, version, vn_dcid, vn_scid, versions) = split_vn(&vn);
        assert_eq!(first & 0x80, 0x80, "long header form bit");
        assert_eq!(version, 0);
        assert_eq!(vn_dcid, scid, "DCID is the client's SCID");
        assert_eq!(vn_scid, dcid, "SCID is the client's DCID");
        assert!(versions.contains(&QuicVersion::V1.wire()), "{versions:x?}");
        assert!(!versions.contains(&UNKNOWN_VERSION));
        assert!(vn.len() < MIN_INITIAL_DATAGRAM, "must not amplify");
    }

    /// Connection IDs of an unknown version may be up to 255 bytes long
    /// (RFC 8999); they are echoed verbatim, not truncated to v1's 20.
    #[test]
    fn version_negotiation_echoes_long_connection_ids_verbatim() {
        let mut ep = endpoint(true);
        let dcid: Vec<u8> = (0..30u8).collect();
        let scid: Vec<u8> = (100..125u8).collect();
        let vn = response_to(&mut ep, long_header_datagram(UNKNOWN_VERSION, &dcid, &scid, 1350)).unwrap();
        let (_, _, vn_dcid, vn_scid, _) = split_vn(&vn);
        assert_eq!(vn_dcid, scid);
        assert_eq!(vn_scid, dcid);
    }

    /// Below the smallest possible Initial the datagram can't start a
    /// connection in any supported version, so no reply (RFC 9000 5.2.2).
    #[test]
    fn undersized_unsupported_version_datagram_is_dropped_without_a_reply() {
        let mut ep = endpoint(true);
        let d = long_header_datagram(UNKNOWN_VERSION, &[1; 8], &[2; 8], MIN_INITIAL_DATAGRAM - 1);
        assert!(response_to(&mut ep, d).is_none());
    }

    /// RFC 9000 section 6: never answer a Version Negotiation packet
    /// (version 0) with another - that could loop between two endpoints.
    #[test]
    fn a_version_negotiation_packet_is_never_answered() {
        let mut ep = endpoint(true);
        let d = long_header_datagram(0, &[1; 8], &[2; 8], MIN_INITIAL_DATAGRAM);
        assert!(response_to(&mut ep, d).is_none());
    }

    #[test]
    fn a_client_only_endpoint_never_sends_version_negotiation() {
        let mut ep = endpoint(false);
        let d = long_header_datagram(UNKNOWN_VERSION, &[1; 8], &[2; 8], MIN_INITIAL_DATAGRAM);
        assert!(response_to(&mut ep, d).is_none());
    }

    /// Regression: a version 1 Initial still becomes a new connection.
    #[test]
    fn a_version_1_initial_still_starts_a_connection() {
        let mut ep = endpoint(true);
        let dcid = ConnectionId::from_slice(&[7u8; 8]);
        let scid = ConnectionId::from_slice(&[8u8; 8]);
        let mut d = long_header::build(TYPE_INITIAL, QuicVersion::V1, &dcid, &scid, &[], 0, 1, 1180);
        d.resize(MIN_INITIAL_DATAGRAM, 0);
        let mut send_buf = Vec::new();
        let ev = ep.handle(Instant::now(), remote(), None, None, Bytes::from(d), &mut send_buf);
        assert!(matches!(ev, Some(DatagramEvent::NewConnection(_))), "{ev:?}");
    }

    // ---- QUIC-LB server-issued connection IDs (issue 413) ----

    use crate::transport::quic_lb::{ConnectionIdGenerator, QuicLbConfig};

    /// Two backends of one deployment: same config ID, key and nonce length,
    /// distinct server IDs; the load balancer's config is the same again
    /// without any server ID of its own (it only decodes).
    fn lb_config(server_id: &[u8]) -> QuicLbConfig {
        QuicLbConfig::new(1, server_id, 6).unwrap().with_key([0x42; 16]).unwrap()
    }

    fn lb_endpoint(cfg: &QuicLbConfig) -> Endpoint {
        let mut server = ServerConfig::new(HandshakeConfig {
            role: HandshakeRole::Server,
            mode: HandshakeMode::Quic,
            ..Default::default()
        });
        server.cid_generator = Some(cfg.generator());
        Endpoint::new(EndpointConfig::default(), Some(server), false, None)
    }

    fn incoming(validated: bool, retry_local_cid: Option<ConnectionId>) -> Incoming {
        Incoming {
            remote: remote(),
            dst_cid: ConnectionId::from_slice(&[7u8; 8]),
            src_cid: ConnectionId::from_slice(&[8u8; 8]),
            orig_dst_cid: ConnectionId::from_slice(&[7u8; 8]),
            version: QuicVersion::V1,
            packet: Bytes::new(),
            ecn: None,
            local: 0,
            address_validated: validated,
            retry_local_cid,
        }
    }

    fn accept(ep: &mut Endpoint) -> (ConnectionHandle, ConnectionId) {
        let (h, conn) = ep.accept(incoming(true, None), Instant::now(), &mut Vec::new(), None).unwrap();
        (h, conn.local_cid().clone())
    }

    /// Whether a connection accepted under `server` advertises
    /// disable_active_migration.
    fn advertises_no_migration(server: &crate::config::QuicServerConfig) -> bool {
        let mut ep = Endpoint::new(EndpointConfig::default(), Some(server.transport()), false, None);
        let (_, conn) = ep.accept(incoming(true, None), Instant::now(), &mut Vec::new(), None).unwrap();
        conn.local_transport_parameters().disable_active_migration
    }

    /// The migration option (set directly or through listen hardening)
    /// decides the disable_active_migration transport parameter.
    #[test]
    fn the_migration_option_drives_disable_active_migration() {
        use crate::config::{apply_listen_hardening, QuicListenHardening, QuicServerConfig};

        let mut server = QuicServerConfig::default();
        assert!(!advertises_no_migration(&server), "allowed unless turned off");
        server.migration(false);
        assert!(advertises_no_migration(&server));
        server.migration(true);
        assert!(!advertises_no_migration(&server));

        for (hardening, disabled) in [(QuicListenHardening::high_security(), true), (QuicListenHardening::permissive(), false)] {
            let mut server = Arc::new(QuicServerConfig::default());
            apply_listen_hardening(&mut server, &hardening);
            assert_eq!(advertises_no_migration(&server), disabled, "{hardening:?}");
        }
    }

    /// The Initial-response source CID is a QUIC-LB CID naming this backend.
    #[test]
    fn accepted_connections_get_lb_connection_ids_that_decode_to_the_server_id() {
        let cfg = lb_config(&[0xa1, 0x01]);
        let mut ep = lb_endpoint(&cfg);
        for _ in 0..5 {
            let (_, cid) = accept(&mut ep);
            assert_eq!(cid.len(), cfg.cid_len());
            assert_eq!(cfg.decode_server_id(cid.as_slice()), Some(vec![0xa1, 0x01]));
        }
    }

    /// A Retry's source CID becomes the connection's CID after the client
    /// returns with the token, so it must be routable too.
    #[test]
    fn retry_source_connection_ids_decode_to_the_server_id() {
        let cfg = lb_config(&[0xa1, 0x01]);
        let mut ep = lb_endpoint(&cfg);
        let mut buf = Vec::new();
        ep.retry(incoming(false, None), &mut buf).unwrap();
        let retry_scid = retry::parse(&buf).expect("a Retry packet").src_cid;
        assert_eq!(cfg.decode_server_id(retry_scid.as_slice()), Some(vec![0xa1, 0x01]));
    }

    /// The migration scenario the issue asks for. The client's address
    /// changes (NAT rebinding) but its DCID does not: a stateless load
    /// balancer decodes the same server ID from the datagram and picks the
    /// same backend, whose own table then finds the connection. Without
    /// QUIC-LB the other backend would get it and drop it.
    #[test]
    fn a_datagram_keeps_reaching_the_same_backend_after_the_client_address_changes() {
        let (id_a, id_b) = ([0xa1u8, 0x01], [0xb2u8, 0x02]);
        let (mut a, mut b) = (lb_endpoint(&lb_config(&id_a)), lb_endpoint(&lb_config(&id_b)));
        let lb = lb_config(&[0, 0]); // the balancer only decodes; its own server ID is unused
        let route = |dcid: &[u8]| match lb.decode_server_id(dcid).as_deref() {
            Some(x) if x == id_a => "a",
            Some(x) if x == id_b => "b",
            _ => "unroutable",
        };

        let (handle, cid) = accept(&mut a);
        let mut short = vec![0x41u8];
        short.extend_from_slice(cid.as_slice());
        short.extend_from_slice(&[0x99; 40]);

        for new_addr in ["192.0.2.7:4433", "198.51.100.9:61000", "203.0.113.5:1024"] {
            assert_eq!(route(&short[1..1 + cid.len()]), "a", "balancer picks the issuing backend");
            let mut buf = Vec::new();
            let ev = a.handle(Instant::now(), new_addr.parse().unwrap(), None, None, Bytes::from(short.clone()), &mut buf);
            match ev {
                Some(DatagramEvent::ConnectionEvent(h, _)) => assert_eq!(h, handle),
                other => panic!("backend a lost the connection: {other:?}"),
            }
        }
        // The other backend has no such connection - which is exactly why the
        // balancer must not send it there.
        let mut buf = Vec::new();
        assert!(b.handle(Instant::now(), remote(), None, None, Bytes::from(short), &mut buf).is_none());

        // And backend b's own CIDs route to b.
        let (_, cid_b) = accept(&mut b);
        assert_eq!(route(cid_b.as_slice()), "b");
    }

    /// The endpoint's short-header demux length follows the generator.
    #[test]
    fn the_endpoint_demultiplexes_short_headers_at_the_generators_length() {
        for (sid_len, nonce_len) in [(1usize, 4usize), (2, 6), (4, 12), (1, 18)] {
            let cfg = QuicLbConfig::new(0, &vec![0x5a; sid_len], nonce_len).unwrap().with_key([1; 16]).unwrap();
            let mut ep = lb_endpoint(&cfg);
            let (handle, cid) = accept(&mut ep);
            assert_eq!(cid.len(), 1 + sid_len + nonce_len);
            let mut d = vec![0x40u8];
            d.extend_from_slice(cid.as_slice());
            d.extend_from_slice(&[1; 30]);
            let ev = ep.handle(Instant::now(), remote(), None, None, Bytes::from(d), &mut Vec::new());
            assert!(matches!(ev, Some(DatagramEvent::ConnectionEvent(h, _)) if h == handle), "{sid_len}/{nonce_len}");
        }
    }

    /// Without QUIC-LB, connection IDs stay 8 random octets.
    #[test]
    fn random_connection_ids_remain_the_default() {
        let mut ep = endpoint(true);
        let (_, a) = accept(&mut ep);
        let (_, b) = accept(&mut ep);
        assert_eq!(a.len(), 8);
        assert_ne!(a, b);
    }

    /// A plaintext-mode QUIC-LB nonce is random, so two CIDs can collide; the
    /// endpoint must never register one CID for two connections.
    #[test]
    fn a_colliding_generated_connection_id_is_never_reused() {
        #[derive(Debug)]
        struct Colliding(Arc<std::sync::atomic::AtomicUsize>);
        impl ConnectionIdGenerator for Colliding {
            fn cid_len(&self) -> usize {
                8
            }
            fn generate(&self) -> ConnectionId {
                // The same ID for the first four calls, then fresh ones.
                let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n < 4 {
                    ConnectionId::from_slice(&[0xcc; 8])
                } else {
                    ConnectionId::from_slice(&[n as u8; 8])
                }
            }
        }
        let mut server = ServerConfig::new(HandshakeConfig {
            role: HandshakeRole::Server,
            mode: HandshakeMode::Quic,
            ..Default::default()
        });
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        server.cid_generator = Some(Arc::new(Colliding(Arc::clone(&calls))));
        let mut ep = Endpoint::new(EndpointConfig::default(), Some(server), false, None);
        let (h1, c1) = accept(&mut ep);
        let (h2, c2) = accept(&mut ep);
        assert!(calls.load(std::sync::atomic::Ordering::SeqCst) > 2, "the endpoint should have drawn again after the clash");
        assert_ne!(c1, c2, "two connections must not share a connection ID");
        assert_ne!(h1, h2);
    }

    /// After a Retry the server must keep the Retry source CID as its own; if
    /// a live connection has meanwhile taken the same CID, accepting would
    /// silently steal that connection's traffic, so the accept is refused.
    #[test]
    fn accept_after_retry_refuses_a_connection_id_a_live_connection_holds() {
        let cfg = lb_config(&[0xa1, 0x01]);
        let mut ep = lb_endpoint(&cfg);
        let (_, live_cid) = accept(&mut ep);
        let clash = incoming(true, Some(live_cid.clone()));
        let refused = ep.accept(clash, Instant::now(), &mut Vec::new(), None);
        assert!(matches!(refused, Err(AcceptError::CidInUse)), "{:?}", refused.map(|_| ()));
        // The live connection still owns its CID.
        let mut d = vec![0x40u8];
        d.extend_from_slice(live_cid.as_slice());
        d.extend_from_slice(&[1; 30]);
        assert!(matches!(
            ep.handle(Instant::now(), remote(), None, None, Bytes::from(d), &mut Vec::new()),
            Some(DatagramEvent::ConnectionEvent(..))
        ));
    }

    /// Connection IDs issued at a connection's request are registered for
    /// routing, each with a distinct stateless reset token, and a retired
    /// one stops routing.
    #[test]
    fn issued_connection_ids_route_to_the_connection_until_retired() {
        let mut ep = endpoint(true);
        let (ch, _) = accept(&mut ep);
        let Some(ConnectionEvent::LocalConnectionIds(issued)) = ep.handle_event(ch, EndpointEvent::NeedConnectionIds(2)) else {
            panic!("no connection IDs issued");
        };
        assert_eq!(issued.len(), 2);
        assert_ne!(issued[0].0, issued[1].0);
        assert_ne!(issued[0].1, issued[1].1, "reset tokens must differ");
        for (cid, _) in &issued {
            let mut datagram = vec![0x40];
            datagram.extend_from_slice(cid.as_slice());
            datagram.extend_from_slice(&[0u8; 40]);
            let mut buf = Vec::new();
            match ep.handle(Instant::now(), remote(), None, None, Bytes::from(datagram.clone()), &mut buf) {
                Some(DatagramEvent::ConnectionEvent(h, _)) => assert_eq!(h, ch),
                other => panic!("spare ID not routed: {other:?}"),
            }
        }
        assert!(ep.handle_event(ch, EndpointEvent::RetireConnectionId(issued[0].0.clone())).is_none());
        let mut datagram = vec![0x40];
        datagram.extend_from_slice(issued[0].0.as_slice());
        datagram.extend_from_slice(&[0u8; 40]);
        let mut buf = Vec::new();
        assert!(ep.handle(Instant::now(), remote(), None, None, Bytes::from(datagram), &mut buf).is_none(), "retired ID still routed");
    }

    fn client_config(alpn: Vec<Bytes>) -> ClientConfig {
        ClientConfig::new(HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Quic,
            alpn,
            server_name: Some("localhost".into()),
            ..Default::default()
        })
    }

    /// Every datagram `conn` has to send now.
    fn datagrams(conn: &mut Connection, now: Instant) -> Vec<Bytes> {
        let mut out = Vec::new();
        let mut buf = Vec::new();
        while conn.poll_transmit(now, &mut buf).is_some() {
            out.push(Bytes::from(std::mem::take(&mut buf)));
        }
        out
    }

    /// RFC 9000 section 7.2: until the client hears from the server it keeps
    /// addressing the ID it chose, so a retransmission, or the next datagram
    /// of a first flight too big for one, belongs to the connection already
    /// made.
    #[test]
    fn further_datagrams_to_the_first_connection_id_stay_with_the_connection() {
        let now = Instant::now();
        let mut server = endpoint(true);
        let mut client = endpoint(false);
        let (_, mut conn) = client.connect(now, client_config(Vec::new()), remote(), "localhost").unwrap();
        let first = datagrams(&mut conn, now).remove(0);
        let mut buf = Vec::new();
        let Some(DatagramEvent::NewConnection(incoming)) = server.handle(now, remote(), None, None, first.clone(), &mut buf) else {
            panic!("no connection offered");
        };
        let (handle, _) = server.accept(incoming, now, &mut buf, None).unwrap();
        match server.handle(now, remote(), None, None, first, &mut buf) {
            Some(DatagramEvent::ConnectionEvent(h, _)) => assert_eq!(h, handle),
            other => panic!("a second connection was offered: {other:?}"),
        }
    }

    /// RFC 9000 section 8.1.2: a client given an invalid Retry token will
    /// not accept another Retry, so the server closes with INVALID_TOKEN
    /// rather than leave it to time out.
    #[test]
    fn an_invalid_retry_token_closes_the_connection() {
        let now = Instant::now();
        let mut server = endpoint(true);
        let mut client = endpoint(false);
        let (_, mut conn) = client.connect(now, client_config(Vec::new()), remote(), "localhost").unwrap();
        let mut buf = Vec::new();
        let first = datagrams(&mut conn, now).remove(0);
        let Some(DatagramEvent::NewConnection(incoming)) = server.handle(now, remote(), None, None, first, &mut buf) else {
            panic!("no connection offered");
        };
        server.retry(incoming, &mut buf).expect("Retry");
        conn.handle_datagram_from(now, remote(), &buf);
        let second = datagrams(&mut conn, now).remove(0);

        // The token was sealed to another address.
        let elsewhere: SocketAddr = "198.51.100.9:4433".parse().unwrap();
        let mut buf = Vec::new();
        let close = match server.handle(now, elsewhere, None, None, second, &mut buf) {
            Some(DatagramEvent::Response(tx)) => {
                assert_eq!((tx.destination, tx.size), (elsewhere, buf.len()));
                buf.clone()
            }
            other => panic!("expected a close: {other:?}"),
        };
        conn.handle_datagram_from(now, remote(), &close);
        let mut reason = None;
        while let Some(ev) = conn.poll() {
            if let Event::ConnectionLost { reason: r } = ev {
                reason = Some(format!("{r:?}"));
            }
        }
        let reason = reason.expect("the client did not see the close");
        assert!(reason.contains("11") || reason.contains("INVALID_TOKEN"), "{reason}");
    }

    /// What happens to a handshake on the way.
    #[derive(Clone, Copy, Default)]
    struct Path {
        /// The server demands address validation by Retry.
        retry: bool,
        /// The datagrams of each client burst arrive last first.
        reorder: bool,
    }

    /// Run a TLS handshake between a new client and `server` to completion.
    /// Returns the server's connection and the tokens it was given to send.
    fn handshake(server: &mut Endpoint, client_config: ClientConfig, now: Instant) -> (Connection, Vec<Bytes>) {
        handshake_over(Path::default(), server, client_config, now)
    }

    fn handshake_over(path: Path, server: &mut Endpoint, client_config: ClientConfig, now: Instant) -> (Connection, Vec<Bytes>) {
        // RFC 9000 section 14: nothing bigger until the path shows it can be.
        let fits = |d: &Bytes| assert!(d.len() <= MIN_INITIAL_DATAGRAM, "a datagram of {} bytes", d.len());
        let mut client = endpoint(false);
        let (_, mut conn) = client.connect(now, client_config, remote(), "localhost").unwrap();
        let mut accepted: Option<(ConnectionHandle, Connection)> = None;
        let mut tokens = Vec::new();
        let mut buf = Vec::new();
        let mut connected = false;
        for _ in 0..30 {
            let mut burst = datagrams(&mut conn, now);
            if connected {
                // Path MTU probes: this path carries the minimum only.
                burst.retain(|d| d.len() <= MIN_INITIAL_DATAGRAM);
            }
            burst.iter().for_each(fits);
            if path.reorder {
                burst.reverse();
            }
            for datagram in burst {
                match server.handle(now, remote(), None, None, datagram.clone(), &mut buf) {
                    Some(DatagramEvent::NewConnection(incoming)) if path.retry && !incoming.remote_address_validated() => {
                        server.retry(incoming, &mut buf).unwrap();
                        conn.handle_datagram_from(now, remote(), &buf);
                    }
                    Some(DatagramEvent::NewConnection(incoming)) => {
                        accepted = Some(server.accept(incoming, now, &mut buf, None).unwrap());
                    }
                    Some(DatagramEvent::ConnectionEvent(..)) => {
                        accepted.as_mut().unwrap().1.handle_datagram_from(now, remote(), &datagram);
                    }
                    other => panic!("unexpected: {other:?}"),
                }
            }
            let Some((handle, server_conn)) = accepted.as_mut() else {
                continue;
            };
            while let Some(event) = server_conn.poll_endpoint_events() {
                if let Some(reply) = server.handle_event(*handle, event) {
                    if let ConnectionEvent::NewTokens(issued) = &reply {
                        tokens.extend(issued.iter().cloned());
                    }
                    server_conn.handle_event(now, reply);
                }
            }
            let mut burst = datagrams(server_conn, now);
            if server_conn.is_handshake_confirmed_for_tests() {
                burst.retain(|d| d.len() <= MIN_INITIAL_DATAGRAM);
            }
            for datagram in burst {
                fits(&datagram);
                conn.handle_datagram_from(now, remote(), &datagram);
            }
            while let Some(event) = conn.poll() {
                connected |= matches!(event, Event::Connected);
            }
        }
        assert!(connected, "handshake did not complete");
        (accepted.unwrap().1, tokens)
    }

    /// A connected client and server over an in-memory path that carries
    /// datagrams of at most `mtu` bytes and silently drops larger ones.
    struct Link {
        client: Connection,
        server: Connection,
        now: Instant,
        mtu: usize,
        /// Sizes of the client's datagrams that got through.
        carried: Vec<usize>,
        /// Stream bytes the server has read.
        read: usize,
        stream: Option<crate::transport::types::StreamId>,
    }

    impl Link {
        fn new(mtu: usize) -> Self {
            let (config, client_config) = tls_pair();
            let mut endpoint_server = listening(config);
            let mut client_endpoint = endpoint(false);
            let now = Instant::now();
            let (_, mut client) = client_endpoint.connect(now, client_config, remote(), "localhost").unwrap();
            let mut server: Option<(ConnectionHandle, Connection)> = None;
            let mut buf = Vec::new();
            for _ in 0..10 {
                for datagram in datagrams(&mut client, now).into_iter().filter(|d| d.len() <= mtu) {
                    match endpoint_server.handle(now, remote(), None, None, datagram.clone(), &mut buf) {
                        Some(DatagramEvent::NewConnection(incoming)) => {
                            server = Some(endpoint_server.accept(incoming, now, &mut buf, None).unwrap());
                        }
                        Some(DatagramEvent::ConnectionEvent(..)) => {
                            server.as_mut().unwrap().1.handle_datagram_from(now, remote(), &datagram);
                        }
                        other => panic!("unexpected: {other:?}"),
                    }
                }
                let (handle, conn) = server.as_mut().expect("a connection");
                while let Some(event) = conn.poll_endpoint_events() {
                    if let Some(reply) = endpoint_server.handle_event(*handle, event) {
                        conn.handle_event(now, reply);
                    }
                }
                for datagram in datagrams(conn, now).into_iter().filter(|d| d.len() <= mtu) {
                    client.handle_datagram_from(now, remote(), &datagram);
                }
            }
            let server = server.expect("a connection").1;
            Link { client, server, now, mtu, carried: Vec::new(), read: 0, stream: None }
        }

        /// Exchange datagrams and let timers fire for `rounds` of 10 ms.
        fn run(&mut self, rounds: usize) {
            for _ in 0..rounds {
                for datagram in datagrams(&mut self.client, self.now) {
                    if datagram.len() <= self.mtu {
                        self.carried.push(datagram.len());
                        self.server.handle_datagram_from(self.now, remote(), &datagram);
                    }
                }
                while let Some(id) = self.server.streams().accept(crate::transport::types::Dir::Bi) {
                    self.stream = Some(id);
                }
                if let Some(id) = self.stream {
                    while let Ok(Some(chunk)) = self.server.recv_stream(id).read(true).unwrap().next(65_536) {
                        self.read += chunk.bytes.len();
                    }
                }
                for datagram in datagrams(&mut self.server, self.now) {
                    if datagram.len() <= self.mtu {
                        self.client.handle_datagram_from(self.now, remote(), &datagram);
                    }
                }
                self.now += Duration::from_millis(10);
                self.client.handle_timeout(self.now);
                self.server.handle_timeout(self.now);
            }
        }

        /// Send `len` bytes on a new stream and return the largest datagram
        /// that carried them.
        fn transfer(&mut self, len: usize) -> usize {
            self.carried.clear();
            let before = self.read;
            let id = self.client.open_bi().expect("stream");
            self.client.write_stream(id, &vec![7; len]).unwrap();
            self.run(1_500);
            assert_eq!(self.read - before, len, "the data did not arrive");
            self.carried.iter().copied().max().unwrap_or(0)
        }
    }

    /// RFC 9001 section 6 between two real connections: one end updates its
    /// keys over and over while data flows, and the other follows.
    #[test]
    fn data_keeps_flowing_across_key_updates() {
        for from_client in [true, false] {
            let mut link = Link::new(1452);
            link.run(100);
            let end = if from_client { &mut link.client } else { &mut link.server };
            end.set_key_update_interval(Some(5));
            link.transfer(400_000);
            link.transfer(400_000);
            let generation = link.client.key_generation_for_tests();
            assert!(generation >= 2, "from_client={from_client}: {generation} updates");
            assert_eq!(link.server.key_generation_for_tests(), generation, "from_client={from_client}");
            assert!(!link.client.is_closed() && !link.server.is_closed());
        }
    }

    #[test]
    fn the_datagram_size_grows_to_what_the_path_and_peer_allow() {
        let mut link = Link::new(9000);
        link.run(100);
        // The peer's max_udp_payload_size.
        assert_eq!(link.transfer(100_000), 1452);
    }

    /// A short connection never gains from a larger datagram, and a probe is
    /// a full-size packet of padding, so the search waits until the
    /// connection has lasted a while.
    #[test]
    fn a_young_connection_sends_no_mtu_probe() {
        let mut link = Link::new(9000);
        let id = link.client.open_bi().expect("stream");
        link.client.write_stream(id, &[7; 500]).unwrap();
        link.run(50);
        assert!(link.read >= 500, "the request did not arrive");
        assert_eq!(link.client.datagram_size_for_tests(), 1200, "a probe within the first half second");
        assert!(link.carried.iter().all(|&len| len <= 1200), "a probe was sent: {:?}", link.carried);

        link.run(60);
        assert_eq!(link.client.datagram_size_for_tests(), 1452, "no probe once the connection was a second old");
    }

    #[test]
    fn the_datagram_size_converges_on_a_smaller_path_mtu() {
        let mut link = Link::new(1350);
        link.run(500);
        let largest = link.transfer(100_000);
        assert!((1330..=1350).contains(&largest), "largest datagram {largest}");
    }

    /// RFC 9000 section 14.4: losing a probe is not a sign of congestion.
    #[test]
    fn losing_probes_leaves_the_congestion_window_alone() {
        let mut link = Link::new(1200);
        let before = link.client.congestion_window_for_tests();
        link.run(500);
        assert!(link.client.congestion_window_for_tests() >= before);
        assert_eq!(link.transfer(100_000), 1200);
    }

    #[test]
    fn a_path_that_shrinks_is_noticed_and_data_still_arrives() {
        let mut link = Link::new(9000);
        link.run(100);
        assert_eq!(link.transfer(50_000), 1452);
        link.mtu = 1200;
        assert_eq!(link.transfer(50_000), 1200);
    }

    #[test]
    fn a_datagram_frame_must_fit_the_current_datagram_size() {
        use crate::transport::types::SendDatagramError;
        let payload = Bytes::from(vec![1u8; 1300]);

        let mut narrow = Link::new(1200);
        narrow.run(100);
        assert!(matches!(narrow.client.send_datagram(payload.clone()), Err(SendDatagramError::TooLarge)));

        let mut wide = Link::new(9000);
        // The search for a larger size starts a second into the connection.
        wide.run(200);
        wide.client.send_datagram(payload.clone()).unwrap();
        wide.run(5);
        assert_eq!(wide.server.recv_datagram(), Some(payload));
    }

    #[test]
    fn discovery_can_be_turned_off() {
        let mut link = Link::new(9000);
        link.client.set_path_mtu_discovery(false);
        link.client.path_mtu_reset_for_tests();
        link.run(100);
        assert_eq!(link.transfer(50_000), 1200);
    }

    /// The codepoints of everything `conn` sends, with each datagram.
    fn marked_datagrams(conn: &mut Connection, now: Instant) -> Vec<(Option<u8>, Bytes)> {
        let mut buf = Vec::new();
        std::iter::from_fn(|| conn.poll_transmit(now, &mut buf).map(|tx| (tx.ecn, Bytes::copy_from_slice(&buf[..tx.size]))))
            .collect()
    }

    /// Both ends mark, each validates its path from the other's ACK_ECN
    /// counts, handshake included, and a router's CE mark slows the sender.
    #[test]
    fn two_connections_validate_ecn_and_heed_ce() {
        if !cfg!(any(target_os = "linux", target_os = "macos")) {
            return;
        }
        let (config, client_config) = tls_pair();
        let mut server_endpoint = listening(config);
        let mut client_endpoint = endpoint(false);
        let mut now = Instant::now();
        let (_, mut client) = client_endpoint.connect(now, client_config, remote(), "localhost").unwrap();
        let mut server: Option<(ConnectionHandle, Connection)> = None;
        let mut buf = Vec::new();
        let mut congested = false;
        let mut stream = None;
        let mut unmarked = 0;
        let mut window_before_ce = 0;
        for round in 0..200 {
            if round == 20 {
                let id = client.open_bi().expect("stream");
                client.write_stream(id, &vec![7; 400_000]).unwrap();
                window_before_ce = client.congestion_window_for_tests();
                congested = true;
            }
            for (mark, datagram) in marked_datagrams(&mut client, now) {
                unmarked += usize::from(mark.is_none());
                // One router on the way marks the first packet after it
                // becomes congested.
                let mark = if std::mem::take(&mut congested) { Some(0b11) } else { mark };
                match server_endpoint.handle(now, remote(), None, mark, datagram.clone(), &mut buf) {
                    Some(DatagramEvent::NewConnection(incoming)) => {
                        server = Some(server_endpoint.accept(incoming, now, &mut buf, None).unwrap());
                    }
                    Some(DatagramEvent::ConnectionEvent(_, event)) => {
                        server.as_mut().unwrap().1.handle_event(now, event);
                    }
                    other => panic!("unexpected: {other:?}"),
                }
            }
            let (handle, conn) = server.as_mut().expect("a connection");
            while let Some(event) = conn.poll_endpoint_events() {
                if let Some(reply) = server_endpoint.handle_event(*handle, event) {
                    conn.handle_event(now, reply);
                }
            }
            if stream.is_none() {
                stream = conn.streams().accept(crate::transport::types::Dir::Bi);
            }
            if let Some(id) = stream {
                while let Ok(Some(_)) = conn.recv_stream(id).read(true).unwrap().next(65_536) {}
            }
            for (mark, datagram) in marked_datagrams(conn, now) {
                unmarked += usize::from(mark.is_none());
                client.handle_datagram_ecn(now, remote(), mark, &datagram);
            }
            if round == 22 {
                assert!(
                    client.congestion_window_for_tests() < window_before_ce,
                    "the CE mark was not heeded"
                );
            }
            now += Duration::from_millis(10);
            client.handle_timeout(now);
            conn.handle_timeout(now);
        }
        assert_eq!(unmarked, 0, "marking stopped");
    }

    /// A listening endpoint and a client configuration that trusts it.
    fn tls_pair() -> (ServerConfig, ClientConfig) {
        let (server, pem) = crate::config::server_config_self_signed(&["localhost"], &[b"test"]).unwrap();
        let client = crate::config::client_config_for_pem_bytes(&pem, &[b"test"]).unwrap();
        (server.transport(), client.transport())
    }

    fn listening(config: ServerConfig) -> Endpoint {
        Endpoint::new(EndpointConfig::default(), Some(config), false, None)
    }

    /// What the server makes of a client's first Initial carrying `token`,
    /// sent from `from` in `version`.
    fn offer(server: &mut Endpoint, token: &[u8], from: SocketAddr, version: QuicVersion, dcid: u8) -> Incoming {
        let mut datagram = long_header::build_initial(
            version,
            &ConnectionId::from_slice(&[dcid; 8]),
            &ConnectionId::from_slice(&[2; 8]),
            token,
            0,
            2,
            32,
        );
        datagram.resize(MIN_INITIAL_DATAGRAM, 0);
        match server.handle(Instant::now(), from, None, None, Bytes::from(datagram), &mut Vec::new()) {
            Some(DatagramEvent::NewConnection(incoming)) => incoming,
            other => panic!("no connection offered: {other:?}"),
        }
    }

    /// The same host as `remote()`, as a client's next connection would be.
    fn same_host() -> SocketAddr {
        SocketAddr::new(remote().ip(), 50_000)
    }

    /// A new connection's first flight, with `data` written to a stream at
    /// once, delivered to `server`. Returns whether the client had 0-RTT and
    /// what the server has read before the client hears anything back.
    fn first_flight(server: &mut Endpoint, client_config: ClientConfig, data: &[u8], now: Instant) -> (bool, Vec<u8>) {
        let mut client = endpoint(false);
        let (_, mut conn) = client.connect(now, client_config, remote(), "localhost").unwrap();
        let early = conn.has_0rtt();
        if early {
            let id = conn.open_bi().expect("a remembered stream limit to open against");
            assert_eq!(conn.write_stream(id, data).unwrap(), data.len());
        }
        let mut accepted: Option<Connection> = None;
        let mut buf = Vec::new();
        for datagram in datagrams(&mut conn, now) {
            match server.handle(now, remote(), None, None, datagram.clone(), &mut buf) {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    accepted = Some(server.accept(incoming, now, &mut buf, None).unwrap().1);
                }
                Some(DatagramEvent::ConnectionEvent(..)) => {
                    accepted.as_mut().unwrap().handle_datagram_from(now, remote(), &datagram);
                }
                other => panic!("unexpected: {other:?}"),
            }
        }
        let mut server_conn = accepted.expect("a connection");
        let mut read = Vec::new();
        if let Some(id) = server_conn.streams().accept(crate::transport::types::Dir::Bi) {
            while let Ok(Some(chunk)) = server_conn.recv_stream(id).read(true).unwrap().next(1024) {
                read.extend_from_slice(&chunk.bytes);
            }
        }
        (early, read)
    }

    fn early_data_pair() -> (std::sync::Arc<crate::QuicServerConfig>, ClientConfig) {
        let tls = crate::config::QuicTlsOptions::new().with_early_data();
        let (server, pem) = crate::config::server_config_self_signed_with(&["localhost"], &[b"test"], tls.clone()).unwrap();
        let client = crate::config::client_config_for_pem_bytes_with(&pem, &[b"test"], tls).unwrap();
        (server, client.transport())
    }

    /// RFC 9001 section 4.6: the second connection to a server sends what the
    /// application writes at once, and the server has it from the first flight.
    #[test]
    fn a_resumed_connection_delivers_stream_data_in_0rtt() {
        let now = Instant::now();
        let (server_config, client) = early_data_pair();
        let mut server = listening(server_config.transport());
        handshake(&mut server, client.clone(), now);

        let (early, read) = first_flight(&mut server, client, b"early", now);
        assert!(early, "no 0-RTT keys on a resumed connection");
        assert_eq!(read, b"early");
    }

    /// RFC 9000 section 7.4.1: a server that now offers less than the client
    /// remembers must not accept what was sent on the old terms.
    #[test]
    fn a_server_that_lowered_its_limits_refuses_0rtt() {
        let now = Instant::now();
        let (server_config, client) = early_data_pair();
        let mut server = listening(server_config.transport());
        handshake(&mut server, client.clone(), now);

        let mut lowered = server_config.clone();
        crate::config::apply_server_transport_options(
            &mut lowered,
            &crate::config::QuicTransportOptions::new().max_concurrent_bidi_streams(1),
        )
        .unwrap();
        let mut server = listening(lowered.transport());
        let (early, read) = first_flight(&mut server, client, b"early", now);
        assert!(early, "the client still has its ticket");
        assert_eq!(read, b"", "data sent against the old limits was accepted");
    }

    /// RFC 9000 section 7.4.1: a server may offer more than it did before.
    /// A stream opened on the remembered limit gets the new one, since the
    /// server, seeing room to spare, will send no MAX_STREAM_DATA for it.
    #[test]
    fn a_0rtt_stream_takes_the_larger_limit_the_server_now_offers() {
        let now = Instant::now();
        let (server_config, client_config) = early_data_pair();
        let mut small = server_config.clone();
        crate::config::apply_server_transport_options(
            &mut small,
            &crate::config::QuicTransportOptions::new().stream_receive_window(1000),
        )
        .unwrap();
        handshake(&mut listening(small.transport()), client_config.clone(), now);

        let mut server = listening(server_config.transport());
        let mut client = endpoint(false);
        let (_, mut conn) = client.connect(now, client_config, remote(), "localhost").unwrap();
        let id = conn.open_bi().expect("a remembered stream limit");
        let data = [7u8; 5000];
        assert_eq!(conn.write_stream(id, &data).unwrap(), 1000, "the remembered limit");

        let mut accepted: Option<Connection> = None;
        let mut buf = Vec::new();
        for _ in 0..10 {
            for datagram in datagrams(&mut conn, now) {
                match server.handle(now, remote(), None, None, datagram.clone(), &mut buf) {
                    Some(DatagramEvent::NewConnection(incoming)) => {
                        accepted = Some(server.accept(incoming, now, &mut buf, None).unwrap().1);
                    }
                    Some(DatagramEvent::ConnectionEvent(..)) => {
                        accepted.as_mut().unwrap().handle_datagram_from(now, remote(), &datagram);
                    }
                    other => panic!("unexpected: {other:?}"),
                }
            }
            for datagram in datagrams(accepted.as_mut().expect("a connection"), now) {
                conn.handle_datagram_from(now, remote(), &datagram);
            }
        }
        assert_eq!(conn.write_stream(id, &data[1000..]).unwrap(), 4000);
    }

    /// RFC 9000 section 8.1.3: a token from NEW_TOKEN spares a later
    /// connection from the same address the validation round trip, once.
    #[test]
    fn a_new_token_validates_the_next_connection_once() {
        let now = Instant::now();
        let (config, client) = tls_pair();
        let mut server = listening(config);
        let (_, tokens) = handshake(&mut server, client, now);
        assert_eq!(tokens.len(), 2);
        assert_ne!(tokens[0], tokens[1]);

        for (i, token) in tokens.iter().enumerate() {
            let first = offer(&mut server, token, same_host(), QuicVersion::V1, 10 + i as u8);
            assert!(first.remote_address_validated());
            assert!(first.retry_local_cid.is_none(), "not a Retry");
        }
        // Replayed (section 8.1.4): as good as no token, so Retry applies.
        let again = offer(&mut server, &tokens[0], same_host(), QuicVersion::V1, 20);
        assert!(!again.remote_address_validated());
    }

    /// Section 8.1.3: what cannot be accepted is ignored, not punished.
    #[test]
    fn a_new_token_from_elsewhere_or_for_another_version_counts_for_nothing() {
        let now = Instant::now();
        let (config, client) = tls_pair();
        let mut server = listening(config);
        let (_, tokens) = handshake(&mut server, client, now);
        let elsewhere: SocketAddr = "198.51.100.9:4433".parse().unwrap();
        assert!(!offer(&mut server, &tokens[0], elsewhere, QuicVersion::V1, 10).remote_address_validated());
        assert!(!offer(&mut server, &tokens[0], same_host(), QuicVersion::V2, 11).remote_address_validated());
        assert!(!offer(&mut server, b"someone else's", same_host(), QuicVersion::V1, 12).remote_address_validated());
    }

    #[test]
    fn a_server_told_to_send_no_tokens_sends_none() {
        let (mut config, client) = tls_pair();
        config.validation_tokens_sent = 0;
        let (_, tokens) = handshake(&mut listening(config), client, Instant::now());
        assert!(tokens.is_empty());
    }

    /// Servers given the same key accept each other's tokens.
    #[test]
    fn a_shared_token_key_lets_another_server_accept_the_token() {
        let (mut config, client) = tls_pair();
        config.token_key = [7; 32];
        let (_, tokens) = handshake(&mut listening(config.clone()), client, Instant::now());
        let (mut other, _) = tls_pair();
        other.token_key = [7; 32];
        assert!(offer(&mut listening(other), &tokens[0], same_host(), QuicVersion::V1, 10).remote_address_validated());
        let (stranger, _) = tls_pair();
        assert!(!offer(&mut listening(stranger), &tokens[1], same_host(), QuicVersion::V1, 11).remote_address_validated());
    }

    /// The listen hardening settings reach the transport.
    #[test]
    fn hardening_sets_token_lifetime_and_count() {
        use crate::config::{apply_listen_hardening, QuicListenHardening, QuicServerConfig};
        let mut server = Arc::new(QuicServerConfig::default());
        let hardening = QuicListenHardening::high_security()
            .validation_token_lifetime(Duration::from_secs(90))
            .validation_tokens_sent(5);
        apply_listen_hardening(&mut server, &hardening);
        let transport = server.transport();
        assert_eq!(transport.validation_token_lifetime, Duration::from_secs(90));
        assert_eq!(transport.validation_tokens_sent, 5);
    }

    /// A client whose ClientHello needs several datagrams.
    fn large_hello(mut client: ClientConfig) -> ClientConfig {
        client.handshake.alpn.extend((0..12u8).map(|i| Bytes::from(vec![b'a' + i; 200])));
        client
    }

    /// RFC 9000 section 14.1: a ClientHello too big for one datagram is split
    /// across several, whether or not the server first sends Retry and in
    /// whatever order they arrive.
    #[test]
    fn a_large_client_hello_is_split_into_datagrams_that_fit() {
        for path in [Path::default(), Path { retry: true, reorder: false }, Path { retry: false, reorder: true }] {
            let (config, client) = tls_pair();
            handshake_over(path, &mut listening(config), large_hello(client), Instant::now());
        }
    }

    /// A certificate chain larger than three datagrams: the server sends what
    /// the anti-amplification limit allows and the rest once the client's
    /// Handshake packets have proved its address.
    #[test]
    fn a_server_flight_larger_than_the_amplification_limit_completes() {
        // Names that do not compress away.
        let names: Vec<String> = (0..600u64)
            .map(|i| format!("h{:016x}.localhost", i.wrapping_mul(0x9e37_79b9_7f4a_7c15)))
            .chain(["localhost".to_string()])
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let (server, pem) = crate::config::server_config_self_signed(&names, &[b"test"]).unwrap();
        assert!(pem.len() > 16_000, "the certificate is only {} bytes", pem.len());
        let client = crate::config::client_config_for_pem_bytes(&pem, &[b"test"]).unwrap();
        handshake(&mut listening(server.transport()), client.transport(), Instant::now());
    }

    /// Whether the server takes the first datagram of a new connection as
    /// coming from a validated address.
    fn validated_at_once(server: &mut Endpoint, client: ClientConfig) -> bool {
        let now = Instant::now();
        let (_, mut conn) = endpoint(false).connect(now, client, remote(), "localhost").unwrap();
        let first = datagrams(&mut conn, now).remove(0);
        match server.handle(now, remote(), None, None, first, &mut Vec::new()) {
            Some(DatagramEvent::NewConnection(incoming)) => incoming.remote_address_validated(),
            other => panic!("no connection offered: {other:?}"),
        }
    }

    /// RFC 9000 section 8.1.3: the client presents a token it was given, so a
    /// server that demands address validation accepts it without Retry.
    #[test]
    fn a_stored_token_spares_the_next_connection_a_retry() {
        let (config, client) = tls_pair();
        let mut server = listening(config);
        assert!(!validated_at_once(&mut server, client.clone()), "validated with no token");
        handshake_over(Path { retry: true, reorder: false }, &mut server, client.clone(), Instant::now());
        assert!(validated_at_once(&mut server, client));
    }

    /// A token a server does not know counts for nothing, and a large one
    /// still leaves a first flight that fits, with or without a Retry to
    /// replace it.
    #[test]
    fn a_large_stored_token_leaves_a_valid_first_flight() {
        for path in [Path::default(), Path { retry: true, reorder: false }] {
            let (config, mut client) = tls_pair();
            let store = Arc::new(MemoryTokenStore::new());
            store.insert("localhost", QuicVersion::V1, Bytes::from(vec![7; 900]));
            client.token_store = Some(store);
            handshake_over(path, &mut listening(config), large_hello(client), Instant::now());
        }
    }

    /// A client told to keep no tokens presents none.
    #[test]
    fn a_client_with_no_token_store_is_not_validated_at_once() {
        let (config, mut client) = tls_pair();
        client.token_store = None;
        let mut server = listening(config);
        handshake(&mut server, client.clone(), Instant::now());
        assert!(!validated_at_once(&mut server, client));
    }

    /// An Initial packet as anyone could write it who saw `first`, the
    /// client's opening datagram: its keys come from the connection ID there.
    fn forged_initial(first: &[u8], packet_number: u8, frames: &[u8]) -> Bytes {
        let seen = long_header::parse_prefix(first).expect("a long header");
        let keys = protection::initial_keys(seen.version, seen.dst_cid.as_slice(), Side::Client).local;
        let mut payload = frames.to_vec();
        payload.resize(MIN_INITIAL_DATAGRAM - 100, 0);
        let mut packet = long_header::build_initial(
            seen.version,
            &seen.dst_cid,
            &seen.src_cid,
            &[],
            u64::from(packet_number),
            2,
            payload.len() + keys.tag_len(),
        );
        let pn_offset = packet.len() - 2;
        keys.encrypt(u64::from(packet_number), &packet, &mut payload);
        packet.append(&mut payload);
        keys.protect_header(pn_offset, &mut packet, true);
        Bytes::from(packet)
    }

    /// RFC 9000 section 12.4: Initial keys are derived from what is on the
    /// wire, so such a packet proves nothing about who sent it. It must not be
    /// able to put application data on the connection.
    #[test]
    fn a_forged_initial_cannot_carry_stream_data() {
        let now = Instant::now();
        let (config, client) = tls_pair();
        let mut server = listening(config);
        let (_, mut conn) = endpoint(false).connect(now, client, remote(), "localhost").unwrap();
        let first = datagrams(&mut conn, now).remove(0);
        let mut buf = Vec::new();
        let Some(DatagramEvent::NewConnection(incoming)) = server.handle(now, remote(), None, None, first.clone(), &mut buf) else {
            panic!("no connection offered");
        };
        let (_, mut accepted) = server.accept(incoming, now, &mut buf, None).unwrap();

        // STREAM with offset, length and FIN: stream 0, offset 0, "planted".
        let mut frame = vec![0x0f, 0x00, 0x00, 0x07];
        frame.extend_from_slice(b"planted");
        let forged = forged_initial(&first, 1, &frame);
        let Some(DatagramEvent::ConnectionEvent(..)) = server.handle(now, remote(), None, None, forged.clone(), &mut buf) else {
            panic!("the forged packet did not reach the connection");
        };
        accepted.handle_datagram_from(now, remote(), &forged);

        let mut refused = false;
        while let Some(event) = accepted.poll() {
            match event {
                Event::Stream(stream) => panic!("the server took the data: {stream:?}"),
                Event::ConnectionLost { reason: crate::transport::types::ConnectionError::TransportError { code, .. } } => {
                    refused = code == 0x0a;
                }
                _ => {}
            }
        }
        assert!(refused, "not closed with PROTOCOL_VIOLATION");
    }

    /// A client's connection and the server's, part way through a handshake.
    struct Meeting {
        client: Connection,
        listener: Endpoint,
        server: Option<(ConnectionHandle, Connection)>,
        now: Instant,
    }

    impl Meeting {
        fn new(server: ServerConfig, client: ClientConfig) -> Self {
            let now = Instant::now();
            let (_, client) = endpoint(false).connect(now, client, remote(), "localhost").unwrap();
            Self { client, listener: listening(server), server: None, now }
        }

        fn client_to_server(&mut self) {
            let mut buf = Vec::new();
            for datagram in datagrams(&mut self.client, self.now) {
                match self.listener.handle(self.now, remote(), None, None, datagram.clone(), &mut buf) {
                    Some(DatagramEvent::NewConnection(incoming)) => {
                        self.server = Some(self.listener.accept(incoming, self.now, &mut buf, None).unwrap());
                    }
                    Some(DatagramEvent::ConnectionEvent(..)) => {
                        let now = self.now;
                        self.server().handle_datagram_from(now, remote(), &datagram);
                    }
                    other => panic!("unexpected: {other:?}"),
                }
            }
        }

        fn server_to_client(&mut self) {
            let now = self.now;
            for datagram in datagrams(&mut self.server.as_mut().expect("a connection").1, now) {
                self.client.handle_datagram_from(now, remote(), &datagram);
            }
        }

        fn server(&mut self) -> &mut Connection {
            &mut self.server.as_mut().expect("a connection").1
        }
    }

    /// The error code of the CONNECTION_CLOSE that ended `conn`, and whether
    /// it was the application's.
    fn closed_by_peer(conn: &mut Connection) -> (u64, bool) {
        use crate::transport::types::ConnectionError;
        while let Some(event) = conn.poll() {
            match event {
                Event::ConnectionLost { reason: ConnectionError::ConnectionClosed { error_code, .. } } => {
                    return (error_code.0, false);
                }
                Event::ConnectionLost { reason: ConnectionError::ApplicationClosed { error_code, .. } } => {
                    return (error_code.0, true);
                }
                _ => {}
            }
        }
        panic!("the peer never said it had closed");
    }

    /// RFC 9001 section 4.8: a TLS alert is a CONNECTION_CLOSE with its
    /// description added to 0x0100.
    #[test]
    fn a_server_that_fails_the_tls_handshake_says_why() {
        let (server, pem) = crate::config::server_config_self_signed(&["localhost"], &[b"test"]).unwrap();
        let client = crate::config::client_config_for_pem_bytes(&pem, &[b"other"]).unwrap();
        let mut meeting = Meeting::new(server.transport(), client.transport());
        meeting.client_to_server();
        meeting.server_to_client();
        // no_application_protocol (RFC 7301)
        assert_eq!(closed_by_peer(&mut meeting.client), (0x100 + 120, false));
    }

    #[test]
    fn a_client_that_rejects_the_server_certificate_says_why() {
        let (server, _) = crate::config::server_config_self_signed(&["localhost"], &[b"test"]).unwrap();
        let (_, other_pem) = crate::config::server_config_self_signed(&["localhost"], &[b"test"]).unwrap();
        let client = crate::config::client_config_for_pem_bytes(&other_pem, &[b"test"]).unwrap();
        let mut meeting = Meeting::new(server.transport(), client.transport());
        meeting.client_to_server();
        meeting.server_to_client();
        meeting.client_to_server();
        let (code, application) = closed_by_peer(meeting.server());
        assert!(!application && (0x101..0x200).contains(&code), "{code:#x}");
    }

    /// RFC 9000 section 10.2.3: before the handshake is done a close goes at
    /// every level the peer might be able to read, and an application's
    /// error becomes APPLICATION_ERROR there.
    #[test]
    fn a_server_closing_during_the_handshake_is_heard() {
        let (server, client) = tls_pair();
        let mut meeting = Meeting::new(server, client);
        meeting.client_to_server();
        // The server's flight is lost: the client has Initial keys only.
        let now = meeting.now;
        datagrams(meeting.server(), now);
        meeting.server().close(now, crate::transport::types::VarInt::from_u32(7), Bytes::new());
        meeting.server_to_client();
        assert_eq!(closed_by_peer(&mut meeting.client), (0x0c, false));
    }

    #[test]
    fn a_client_closing_during_the_handshake_is_heard() {
        let (server, client) = tls_pair();
        let mut meeting = Meeting::new(server, client);
        meeting.client_to_server();
        let now = meeting.now;
        meeting.client.close(now, crate::transport::types::VarInt::from_u32(7), Bytes::new());
        meeting.client_to_server();
        assert_eq!(closed_by_peer(meeting.server()), (0x0c, false));
    }
}

// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! QUIC TLS / listen / dial configuration.

use crate::token_store::TokenStore;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hopf_core::crypto::kx_policy::KxPolicy;
use hopf_core::crypto::trust::TrustStore;
use hopf_core::pem::{parse_certs, parse_pkcs8_keys};
use hopf_core::tls::{HandshakeConfig, HandshakeMode, HandshakeRole, ServerCredentials};
use hopf_core::{HandlerFactory, ServerTlsBuilder};

use crate::transport::recovery::CongestionAlgorithm;
use crate::crypto::{try_hopf_client_config, try_hopf_server_config, HopfTlsBuildParams};
use crate::hooks::ConnectionFactory;
use crate::qlog::QlogSinkFactory;
use crate::transport::endpoint::{ClientConfig as TransportClientConfig, ServerConfig as TransportServerConfig};
use crate::transport::quic_lb::{ConnectionIdGenerator, QuicLbConfig};
pub use crate::transport::version::QuicVersion;

/// Quinn-compatible server config wrapping in-tree handshake settings.
#[derive(Clone)]
pub struct QuicServerConfig {
    pub(crate) inner: TransportServerConfig,
    /// Stored hardening knobs (applied by driver / ignored for echo).
    pub(crate) max_incoming: Option<usize>,
}

impl QuicServerConfig {
    /// Build from a handshake config.
    pub fn from_handshake(handshake: HandshakeConfig) -> Self {
        Self {
            inner: TransportServerConfig::new(handshake),
            max_incoming: None,
        }
    }

    /// Clone transport config.
    pub(crate) fn transport(&self) -> TransportServerConfig {
        self.inner.clone()
    }

    /// Cap concurrent unfinished handshakes (compat no-op storage).
    pub fn max_incoming(&mut self, n: usize) {
        self.max_incoming = Some(n);
    }

    /// Incoming buffer size (no-op for echo).
    pub fn incoming_buffer_size(&mut self, _n: u64) {}

    /// Total incoming buffer size (no-op for echo).
    pub fn incoming_buffer_size_total(&mut self, _n: u64) {}

    /// Retry token lifetime.
    pub fn retry_token_lifetime(&mut self, d: Duration) {
        self.inner.retry_token_lifetime = d;
    }

    /// How long a NEW_TOKEN token lets its client skip address validation on
    /// later connections (default: 24 hours).
    pub fn validation_token_lifetime(&mut self, d: Duration) {
        self.inner.validation_token_lifetime = d;
    }

    /// NEW_TOKEN tokens sent to each client once its address is validated
    /// (default: 2; 0 sends none).
    pub fn validation_tokens_sent(&mut self, n: u32) {
        self.inner.validation_tokens_sent = n;
    }

    /// The secret that seals Retry and NEW_TOKEN tokens, and derives
    /// stateless reset tokens. By default it is random, so tokens do not
    /// survive a restart; set the same one on every server behind a load
    /// balancer for each to accept the others'. Keep it as secret as a
    /// private key: whoever holds it can forge address validation.
    ///
    /// The record of NEW_TOKEN tokens already used is kept per process, so
    /// servers sharing a key can each accept the same token once.
    pub fn token_key(&mut self, key: [u8; 32]) {
        self.inner.token_key = key;
    }

    /// Issue QUIC-LB connection IDs (draft-ietf-quic-load-balancers-21) that
    /// a connection-ID-aware load balancer can route on, so a datagram keeps
    /// reaching this backend after the client's address changes.
    ///
    /// Every backend behind the balancer needs the same config ID, key and
    /// nonce length but its own server ID; the balancer holds the same
    /// [`QuicLbConfig`] to decode. Without this call, connection IDs are 8
    /// random octets. Clones of this config share one nonce sequence.
    pub fn quic_lb(&mut self, config: &QuicLbConfig) {
        self.inner.cid_generator = Some(config.generator());
    }

    /// Issue connection IDs from a custom [`ConnectionIdGenerator`] instead
    /// of 8 random octets. Every ID must have the generator's fixed length.
    pub fn connection_id_generator(&mut self, generator: Arc<dyn ConnectionIdGenerator>) {
        self.inner.cid_generator = Some(generator);
    }

    /// QUIC versions this listener accepts (default: every version this
    /// stack speaks). Also what it offers in a Version Negotiation packet. An
    /// empty list is ignored.
    pub fn versions(&mut self, versions: &[QuicVersion]) {
        if !versions.is_empty() {
            self.inner.versions = versions.to_vec();
        }
    }

    /// Whether clients may actively migrate to another address (RFC 9000
    /// section 9). `false` sends the disable_active_migration transport
    /// parameter; a client's address changing under it (NAT rebinding) is
    /// followed either way. Default: `true`.
    pub fn migration(&mut self, allow: bool) {
        self.inner.allow_migration = allow;
    }

    /// Apply transport options (no-op for echo).
    pub fn transport_config(&mut self, _t: Arc<()>) {}
}

impl Default for QuicServerConfig {
    fn default() -> Self {
        Self::from_handshake(HandshakeConfig {
            role: HandshakeRole::Server,
            mode: HandshakeMode::Quic,
            alpn: vec![],
            server_name: None,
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
        })
    }
}

/// Quinn-compatible client config wrapping in-tree handshake settings.
#[derive(Clone)]
pub struct QuicClientConfig {
    pub(crate) inner: TransportClientConfig,
}

impl QuicClientConfig {
    /// Build from a handshake config.
    pub fn from_handshake(handshake: HandshakeConfig) -> Self {
        Self {
            inner: TransportClientConfig::new(handshake),
        }
    }

    /// Clone transport config.
    pub(crate) fn transport(&self) -> TransportClientConfig {
        self.inner.clone()
    }

    /// QUIC versions to speak, most preferred first (default: version 1
    /// only). The first is used for the first flight; if the server answers
    /// with a Version Negotiation packet the client restarts in the first of
    /// these the server offers (RFC 9000 section 6.2). An empty list is
    /// ignored.
    pub fn versions(&mut self, versions: &[QuicVersion]) {
        if !versions.is_empty() {
            self.inner.versions = versions.to_vec();
        }
    }

    /// Where to keep the address validation tokens servers send, to present
    /// on later connections so that a server need not demand a Retry round
    /// trip (RFC 9000 section 8.1.3). By default each configuration has its
    /// own [`MemoryTokenStore`](crate::MemoryTokenStore), shared with its
    /// clones; `None` keeps and sends none.
    ///
    /// A token lets the server link the connection presenting it to the one
    /// that issued it, even from a new address. Each is presented once.
    pub fn token_store(&mut self, store: Option<Arc<dyn TokenStore>>) {
        self.inner.token_store = store;
    }

    /// Apply transport options (no-op storage for echo — defaults used).
    pub fn transport_config(&mut self, _t: Arc<()>) {}
}

/// A second address a listener offers in the `preferred_address` transport
/// parameter (RFC 9000 section 9.6), for clients to move to once the
/// handshake is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicPreferredAddress {
    pub(crate) bind: SocketAddr,
    pub(crate) advertised: Option<SocketAddr>,
}

impl QuicPreferredAddress {
    /// Listen on `bind` as well, and offer it to clients. Port `0` picks a
    /// free one. The IP address must be one clients can reach: a wildcard is
    /// refused unless [`Self::advertised_as`] names another.
    pub fn new(bind: SocketAddr) -> Self {
        Self { bind, advertised: None }
    }

    /// Offer clients `address` instead of the one bound, as behind a NAT.
    /// Port `0` means the port bound.
    pub fn advertised_as(mut self, address: SocketAddr) -> Self {
        self.advertised = Some(address);
        self
    }
}

/// Listen (UDP bind) configuration — one [`hopf_core::ProtocolHandler`] per bi-stream.
pub struct QuicListenConfig {
    /// Bind address (use port `0` for ephemeral).
    pub addr: SocketAddr,
    /// Server configuration (TLS + transport).
    pub server: Arc<QuicServerConfig>,
    /// Factory for handlers — one per accepted bidirectional stream.
    pub factory: HandlerFactory,
    /// Address-validation and Incoming DoS hardening.
    pub hardening: QuicListenHardening,
    /// Optional qlog sink factory (default: telemetry pipeline when enabled).
    pub qlog_sink_factory: Option<QlogSinkFactory>,
    pub(crate) preferred_addresses: Vec<QuicPreferredAddress>,
}

impl QuicListenConfig {
    /// Create a listen config with [`QuicListenHardening::high_security`].
    pub fn new(addr: SocketAddr, server: Arc<QuicServerConfig>, factory: HandlerFactory) -> Self {
        Self {
            addr,
            server,
            factory,
            hardening: QuicListenHardening::high_security(),
            qlog_sink_factory: None,
            preferred_addresses: Vec::new(),
        }
    }

    /// Override listen hardening.
    pub fn with_hardening(mut self, hardening: QuicListenHardening) -> Self {
        self.hardening = hardening;
        self
    }

    /// Offer a preferred address (RFC 9000 section 9.6). May be called
    /// once for IPv4 and once for IPv6.
    pub fn with_preferred_address(mut self, address: QuicPreferredAddress) -> Self {
        self.preferred_addresses.push(address);
        self
    }

    /// Override the per-connection qlog sink factory.
    pub fn with_qlog_sink_factory(mut self, factory: QlogSinkFactory) -> Self {
        self.qlog_sink_factory = Some(factory);
        self
    }
}

/// Listen with connection-level hooks (HTTP/3 control + request streams).
pub struct QuicListenHooksConfig {
    /// Bind address.
    pub addr: SocketAddr,
    /// Server configuration.
    pub server: Arc<QuicServerConfig>,
    /// One [`crate::QuicConnection`] per accepted QUIC connection.
    pub connection_factory: ConnectionFactory,
    /// Address-validation and Incoming DoS hardening.
    pub hardening: QuicListenHardening,
    /// Optional qlog sink factory (default: telemetry pipeline when enabled).
    pub qlog_sink_factory: Option<QlogSinkFactory>,
    pub(crate) preferred_addresses: Vec<QuicPreferredAddress>,
}

impl QuicListenHooksConfig {
    /// Create a hooks-based listen config.
    pub fn new(
        addr: SocketAddr,
        server: Arc<QuicServerConfig>,
        connection_factory: ConnectionFactory,
    ) -> Self {
        Self {
            addr,
            server,
            connection_factory,
            hardening: QuicListenHardening::high_security(),
            qlog_sink_factory: None,
            preferred_addresses: Vec::new(),
        }
    }

    /// Override listen hardening.
    pub fn with_hardening(mut self, hardening: QuicListenHardening) -> Self {
        self.hardening = hardening;
        self
    }

    /// Offer a preferred address (RFC 9000 section 9.6). May be called
    /// once for IPv4 and once for IPv6.
    pub fn with_preferred_address(mut self, address: QuicPreferredAddress) -> Self {
        self.preferred_addresses.push(address);
        self
    }

    /// Override the per-connection qlog sink factory.
    pub fn with_qlog_sink_factory(mut self, factory: QlogSinkFactory) -> Self {
        self.qlog_sink_factory = Some(factory);
        self
    }
}

/// QUIC listener DoS / address-validation hardening (RFC 9000 §8).
#[derive(Debug, Clone)]
pub struct QuicListenHardening {
    /// Require Retry / NEW_TOKEN before handshake.
    pub require_address_validation: bool,
    /// Cap concurrent unfinished handshakes.
    pub max_incoming: Option<usize>,
    /// Per-Incoming receive buffer cap.
    pub incoming_buffer_size: Option<u64>,
    /// Total Incoming receive buffer cap.
    pub incoming_buffer_size_total: Option<u64>,
    /// Retry-token lifetime.
    pub retry_token_lifetime: Option<Duration>,
    /// Whether clients may migrate.
    pub migration: Option<bool>,
    /// NEW_TOKEN lifetime.
    pub validation_token_lifetime: Option<Duration>,
    /// NEW_TOKEN frames issued when a client's address is validated.
    pub validation_tokens_sent: Option<u32>,
}

impl QuicListenHardening {
    /// Opinionated defaults for public / high-security listeners.
    pub fn high_security() -> Self {
        Self {
            require_address_validation: true,
            max_incoming: Some(1_024),
            incoming_buffer_size: Some(1 << 20),
            incoming_buffer_size_total: Some(32 << 20),
            retry_token_lifetime: Some(Duration::from_secs(10)),
            migration: Some(false),
            validation_token_lifetime: Some(Duration::from_secs(24 * 60 * 60)),
            validation_tokens_sent: Some(2),
        }
    }

    /// Leave defaults alone and accept without Retry.
    pub fn permissive() -> Self {
        Self {
            require_address_validation: false,
            max_incoming: None,
            incoming_buffer_size: None,
            incoming_buffer_size_total: None,
            retry_token_lifetime: None,
            migration: None,
            validation_token_lifetime: None,
            validation_tokens_sent: None,
        }
    }

    /// Require Retry / NEW_TOKEN validation (fluent).
    pub fn require_address_validation(mut self, value: bool) -> Self {
        self.require_address_validation = value;
        self
    }

    /// Cap concurrent unfinished handshakes.
    pub fn max_incoming(mut self, value: usize) -> Self {
        self.max_incoming = Some(value);
        self
    }

    /// Per-Incoming receive buffer size in bytes.
    pub fn incoming_buffer_size(mut self, value: u64) -> Self {
        self.incoming_buffer_size = Some(value);
        self
    }

    /// Total Incoming receive buffer size in bytes.
    pub fn incoming_buffer_size_total(mut self, value: u64) -> Self {
        self.incoming_buffer_size_total = Some(value);
        self
    }

    /// Retry token lifetime.
    pub fn retry_token_lifetime(mut self, value: Duration) -> Self {
        self.retry_token_lifetime = Some(value);
        self
    }

    /// Allow or deny connection migration.
    pub fn migration(mut self, value: bool) -> Self {
        self.migration = Some(value);
        self
    }

    /// NEW_TOKEN lifetime.
    pub fn validation_token_lifetime(mut self, value: Duration) -> Self {
        self.validation_token_lifetime = Some(value);
        self
    }

    /// Number of NEW_TOKEN frames to send on address validation.
    pub fn validation_tokens_sent(mut self, value: u32) -> Self {
        self.validation_tokens_sent = Some(value);
        self
    }
}

impl Default for QuicListenHardening {
    fn default() -> Self {
        Self::high_security()
    }
}

/// Apply [`QuicListenHardening`] fields onto `server`.
pub fn apply_listen_hardening(
    server: &mut Arc<QuicServerConfig>,
    hardening: &QuicListenHardening,
) {
    let cfg = Arc::make_mut(server);
    if let Some(n) = hardening.max_incoming {
        cfg.max_incoming(n);
    }
    if let Some(n) = hardening.incoming_buffer_size {
        cfg.incoming_buffer_size(n);
    }
    if let Some(n) = hardening.incoming_buffer_size_total {
        cfg.incoming_buffer_size_total(n);
    }
    if let Some(d) = hardening.retry_token_lifetime {
        cfg.retry_token_lifetime(d);
    }
    if let Some(d) = hardening.validation_token_lifetime {
        cfg.validation_token_lifetime(d);
    }
    if let Some(n) = hardening.validation_tokens_sent {
        cfg.validation_tokens_sent(n);
    }
    if let Some(m) = hardening.migration {
        cfg.migration(m);
    }
}

/// Dial (UDP connect-path) configuration.
pub struct QuicConnectConfig {
    /// Peer address.
    pub addr: SocketAddr,
    /// Client configuration.
    pub client: Arc<QuicClientConfig>,
    /// Server name for TLS (SNI / cert verification).
    pub server_name: String,
    /// Factory for the first bidirectional stream's handler.
    pub factory: HandlerFactory,
    /// Optional qlog sink factory (default: telemetry pipeline when enabled).
    pub qlog_sink_factory: Option<QlogSinkFactory>,
}

impl QuicConnectConfig {
    /// Create a dial config.
    pub fn new(
        addr: SocketAddr,
        client: Arc<QuicClientConfig>,
        server_name: impl Into<String>,
        factory: HandlerFactory,
    ) -> Self {
        Self {
            addr,
            client,
            server_name: server_name.into(),
            factory,
            qlog_sink_factory: None,
        }
    }

    /// Override the per-connection qlog sink factory.
    pub fn with_qlog_sink_factory(mut self, factory: QlogSinkFactory) -> Self {
        self.qlog_sink_factory = Some(factory);
        self
    }
}

/// TLS options (early data / 0-RTT, key-exchange groups).
#[derive(Debug, Clone)]
pub struct QuicTlsOptions {
    /// Offer / accept TLS 1.3 early data (0-RTT).
    pub enable_early_data: bool,
    /// Server max early data size.
    pub max_early_data_size: u32,
    /// Key-exchange group preference (RFC 8446 `supported_groups` /
    /// `key_share`). Defaults to [`KxPolicy::classical_only`]; see
    /// [`QuicTlsOptions::with_kx_policy`].
    pub kx_policy: KxPolicy,
    /// Hold the handshake to the FIPS profile; see
    /// [`QuicTlsOptions::with_fips`].
    pub fips: bool,
}

impl Default for QuicTlsOptions {
    fn default() -> Self {
        Self {
            enable_early_data: false,
            max_early_data_size: 0,
            kx_policy: KxPolicy::classical_only(),
            fips: false,
        }
    }
}

impl QuicTlsOptions {
    /// Secure defaults: early data off.
    pub fn new() -> Self {
        Self::default()
    }

    /// Opt in to 0-RTT / early data.
    pub fn with_early_data(mut self) -> Self {
        self.enable_early_data = true;
        self.max_early_data_size = u32::MAX;
        self
    }

    /// Select the key-exchange group preference.
    ///
    /// The default is [`KxPolicy::classical_only`] (X25519), which every
    /// QUIC peer supports and which keeps the ClientHello small. A hybrid
    /// policy such as [`KxPolicy::pqc_first`] offers the RFC 10024 hybrid
    /// ML-KEM groups (`X25519MLKEM768` first) with X25519 as a fallback,
    /// protecting recorded traffic against a future quantum adversary. The
    /// trade-off is a ClientHello carrying a ~1.2 KiB ML-KEM key share,
    /// which no longer fits a single 1200-byte Initial datagram, so the
    /// handshake needs a second client Initial packet (one extra datagram,
    /// no extra round trip). Both peers must opt in for a hybrid group to
    /// be negotiated; otherwise the handshake falls back to X25519.
    pub fn with_kx_policy(mut self, kx_policy: KxPolicy) -> Self {
        self.kx_policy = kx_policy;
        self
    }

    /// Hold every handshake built from these options to the FIPS profile
    /// (see [`hopf_core::tls::fips`]): AES-GCM suites, secp256r1 / secp384r1
    /// and ECDSA or RSA signatures only, no key logging. A stock
    /// [`QuicTlsOptions::kx_policy`] becomes secp256r1 then secp384r1; any
    /// other must name only those, a cipher-suite list must be within the
    /// profile, and a key log is refused - otherwise the config builders fail
    /// with an error listing each offender. Self-signed server configs use an
    /// ECDSA P-256 key instead of Ed25519.
    pub fn with_fips(mut self) -> Self {
        self.fips = true;
        self
    }

    /// Shorthand for [`QuicTlsOptions::with_kx_policy`] with
    /// [`KxPolicy::pqc_first`].
    pub fn with_pqc(self) -> Self {
        self.with_kx_policy(KxPolicy::pqc_first())
    }

    /// Opt in to early data with an explicit server byte cap.
    pub fn with_early_data_size(mut self, max_early_data_size: u32) -> Self {
        self.enable_early_data = true;
        self.max_early_data_size = max_early_data_size;
        self
    }
}

fn hopf_server_credentials(names: &[&str], fips: bool) -> io::Result<(ServerCredentials, Vec<u8>)> {
    // The FIPS profile has no Ed25519 signatures.
    let algorithm = if fips { &rcgen::PKCS_ECDSA_P256_SHA256 } else { &rcgen::PKCS_ED25519 };
    let key_pair = rcgen::KeyPair::generate_for(algorithm)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
    let params = rcgen::CertificateParams::new(
        names.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
    )
    .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
    let creds = ServerCredentials {
        cert_chain: vec![Bytes::copy_from_slice(cert.der())],
        signing_key_pkcs8: Bytes::from(key_pair.serialize_der()),
    };
    Ok((creds, cert.pem().into_bytes()))
}

fn pem_to_der_certs(pem: &[u8]) -> io::Result<Vec<Bytes>> {
    let certs = parse_certs(pem);
    if certs.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "no certificates in PEM"));
    }
    Ok(certs.into_iter().map(Bytes::from).collect())
}

fn load_pem_certs(path: &Path) -> io::Result<Vec<Bytes>> {
    let pem = std::fs::read(path)?;
    let certs = parse_certs(&pem);
    if certs.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("no certificates in {}", path.display()),
        ));
    }
    Ok(certs.into_iter().map(Bytes::from).collect())
}

fn load_private_key_pkcs8(path: &Path) -> io::Result<Bytes> {
    let pem = std::fs::read(path)?;
    let mut keys = parse_pkcs8_keys(&pem);
    let Some(key) = keys.pop() else {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "{}: no PKCS#8 private key found (only `BEGIN PRIVATE KEY` PEM blocks are \
                 supported — re-encode PKCS#1/SEC1 keys with `openssl pkcs8 -topk8 -nocrypt`)",
                path.display()
            ),
        ));
    };
    Ok(Bytes::from(key))
}

/// Build a QUIC server config from PEM cert/key.
pub fn server_config_from_pem(
    cert_path: &Path,
    key_path: &Path,
    alpn: &[&[u8]],
) -> io::Result<Arc<QuicServerConfig>> {
    server_config_from_pem_with(cert_path, key_path, alpn, QuicTlsOptions::default())
}

/// [`server_config_from_pem`] with explicit TLS options.
pub fn server_config_from_pem_with(
    cert_path: &Path,
    key_path: &Path,
    alpn: &[&[u8]],
    tls: QuicTlsOptions,
) -> io::Result<Arc<QuicServerConfig>> {
    let certs = load_pem_certs(cert_path)?;
    let key = load_private_key_pkcs8(key_path)?;
    let creds = ServerCredentials {
        cert_chain: certs,
        signing_key_pkcs8: key,
    };
    let params = HopfTlsBuildParams::server(
        creds,
        alpn.iter().map(|p| Bytes::copy_from_slice(p)).collect(),
    )
    .with_tls(tls);
    Ok(try_hopf_server_config(params)?)
}

/// Build a QUIC server config from a [`ServerTlsBuilder`]: the same
/// credentials (fixed or per-handshake resolver), ALPN protocols and
/// client-certificate policy, including a client trust store that is swapped
/// while the server runs or a verifier of your own, as for a TCP listener
/// built with [`ServerTlsBuilder::build`]. The builder's TCP version policy
/// does not apply: QUIC is always TLS 1.3.
pub fn server_config_from_tls_builder(builder: &ServerTlsBuilder) -> io::Result<Arc<QuicServerConfig>> {
    server_config_from_tls_builder_with(builder, QuicTlsOptions::default())
}

/// [`server_config_from_tls_builder`] with explicit TLS options.
pub fn server_config_from_tls_builder_with(
    builder: &ServerTlsBuilder,
    tls: QuicTlsOptions,
) -> io::Result<Arc<QuicServerConfig>> {
    let params = HopfTlsBuildParams::server_without_credentials(Vec::new()).with_tls(tls);
    crate::crypto::try_hopf_server_config_from_builder(params, builder)
}

/// Client config trusting CA PEM.
pub fn client_config_from_pem(
    ca_path: &Path,
    alpn: &[&[u8]],
) -> io::Result<Arc<QuicClientConfig>> {
    client_config_from_pem_with(ca_path, alpn, QuicTlsOptions::default())
}

/// [`client_config_from_pem`] with explicit TLS options.
pub fn client_config_from_pem_with(
    ca_path: &Path,
    alpn: &[&[u8]],
    tls: QuicTlsOptions,
) -> io::Result<Arc<QuicClientConfig>> {
    let certs = load_pem_certs(ca_path)?;
    let mut trust = TrustStore::new();
    for c in certs {
        trust.add_anchor(c);
    }
    let params = HopfTlsBuildParams {
        alpn: alpn.iter().map(|p| Bytes::copy_from_slice(p)).collect(),
        kx_policy: tls.kx_policy.clone(),
        server_name: None,
        trust_store: Some(trust),
        server: None,
        local_transport_parameters: None,
        tls,
        ticket_store: Some(hopf_core::tls::ClientTicketStore::shared()),
        ticket_key: None,
        anti_replay: None,
        key_log: None,
        cipher_suites: None,
        certificate_compression: true,
    };
    Ok(try_hopf_client_config(params)?)
}

/// Client config trusting the public WebPKI (native OS roots, falling back
/// to a vendored copy of Mozilla's CA list — see
/// [`hopf_core::crypto::trust::public_trust_store`]).
pub fn client_config_public_trust(alpn: &[&[u8]]) -> io::Result<Arc<QuicClientConfig>> {
    client_config_public_trust_with(alpn, QuicTlsOptions::default())
}

/// [`client_config_public_trust`] with options.
pub fn client_config_public_trust_with(
    alpn: &[&[u8]],
    tls: QuicTlsOptions,
) -> io::Result<Arc<QuicClientConfig>> {
    let params = HopfTlsBuildParams {
        alpn: alpn.iter().map(|p| Bytes::copy_from_slice(p)).collect(),
        kx_policy: tls.kx_policy.clone(),
        server_name: None,
        trust_store: Some(hopf_core::crypto::trust::public_trust_store()),
        server: None,
        local_transport_parameters: None,
        tls,
        ticket_store: Some(hopf_core::tls::ClientTicketStore::shared()),
        ticket_key: None,
        anti_replay: None,
        key_log: None,
        cipher_suites: None,
        certificate_compression: true,
    };
    Ok(try_hopf_client_config(params)?)
}

/// In-memory self-signed server config (Ed25519 via hopf TLS).
pub fn server_config_self_signed(
    names: &[&str],
    alpn: &[&[u8]],
) -> io::Result<(Arc<QuicServerConfig>, Vec<u8>)> {
    server_config_self_signed_hopf(names, alpn)
}

/// [`server_config_self_signed`] with TLS options.
pub fn server_config_self_signed_with(
    names: &[&str],
    alpn: &[&[u8]],
    tls: QuicTlsOptions,
) -> io::Result<(Arc<QuicServerConfig>, Vec<u8>)> {
    server_config_self_signed_with_hopf(names, alpn, tls)
}

/// In-tree TLS handshake server config.
pub fn server_config_self_signed_hopf(
    names: &[&str],
    alpn: &[&[u8]],
) -> io::Result<(Arc<QuicServerConfig>, Vec<u8>)> {
    server_config_self_signed_with_hopf(names, alpn, QuicTlsOptions::default())
}

/// [`server_config_self_signed_hopf`] with TLS options.
pub fn server_config_self_signed_with_hopf(
    names: &[&str],
    alpn: &[&[u8]],
    tls: QuicTlsOptions,
) -> io::Result<(Arc<QuicServerConfig>, Vec<u8>)> {
    let (creds, pem) = hopf_server_credentials(names, tls.fips)?;
    let params = HopfTlsBuildParams::server(
        creds,
        alpn.iter().map(|p| Bytes::copy_from_slice(p)).collect(),
    )
    .with_tls(tls);
    Ok((try_hopf_server_config(params)?, pem))
}

/// Client config trusting a leaf PEM file.
pub fn client_config_for_certified_pem(
    leaf_pem: &Path,
    alpn: &[&[u8]],
) -> io::Result<Arc<QuicClientConfig>> {
    client_config_from_pem(leaf_pem, alpn)
}

/// [`client_config_for_certified_pem`] with TLS options.
pub fn client_config_for_certified_pem_with(
    leaf_pem: &Path,
    alpn: &[&[u8]],
    tls: QuicTlsOptions,
) -> io::Result<Arc<QuicClientConfig>> {
    client_config_from_pem_with(leaf_pem, alpn, tls)
}

/// Client config trusting in-memory PEM.
pub fn client_config_for_pem_bytes(
    leaf_pem: &[u8],
    alpn: &[&[u8]],
) -> io::Result<Arc<QuicClientConfig>> {
    client_config_for_pem_bytes_hopf(leaf_pem, alpn)
}

/// [`client_config_for_pem_bytes`] with TLS options.
pub fn client_config_for_pem_bytes_with(
    leaf_pem: &[u8],
    alpn: &[&[u8]],
    tls: QuicTlsOptions,
) -> io::Result<Arc<QuicClientConfig>> {
    client_config_for_pem_bytes_with_hopf(leaf_pem, alpn, tls)
}

/// Client config trusting in-memory PEM via in-tree handshake.
pub fn client_config_for_pem_bytes_hopf(
    leaf_pem: &[u8],
    alpn: &[&[u8]],
) -> io::Result<Arc<QuicClientConfig>> {
    client_config_for_pem_bytes_with_hopf(leaf_pem, alpn, QuicTlsOptions::default())
}

/// [`client_config_for_pem_bytes_hopf`] with TLS options.
pub fn client_config_for_pem_bytes_with_hopf(
    leaf_pem: &[u8],
    alpn: &[&[u8]],
    tls: QuicTlsOptions,
) -> io::Result<Arc<QuicClientConfig>> {
    let certs = pem_to_der_certs(leaf_pem)?;
    let mut trust = TrustStore::new();
    trust.add_anchor(certs[0].clone());
    // Leave `server_name` unset so dial-time SNI from `connect_quic*` wins
    // (HttpClient / connect_auto pass the origin host; baking "localhost"
    // here breaks certs minted for other names).
    let params = HopfTlsBuildParams {
        alpn: alpn.iter().map(|p| Bytes::copy_from_slice(p)).collect(),
        kx_policy: tls.kx_policy.clone(),
        server_name: None,
        trust_store: Some(trust),
        server: None,
        local_transport_parameters: None,
        tls,
        ticket_store: Some(hopf_core::tls::ClientTicketStore::shared()),
        ticket_key: None,
        anti_replay: None,
        key_log: None,
        cipher_suites: None,
        certificate_compression: true,
    };
    Ok(try_hopf_client_config(params)?)
}

/// Transport options (stored but defaults used by in-tree connection for echo).
#[derive(Debug, Clone, Default)]
pub struct QuicTransportOptions {
    max_idle_timeout: Option<Duration>,
    keep_alive_interval: Option<Duration>,
    stream_receive_window: Option<u32>,
    receive_window: Option<u32>,
    stream_receive_window_ceiling: Option<u32>,
    receive_window_ceiling: Option<u32>,
    send_window: Option<u64>,
    congestion_control: Option<CongestionAlgorithm>,
    write_stall_timeout: Option<Option<Duration>>,
    path_mtu_discovery: Option<bool>,
    key_update_interval: Option<u64>,
    server_threads: Option<usize>,
    max_concurrent_bidi_streams: Option<u32>,
    max_concurrent_uni_streams: Option<u32>,
    datagram_receive_buffer_size: Option<Option<usize>>,
    datagram_send_buffer_size: Option<usize>,
}

impl QuicTransportOptions {
    /// Start from defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Max idle timeout.
    pub fn max_idle_timeout(mut self, value: Duration) -> Self {
        self.max_idle_timeout = Some(value);
        self
    }

    /// How long a stream waits on a peer that takes nothing before it is
    /// reset and its handler given an error of kind `TimedOut`. It applies
    /// while the application waits for write room, or has finished the
    /// stream with data still to send; progress starts it afresh. Default
    /// [`hopf_core::DEFAULT_WRITE_STALL_TIMEOUT`]; `None` removes the limit.
    pub fn write_stall_timeout(mut self, value: Option<Duration>) -> Self {
        self.write_stall_timeout = Some(value);
        self
    }

    /// Keep-alive interval.
    pub fn keep_alive_interval(mut self, value: Duration) -> Self {
        self.keep_alive_interval = Some(value);
        self
    }

    /// Initial per-stream receive window (`initial_max_stream_data_*`,
    /// default 1 MiB). Raised with MAX_STREAM_DATA as the application
    /// reads; a stream the peer fills within two round trips has its
    /// window doubled, up to [`Self::stream_receive_window_ceiling`].
    pub fn stream_receive_window(mut self, value: u32) -> Self {
        self.stream_receive_window = Some(value);
        self
    }

    /// Initial connection receive window (`initial_max_data`, default
    /// 10 MiB); grows like the stream window up to
    /// [`Self::receive_window_ceiling`].
    pub fn receive_window(mut self, value: u32) -> Self {
        self.receive_window = Some(value);
        self
    }

    /// Largest a stream receive window grows to (default 16 MiB). Must be
    /// at least the initial window.
    pub fn stream_receive_window_ceiling(mut self, value: u32) -> Self {
        self.stream_receive_window_ceiling = Some(value);
        self
    }

    /// Largest the connection receive window grows to (default 24 MiB).
    /// Must be at least the initial window.
    pub fn receive_window_ceiling(mut self, value: u32) -> Self {
        self.receive_window_ceiling = Some(value);
        self
    }

    /// Cap on stream bytes queued for sending but not yet sent, across all
    /// streams (default unbounded). A write past it is cut short and
    /// retried as data leaves.
    pub fn send_window(mut self, value: u64) -> Self {
        self.send_window = Some(value);
        self
    }

    /// How many threads serve a listener, each with its own socket on the
    /// shared port and its own connections; handlers of different
    /// connections then run at the same time. The default is one for each
    /// processor, up to 16.
    ///
    /// Linux and Android only: elsewhere, and for a listener on a custom
    /// datagram path or offering a preferred address, one thread serves.
    /// Clients ignore this.
    pub fn server_threads(mut self, threads: usize) -> Self {
        self.server_threads = Some(threads.max(1));
        self
    }

    /// Congestion control algorithm: CUBIC (RFC 9438, the default) or
    /// NewReno (RFC 9002). Both run HyStart++ (RFC 9406) in slow start.
    pub fn congestion_control(mut self, value: CongestionAlgorithm) -> Self {
        self.congestion_control = Some(value);
        self
    }

    /// Whether to search for datagrams larger than 1200 bytes that the path
    /// carries (RFC 8899, RFC 9000 section 14.3). Default `true`. With it
    /// off, datagrams stay at 1200 bytes, which also caps DATAGRAM payloads.
    pub fn path_mtu_discovery(mut self, value: bool) -> Self {
        self.path_mtu_discovery = Some(value);
        self
    }

    /// Update the 1-RTT packet keys (RFC 9001 section 6) after this many
    /// packets sent under them. By default they are updated only as the
    /// AEAD's confidentiality limit requires; a peer's updates are always
    /// followed.
    pub fn key_update_interval(mut self, packets: u64) -> Self {
        self.key_update_interval = Some(packets);
        self
    }

    /// Max concurrent bi streams.
    pub fn max_concurrent_bidi_streams(mut self, value: u32) -> Self {
        self.max_concurrent_bidi_streams = Some(value);
        self
    }

    /// Max concurrent uni streams.
    pub fn max_concurrent_uni_streams(mut self, value: u32) -> Self {
        self.max_concurrent_uni_streams = Some(value);
        self
    }

    /// Datagram receive buffer.
    pub fn datagram_receive_buffer_size(mut self, value: Option<usize>) -> Self {
        self.datagram_receive_buffer_size = Some(value);
        self
    }

    /// Datagram send buffer.
    pub fn datagram_send_buffer_size(mut self, value: usize) -> Self {
        self.datagram_send_buffer_size = Some(value);
        self
    }
}

/// Issue QUIC-LB connection IDs from this server (see
/// [`QuicServerConfig::quic_lb`]); for configs held as
/// `Arc<QuicServerConfig>`, as the builders return them.
pub fn apply_server_quic_lb(server: &mut Arc<QuicServerConfig>, config: &QuicLbConfig) {
    Arc::make_mut(server).quic_lb(config);
}

/// Copy the flow-control options into `flow` and check the result.
fn apply_flow_control_options(
    flow: &mut crate::transport::types::FlowControlLimits,
    options: &QuicTransportOptions,
) -> io::Result<()> {
    if let Some(n) = options.stream_receive_window {
        flow.stream_receive_window = u64::from(n);
    }
    if let Some(n) = options.receive_window {
        flow.receive_window = u64::from(n);
    }
    if let Some(n) = options.stream_receive_window_ceiling {
        flow.stream_receive_window_ceiling = u64::from(n);
    }
    if let Some(n) = options.receive_window_ceiling {
        flow.receive_window_ceiling = u64::from(n);
    }
    if let Some(n) = options.send_window {
        flow.send_window = Some(n);
    }
    flow.validate()
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))
}

/// Apply transport options to server.
pub fn apply_server_transport_options(
    server: &mut Arc<QuicServerConfig>,
    options: &QuicTransportOptions,
) -> io::Result<()> {
    let cfg = Arc::make_mut(server);
    if let Some(v) = options.datagram_receive_buffer_size {
        cfg.inner.max_datagram_frame_size = v.map(|n| n as u64);
    }
    if let Some(d) = options.max_idle_timeout {
        cfg.inner.max_idle_timeout = Some(d);
    }
    if let Some(n) = options.max_concurrent_bidi_streams {
        cfg.inner.initial_max_streams_bidi = Some(u64::from(n));
    }
    if let Some(n) = options.max_concurrent_uni_streams {
        cfg.inner.initial_max_streams_uni = Some(u64::from(n));
    }
    if let Some(d) = options.keep_alive_interval {
        cfg.inner.keep_alive_interval = Some(d);
    }
    if let Some(a) = options.congestion_control {
        cfg.inner.congestion = a;
    }
    if let Some(n) = options.server_threads {
        cfg.inner.threads = Some(n);
    }
    if let Some(on) = options.path_mtu_discovery {
        cfg.inner.path_mtu_discovery = on;
    }
    if let Some(n) = options.key_update_interval {
        cfg.inner.key_update_interval = Some(n);
    }
    if let Some(t) = options.write_stall_timeout {
        cfg.inner.write_stall_timeout = t;
    }
    apply_flow_control_options(&mut cfg.inner.flow, options)
}

/// Apply transport options to client.
pub fn apply_client_transport_options(
    client: &mut Arc<QuicClientConfig>,
    options: &QuicTransportOptions,
) -> io::Result<()> {
    let cfg = Arc::make_mut(client);
    if let Some(v) = options.datagram_receive_buffer_size {
        cfg.inner.max_datagram_frame_size = v.map(|n| n as u64);
    }
    if let Some(d) = options.max_idle_timeout {
        cfg.inner.max_idle_timeout = Some(d);
    }
    if let Some(n) = options.max_concurrent_bidi_streams {
        cfg.inner.initial_max_streams_bidi = Some(u64::from(n));
    }
    if let Some(n) = options.max_concurrent_uni_streams {
        cfg.inner.initial_max_streams_uni = Some(u64::from(n));
    }
    if let Some(d) = options.keep_alive_interval {
        cfg.inner.keep_alive_interval = Some(d);
    }
    if let Some(a) = options.congestion_control {
        cfg.inner.congestion = a;
    }
    if let Some(on) = options.path_mtu_discovery {
        cfg.inner.path_mtu_discovery = on;
    }
    if let Some(n) = options.key_update_interval {
        cfg.inner.key_update_interval = Some(n);
    }
    if let Some(t) = options.write_stall_timeout {
        cfg.inner.write_stall_timeout = t;
    }
    apply_flow_control_options(&mut cfg.inner.flow, options)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ALPN_H3;

    #[test]
    fn alpn_h3_is_h3() {
        assert_eq!(ALPN_H3, b"h3");
    }

    #[test]
    fn early_data_off_by_default() {
        let opts = QuicTlsOptions::default();
        assert!(!opts.enable_early_data);
    }

    #[test]
    fn high_security_requires_retry() {
        let h = QuicListenHardening::high_security();
        assert!(h.require_address_validation);
    }

    #[test]
    fn self_signed_server_and_matching_client_hopf() {
        let (server, pem) = server_config_self_signed_hopf(&["localhost"], &[ALPN_H3]).unwrap();
        let _ = server;
        let client = client_config_for_pem_bytes_hopf(&pem, &[ALPN_H3]).unwrap();
        let _ = client;
    }

    /// The receive-window options reach the limits a connection is built
    /// with, and a ceiling below its window is rejected.
    #[test]
    fn transport_options_set_the_receive_windows() {
        let (mut server, _) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
        let opts = QuicTransportOptions::new()
            .stream_receive_window(8192)
            .stream_receive_window_ceiling(65_536)
            .receive_window(1 << 20)
            .receive_window_ceiling(4 << 20)
            .send_window(1 << 16);
        apply_server_transport_options(&mut server, &opts).unwrap();
        assert_eq!(server.inner.flow.stream_receive_window, 8192);
        assert_eq!(server.inner.flow.stream_receive_window_ceiling, 65_536);
        assert_eq!(server.inner.flow.receive_window, 1 << 20);
        assert_eq!(server.inner.flow.receive_window_ceiling, 4 << 20);
        assert_eq!(server.inner.flow.send_window, Some(1 << 16));

        let bad = QuicTransportOptions::new().receive_window(1 << 20).receive_window_ceiling(1 << 16);
        assert!(apply_server_transport_options(&mut server, &bad).is_err());
    }

    /// CUBIC is the default; NewReno is selectable; an unknown name is
    /// rejected rather than ignored.
    #[test]
    fn congestion_control_is_selectable() {
        let (mut server, _) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
        assert_eq!(server.inner.congestion, CongestionAlgorithm::Cubic);
        let opts = QuicTransportOptions::new().congestion_control(CongestionAlgorithm::NewReno);
        apply_server_transport_options(&mut server, &opts).unwrap();
        assert_eq!(server.inner.congestion, CongestionAlgorithm::NewReno);
        assert_eq!("cubic".parse::<CongestionAlgorithm>(), Ok(CongestionAlgorithm::Cubic));
        assert_eq!("NewReno".parse::<CongestionAlgorithm>(), Ok(CongestionAlgorithm::NewReno));
        assert_eq!("bbr".parse::<CongestionAlgorithm>(), Ok(CongestionAlgorithm::Bbr3));
        assert_eq!("BBR3".parse::<CongestionAlgorithm>(), Ok(CongestionAlgorithm::Bbr3));
        assert!("vegas".parse::<CongestionAlgorithm>().is_err());
    }

    #[test]
    fn apply_listen_hardening_mutates_server_config() {
        let (mut server, _) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
        apply_listen_hardening(&mut server, &QuicListenHardening::high_security());
        assert_eq!(server.max_incoming, Some(1_024));
    }
}

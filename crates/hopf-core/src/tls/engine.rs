// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Reactive TLS 1.3 handshake engine — QUIC-first (no record layer in Phase 2).

use getrandom::getrandom;
use bytes::Bytes;

use crate::crypto::kx::{server_agree, LocalKeyShare, NamedGroup};
use crate::crypto::trust::TrustStore;
use crate::crypto::kx_policy::KxPolicy;
use crate::security::SecurityInfo;
use std::sync::Arc;

mod ech;

use super::handshake::messages::PSK_DHE_KE;
use super::handshake::verify::{
    certificate_verify_scheme, sign_certificate_verify, verify_certificate_verify, SUPPORTED_SIGNATURE_SCHEMES,
};

use super::handshake::{
    build_certificate, build_certificate_request, build_certificate_verify, build_client_hello,
    build_client_hello_with_binder, build_client_hello_with_ech, build_encrypted_extensions_ext,
    build_finished, build_hello_retry_request, build_key_update, build_server_hello_ext, compute_finished_verify_data,
    compute_psk_binder, derive_application_traffic_with_psk, derive_early_traffic,
    derive_exporter_master_secret, derive_handshake_traffic_with_psk, derive_resumption_master_secret,
    derive_resumption_psk,
    decode_record_size_limit, key_update_request, ApplicationTrafficSecrets, ClientHelloParams,
    HandshakeMessage, MAX_RECORD_SIZE_LIMIT_13, MIN_RECORD_SIZE_LIMIT,
    HandshakeTrafficSecrets, HandshakeType, KeyShareEntry, OfferedPsk, PskSecret, ResumptionMasterSecret,
    TrafficSecret, Transcript, TranscriptHash,
};
use super::handshake::collect::{MessageCollector, ParsedIncoming};
use super::handshake::parser::{HandshakeEvents, HandshakeParser};
use super::handshake::ticket::{
    mint_new_session_ticket, open_ticket, recover_ticket_age, AntiReplay, ClientTicketStore,
    StoredTicket,
};
use super::handshake::transport_params::RememberedTransportLimits;
use super::sink::{
    AlertDescription, KeyUpdateDirection, QuicSecrets, RecordSizeLimits, TlsEventSink, TlsProtocolError,
    VerifyResult,
};
use super::ticket_keys::TicketKeys;
use crate::crypto::hkdf::{dtls_expand_label, expand_label, Tls13Hash};

/// Client or server role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRole {
    /// TLS client.
    Client,
    /// TLS server.
    Server,
}

/// Transport binding for handshake bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeMode {
    /// Raw handshake messages (QUIC CRYPTO stream — RFC 9001).
    Quic,
    /// TLS record layer wraps messages (Phase 4 TCP).
    TcpRecordLayer,
    /// DTLS 1.3 (RFC 9147) record/reassembly layer wraps messages (Phase 6).
    /// Like [`Self::TcpRecordLayer`], no [`super::sink::QuicSecrets`] — the
    /// `hopf-core::dtls` record layer consumes the same
    /// `application_traffic_keys_ready` callback the TCP record layer does.
    Dtls,
}

impl HandshakeMode {
    /// `ClientHello`/`ServerHello`/`HelloRetryRequest`'s `legacy_version`
    /// field (RFC 8446 §4.1.2/§4.1.3 for TLS: `0x0303`; RFC 9147 §5.3 for
    /// DTLS: `0xfefd`, DTLS 1.2's wire value, for backward-compat framing —
    /// the real negotiated version is always the `supported_versions`
    /// extension, identical on both transports).
    fn legacy_version(self) -> u16 {
        match self {
            HandshakeMode::Quic | HandshakeMode::TcpRecordLayer => 0x0303,
            HandshakeMode::Dtls => 0xfefd,
        }
    }

    /// The `SecurityInfo::protocol` string for a completed handshake.
    fn protocol_name(self) -> &'static str {
        match self {
            HandshakeMode::Quic | HandshakeMode::TcpRecordLayer => "TLSv1.3",
            HandshakeMode::Dtls => "DTLSv1.3",
        }
    }
}

/// `TLS_AES_128_GCM_SHA256` (RFC 8446 §B.4) — MUST implement per RFC 8446 §9.1.
pub const AES_128_GCM_SHA256: u16 = 0x1301;
/// `TLS_AES_256_GCM_SHA384` (RFC 8446 §B.4) — hashed with SHA-384. Opt-in via
/// [`HandshakeConfig::cipher_suites`]; not in [`SUPPORTED_CIPHER_SUITES`], so
/// the default offer is unchanged.
pub const AES_256_GCM_SHA384: u16 = 0x1302;
/// `TLS_CHACHA20_POLY1305_SHA256` (RFC 8446 §B.4) — SHOULD implement per RFC 8446 §9.1.
pub const CHACHA20_POLY1305_SHA256: u16 = 0x1303;

/// Cipher suites this engine offers/accepts by default, in preference order.
/// Both use SHA-256 as the handshake/key-schedule hash (RFC 8446 §B.4), so
/// negotiating between them only changes the record/packet-protection AEAD,
/// never the transcript hash. No CBC (permanently excluded).
/// [`AES_256_GCM_SHA384`] is supported but only used when a config lists it
/// in [`HandshakeConfig::cipher_suites`].
pub const SUPPORTED_CIPHER_SUITES: &[u16] = &[AES_128_GCM_SHA256, CHACHA20_POLY1305_SHA256];

/// The hash of every resumption PSK, binder and 0-RTT secret. Tickets store
/// a 32-byte PSK and binders are 32 bytes on the wire, so only sessions whose
/// suite hashes with SHA-256 resume; a SHA-384 session does a full handshake.
const PSK_HASH: Tls13Hash = Tls13Hash::Sha256;

/// Negotiated TLS 1.3 AEAD — one of [`SUPPORTED_CIPHER_SUITES`]. Threaded
/// through [`super::sink::TlsEventSink`]'s key-ready callbacks so both this
/// crate's own TCP record layer (`super::record`) and `hopf-quic`'s packet
/// protection (which consumes the same callbacks directly, bypassing the
/// TCP record layer) know which AEAD to instantiate — key length is the only
/// thing that varies (16 vs 32 bytes); nonce construction is identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13Aead {
    /// `TLS_AES_128_GCM_SHA256`.
    Aes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384`.
    Aes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256`.
    ChaCha20Poly1305Sha256,
}

impl Tls13Aead {
    /// AEAD key length in bytes.
    pub fn key_len(self) -> usize {
        match self {
            Tls13Aead::Aes128GcmSha256 => 16,
            Tls13Aead::Aes256GcmSha384 | Tls13Aead::ChaCha20Poly1305Sha256 => 32,
        }
    }

    /// The hash this suite's key schedule, transcript and `Finished` use
    /// (RFC 8446 §B.4).
    pub fn hash(self) -> Tls13Hash {
        match self {
            Tls13Aead::Aes128GcmSha256 | Tls13Aead::ChaCha20Poly1305Sha256 => Tls13Hash::Sha256,
            Tls13Aead::Aes256GcmSha384 => Tls13Hash::Sha384,
        }
    }

    /// Map a wire cipher-suite code to its AEAD, if this crate supports it.
    pub fn from_suite(suite: u16) -> Option<Self> {
        match suite {
            AES_128_GCM_SHA256 => Some(Tls13Aead::Aes128GcmSha256),
            AES_256_GCM_SHA384 => Some(Tls13Aead::Aes256GcmSha384),
            CHACHA20_POLY1305_SHA256 => Some(Tls13Aead::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    /// Wire cipher-suite code for this AEAD.
    pub fn suite(self) -> u16 {
        match self {
            Tls13Aead::Aes128GcmSha256 => AES_128_GCM_SHA256,
            Tls13Aead::Aes256GcmSha384 => AES_256_GCM_SHA384,
            Tls13Aead::ChaCha20Poly1305Sha256 => CHACHA20_POLY1305_SHA256,
        }
    }

    /// Display name for [`crate::security::SecurityInfo::cipher_suite`].
    pub fn name(self) -> &'static str {
        match self {
            Tls13Aead::Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            Tls13Aead::Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            Tls13Aead::ChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
        }
    }
}

/// Server identity for the 1-RTT full handshake (Ed25519 leaf cert in Phase 2).
#[derive(Debug, Clone)]
pub struct ServerCredentials {
    /// DER certificate chain (leaf first).
    pub cert_chain: Vec<Bytes>,
    /// PKCS#8 private key matching the leaf certificate (Ed25519).
    pub signing_key_pkcs8: Bytes,
}

/// Signature of a [`VerifyOverride`] callback.
pub type VerifyFn = Arc<dyn Fn(&[Bytes], Option<&str>) -> bool + Send + Sync>;

/// Custom server-chain verification callback (client role) — peer chain
/// (DER, leaf first) and SNI in, trusted-or-not out. Wraps a plain `Fn` so
/// callers with their own trust model (DANE TLSA, pinned SPKI, …) don't need
/// to shape a fixed root set into a [`crate::crypto::trust::TrustStore`].
#[derive(Clone)]
pub struct VerifyOverride(pub VerifyFn);

impl std::fmt::Debug for VerifyOverride {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifyOverride(..)")
    }
}

/// Signature of a [`ClientVerifyOverride`] callback.
pub type ClientVerifyFn = Arc<dyn Fn(&[Bytes]) -> bool + Send + Sync>;

/// Custom client-chain verification callback (server role): the client's
/// certificate chain (DER, leaf first) in, trusted-or-not out. The server
/// counterpart of [`VerifyOverride`], for a caller with its own trust model
/// (an allow-list of subjects, a revocation check, a directory lookup).
/// Consulted on every handshake that presents a client certificate; when set
/// it decides instead of any trust store.
#[derive(Clone)]
pub struct ClientVerifyOverride(pub ClientVerifyFn);

impl ClientVerifyOverride {
    /// Wrap `f`.
    pub fn new(f: impl Fn(&[Bytes]) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
}

impl std::fmt::Debug for ClientVerifyOverride {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientVerifyOverride(..)")
    }
}

/// Signature of a [`ClientTrustSource`] callback.
pub type ClientTrustFn = Arc<dyn Fn() -> crate::crypto::trust::TrustStore + Send + Sync>;

/// A client trust store fetched anew for every handshake (server role), so
/// the trust anchors can be swapped while the server runs: the callback
/// returns whatever is current, for example the contents of a
/// reloadable directory. A handshake that began before a swap is verified
/// against the store it fetched.
#[derive(Clone)]
pub struct ClientTrustSource(pub ClientTrustFn);

impl ClientTrustSource {
    /// Wrap `f`.
    pub fn new(f: impl Fn() -> crate::crypto::trust::TrustStore + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
}

impl std::fmt::Debug for ClientTrustSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientTrustSource(..)")
    }
}

/// Decide whether a client's chain is trusted, from the configured
/// verifier: the override first, then the per-handshake source, then the
/// fixed store. `None` means none is configured and the caller gates the
/// handshake on [`super::sink::TlsEventSink::verification_requested`].
pub(crate) fn check_client_chain(
    verify_override: Option<&ClientVerifyOverride>,
    source: Option<&ClientTrustSource>,
    store: Option<&crate::crypto::trust::TrustStore>,
    chain: &[Bytes],
) -> Option<bool> {
    if let Some(o) = verify_override {
        return Some((o.0)(chain));
    }
    if let Some(src) = source {
        return Some((src.0)().verify_client_chain(chain).is_ok());
    }
    store.map(|s| s.verify_client_chain(chain).is_ok())
}

/// Signature of a [`ServerCredentialsResolver`] callback.
pub type ServerCredentialsFn = Arc<dyn Fn(Option<&str>) -> Option<ServerCredentials> + Send + Sync>;

/// SNI-based server credential dispatch (server role) — the client's SNI
/// (`None` if it sent none) in, the credentials to present out. Lets one
/// acceptor serve multiple hostnames from different certificates, unlike
/// [`HandshakeConfig::server`]'s single fixed chain. Same wrapped-closure
/// shape as [`VerifyOverride`], for the same reason: callers with their
/// own resolution logic (a hostname map, a hot-reloadable cert store, …)
/// shouldn't need to shape it into a fixed type this crate defines.
#[derive(Clone)]
pub struct ServerCredentialsResolver(pub ServerCredentialsFn);

impl std::fmt::Debug for ServerCredentialsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerCredentialsResolver(..)")
    }
}

/// Client-certificate authentication policy (server role) — RFC 8446
/// §4.3.2 / RFC 5246 §7.4.4 `CertificateRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientAuthPolicy {
    /// Never send `CertificateRequest` (default — today's behavior).
    #[default]
    None,
    /// Send `CertificateRequest`; proceed even if the client presents no
    /// certificate or an untrusted one — the peer identity (if any) is
    /// still reported via [`super::sink::VerifyRequest`] for the caller
    /// to act on.
    Request,
    /// Send `CertificateRequest`; fail the handshake unless the client
    /// presents a certificate that verifies against
    /// [`HandshakeConfig::client_trust_store`].
    Require,
}

/// Configuration for a single handshake.
#[derive(Clone)]
pub struct HandshakeConfig {
    /// Client or server.
    pub role: HandshakeRole,
    /// QUIC vs TCP record layer.
    pub mode: HandshakeMode,
    /// ALPN protocol names (e.g. `b"h3"`).
    pub alpn: Vec<Bytes>,
    /// Client SNI / server expected name.
    pub server_name: Option<String>,
    /// Server certificate + key (server role only). Ignored in favor of
    /// [`Self::server_resolver`] when that's set.
    pub server: Option<ServerCredentials>,
    /// SNI-based server credential dispatch (server role only) — takes
    /// priority over [`Self::server`] when set, so one acceptor can serve
    /// multiple hostnames from different certificates. Called with the
    /// client's SNI (`None` if it sent none); whatever it returns
    /// (including `None`) is used as-is, with no fallback to
    /// [`Self::server`].
    pub server_resolver: Option<ServerCredentialsResolver>,
    /// Key-exchange group preference (hybrid PQC first by default).
    pub kx_policy: KxPolicy,
    /// Server: answer with a group the client sent a key share for, in
    /// [`Self::kx_policy`] order among those, instead of asking for a share
    /// of a more preferred group with a `HelloRetryRequest`. `false` (the
    /// default) is the usual TLS 1.3 behaviour: the retry is what a
    /// preference for a group the client did not offer a share for costs.
    /// QUIC servers set it, since a retry costs a round trip and raises the
    /// question of which QUIC version it is sent in (RFC 9368), on which
    /// peers disagree. Ignored on the client.
    pub accept_offered_key_share: bool,
    /// Local QUIC transport parameters (RFC 9001 §8.2) sent in ClientHello / EncryptedExtensions.
    pub local_transport_parameters: Option<Bytes>,
    /// Trust anchors for server chain verification (client role). Checked
    /// before [`Self::verify_override`] when both are set.
    pub trust_store: Option<TrustStore>,
    /// Custom server-chain verification (client role) — e.g. DANE TLSA
    /// matching, where trust isn't anchored in a fixed root set at all.
    /// Ignored when [`Self::trust_store`] is set. Resolved inline, exactly
    /// like `trust_store` — not a `StorageExecutor`-backed async gate.
    pub verify_override: Option<VerifyOverride>,
    /// Offer / accept TLS 1.3 early data (0-RTT).
    pub enable_early_data: bool,
    /// Server 0-RTT limit sealed into each NewSessionTicket (0 means
    /// unlimited). Advertised as-is on TCP and DTLS; over QUIC the ticket's
    /// `early_data` extension always says 0xffffffff (RFC 9001 section
    /// 4.6.1) and the limit is enforced from the sealed ticket instead.
    pub max_early_data_size: u32,
    /// Max recovered ticket age (ms) for accepting 0-RTT; resume may still succeed.
    pub max_early_data_freshness_ms: u32,
    /// Server opaque-ticket sealing keyring (AES-128-GCM). Construct with
    /// [`TicketKeys::single`] for the common single-key case; use
    /// [`TicketKeys::rotate`] to rotate in place without instantly
    /// breaking tickets minted under the previous key.
    pub ticket_key: Option<TicketKeys>,
    /// Shared client ticket cache (keyed by server name).
    pub ticket_store: Option<Arc<ClientTicketStore>>,
    /// Server early-data anti-replay (shared across connections).
    pub anti_replay: Option<Arc<AntiReplay>>,
    /// Client-certificate policy (server role); mTLS. `None` (default)
    /// never sends `CertificateRequest`, matching prior behavior.
    pub client_auth: ClientAuthPolicy,
    /// Trust anchors for verifying the client's certificate chain (server
    /// role) — only consulted when [`Self::client_auth`] isn't
    /// [`ClientAuthPolicy::None`]. `None` gates on
    /// [`super::sink::TlsEventSink::verification_requested`] instead,
    /// exactly like [`Self::trust_store`] does for the client role.
    pub client_trust_store: Option<TrustStore>,
    /// Client trust store fetched for each handshake (server role), taking
    /// the place of [`Self::client_trust_store`] so trust anchors can be
    /// swapped without a restart.
    pub client_trust_source: Option<ClientTrustSource>,
    /// Decides whether a client's chain is trusted (server role), instead of
    /// any trust store.
    pub client_verify_override: Option<ClientVerifyOverride>,
    /// Certificate + key to present when the server sends
    /// `CertificateRequest` (client role). `None` responds with an empty
    /// certificate list (RFC 8446 §4.4.2 permits this) — the handshake
    /// still proceeds unless the server enforces [`ClientAuthPolicy::Require`].
    pub client_credentials: Option<ServerCredentials>,
    /// `record_size_limit` (RFC 8449): the largest protected record this
    /// endpoint will receive.
    ///
    /// - **Client:** `Some` offers the extension with this value; `None` (the
    ///   default) leaves it out, so nothing changes on the wire.
    /// - **Server:** a client that sends the extension is always honoured (its
    ///   limit caps the records this server sends) and answered in
    ///   `EncryptedExtensions`; this value only chooses what the server
    ///   answers with, and so what it will accept. `None` answers with the
    ///   protocol maximum (16385), i.e. accepts records of any legal size.
    ///   A client that does not send the extension is unaffected either way.
    ///
    /// Clamped to 64..=16385 (the extension's own bounds for TLS 1.3 and
    /// DTLS 1.3). Ignored on QUIC, which has no record layer. The limits take
    /// effect only once both sides have sent the extension; see
    /// [`TlsEventSink::record_size_limit_negotiated`].
    pub record_size_limit: Option<u16>,
    /// Encrypted Client Hello (RFC 9849), client role: encrypt the
    /// ClientHello to the server's `ECHConfig`, or GREASE when there is
    /// none. `None` (the default) sends a plain ClientHello. Ignored on the
    /// server.
    pub ech_client: Option<super::ech::EchClientConfig>,
    /// Encrypted Client Hello, server role: the ECH keys this server accepts
    /// and publishes. `None` (the default) ignores `encrypted_client_hello`
    /// like any unknown extension. Ignored on the client.
    pub ech_server: Option<Arc<super::ech::EchServerConfig>>,
    /// Client: partition of the session-ticket cache. A ticket is stored and
    /// looked up under `(server name, namespace)`, so clients in different
    /// namespaces never present each other's tickets. Default `0`, which is
    /// the plain server-name key. QUIC uses one namespace per QUIC version
    /// (RFC 9369 section 5).
    pub ticket_namespace: u32,
    /// TCP TLS client: offer TLS 1.2 in `supported_versions` alongside 1.3.
    pub offer_tls12_fallback: bool,
    /// Cipher suites offered (client) or considered (server). Default: [`SUPPORTED_CIPHER_SUITES`].
    pub cipher_suites: Option<Vec<u16>>,
    /// `CertificateVerify` signature schemes (RFC 8446 §4.2.3) offered in
    /// `signature_algorithms` and `CertificateRequest`, accepted from the peer,
    /// and the only ones this side signs with. Default:
    /// `SUPPORTED_SIGNATURE_SCHEMES`. Entries this crate cannot verify are
    /// advertised but never usable.
    pub signature_schemes: Option<Vec<u16>>,
    /// Certificate-chain signature schemes (`signature_algorithms_cert`,
    /// RFC 8446 §4.2.3): advertised in the ClientHello, and a peer chain
    /// needing any other is rejected. Default: every scheme this crate can
    /// verify ([`crate::crypto::x509::ACCEPTED_CERT_SIGNATURE_SCHEMES`]), with
    /// no check on the peer's chain.
    pub cert_signature_schemes: Option<Vec<u16>>,
    /// TLS 1.2 suites appended to a [`Self::offer_tls12_fallback`] ClientHello;
    /// default is the TLS 1.2 engine's full list.
    pub tls12_cipher_suites: Option<Vec<u16>>,
    /// FIPS mode: set by [`Self::with_fips_profile`]. Besides the restrictions
    /// that call applies, no key log (not even the process-wide default) ever
    /// records a secret and Encrypted Client Hello cannot be enabled.
    pub fips: bool,
    /// Optional NSS key log for this handshake; falls back to [`super::default_key_log`].
    pub key_log: Option<Arc<dyn super::KeyLog>>,
    /// Certificate compression (RFC 8879, Brotli). Default `true`.
    ///
    /// - **Client:** offer `compress_certificate` and accept a Brotli
    ///   `CompressedCertificate` from the server.
    /// - **Server:** compress the certificate chain sent to a client that
    ///   offered Brotli, whenever that makes the message smaller.
    ///
    /// Worth having for large (e.g. post-quantum) chains; `false` restores
    /// the uncompressed exchange.
    pub certificate_compression: bool,
}

impl std::fmt::Debug for HandshakeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeConfig")
            .field("role", &self.role)
            .field("mode", &self.mode)
            .field("alpn", &self.alpn)
            .field("server_name", &self.server_name)
            .field("enable_early_data", &self.enable_early_data)
            .field("cipher_suites", &self.cipher_suites)
            .field("signature_schemes", &self.signature_schemes)
            .field("cert_signature_schemes", &self.cert_signature_schemes)
            .field("tls12_cipher_suites", &self.tls12_cipher_suites)
            .field("fips", &self.fips)
            .field("key_log", &self.key_log.as_ref().map(|_| "KeyLog"))
            .field("certificate_compression", &self.certificate_compression)
            .finish_non_exhaustive()
    }
}

/// TCP record-layer handshake defaults (TLS 1.3 engine), used by PEM factories
/// and version negotiation.
pub(crate) fn handshake_config_tcp_record_layer(role: HandshakeRole, alpn: &[&[u8]]) -> HandshakeConfig {
    HandshakeConfig {
        role,
        mode: HandshakeMode::TcpRecordLayer,
        alpn: alpn.iter().map(|p| bytes::Bytes::copy_from_slice(p)).collect(),
        ..Default::default()
    }
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        Self {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Quic,
            alpn: Vec::new(),
            server_name: None,
            server: None,
            server_resolver: None,
            kx_policy: KxPolicy::default(),
            accept_offered_key_share: false,
            local_transport_parameters: None,
            trust_store: None,
            verify_override: None,
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: super::handshake::DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            client_auth: ClientAuthPolicy::None,
            client_trust_store: None,
            client_trust_source: None,
            client_verify_override: None,
            client_credentials: None,
            record_size_limit: None,
            ech_client: None,
            ech_server: None,
            cipher_suites: None,
            signature_schemes: None,
            cert_signature_schemes: None,
            tls12_cipher_suites: None,
            fips: false,
            key_log: None,
            certificate_compression: true,
            ticket_namespace: 0,
            offer_tls12_fallback: false,
        }
    }
}

/// Reactive TLS 1.3 handshake engine with full 1-RTT client/server FSM (+ optional 0-RTT).
pub struct HandshakeEngine {
    config: HandshakeConfig,
    state: State,
    transcript: Transcript,
    /// The negotiated suite's hash (SHA-256 until a suite is selected).
    hash: Tls13Hash,
    /// Client role: the suite a `HelloRetryRequest` named, which the
    /// followup `ServerHello` must repeat.
    retry_cipher_suite: Option<u16>,
    parser: HandshakeParser,
    local_key_share: Option<LocalKeyShare>,
    negotiated_group: Option<NamedGroup>,
    shared_secret: Option<Bytes>,
    handshake_traffic: Option<HandshakeTrafficSecrets>,
    application_traffic: Option<ApplicationTrafficSecrets>,
    /// This role's own outbound application traffic secret, retained past
    /// `finish()` (unlike `application_traffic`, which is consumed there)
    /// so a later `KeyUpdate` (RFC 8446 §4.6.3/§7.2) has something to
    /// ratchet forward. Named by role-relative direction, not
    /// client/server, so the ratchet logic itself never branches on role.
    own_app_secret: Option<TrafficSecret>,
    /// The peer's application traffic secret, same lifetime/purpose as
    /// [`Self::own_app_secret`] but for the receive direction.
    peer_app_secret: Option<TrafficSecret>,
    early_client_secret: Option<TrafficSecret>,
    /// Resumption PSK in use for this handshake (if any).
    psk: Option<PskSecret>,
    /// True when this handshake is PSK-resumption (omit Certificate).
    resumed: bool,
    /// Client offered early data; server may accept.
    early_data_offered: bool,
    /// Server: the client's `psk_key_exchange_modes` listed `psk_dhe_ke`
    /// (RFC 8446 section 4.2.9), the one mode this server resumes with. A
    /// PSK offer is honoured, and a NewSessionTicket issued, only then.
    peer_offers_psk_dhe_ke: bool,
    /// Server accepted early data (echoed in EE).
    early_data_accepted: bool,
    /// Resumption master secret retained until NST is minted / stored.
    resumption_master: Option<ResumptionMasterSecret>,
    negotiated_alpn: Option<Bytes>,
    /// `record_size_limit` (RFC 8449) limits, once both sides have sent it.
    record_size_limits: Option<RecordSizeLimits>,
    /// ALPN from the ticket offered in ClientHello (client role; for EE check).
    offered_ticket_alpn: Option<Bytes>,
    /// Peer server limits from EncryptedExtensions (client; for ticket cache / 0-RTT).
    peer_remembered_limits: Option<RememberedTransportLimits>,
    /// SNI from the peer ClientHello (server role).
    peer_server_name: Option<String>,
    /// Server role: peer's certificate chain. Client role: server's chain.
    /// Reused for both directions — a given engine only ever verifies one
    /// side's chain, matching its own fixed role.
    peer_certs: Vec<Bytes>,
    verify_id: u64,
    verify_pending: bool,
    /// Client role: the `certificate_request_context` from the server's
    /// `CertificateRequest`, if one was received this handshake — echoed
    /// back verbatim in the client's own `Certificate` response.
    /// Client role: the `signature_algorithms` of the server's
    /// `CertificateRequest`, when it sent one.
    cert_request_schemes: Option<Vec<u16>>,
    client_cert_request_context: Option<Bytes>,
    /// Server role: whether the client's `Certificate` response (already
    /// processed) carried at least one entry — only then is a
    /// `CertificateVerify` expected next.
    expect_client_certificate_verify: bool,
    /// Server role: transcript hash captured right after this engine sent
    /// its own Finished (RFC 8446 §7.1's `application_traffic_secret_0`
    /// input) — needed verbatim in `on_client_finished` since the
    /// transcript may have grown further by then (an mTLS client
    /// Certificate/CertificateVerify response), which must not affect it.
    server_finished_hash: Option<TranscriptHash>,
    /// Negotiated AEAD (client: from `ServerHello`; server: selected in
    /// `on_client_hello`, before anything that needs it — including 0-RTT
    /// key installation). Threaded into every `*_keys_ready` callback and
    /// the completion `SecurityInfo`.
    negotiated_aead: Option<Tls13Aead>,
    /// Client role: `ClientHello.random`, cached so a followup ClientHello
    /// after a `HelloRetryRequest` reuses the same value (RFC 8446 doesn't
    /// require a fresh one, and the transcript already commits to CH1 via
    /// the `message_hash` substitution — see [`Transcript::retry`]).
    client_hello_random: Option<[u8; 32]>,
    /// Server role: peer ClientHello random (NSS key log correlation id).
    peer_client_hello_random: Option<[u8; 32]>,
    /// Transcript hash input to `application_traffic_secret_0` / exporter secret.
    app_traffic_transcript_hash: Option<TranscriptHash>,
    /// Next NSS label generation for application traffic key updates (client direction).
    client_traffic_log_generation: u32,
    /// Next NSS label generation for application traffic key updates (server direction).
    server_traffic_log_generation: u32,
    /// Client role: whether a `HelloRetryRequest` has already been
    /// processed this handshake — RFC 8446 §4.1.4 forbids a second one.
    client_retried: bool,
    /// Client role: cookie from the server's `HelloRetryRequest`, if any —
    /// echoed verbatim in the followup ClientHello, then cleared.
    client_retry_cookie: Option<Bytes>,
    /// Server role: the group requested in this engine's own
    /// `HelloRetryRequest`, kept until the followup `ClientHello` arrives
    /// so it can be validated (RFC 8446 §4.1.2: the client MUST honor it)
    /// and to distinguish "first mismatch" (send HRR) from "still
    /// mismatched after retry" (fail) in `on_client_hello`.
    server_retry_requested_group: Option<NamedGroup>,
    /// Client role: Encrypted Client Hello / GREASE state (RFC 9849).
    ech_client: Option<ech::EchClientState>,
    /// Server role: Encrypted Client Hello state.
    ech_server: ech::EchServerState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Initial,
    ClientHelloSent,
    ReadingServerFlight,
    /// After EE on a resumed handshake — expect Finished next (no Cert).
    ReadingServerFinished,
    /// Server role: sent `HelloRetryRequest`, waiting for the followup `ClientHello`.
    HelloRetryRequestSent,
    /// Server role: sent `CertificateRequest`, waiting for the client's `Certificate`.
    AwaitingClientCertificate,
    /// Server role: client's `Certificate` had entries — waiting for `CertificateVerify`.
    AwaitingClientCertificateVerify,
    AwaitingClientFinished,
    Complete,
    Failed,
}

/// RFC 8446 §7.2: `application_traffic_secret_N+1 = HKDF-Expand-Label(
/// application_traffic_secret_N, "traffic upd", "", Hash.length)`. DTLS 1.3
/// uses the same derivation under RFC 9147 §5.9's `dtls13` label prefix.
fn ratchet_application_secret(hash: Tls13Hash, secret: &TrafficSecret, dtls: bool) -> TrafficSecret {
    let out = if dtls {
        dtls_expand_label(hash, secret.as_bytes(), "traffic upd", &[], hash.len())
    } else {
        expand_label(hash, secret.as_bytes(), "traffic upd", &[], hash.len())
    };
    TrafficSecret::from_bytes(out)
}

impl HandshakeEngine {
    /// Create an engine; call [`Self::start`] to emit the first flight (client).
    pub fn new(config: HandshakeConfig) -> Self {
        let accept_compressed_certificate = config.certificate_compression && config.role == HandshakeRole::Client;
        Self {
            config,
            state: State::Initial,
            transcript: Transcript::new(),
            hash: Tls13Hash::Sha256,
            retry_cipher_suite: None,
            parser: HandshakeParser::new().with_certificate_compression(accept_compressed_certificate),
            local_key_share: None,
            negotiated_group: None,
            shared_secret: None,
            handshake_traffic: None,
            application_traffic: None,
            own_app_secret: None,
            peer_app_secret: None,
            early_client_secret: None,
            psk: None,
            resumed: false,
            early_data_offered: false,
            peer_offers_psk_dhe_ke: false,
            early_data_accepted: false,
            resumption_master: None,
            negotiated_alpn: None,
            record_size_limits: None,
            offered_ticket_alpn: None,
            peer_remembered_limits: None,
            peer_server_name: None,
            peer_certs: Vec::new(),
            verify_id: 0,
            verify_pending: false,
            cert_request_schemes: None,
            client_cert_request_context: None,
            expect_client_certificate_verify: false,
            server_finished_hash: None,
            negotiated_aead: None,
            client_hello_random: None,
            peer_client_hello_random: None,
            app_traffic_transcript_hash: None,
            client_traffic_log_generation: 0,
            server_traffic_log_generation: 0,
            client_retried: false,
            client_retry_cookie: None,
            server_retry_requested_group: None,
            ech_client: None,
            ech_server: ech::EchServerState::default(),
        }
    }

    /// Begin the handshake — client emits `ClientHello`; server waits for input.
    pub fn start<S: TlsEventSink>(&mut self, sink: &mut S) {
        if self.state != State::Initial {
            return;
        }
        match self.config.role {
            HandshakeRole::Client => self.client_send_hello(sink),
            HandshakeRole::Server => {}
        }
    }

    /// Consume handshake bytes from the peer (QUIC CRYPTO plaintext).
    ///
    /// Returns the number of bytes consumed from the front of `input`.
    pub fn feed_handshake_data<S: TlsEventSink>(&mut self, input: &mut &[u8], sink: &mut S) -> usize {
        let n = input.len();
        // Post-handshake messages keep flowing for both roles: client-side
        // NewSessionTicket, and (either role) KeyUpdate (RFC 8446 §4.6.3).
        if self.state == State::Failed {
            *input = &[];
            return n;
        }
        // While a verification gate is pending, still buffer incoming bytes
        // (parser.receive always does) rather than dropping them — the gate
        // may resolve after more of the peer's flight has already arrived in
        // a *separate* feed_handshake_data call (its own TLS record); those
        // bytes must survive to be parsed once feed_verification_result
        // resumes, not be silently discarded here. should_stop() (checking
        // self.verify_pending) keeps drain_complete_messages from popping
        // and dispatching anything while gated.
        let mut parser = HandshakeParser::new();
        std::mem::swap(&mut self.parser, &mut parser);
        {
            let mut bridge = EngineCodecBridge {
                engine: self,
                sink,
                collector: MessageCollector::default(),
                stop: false,
            };
            parser.receive(input, &mut bridge);
        }
        std::mem::swap(&mut self.parser, &mut parser);
        n
    }

    /// Resume after chain verification (from `StorageExecutor` or inline).
    pub fn feed_verification_result<S: TlsEventSink>(&mut self, result: VerifyResult, sink: &mut S) {
        if !self.verify_pending || result.id != self.verify_id {
            return;
        }
        self.verify_pending = false;
        if result.ok {
            self.drain_parser(sink);
        } else {
            self.fail(sink, AlertDescription::BadCertificate, "certificate verification failed");
        }
    }

    /// Resume parsing after a gate (verification) without new input.
    fn drain_parser<S: TlsEventSink>(&mut self, sink: &mut S) {
        if self.verify_pending || self.state == State::Complete || self.state == State::Failed {
            return;
        }
        let mut parser = HandshakeParser::new();
        std::mem::swap(&mut self.parser, &mut parser);
        {
            let mut bridge = EngineCodecBridge {
                engine: self,
                sink,
                collector: MessageCollector::default(),
                stop: false,
            };
            let mut empty = &[][..];
            parser.receive(&mut empty, &mut bridge);
        }
        std::mem::swap(&mut self.parser, &mut parser);
    }

    /// Whether the handshake has finished successfully.
    pub fn is_complete(&self) -> bool {
        self.state == State::Complete
    }

    fn handle_parsed<S: TlsEventSink>(
        &mut self,
        msg_type: HandshakeType,
        parsed: ParsedIncoming,
        wire: Bytes,
        sink: &mut S,
    ) -> bool {
        match (self.config.role, msg_type, self.state, parsed) {
            (HandshakeRole::Client, HandshakeType::ServerHello, State::ClientHelloSent, ParsedIncoming::ServerHello(sh)) => {
                self.on_server_hello(sh, wire, sink)
            }
            (
                HandshakeRole::Client,
                HandshakeType::EncryptedExtensions,
                State::ReadingServerFlight,
                ParsedIncoming::EncryptedExtensions(ee),
            ) => self.on_encrypted_extensions(ee, wire, sink),
            (HandshakeRole::Client, HandshakeType::Certificate, State::ReadingServerFlight, ParsedIncoming::Certificate(_ctx, certs)) => {
                self.on_certificate(certs, wire, sink)
            }
            (
                HandshakeRole::Client,
                HandshakeType::CertificateRequest,
                State::ReadingServerFlight,
                ParsedIncoming::CertificateRequest(ctx, schemes),
            ) => self.on_certificate_request(ctx, schemes, wire, sink),
            (
                HandshakeRole::Client,
                HandshakeType::CertificateVerify,
                State::ReadingServerFlight,
                ParsedIncoming::CertificateVerify(scheme, sig),
            ) => self.on_certificate_verify(scheme, sig, wire, sink),
            (
                HandshakeRole::Client,
                HandshakeType::Finished,
                State::ReadingServerFlight | State::ReadingServerFinished,
                ParsedIncoming::Finished(vd),
            ) => self.on_server_finished(vd, wire, sink),
            (
                HandshakeRole::Client,
                HandshakeType::NewSessionTicket,
                State::Complete,
                ParsedIncoming::NewSessionTicket(nst),
            ) => {
                self.on_new_session_ticket(nst, sink);
                true
            }
            (
                HandshakeRole::Server,
                HandshakeType::ClientHello,
                State::Initial | State::HelloRetryRequestSent,
                ParsedIncoming::ClientHello(ch),
            ) => match self.ech_server_unwrap(ch, wire, sink) {
                Some((ch, wire)) => self.on_client_hello(ch, wire, sink),
                None => false,
            },
            (
                HandshakeRole::Server,
                HandshakeType::Certificate,
                State::AwaitingClientCertificate,
                ParsedIncoming::Certificate(ctx, certs),
            ) => self.on_client_certificate(ctx, certs, wire, sink),
            (
                HandshakeRole::Server,
                HandshakeType::CertificateVerify,
                State::AwaitingClientCertificateVerify,
                ParsedIncoming::CertificateVerify(scheme, sig),
            ) => self.on_client_certificate_verify(scheme, sig, wire, sink),
            (HandshakeRole::Server, HandshakeType::Finished, State::AwaitingClientFinished, ParsedIncoming::Finished(vd)) => {
                self.on_client_finished(vd, wire, sink)
            }
            (_, HandshakeType::KeyUpdate, State::Complete, ParsedIncoming::KeyUpdate(kind)) => self.on_key_update(kind, sink),
            _ => {
                self.fail(sink, AlertDescription::UnexpectedMessage, "unexpected handshake message or state");
                false
            }
        }
    }

    /// Session-ticket cache key: the server name, qualified by
    /// [`HandshakeConfig::ticket_namespace`] when that is non-zero.
    fn ticket_cache_key(&self) -> Option<String> {
        let name = self.config.server_name.as_ref()?;
        Some(match self.config.ticket_namespace {
            0 => name.clone(),
            ns => format!("{name}\u{0}{ns}"),
        })
    }

    fn client_send_hello<S: TlsEventSink>(&mut self, sink: &mut S) {
        if !self.ech_client_init(sink) {
            return;
        }
        let offer = self.config.kx_policy.preferred();
        self.client_send_hello_inner(offer, None, sink);
    }

    /// Resend a ClientHello after a `HelloRetryRequest` requested `group` —
    /// same [`Self::client_hello_random`], the new group's key share, no
    /// early data (RFC 8446 §4.1.2: "the client MUST NOT include the
    /// 'early_data' extension in its followup ClientHello"), and the
    /// server's cookie (if any) echoed back.
    fn client_resend_hello_after_retry<S: TlsEventSink>(&mut self, group: NamedGroup, sink: &mut S) {
        let random = self
            .client_hello_random
            .expect("ClientHello1 already sent before any HelloRetryRequest can arrive");
        self.client_send_hello_inner(group, Some(random), sink);
    }

    fn client_send_hello_inner<S: TlsEventSink>(
        &mut self,
        offer: NamedGroup,
        retry: Option<[u8; 32]>,
        sink: &mut S,
    ) {
        let dtls = self.config.mode == HandshakeMode::Dtls;
        let Ok(local) = LocalKeyShare::generate(offer) else {
            self.fail(sink, AlertDescription::InternalError, "key generation failed");
            return;
        };
        let random = if let Some(r) = retry {
            r
        } else {
            let mut r = [0u8; 32];
            let _ = getrandom(&mut r);
            self.client_hello_random = Some(r);
            r
        };
        let is_retry = retry.is_some();
        let groups: Vec<u16> = self
            .config
            .kx_policy
            .groups()
            .iter()
            .map(|g| g.code())
            .collect();

        // A real ECH offer does not resume (no GREASE PSK in the outer hello).
        //
        // 0-RTT data is protected with the first default suite (the server
        // cannot have picked a suite before the data is sent), so a client
        // whose configuration excludes it must not resume at all.
        let ticket = if self.ech_client_is_real() || !self.effective_cipher_suites().contains(&SUPPORTED_CIPHER_SUITES[0]) {
            None
        } else {
            self.ticket_cache_key()
                .and_then(|n| self.config.ticket_store.as_ref().and_then(|s| s.get(&n)))
        };

        let want_early = !is_retry
            && self.config.enable_early_data
            && ticket
                .as_ref()
                .map(|t| t.max_early_data_size > 0)
                .unwrap_or(false);

        let psk_offer = ticket.as_ref().map(|t| {
            self.psk = Some(t.psk);
            self.offered_ticket_alpn = Some(t.alpn.clone());
            OfferedPsk {
                identity: t.identity.clone(),
                obfuscated_ticket_age: t.obfuscated_ticket_age(),
                binder: [0u8; 32],
            }
        });

        let params = ClientHelloParams {
            random,
            cipher_suites: self.effective_cipher_suites().to_vec(),
            key_share: KeyShareEntry {
                group: local.group().code(),
                share: local.client_share_bytes(),
            },
            supported_groups: groups,
            alpn: self.config.alpn.clone(),
            server_name: self.config.server_name.clone(),
            transport_parameters: self.config.local_transport_parameters.clone(),
            early_data: want_early,
            psk: psk_offer,
            cookie: self.client_retry_cookie.take(),
            record_size_limit: self.offered_record_size_limit(),
            legacy_version: self.config.mode.legacy_version(),
            compress_certificate: self.config.certificate_compression,
            offer_tls12_fallback: self.config.offer_tls12_fallback,
            extra_key_shares: Vec::new(),
            signature_schemes: self.config.signature_schemes.clone(),
            cert_signature_schemes: self.config.cert_signature_schemes.clone(),
            tls12_cipher_suites: self.config.tls12_cipher_suites.clone(),
        };

        if self.ech_client_is_real() {
            if !self.ech_client_send_real(params, is_retry, sink) {
                return;
            }
            self.local_key_share = Some(local);
            self.state = State::ClientHelloSent;
            return;
        }
        let grease = self.ech_grease_extension(&params, is_retry);
        let hello = if let Some(psk) = self.psk {
            build_client_hello_with_binder(params, grease.as_deref(), |hash| {
                let binder = compute_psk_binder(PSK_HASH, &psk, &TranscriptHash::from_bytes(hash), dtls);
                binder.as_bytes().try_into().expect("PSK_HASH binder is 32 bytes")
            })
        } else if let Some(ext) = grease.as_deref() {
            build_client_hello_with_ech(&params, ext)
        } else {
            build_client_hello(&params)
        };

        if want_early {
            if let Some(psk) = self.psk {
                let wire = hello.encode();
                let ch_hash = TranscriptHash::from_bytes(PSK_HASH.hash(&wire));
                let early = derive_early_traffic(PSK_HASH, &psk, &ch_hash, dtls);
                self.early_client_secret = Some(early.client);
                self.early_data_offered = true;
                // The server's actual suite selection hasn't happened yet
                // (that's the whole point of 0-RTT), so this can't read
                // `self.negotiated_aead`. Safe by construction rather than
                // guesswork: 0-RTT only ever resumes a hopf-issued ticket
                // against a hopf server (foreign ticket ciphertext is never
                // decrypted — out of scope by design), both always
                // offering/preferring the same fixed
                // `SUPPORTED_CIPHER_SUITES` — so the server's pick is always
                // this crate's own top preference.
                let early_aead = Tls13Aead::from_suite(SUPPORTED_CIPHER_SUITES[0])
                    .expect("SUPPORTED_CIPHER_SUITES[0] is always a supported suite");
                sink.quic_early_keys_ready(early_aead, early.client);
                self.log_traffic_secret(super::key_log::labels::CLIENT_EARLY_TRAFFIC_SECRET, early.client.as_bytes());
                if let Some(limits) = ticket
                    .as_ref()
                    .and_then(|t| t.remembered_peer_limits)
                {
                    sink.quic_0rtt_peer_limits(limits);
                }
            }
        }

        self.emit_outgoing(&hello, sink);
        self.local_key_share = Some(local);
        self.state = State::ClientHelloSent;
    }

    fn on_server_hello<S: TlsEventSink>(
        &mut self,
        sh: super::handshake::ParsedServerHello,
        encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        if sh.is_hello_retry_request {
            return self.on_hello_retry_request(sh, encoded, sink);
        }
        let Some(aead) = Tls13Aead::from_suite(sh.cipher_suite) else {
            self.fail(sink, AlertDescription::HandshakeFailure, "unsupported cipher suite");
            return false;
        };
        // RFC 8446 §4.1.3: the server must pick a suite the ClientHello
        // offered, and (§4.1.4) the same one it named in a HelloRetryRequest.
        if !self.effective_cipher_suites().contains(&sh.cipher_suite)
            || self.retry_cipher_suite.is_some_and(|s| s != sh.cipher_suite)
        {
            self.fail(sink, AlertDescription::IllegalParameter, "server selected a cipher suite we did not offer");
            return false;
        }
        // The hash is needed by the ECH acceptance check below, before any
        // key is derived.
        self.hash = aead.hash();
        if !self.ech_client_on_server_hello(&encoded, sink) {
            return false;
        }
        // RFC 8446 §4.2.11: a PSK is bound to a hash, and every PSK here is
        // SHA-256, so a SHA-384 suite cannot have selected one.
        if sh.psk_selected_identity.is_some() && aead.hash() != PSK_HASH {
            self.fail(sink, AlertDescription::IllegalParameter, "PSK selected with a cipher suite of a different hash");
            return false;
        }
        self.negotiated_aead = Some(aead);
        let Some(group) = NamedGroup::from_code(sh.selected_group) else {
            self.fail(sink, AlertDescription::HandshakeFailure, "unsupported key exchange group");
            return false;
        };
        let Some(local) = self.local_key_share.take() else {
            self.fail(sink, AlertDescription::InternalError, "missing local key share");
            return false;
        };
        let Ok(shared) = local.agree_client(group, &sh.key_share) else {
            self.fail(sink, AlertDescription::IllegalParameter, "key agreement failed");
            return false;
        };
        self.resumed = sh.psk_selected_identity.is_some();
        self.transcript.add_message(&encoded);
        self.negotiated_group = Some(group);
        sink.key_exchange_group_negotiated(group.code());
        self.shared_secret = Some(shared);
        // `self.psk` reflects "a ticket was offered," not "the server
        // accepted it" — it stays `Some` even when the ServerHello has no
        // `pre_shared_key` extension (`self.resumed == false`). Using it
        // unconditionally here would derive traffic secrets the server
        // (correctly deriving with `psk: None`) can never match, breaking
        // every full-handshake fallback after an offered PSK is rejected.
        let psk = if self.resumed { self.psk.as_ref() } else { None };
        self.handshake_traffic = Some(derive_handshake_traffic_with_psk(self.hash, psk,
            self.shared_secret.as_ref().unwrap(),
            &self.transcript.hash(self.hash),
            self.config.mode == HandshakeMode::Dtls,
        ));
        if let Some(traffic) = self.handshake_traffic.as_ref() {
            sink.quic_handshake_keys_ready(aead, traffic.client, traffic.server);
            self.log_traffic_secret(
                super::key_log::labels::CLIENT_HANDSHAKE_TRAFFIC_SECRET,
                traffic.client.as_bytes(),
            );
            self.log_traffic_secret(
                super::key_log::labels::SERVER_HANDSHAKE_TRAFFIC_SECRET,
                traffic.server.as_bytes(),
            );
        }
        self.state = State::ReadingServerFlight;
        true
    }

    /// Client role: handle a `HelloRetryRequest` (RFC 8446 §4.1.4) —
    /// regenerate the key share for the requested group and resend
    /// ClientHello. `sh`/`encoded` are the same parse of the
    /// `ServerHello`-shaped wire message [`ParsedServerHello::is_hello_retry_request`]
    /// flagged; `on_server_hello` dispatches here before doing any of its
    /// own (real-`ServerHello`-only) validation.
    fn on_hello_retry_request<S: TlsEventSink>(
        &mut self,
        sh: super::handshake::ParsedServerHello,
        encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        if self.client_retried {
            self.fail(sink, AlertDescription::UnexpectedMessage, "server sent a second HelloRetryRequest");
            return false;
        }
        let Some(hrr_aead) = Tls13Aead::from_suite(sh.cipher_suite) else {
            self.fail(sink, AlertDescription::HandshakeFailure, "unsupported cipher suite");
            return false;
        };
        if !self.effective_cipher_suites().contains(&sh.cipher_suite) {
            self.fail(sink, AlertDescription::IllegalParameter, "HelloRetryRequest selected a cipher suite we did not offer");
            return false;
        }
        // From here the transcript is hashed with the suite's hash (RFC 8446
        // §4.4.1), including the message_hash stand-in for ClientHello1.
        self.hash = hrr_aead.hash();
        self.retry_cipher_suite = Some(sh.cipher_suite);
        if !self.ech_client_on_hello_retry_request(&sh, &encoded, sink) {
            return false;
        }
        // RFC 8446 §4.1.4: the server MUST NOT include `key_share` in the
        // HelloRetryRequest unless it actually needs to change the group —
        // a cookie-only HRR (no `key_share` extension at all) is valid and
        // common, especially over DTLS, where RFC 9147 §5.1 has servers
        // routinely require a cookie round trip for anti-amplification
        // regardless of whether ClientHello1's group was acceptable.
        // `selected_group` defaults to 0 (not a real IANA group id) when
        // that extension was absent — keep using the group already
        // offered rather than treating "absent" as "invalid".
        let group = if sh.selected_group == 0 {
            self.config.kx_policy.preferred()
        } else {
            let Some(group) = NamedGroup::from_code(sh.selected_group) else {
                self.fail(sink, AlertDescription::IllegalParameter, "HelloRetryRequest requested an unsupported group");
                return false;
            };
            if !self.config.kx_policy.groups().contains(&group) {
                self.fail(sink, AlertDescription::IllegalParameter, "HelloRetryRequest requested a group we don't offer");
                return false;
            }
            group
        };
        // Nothing but ClientHello1 has been added to the transcript yet
        // (this is the first message the client processes after sending
        // it), so its current hash is exactly Hash(ClientHello1) — RFC 8446
        // §4.4.1's required input for the message_hash substitution.
        let ch1_hash = self.transcript.hash(self.hash);
        self.transcript.retry(ch1_hash);
        self.transcript.add_message(&encoded);
        self.client_retried = true;
        self.client_retry_cookie = sh.cookie;
        self.client_resend_hello_after_retry(group, sink);
        true
    }

    fn on_encrypted_extensions<S: TlsEventSink>(
        &mut self,
        ee: super::handshake::ParsedEncryptedExtensions,
        encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        self.transcript.add_message(&encoded);
        if !self.ech_client_on_encrypted_extensions(&ee, sink) {
            return false;
        }
        // RFC 7301 §3.2: a server MUST NOT select a protocol the client
        // didn't offer. Accepting it silently would let a misbehaving or
        // compromised server steer the connection into a protocol
        // neither side actually agreed on.
        if let Some(picked) = ee.alpn.as_ref() {
            if !self.config.alpn.contains(picked) {
                self.fail(sink, AlertDescription::IllegalParameter, "server selected an ALPN protocol the client never offered");
                return false;
            }
        }
        self.negotiated_alpn = ee.alpn.clone();
        if ee.early_data {
            if let Some(ticket_alpn) = self.offered_ticket_alpn.as_ref() {
                if !ticket_alpn.is_empty() && ee.alpn.as_ref() != Some(ticket_alpn) {
                    self.fail(sink, AlertDescription::IllegalParameter, "early_data accepted with ALPN mismatch");
                    return false;
                }
            }
            self.early_data_accepted = true;
            sink.early_data_accepted(true);
        } else {
            self.early_data_accepted = false;
            if self.early_data_offered {
                // Do not export early keys at handshake_complete after reject.
                self.early_client_secret = None;
                sink.early_data_accepted(false);
            }
        }
        if let Some(raw) = ee.record_size_limit.as_ref() {
            if !self.on_server_record_size_limit(raw, sink) {
                return false;
            }
        }
        if let Some(tp) = ee.transport_parameters {
            if self.config.role == HandshakeRole::Client {
                self.peer_remembered_limits = RememberedTransportLimits::decode_from_tp_blob(&tp);
            }
            sink.peer_transport_parameters(&tp);
        }
        if self.resumed {
            self.state = State::ReadingServerFinished;
        }
        true
    }

    fn on_certificate<S: TlsEventSink>(
        &mut self,
        certs: Vec<Bytes>,
        encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        if self.resumed {
            self.fail(sink, AlertDescription::UnexpectedMessage, "unexpected Certificate on resumed handshake");
            return false;
        }
        if certs.is_empty() {
            self.fail(sink, AlertDescription::DecodeError, "server Certificate must not be empty");
            return false;
        }
        self.transcript.add_message(&encoded);
        self.peer_certs = certs;
        if !self.peer_chain_schemes_ok(sink, "server") {
            return false;
        }
        self.verify_id += 1;
        self.verify_pending = true;
        sink.verification_requested(super::sink::VerifyRequest {
            id: self.verify_id,
            peer_chain: self.peer_certs.clone(),
            server_name: self.verification_name().map(str::to_owned),
        });
        if let Some(store) = &self.config.trust_store {
            let ok = store
                .verify_server_chain(&self.peer_certs, self.verification_name())
                .is_ok();
            self.verify_pending = false;
            if !ok {
                self.fail(sink, AlertDescription::BadCertificate, "certificate verification failed");
                return false;
            }
            return true;
        }
        if let Some(verify) = &self.config.verify_override {
            let ok = (verify.0)(&self.peer_certs, self.verification_name());
            self.verify_pending = false;
            if !ok {
                self.fail(sink, AlertDescription::BadCertificate, "certificate verification failed");
                return false;
            }
            return true;
        }
        false
    }

    fn on_certificate_verify<S: TlsEventSink>(
        &mut self,
        scheme: u16,
        sig: Bytes,
        encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        let Some(leaf) = self.peer_certs.first() else {
            self.fail(sink, AlertDescription::UnexpectedMessage, "certificate verify without certificate");
            return false;
        };
        // RFC 8446 §4.4.3: the scheme must be one we listed.
        if !self.effective_signature_schemes().contains(&scheme) {
            self.fail(
                sink,
                AlertDescription::IllegalParameter,
                &format!("CertificateVerify scheme 0x{scheme:04x} was not offered in signature_algorithms"),
            );
            return false;
        }
        let th = self.transcript.hash(self.hash);
        if !verify_certificate_verify(false, leaf.as_ref(), scheme, &sig, &th) {
            self.fail(sink, AlertDescription::DecryptError, "CertificateVerify signature invalid");
            return false;
        }
        self.transcript.add_message(&encoded);
        true
    }

    fn on_certificate_request<S: TlsEventSink>(
        &mut self,
        ctx: Bytes,
        schemes: Option<Vec<u16>>,
        encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        if self.resumed {
            self.fail(sink, AlertDescription::UnexpectedMessage, "unexpected CertificateRequest on resumed handshake");
            return false;
        }
        self.transcript.add_message(&encoded);
        self.client_cert_request_context = Some(ctx);
        self.cert_request_schemes = schemes;
        true
    }

    fn on_server_finished<S: TlsEventSink>(
        &mut self,
        vd: Bytes,
        encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        let Some(traffic) = self.handshake_traffic.as_ref() else {
            self.fail(sink, AlertDescription::InternalError, "missing handshake traffic");
            return false;
        };
        let th = self.transcript.hash(self.hash);
        let dtls = self.config.mode == HandshakeMode::Dtls;
        let expected = compute_finished_verify_data(self.hash, &traffic.server, &th, dtls);
        if vd.as_ref() != expected.as_bytes() {
            self.fail(sink, AlertDescription::DecryptError, "server Finished verify failed");
            return false;
        }
        self.transcript.add_message(&encoded);
        if self.ech_client_rejected() {
            // ECH was rejected: this handshake only authenticated the
            // public name and must never be reported as a success.
            self.ech_client_abort_rejected(sink);
            return false;
        }
        self.client_send_finished(sink)
    }

    fn client_send_finished<S: TlsEventSink>(&mut self, sink: &mut S) -> bool {
        let dtls = self.config.mode == HandshakeMode::Dtls;
        // RFC 8446 §7.1: application_traffic_secret_0 covers the transcript
        // through the *server's* Finished only — captured here, before any
        // client Certificate/CertificateVerify response joins the
        // transcript below (client Finished's own verify_data, in
        // contrast, must cover those too — it uses a separate, later hash).
        let th_for_app_traffic = self.transcript.hash(self.hash);
        if let Some(ctx) = self.client_cert_request_context.take() {
            if !self.send_client_certificate_response(&ctx, sink) {
                return false;
            }
        }
        let Some(traffic) = self.handshake_traffic.as_ref() else {
            self.fail(sink, AlertDescription::InternalError, "missing handshake traffic");
            return false;
        };
        let th = self.transcript.hash(self.hash);
        let vd = compute_finished_verify_data(self.hash, &traffic.client, &th, dtls);
        let fin = build_finished(vd.as_bytes());
        let Some(shared) = self.shared_secret.clone() else {
            self.fail(sink, AlertDescription::InternalError, "missing shared secret");
            return false;
        };
        // Same reasoning as `on_server_hello`: only use `self.psk` once the
        // server actually selected it, not merely because it was offered.
        let psk = if self.resumed { self.psk } else { None };
        // See on_client_finished's comment: application_traffic_secret_0 uses
        // `th_for_app_traffic` (through server Finished only); resumption_master_secret
        // uses the transcript after this client Finished is added, below.
        self.application_traffic = Some(derive_application_traffic_with_psk(self.hash, psk.as_ref(), &shared, &th_for_app_traffic, dtls));
        self.app_traffic_transcript_hash = Some(th_for_app_traffic);
        self.emit_outgoing(&fin, sink);
        let res_hash = self.transcript.hash(self.hash);
        // Tickets are SHA-256 only, so other hashes keep no resumption secret
        // (the server then mints no ticket and a client ignores any it gets).
        if self.hash == PSK_HASH {
            self.resumption_master =
                Some(derive_resumption_master_secret(self.hash, psk.as_ref(), &shared, &res_hash, dtls));
        }
        self.finish(sink);
        true
    }

    /// Respond to a `CertificateRequest`: `Certificate` (our chain, or empty
    /// if [`HandshakeConfig::client_credentials`] is unset — RFC 8446
    /// §4.4.2 permits this), and `CertificateVerify` when a non-empty chain
    /// was actually sent.
    fn send_client_certificate_response<S: TlsEventSink>(&mut self, ctx: &Bytes, sink: &mut S) -> bool {
        // RFC 8446 §4.4.2: a client with no certificate that satisfies the
        // request (here: its key's scheme is not in both our configured list
        // and the server's `signature_algorithms`) sends an empty Certificate.
        let creds = self.config.client_credentials.clone().filter(|c| {
            match certificate_verify_scheme(&c.signing_key_pkcs8) {
                Some(scheme) => {
                    self.effective_signature_schemes().contains(&scheme)
                        && self.cert_request_schemes.as_deref().is_none_or(|offered| offered.contains(&scheme))
                }
                // Not a key this crate signs with: let signing report it.
                None => true,
            }
        });
        let cert_refs: Vec<&[u8]> = creds
            .as_ref()
            .map(|c| c.cert_chain.iter().map(|c| c.as_ref()).collect())
            .unwrap_or_default();
        let cert_msg = build_certificate(ctx, &cert_refs);
        self.emit_outgoing(&cert_msg, sink);
        if let Some(creds) = creds.filter(|c| !c.cert_chain.is_empty()) {
            let cv_th = self.transcript.hash(self.hash);
            let Some((scheme, sig)) = sign_certificate_verify(true, &creds.signing_key_pkcs8, &cv_th, self.effective_signature_schemes()) else {
                self.fail(sink, AlertDescription::InternalError, "unsupported or invalid client signing key");
                return false;
            };
            let cv = build_certificate_verify(scheme, sig.as_ref());
            self.emit_outgoing(&cv, sink);
        }
        true
    }

    fn on_new_session_ticket<S: TlsEventSink>(
        &mut self,
        nst: super::handshake::collect::ParsedNewSessionTicket,
        _sink: &mut S,
    ) {
        let Some(rms) = self.resumption_master else {
            return;
        };
        let Some(name) = self.ticket_cache_key() else {
            return;
        };
        let Some(store) = self.config.ticket_store.as_ref() else {
            return;
        };
        let psk = derive_resumption_psk(PSK_HASH, &rms, &nst.nonce, self.config.mode == HandshakeMode::Dtls);
        let alpn = self
            .negotiated_alpn
            .clone()
            .or_else(|| self.config.alpn.first().cloned())
            .unwrap_or_default();
        store.put(
            &name,
            StoredTicket {
                identity: nst.ticket,
                psk,
                max_early_data_size: nst.max_early_data,
                alpn,
                ticket_age_add: nst.age_add,
                lifetime_secs: nst.lifetime,
                received_at: std::time::Instant::now(),
                remembered_peer_limits: self
                    .peer_remembered_limits
                    .or(Some(RememberedTransportLimits::default_missing())),
            },
        );
    }

    /// Peer's `KeyUpdate` (RFC 8446 §4.6.3 / RFC 9147 §5.8.4), post-handshake.
    /// TCP-TLS-1.3 and DTLS 1.3 only — RFC 9001 §4.6 forbids this message
    /// over QUIC (QUIC has its own separate packet-level key update). The
    /// secret ratchet is identical for DTLS; what differs (epoch bump,
    /// deferring our own write-key switch until the peer ACKs) belongs to
    /// the record layer, which sees the same `application_traffic_key_updated`
    /// events.
    fn on_key_update<S: TlsEventSink>(&mut self, kind: u8, sink: &mut S) -> bool {
        if self.config.mode == HandshakeMode::Quic {
            self.fail(
                sink,
                AlertDescription::UnexpectedMessage, "KeyUpdate is forbidden over QUIC (RFC 9001 §4.6)",
            );
            return false;
        }
        if kind != key_update_request::NOT_REQUESTED && kind != key_update_request::REQUESTED {
            self.fail(sink, AlertDescription::DecodeError, "malformed KeyUpdateRequest");
            return false;
        }
        let Some(secret) = self.peer_app_secret else {
            self.fail(sink, AlertDescription::UnexpectedMessage, "KeyUpdate received before application traffic secrets are established");
            return false;
        };
        let aead = self.negotiated_aead.expect("cipher suite negotiated before Complete");
        let new_secret = ratchet_application_secret(self.hash, &secret, self.config.mode == HandshakeMode::Dtls);
        self.peer_app_secret = Some(new_secret);
        sink.application_traffic_key_updated(aead, KeyUpdateDirection::Read, new_secret);
        self.log_application_traffic_update(KeyUpdateDirection::Read, new_secret.as_bytes());
        // RFC 8446 §4.6.3: a reciprocal update MUST go out before any
        // further application data — this engine controls all outbound
        // handshake_data_ready ordering, so doing it synchronously here
        // satisfies that regardless of what the caller does afterward.
        if kind == key_update_request::REQUESTED {
            self.send_key_update(sink, false);
        }
        true
    }

    /// Emit a `KeyUpdate` and ratchet our own outbound secret forward.
    /// Wire bytes go out *before* the key-change callback fires, so the
    /// message itself is (correctly) encrypted under the pre-update key —
    /// no staged/deferred key-swap mechanism is needed.
    fn send_key_update<S: TlsEventSink>(&mut self, sink: &mut S, request_peer_update: bool) {
        let kind = if request_peer_update { key_update_request::REQUESTED } else { key_update_request::NOT_REQUESTED };
        let wire = build_key_update(kind).encode();
        // Post-handshake: never part of the transcript hash used for Finished.
        sink.handshake_data_ready(&wire);
        let secret = self.own_app_secret.expect("application traffic established before Complete");
        let aead = self.negotiated_aead.expect("cipher suite negotiated before Complete");
        let new_secret = ratchet_application_secret(self.hash, &secret, self.config.mode == HandshakeMode::Dtls);
        self.own_app_secret = Some(new_secret);
        sink.application_traffic_key_updated(aead, KeyUpdateDirection::Write, new_secret);
        self.log_application_traffic_update(KeyUpdateDirection::Write, new_secret.as_bytes());
    }

    /// Request that this connection's own application traffic key rotate
    /// forward (RFC 8446 §4.6.3/§7.2), optionally asking the peer to
    /// reciprocate. Not available over QUIC. Returns `false` with no effect if
    /// called before the handshake completes or over QUIC — local API
    /// misuse, not a peer-caused protocol error, so no sink event fires for
    /// that case.
    pub fn request_key_update<S: TlsEventSink>(&mut self, sink: &mut S, request_peer_update: bool) -> bool {
        if self.state != State::Complete || self.config.mode == HandshakeMode::Quic {
            return false;
        }
        self.send_key_update(sink, request_peer_update);
        true
    }

    /// Server role: request a different key-exchange group (RFC 8446
    /// §4.1.4) because the client's single offered `key_share` didn't match
    /// what [`crate::crypto::kx_policy::KxPolicy::select_mutual`] picked
    /// from its `supported_groups`. `ch1_encoded` is the just-received
    /// ClientHello's own wire bytes — nothing has been added to the
    /// transcript yet at this point (see the call site), so its hash is
    /// exactly RFC 8446 §4.4.1's required `Hash(ClientHello1)` input.
    fn send_hello_retry_request<S: TlsEventSink>(
        &mut self,
        group: NamedGroup,
        legacy_session_id: &Bytes,
        cipher_suite: u16,
        ch1_encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        let ch1_hash = TranscriptHash::from_bytes(self.hash.hash(&ch1_encoded));
        self.transcript.retry(ch1_hash);
        let legacy_version = self.config.mode.legacy_version();
        let hrr = self.ech_server_confirm_hello_retry_request(|confirmation| {
            build_hello_retry_request(
                legacy_session_id,
                cipher_suite,
                group.code(),
                None,
                legacy_version,
                confirmation,
            )
        });
        self.emit_outgoing(&hrr, sink);
        self.server_retry_requested_group = Some(group);
        self.state = State::HelloRetryRequestSent;
        true
    }

    fn on_client_hello<S: TlsEventSink>(
        &mut self,
        ch: super::handshake::ParsedClientHello,
        encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        let dtls = self.config.mode == HandshakeMode::Dtls;
        if let Some(tp) = &ch.transport_parameters {
            sink.peer_transport_parameters(tp);
        }

        // Selected up front (before the 0-RTT branch below, which needs it
        // too) rather than alongside group selection further down.
        self.peer_client_hello_random = Some(ch.random);
        let suites = self.effective_cipher_suites();
        let Some(&suite) = suites.iter().find(|s| ch.cipher_suites.contains(s)) else {
            self.fail(sink, AlertDescription::HandshakeFailure, "no mutually supported cipher suite");
            return false;
        };
        let aead = Tls13Aead::from_suite(suite).expect("suite drawn from effective_cipher_suites");
        self.negotiated_aead = Some(aead);
        self.hash = aead.hash();

        // RFC 8449: validated up front so a bad value is refused before any
        // of our own flight is sent.
        let record_size_limit_peer = match self.client_record_size_limit(&ch, sink) {
            Ok(v) => v,
            Err(()) => return false,
        };

        // RFC 8446 section 4.2.9: a PSK offer must say how the PSK may be
        // used, and this server only resumes with psk_dhe_ke; an offer
        // without that mode is ignored and the handshake runs in full.
        if ch.psk_identity.is_some() && ch.psk_key_exchange_modes.is_none() {
            self.fail(
                sink,
                AlertDescription::MissingExtension,
                "ClientHello offers pre_shared_key without psk_key_exchange_modes (RFC 8446 section 4.2.9)",
            );
            return false;
        }
        self.peer_offers_psk_dhe_ke = ch
            .psk_key_exchange_modes
            .as_deref()
            .is_some_and(|modes| modes.contains(&PSK_DHE_KE));

        // Try PSK resumption.
        if let (Some(identity), Some(binder), Some(ticket_keys)) = (
            // RFC 8446 §4.2.11: the PSK's hash must be the suite's hash. Every
            // PSK is SHA-256, so a SHA-384 suite ignores an offered PSK and
            // runs a full handshake.
            ch.psk_identity
                .as_ref()
                .filter(|_| self.peer_offers_psk_dhe_ke && aead.hash() == PSK_HASH),
            ch.psk_binder.as_ref(),
            self.config.ticket_key.as_ref(),
        ) {
            // Try every key still accepted for decryption (current, then
            // the one most recently rotated away from) — the ticket
            // carries no key ID, so there's no cheaper way to tell which
            // one sealed it.
            if let Some(payload) = ticket_keys.decrypt_candidates().find_map(|key| open_ticket(key, identity)) {
                // Verify the binder over the ClientHello as far as the end of the
                // identities: the binders list goes, with its 2-byte length (a
                // single 32-byte binder is 1 + 32 bytes) (RFC 8446 section 4.2.11.2).
                const BINDERS_LIST_LEN: usize = 2 + 1 + 32;
                if encoded.len() > BINDERS_LIST_LEN && binder.len() == 32 {
                    let truncated = &encoded[..encoded.len() - BINDERS_LIST_LEN];
                    let trunc_hash = TranscriptHash::from_bytes(PSK_HASH.hash(truncated));
                    let expected = compute_psk_binder(PSK_HASH, &payload.psk, &trunc_hash, dtls);
                    if binder.as_ref() == expected.as_bytes() {
                        let obfuscated = ch.obfuscated_ticket_age.unwrap_or(0);
                        let age_ms = recover_ticket_age(obfuscated, payload.ticket_age_add);
                        let lifetime_ms = u64::from(payload.lifetime_secs).saturating_mul(1000);
                        if u64::from(age_ms) > lifetime_ms {
                            // Ticket past lifetime — ignore PSK, fall through to full handshake.
                        } else {
                            self.psk = Some(payload.psk);
                            self.resumed = true;
                            self.early_data_offered = ch.early_data;

                            let alpn_ok = payload.alpn.is_empty()
                                || ch.alpn.iter().any(|a| a == &payload.alpn);
                            let freshness_ms = u64::from(self.config.max_early_data_freshness_ms);
                            let fresh_enough = u64::from(age_ms) <= freshness_ms;
                            let tp_ok = match payload.remembered_limits.as_ref() {
                                Some(remembered) => {
                                    let current = self
                                        .config
                                        .local_transport_parameters
                                        .as_deref()
                                        .and_then(RememberedTransportLimits::decode_from_tp_blob)
                                        .unwrap_or_else(RememberedTransportLimits::default_missing);
                                    remembered.current_supports_0rtt(&current)
                                }
                                None => false,
                            };

                            if ch.early_data
                                && self.config.enable_early_data
                                && payload.max_early_data_size > 0
                                && alpn_ok
                                && fresh_enough
                                && tp_ok
                            {
                                let anti_ok = self
                                    .config
                                    .anti_replay
                                    .as_ref()
                                    .map(|ar| ar.check_and_record(identity.as_ref()))
                                    .unwrap_or(true);
                                if anti_ok {
                                    let ch_hash = TranscriptHash::from_bytes(PSK_HASH.hash(&encoded));
                                    let early = derive_early_traffic(PSK_HASH, &payload.psk, &ch_hash, dtls);
                                    self.early_client_secret = Some(early.client);
                                    self.early_data_accepted = true;
                                    sink.quic_early_keys_ready(aead, early.client);
                                    self.log_traffic_secret(
                                        super::key_log::labels::CLIENT_EARLY_TRAFFIC_SECRET,
                                        early.client.as_bytes(),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        // Our own order of preference among the groups the client sent a
        // share for, when configured and before any retry: no round trip,
        // and the client's choice of what to compute up front is respected.
        let offered = if self.config.accept_offered_key_share && self.server_retry_requested_group.is_none() {
            self.config
                .kx_policy
                .groups()
                .iter()
                .copied()
                .find(|g| ch.supported_groups.contains(&g.code()) && ch.key_shares.iter().any(|(code, _)| *code == g.code()))
        } else {
            None
        };
        let Some(group) = offered.or_else(|| self.config.kx_policy.select_mutual(&ch.supported_groups)) else {
            self.fail(sink, AlertDescription::HandshakeFailure, "no mutually supported key exchange group");
            return false;
        };
        // RFC 8446 §4.1.4: a client may send no `key_share` at all when it
        // already expects a `HelloRetryRequest` round trip — DTLS clients
        // commonly do this, since RFC 9147 §5.1's cookie exchange forces a
        // retry anyway, so guessing a group up front buys nothing. Treated
        // identically to "key share for a group we don't want": both need
        // the same `HelloRetryRequest`.
        // The share for the chosen group, wherever the client put it among the ones it sent.
        let peer_share = ch
            .key_shares
            .iter()
            .find(|(g, _)| *g == group.code())
            .map(|(_, share)| share.clone());
        if peer_share.is_none() {
            if self.server_retry_requested_group.is_some() {
                self.fail(sink, AlertDescription::IllegalParameter, "client key share group still mismatched after HelloRetryRequest");
                return false;
            }
            return self.send_hello_retry_request(group, &ch.legacy_session_id, suite, encoded, sink);
        }
        let Some(peer_share) = peer_share else {
            self.fail(sink, AlertDescription::InternalError, "key share group matched but bytes missing");
            return false;
        };
        if let Some(expected) = self.server_retry_requested_group.take() {
            if expected != group {
                self.fail(sink, AlertDescription::IllegalParameter, "server-selected group changed across HelloRetryRequest");
                return false;
            }
        }
        let Ok((server_share, shared)) = server_agree(group, &peer_share) else {
            self.fail(sink, AlertDescription::IllegalParameter, "key agreement failed");
            return false;
        };
        self.transcript.add_message(&encoded);

        let mut server_random = [0u8; 32];
        let _ = getrandom(&mut server_random);
        let selected_psk = if self.resumed { Some(0u16) } else { None };
        let legacy_version = self.config.mode.legacy_version();
        let sh = self.ech_server_confirm_server_hello(server_random, |random| {
            build_server_hello_ext(
                random,
                &ch.legacy_session_id,
                suite,
                group.code(),
                server_share.as_ref(),
                selected_psk,
                legacy_version,
            )
        });
        self.emit_outgoing(&sh, sink);

        self.negotiated_group = Some(group);
        sink.key_exchange_group_negotiated(group.code());
        self.shared_secret = Some(shared);
        let psk = self.psk.as_ref();
        self.handshake_traffic = Some(derive_handshake_traffic_with_psk(self.hash, psk,
            self.shared_secret.as_ref().unwrap(),
            &self.transcript.hash(self.hash),
            dtls,
        ));
        if let Some(traffic) = self.handshake_traffic.as_ref() {
            sink.quic_handshake_keys_ready(aead, traffic.client, traffic.server);
            self.log_traffic_secret(
                super::key_log::labels::CLIENT_HANDSHAKE_TRAFFIC_SECRET,
                traffic.client.as_bytes(),
            );
            self.log_traffic_secret(
                super::key_log::labels::SERVER_HANDSHAKE_TRAFFIC_SECRET,
                traffic.server.as_bytes(),
            );
        }

        if ch.server_name.is_some() {
            self.peer_server_name = ch.server_name.clone();
        }
        let alpn = pick_alpn(&ch.alpn, &self.config.alpn);
        // RFC 7301 §3.2: if the server has protocols configured and the
        // client's offer has zero overlap with them, the server SHALL
        // refuse the connection rather than silently completing a
        // handshake with no negotiated application protocol.
        if !ch.alpn.is_empty() && !self.config.alpn.is_empty() && alpn.is_none() {
            self.fail(sink, AlertDescription::NoApplicationProtocol, "no overlapping ALPN protocol");
            return false;
        }
        self.negotiated_alpn = alpn.clone();
        // RFC 8449 §4: answer in EncryptedExtensions, and only if the client
        // sent the extension. Announced to the
        // record layer first, because EncryptedExtensions is itself the first
        // protected record the client's limit applies to.
        let record_size_limit_reply = match record_size_limit_peer {
            Some(peer) => {
                let local = self.reply_record_size_limit();
                let limits = RecordSizeLimits { send: peer, receive: local };
                self.record_size_limits = Some(limits);
                sink.record_size_limit_negotiated(limits);
                Some(local)
            }
            None => None,
        };
        let ech_retry_configs = self.ech_server_retry_configs();
        let ee = build_encrypted_extensions_ext(
            alpn.as_deref(),
            self.config.local_transport_parameters.as_deref(),
            self.early_data_accepted,
            record_size_limit_reply,
            ech_retry_configs.as_deref(),
        );
        self.emit_outgoing(&ee, sink);

        let request_client_cert = !self.resumed && self.config.client_auth != ClientAuthPolicy::None;
        if !self.resumed {
            // `server_resolver`, when set, decides on its own — including
            // returning `None` — with no fallback to `server`; see its
            // own doc comment.
            let resolved = match self.config.server_resolver.as_ref() {
                Some(resolver) => (resolver.0)(ch.server_name.as_deref()),
                None => self.config.server.clone(),
            };
            let Some(creds) = resolved else {
                self.fail(sink, AlertDescription::InternalError, "server credentials not configured");
                return false;
            };
            // RFC 8446 §4.2.3: when the client lists the certificate
            // signature algorithms it can verify, don't send it a chain
            // that needs another. (The RFC only says to continue anyway if
            // no compatible chain exists; the peer would then reject the
            // chain, so fail here with a clearer diagnosis instead.) Absent
            // extension: no constraint is applied.
            if let Some(offered) = ch.signature_algorithms_cert.as_deref() {
                if let Some(scheme) = crate::crypto::x509::chain_scheme_not_offered(&creds.cert_chain, offered) {
                    self.fail(
                        sink,
                        AlertDescription::HandshakeFailure,
                        &format!("server certificate chain is signed with scheme 0x{scheme:04x}, which the client did not list in signature_algorithms_cert"),
                    );
                    return false;
                }
            }
            if request_client_cert {
                let cr = build_certificate_request(&[], self.effective_signature_schemes());
                self.emit_outgoing(&cr, sink);
            }
            let cert_refs: Vec<&[u8]> = creds.cert_chain.iter().map(|c| c.as_ref()).collect();
            let cert_msg = build_certificate(&[], &cert_refs);
            match self.compressed_certificate_wire(&cert_msg, &ch.compress_certificate) {
                Some(wire) => {
                    // RFC 8879 §4: the transcript covers the message as sent,
                    // i.e. the CompressedCertificate.
                    self.transcript.add_message(&wire);
                    sink.handshake_data_ready(&wire);
                }
                None => self.emit_outgoing(&cert_msg, sink),
            }

            let cv_th = self.transcript.hash(self.hash);
            // RFC 8446 §4.2.3: sign with a scheme both sides list. An absent
            // client `signature_algorithms` applies no constraint.
            let key_scheme = certificate_verify_scheme(&creds.signing_key_pkcs8);
            if let Some(scheme) = key_scheme {
                let ours = self.effective_signature_schemes().contains(&scheme);
                let theirs = ch.signature_algorithms.as_deref().is_none_or(|offered| offered.contains(&scheme));
                if !ours || !theirs {
                    self.fail(
                        sink,
                        AlertDescription::HandshakeFailure,
                        &format!("server key signs with scheme 0x{scheme:04x}, which is not in both sides' signature_algorithms"),
                    );
                    return false;
                }
            }
            let Some((scheme, sig)) =
                sign_certificate_verify(false, &creds.signing_key_pkcs8, &cv_th, self.effective_signature_schemes())
            else {
                self.fail(sink, AlertDescription::InternalError, "unsupported or invalid server signing key");
                return false;
            };
            let cv = build_certificate_verify(scheme, sig.as_ref());
            self.emit_outgoing(&cv, sink);
        }

        let fin_th = self.transcript.hash(self.hash);
        let traffic = self.handshake_traffic.as_ref().expect("hs traffic");
        let vd = compute_finished_verify_data(self.hash, &traffic.server, &fin_th, dtls);
        let fin = build_finished(vd.as_bytes());
        self.emit_outgoing(&fin, sink);
        // RFC 8446 §7.1: application_traffic_secret_0 covers the transcript
        // through the server's own Finished (just added above) — captured
        // here so `on_client_finished` uses this exact hash rather than
        // whatever the transcript grows to include by then (the client's
        // optional Certificate/CertificateVerify response, which must NOT
        // factor into this derivation).
        self.server_finished_hash = Some(self.transcript.hash(self.hash));

        self.state = if request_client_cert {
            State::AwaitingClientCertificate
        } else {
            State::AwaitingClientFinished
        };
        true
    }

    fn on_client_certificate<S: TlsEventSink>(
        &mut self,
        ctx: Bytes,
        certs: Vec<Bytes>,
        encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        if !ctx.is_empty() {
            self.fail(sink, AlertDescription::IllegalParameter, "client Certificate context does not match CertificateRequest");
            return false;
        }
        self.transcript.add_message(&encoded);
        if certs.is_empty() {
            if self.config.client_auth == ClientAuthPolicy::Require {
                self.fail(sink, AlertDescription::CertificateRequired, "client certificate required but none presented");
                return false;
            }
            self.state = State::AwaitingClientFinished;
            return true;
        }
        self.peer_certs = certs;
        if !self.peer_chain_schemes_ok(sink, "client") {
            return false;
        }
        self.expect_client_certificate_verify = true;
        self.verify_id += 1;
        self.verify_pending = true;
        sink.verification_requested(super::sink::VerifyRequest {
            id: self.verify_id,
            peer_chain: self.peer_certs.clone(),
            server_name: None,
        });
        if let Some(ok) = check_client_chain(
            self.config.client_verify_override.as_ref(),
            self.config.client_trust_source.as_ref(),
            self.config.client_trust_store.as_ref(),
            &self.peer_certs,
        ) {
            self.verify_pending = false;
            if !ok {
                self.fail(sink, AlertDescription::BadCertificate, "client certificate verification failed");
                return false;
            }
            self.state = State::AwaitingClientCertificateVerify;
            return true;
        }
        self.state = State::AwaitingClientCertificateVerify;
        false // gate: wait for feed_verification_result
    }

    fn on_client_certificate_verify<S: TlsEventSink>(
        &mut self,
        scheme: u16,
        sig: Bytes,
        encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        let Some(leaf) = self.peer_certs.first() else {
            self.fail(sink, AlertDescription::UnexpectedMessage, "certificate verify without certificate");
            return false;
        };
        if !self.effective_signature_schemes().contains(&scheme) {
            self.fail(
                sink,
                AlertDescription::IllegalParameter,
                &format!("client CertificateVerify scheme 0x{scheme:04x} was not offered in CertificateRequest"),
            );
            return false;
        }
        let th = self.transcript.hash(self.hash);
        if !verify_certificate_verify(true, leaf.as_ref(), scheme, &sig, &th) {
            self.fail(sink, AlertDescription::DecryptError, "client CertificateVerify signature invalid");
            return false;
        }
        self.transcript.add_message(&encoded);
        self.state = State::AwaitingClientFinished;
        true
    }

    fn on_client_finished<S: TlsEventSink>(
        &mut self,
        vd: Bytes,
        encoded: Bytes,
        sink: &mut S,
    ) -> bool {
        let dtls = self.config.mode == HandshakeMode::Dtls;
        let Some(traffic) = self.handshake_traffic.as_ref() else {
            self.fail(sink, AlertDescription::InternalError, "missing handshake traffic");
            return false;
        };
        let th = self.transcript.hash(self.hash);
        let expected = compute_finished_verify_data(self.hash, &traffic.client, &th, dtls);
        if vd.as_ref() != expected.as_bytes() {
            self.fail(sink, AlertDescription::DecryptError, "client Finished verify failed");
            return false;
        }
        let Some(shared) = self.shared_secret.as_ref() else {
            self.fail(sink, AlertDescription::InternalError, "missing shared secret");
            return false;
        };
        let psk = self.psk.as_ref();
        // RFC 8446 §7.1: application_traffic_secret_0 is derived over the
        // transcript through *server* Finished only — `self.server_finished_hash`,
        // captured right when this engine sent its own Finished, before any
        // client Certificate/CertificateVerify (mTLS) or this client Finished
        // itself joined the transcript. `th` above (used for the Finished MAC
        // check) is NOT the right hash here once a client cert response is in
        // play. resumption_master_secret, in contrast, is derived through the
        // client's Finished too, so it needs the transcript *after* this add.
        let app_th = self
            .server_finished_hash
            .take()
            .expect("server Finished sent before client Finished");
        self.application_traffic = Some(derive_application_traffic_with_psk(self.hash, psk, shared, &app_th, dtls));
        self.app_traffic_transcript_hash = Some(app_th);
        self.transcript.add_message(&encoded);
        let res_hash = self.transcript.hash(self.hash);
        if self.hash == PSK_HASH {
            self.resumption_master = Some(derive_resumption_master_secret(self.hash, psk, shared, &res_hash, dtls));
        }
        self.finish(sink);
        true
    }

    /// RFC 8879: the wire encoding of `cert` as a `CompressedCertificate`,
    /// when certificate compression is enabled, the client offered an
    /// algorithm we support, and compressing actually makes the message
    /// smaller. `None` means send `cert` as is.
    fn compressed_certificate_wire(&self, cert: &HandshakeMessage, offered: &[u16]) -> Option<Bytes> {
        use super::handshake::cert_compression::{compress, encode_compressed_certificate, HEADER_LEN, MAX_UNCOMPRESSED_CERTIFICATE_LEN, SUPPORTED_ALGORITHMS};
        if !self.config.certificate_compression || cert.body.len() > MAX_UNCOMPRESSED_CERTIFICATE_LEN {
            return None;
        }
        let algorithm = SUPPORTED_ALGORITHMS.iter().copied().find(|a| offered.contains(a))?;
        let compressed = compress(algorithm, &cert.body)?;
        if HEADER_LEN + compressed.len() >= cert.body.len() {
            return None;
        }
        let body = encode_compressed_certificate(algorithm, cert.body.len(), &compressed);
        let mut wire = Vec::with_capacity(4 + body.len());
        wire.push(25); // CompressedCertificate
        wire.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        wire.extend_from_slice(&body);
        Some(Bytes::from(wire))
    }

    fn emit_outgoing<S: TlsEventSink>(&mut self, msg: &HandshakeMessage, sink: &mut S) {
        let wire = msg.encode();
        self.transcript.add_message(&wire);
        sink.handshake_data_ready(&wire);
    }

    /// Client role: a `ClientHello` was already placed on the wire by a
    /// version-negotiating connector; continue from `ClientHelloSent`.
    #[allow(dead_code)]
    pub(crate) fn client_note_client_hello_sent(&mut self, wire: &[u8]) {
        if self.config.role != HandshakeRole::Client || self.state != State::Initial {
            return;
        }
        self.transcript.add_message(wire);
        self.state = State::ClientHelloSent;
    }

    /// Outbound `ClientHello` handshake bytes after [`Self::start`] on a client.
    pub(crate) fn client_hello_outbound_wire(&self) -> Option<bytes::Bytes> {
        if self.config.role != HandshakeRole::Client || self.state != State::ClientHelloSent {
            return None;
        }
        self.transcript.first_message()
    }

    fn effective_cipher_suites(&self) -> &[u16] {
        self.config.cipher_suites.as_deref().unwrap_or(SUPPORTED_CIPHER_SUITES)
    }

    /// With [`HandshakeConfig::cert_signature_schemes`] set, refuse a peer
    /// chain that needs a signature scheme outside it (RFC 8446 §4.2.3: we
    /// told the peer what we could accept, so a chain needing anything else
    /// is not a usable one). No list configured: no check, as before.
    fn peer_chain_schemes_ok<S: TlsEventSink>(&mut self, sink: &mut S, whose: &str) -> bool {
        let Some(allowed) = self.config.cert_signature_schemes.as_deref() else {
            return true;
        };
        match crate::crypto::x509::chain_scheme_not_offered(&self.peer_certs, allowed) {
            Some(scheme) => {
                self.fail(
                    sink,
                    AlertDescription::BadCertificate,
                    &format!("{whose} certificate chain is signed with scheme 0x{scheme:04x}, outside signature_algorithms_cert"),
                );
                false
            }
            None => true,
        }
    }

    fn effective_signature_schemes(&self) -> &[u16] {
        self.config.signature_schemes.as_deref().unwrap_or(SUPPORTED_SIGNATURE_SCHEMES)
    }

    fn resolved_key_log(&self) -> Option<Arc<dyn super::KeyLog>> {
        // FIPS mode: key logging records nothing, whatever is attached.
        if self.config.fips {
            return None;
        }
        self.config.key_log.clone().or_else(super::default_key_log)
    }

    fn key_log_client_random(&self) -> Option<[u8; 32]> {
        match self.config.role {
            HandshakeRole::Client => self.client_hello_random,
            HandshakeRole::Server => self.peer_client_hello_random,
        }
    }

    fn log_traffic_secret(&self, label: &str, secret: &[u8]) {
        if let Some(log) = self.resolved_key_log() {
            if let Some(random) = self.key_log_client_random() {
                log.log(label, &random, secret);
            }
        }
    }

    fn log_application_traffic_update(&mut self, direction: super::sink::KeyUpdateDirection, secret: &[u8]) {
        let label = match (self.config.role, direction) {
            (HandshakeRole::Client, super::sink::KeyUpdateDirection::Write)
            | (HandshakeRole::Server, super::sink::KeyUpdateDirection::Read) => {
                let n = self.client_traffic_log_generation;
                self.client_traffic_log_generation = n + 1;
                super::key_log::labels::client_traffic_secret(n)
            }
            (HandshakeRole::Client, super::sink::KeyUpdateDirection::Read)
            | (HandshakeRole::Server, super::sink::KeyUpdateDirection::Write) => {
                let n = self.server_traffic_log_generation;
                self.server_traffic_log_generation = n + 1;
                super::key_log::labels::server_traffic_secret(n)
            }
        };
        self.log_traffic_secret(&label, secret);
    }

    fn finish<S: TlsEventSink>(&mut self, sink: &mut S) {
        if self.state == State::Complete {
            return;
        }
        let app = self.application_traffic.take();
        let hs = self.handshake_traffic.take();
        let (client_hs, server_hs) = match hs {
            Some(t) => (t.client, t.server),
            None => {
                self.fail(sink, AlertDescription::InternalError, "handshake traffic missing at completion");
                return;
            }
        };
        let sni = match self.config.role {
            HandshakeRole::Server => self.peer_server_name.clone(),
            HandshakeRole::Client => self.config.server_name.clone(),
        };
        let aead = self.negotiated_aead.expect("cipher suite negotiated before completion");
        let mut info = SecurityInfo::secure(
            self.negotiated_alpn
                .clone()
                .or_else(|| self.config.alpn.first().cloned()),
            Some(self.config.mode.protocol_name().to_string()),
            Some(aead.name().to_string()),
        )
        .with_sni(sni);
        if self.config.role == HandshakeRole::Server {
            if let Some(leaf) = self.peer_certs.first() {
                info = info
                    .with_peer_certificate_fingerprint(Some(crate::crypto::sha256_fingerprint_hex(leaf)))
                    .with_peer_certificate_chain(Some(self.peer_certs.clone()));
            }
        }
        if let Some(a) = app.as_ref() {
            sink.application_traffic_keys_ready(aead, a.client, a.server);
            self.log_traffic_secret(
                &super::key_log::labels::client_traffic_secret(0),
                a.client.as_bytes(),
            );
            self.log_traffic_secret(
                &super::key_log::labels::server_traffic_secret(0),
                a.server.as_bytes(),
            );
            self.client_traffic_log_generation = 1;
            self.server_traffic_log_generation = 1;
            if let (Some(th), Some(shared)) = (self.app_traffic_transcript_hash, self.shared_secret.as_ref()) {
                let psk = if self.resumed { self.psk.as_ref() } else { None };
                let dtls = self.config.mode == HandshakeMode::Dtls;
                let exporter = derive_exporter_master_secret(self.hash, psk, shared, &th, dtls);
                self.log_traffic_secret(super::key_log::labels::EXPORTER_SECRET, exporter.as_bytes());
            }
            let (own, peer) = match self.config.role {
                HandshakeRole::Client => (a.client, a.server),
                HandshakeRole::Server => (a.server, a.client),
            };
            self.own_app_secret = Some(own);
            self.peer_app_secret = Some(peer);
        }
        let early = self.early_client_secret;
        let quic = match self.config.mode {
            HandshakeMode::Quic => Some(QuicSecrets {
                aead,
                client_handshake_traffic_secret: client_hs,
                server_handshake_traffic_secret: server_hs,
                client_application_traffic_secret: app.as_ref().map(|a| a.client),
                server_application_traffic_secret: app.as_ref().map(|a| a.server),
                client_early_traffic_secret: early,
            }),
            HandshakeMode::TcpRecordLayer | HandshakeMode::Dtls => None,
        };
        self.state = State::Complete;
        sink.handshake_complete(info, quic);

        // Server: mint NewSessionTicket on 1-RTT CRYPTO after handshake_complete,
        // for a client that said it can use one (RFC 8446 section 4.2.9).
        if self.config.role == HandshakeRole::Server && self.peer_offers_psk_dhe_ke {
            if let (Some(key), Some(rms)) = (self.config.ticket_key, self.resumption_master) {
                let max_early = if self.config.enable_early_data {
                    if self.config.max_early_data_size == 0 {
                        u32::MAX
                    } else {
                        self.config.max_early_data_size
                    }
                } else {
                    0
                };
                // RFC 9001 section 4.6.1: over QUIC the extension is always
                // 0xffffffff (the sealed ticket keeps the real limit), and
                // strict clients (quic-go, xquic) discard a ticket that
                // carries anything else.
                let advertised_early = if max_early != 0 && self.config.mode == HandshakeMode::Quic {
                    u32::MAX
                } else {
                    max_early
                };
                let alpn = self
                    .negotiated_alpn
                    .as_deref()
                    .or_else(|| self.config.alpn.first().map(|a| a.as_ref()))
                    .unwrap_or(b"h3");
                let remembered = self
                    .config
                    .local_transport_parameters
                    .as_deref()
                    .and_then(RememberedTransportLimits::decode_from_tp_blob)
                    .or(Some(RememberedTransportLimits::default_missing()));
                if let Some((msg, _)) = mint_new_session_ticket(
                    key.current(),
                    &rms,
                    max_early,
                    advertised_early,
                    alpn,
                    remembered,
                    self.config.mode == HandshakeMode::Dtls,
                ) {
                    // NST is post-handshake: do not add to the handshake transcript used
                    // for Finished; emit as raw CRYPTO only.
                    let wire = msg.encode();
                    sink.handshake_data_ready(&wire);
                }
            }
        }
    }

    /// The `record_size_limit` (RFC 8449) a *client* offers in its
    /// ClientHello: configured, valid for this transport (QUIC has no record
    /// layer), and clamped to the extension's bounds. `None` offers nothing.
    fn offered_record_size_limit(&self) -> Option<u16> {
        if self.config.mode == HandshakeMode::Quic || self.config.role != HandshakeRole::Client {
            return None;
        }
        self.config
            .record_size_limit
            .map(|l| l.clamp(MIN_RECORD_SIZE_LIMIT, MAX_RECORD_SIZE_LIMIT_13))
    }

    /// What a *server* answers with: its configured limit, or the protocol
    /// maximum (no restriction on what it receives) when none is configured.
    fn reply_record_size_limit(&self) -> u16 {
        self.config
            .record_size_limit
            .map_or(MAX_RECORD_SIZE_LIMIT_13, |l| l.clamp(MIN_RECORD_SIZE_LIMIT, MAX_RECORD_SIZE_LIMIT_13))
    }

    /// Set the ALPN protocol names (RFC 7301), as [`HandshakeConfig::alpn`]
    /// does. Only possible before the handshake has started; returns whether
    /// it took effect.
    pub fn set_alpn(&mut self, protocols: Vec<Bytes>) -> bool {
        if self.state != State::Initial {
            return false;
        }
        self.config.alpn = protocols;
        true
    }

    /// Hold this engine to the FIPS profile (see
    /// [`HandshakeConfig::with_fips_profile`]). Only possible before the
    /// handshake has started; the config is left untouched on error.
    pub fn set_fips(&mut self) -> Result<(), super::fips::FipsProfileError> {
        if self.state != State::Initial {
            return Err(super::fips::FipsProfileError::too_late());
        }
        self.config = self.config.clone().with_fips_profile()?;
        Ok(())
    }

    /// Set the client's Encrypted Client Hello configuration, as
    /// [`HandshakeConfig::ech_client`] does. Only possible before the
    /// handshake has started; returns whether it took effect.
    pub fn set_ech_client(&mut self, config: Option<super::ech::EchClientConfig>) -> bool {
        if self.state != State::Initial || (self.config.fips && config.is_some()) {
            return false;
        }
        self.config.ech_client = config;
        true
    }

    /// Set the server's Encrypted Client Hello keys, as
    /// [`HandshakeConfig::ech_server`] does. Only possible before the
    /// handshake has started; returns whether it took effect.
    pub fn set_ech_server(&mut self, config: Option<Arc<super::ech::EchServerConfig>>) -> bool {
        if self.state != State::Initial || (self.config.fips && config.is_some()) {
            return false;
        }
        self.config.ech_server = config;
        true
    }

    /// Set the `record_size_limit` (RFC 8449) to advertise, as
    /// [`HandshakeConfig::record_size_limit`] does. Only possible before the
    /// handshake has started; returns whether it took effect.
    pub fn set_record_size_limit(&mut self, limit: Option<u16>) -> bool {
        if self.state != State::Initial {
            return false;
        }
        self.config.record_size_limit = limit;
        true
    }

    /// The limits in force, once `record_size_limit` (RFC 8449) has been
    /// negotiated; `None` before that, or if either side left it out.
    pub fn record_size_limits(&self) -> Option<RecordSizeLimits> {
        self.record_size_limits
    }

    /// Server: read the ClientHello's `record_size_limit`. `Ok(Some(peer))`
    /// when the client sent a valid value (so it is honoured and answered),
    /// `Ok(None)` when it sent none (or on QUIC), `Err(())` after failing the
    /// handshake over a malformed or illegal value.
    ///
    /// The server always honours the extension when a client sends it, whether
    /// or not the operator configured a limit of its own: the extension exists
    /// for clients that cannot buffer full-size records, and a server that
    /// ignored it would send them records they must reject (RFC 8449 §4).
    fn client_record_size_limit<S: TlsEventSink>(
        &mut self,
        ch: &super::handshake::ParsedClientHello,
        sink: &mut S,
    ) -> Result<Option<u16>, ()> {
        let Some(raw) = ch.record_size_limit.as_ref() else {
            return Ok(None);
        };
        if self.config.mode == HandshakeMode::Quic {
            return Ok(None);
        }
        let Some(value) = decode_record_size_limit(raw) else {
            self.fail(sink, AlertDescription::DecodeError, "malformed record_size_limit extension");
            return Err(());
        };
        if value < MIN_RECORD_SIZE_LIMIT {
            // RFC 8449 §4: a value below 64 is a fatal illegal_parameter.
            self.fail(sink, AlertDescription::IllegalParameter, "record_size_limit below 64");
            return Err(());
        }
        // A client may advertise more than TLS 1.3 can carry (it could not know
        // which version we would pick), which a server must accept (RFC 8449
        // §4); what we send is capped at the protocol maximum regardless.
        Ok(Some(value.min(MAX_RECORD_SIZE_LIMIT_13)))
    }

    /// Client: read the server's `record_size_limit` from EncryptedExtensions.
    /// `false` after failing the handshake.
    fn on_server_record_size_limit<S: TlsEventSink>(&mut self, raw: &Bytes, sink: &mut S) -> bool {
        let Some(local) = self.offered_record_size_limit() else {
            // RFC 8446 §4.2: an extension the client did not offer is
            // `unsupported_extension` (and QUIC never offers this one).
            self.fail(sink, AlertDescription::UnsupportedExtension, "server sent record_size_limit the client never offered");
            return false;
        };
        let Some(value) = decode_record_size_limit(raw) else {
            self.fail(sink, AlertDescription::DecodeError, "malformed record_size_limit extension");
            return false;
        };
        if value < MIN_RECORD_SIZE_LIMIT {
            self.fail(sink, AlertDescription::IllegalParameter, "record_size_limit below 64");
            return false;
        }
        // RFC 8449 §4 lets a client abort on a value above the protocol
        // maximum; it is harmless to clamp instead, since what we send never
        // exceeds that maximum anyway.
        let limits = RecordSizeLimits { send: value.min(MAX_RECORD_SIZE_LIMIT_13), receive: local };
        self.record_size_limits = Some(limits);
        sink.record_size_limit_negotiated(limits);
        true
    }

    fn fail<S: TlsEventSink>(&mut self, sink: &mut S, alert: AlertDescription, msg: &str) {
        if self.state != State::Failed {
            self.state = State::Failed;
            sink.protocol_error(TlsProtocolError::new(alert, msg));
        }
    }
}

/// Codec seam: forwards parse events into a [`MessageCollector`], then dispatches
/// assembled messages to [`HandshakeEngine::handle_parsed`].
struct EngineCodecBridge<'a, S: TlsEventSink> {
    engine: &'a mut HandshakeEngine,
    sink: &'a mut S,
    collector: MessageCollector,
    stop: bool,
}

impl<S: TlsEventSink> HandshakeEvents for EngineCodecBridge<'_, S> {
    fn should_stop(&self) -> bool {
        self.stop || self.engine.verify_pending
    }

    fn message_begin(&mut self, msg_type: HandshakeType) {
        self.collector.message_begin(msg_type);
    }

    fn legacy_version(&mut self, version: u16) {
        self.collector.legacy_version(version);
    }

    fn random(&mut self, value: &[u8; 32]) {
        self.collector.random(value);
    }

    fn session_id(&mut self, value: &[u8]) {
        self.collector.session_id(value);
    }

    fn cipher_suite_offered(&mut self, suite: u16) {
        self.collector.cipher_suite_offered(suite);
    }

    fn cipher_suite_selected(&mut self, suite: u16) {
        self.collector.cipher_suite_selected(suite);
    }

    fn compression_method(&mut self, method: u8) {
        self.collector.compression_method(method);
    }

    fn supported_group(&mut self, group: u16) {
        self.collector.supported_group(group);
    }

    fn key_share(&mut self, group: u16, share: &[u8]) {
        self.collector.key_share(group, share);
    }

    fn alpn_protocol(&mut self, proto: &[u8]) {
        self.collector.alpn_protocol(proto);
    }

    fn server_name(&mut self, host: &str) {
        self.collector.server_name(host);
    }

    fn transport_parameters(&mut self, params: &[u8]) {
        self.collector.transport_parameters(params);
    }

    fn early_data(&mut self) {
        self.collector.early_data();
    }

    fn psk_key_exchange_modes(&mut self, modes: &[u8]) {
        self.collector.psk_key_exchange_modes(modes);
    }

    fn psk_identity(&mut self, identity: &[u8], obfuscated_ticket_age: u32) {
        self.collector.psk_identity(identity, obfuscated_ticket_age);
    }

    fn psk_binder(&mut self, binder: &[u8]) {
        self.collector.psk_binder(binder);
    }

    fn psk_selected_identity(&mut self, index: u16) {
        self.collector.psk_selected_identity(index);
    }

    fn hello_retry_request(&mut self) {
        self.collector.hello_retry_request();
    }

    fn cookie(&mut self, data: &[u8]) {
        self.collector.cookie(data);
    }

    fn new_session_ticket(
        &mut self,
        lifetime: u32,
        age_add: u32,
        nonce: &[u8],
        ticket: &[u8],
        max_early_data: u32,
    ) {
        self.collector
            .new_session_ticket(lifetime, age_add, nonce, ticket, max_early_data);
    }

    fn extension(&mut self, ext_type: u16, data: &[u8]) {
        self.collector.extension(ext_type, data);
    }

    fn certificate_request_context(&mut self, ctx: &[u8]) {
        self.collector.certificate_request_context(ctx);
    }

    fn certificate_entry(&mut self, der: &[u8]) {
        self.collector.certificate_entry(der);
    }

    fn certificate_verify(&mut self, scheme: u16, signature: &[u8]) {
        self.collector.certificate_verify(scheme, signature);
    }

    fn finished_verify_data(&mut self, data: &[u8]) {
        self.collector.finished_verify_data(data);
    }

    fn key_update_request(&mut self, kind: u8) {
        self.collector.key_update_request(kind);
    }

    fn message_end(&mut self, msg_type: HandshakeType, wire: Bytes) {
        if self.stop {
            return;
        }
        let Some(parsed) = self.collector.take_parsed(msg_type) else {
            self.engine.fail(
                self.sink,
                AlertDescription::DecodeError,
                match msg_type {
                    HandshakeType::Certificate => "invalid Certificate message",
                    HandshakeType::CertificateVerify => "invalid CertificateVerify message",
                    HandshakeType::Finished => "invalid Finished message",
                    HandshakeType::KeyUpdate => "invalid KeyUpdate message",
                    other => {
                        let _ = other;
                        "invalid handshake message"
                    }
                },
            );
            self.stop = true;
            return;
        };
        if !self.engine.handle_parsed(msg_type, parsed, wire, self.sink) {
            self.stop = true;
        }
    }

    fn parse_error(&mut self, detail: &'static str) {
        self.engine.fail(self.sink, AlertDescription::DecodeError, detail);
        self.stop = true;
    }

    fn certificate_compression_error(&mut self, err: super::handshake::cert_compression::CertCompressionError) {
        use super::handshake::cert_compression::CertCompressionError as E;
        // RFC 8879 §4: an unknown/unoffered algorithm is `illegal_parameter`,
        // a body that won't decompress to the declared length `bad_certificate`.
        let alert = match err {
            E::Unsolicited | E::UnsupportedAlgorithm => AlertDescription::IllegalParameter,
            E::Malformed => AlertDescription::DecodeError,
            E::BadDeclaredLength | E::Corrupt | E::LengthMismatch => AlertDescription::BadCertificate,
        };
        self.engine.fail(self.sink, alert, err.detail());
        self.stop = true;
    }
}

/// RFC 7301 §3.2: the first of the server's own preferences that the client
/// also offered — `None` (not a unilateral server pick) when the client
/// offered no ALPN extension at all, or none of its offers matched.
pub(crate) fn pick_alpn(client: &[Bytes], server: &[Bytes]) -> Option<Bytes> {
    server.iter().find(|s| client.contains(s)).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::handshake::DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS;
    use super::super::handshake::transport_params::encode_initial_max_data;
    use super::super::handshake::messages::HELLO_RETRY_REQUEST_RANDOM;
    use bytes::BytesMut;
    use crate::tls::sink::{TlsEventSink, VerifyRequest, VerifyResult};

    #[derive(Default)]
    struct RecordingSink {
        events: Vec<String>,
        outbound: Vec<Bytes>,
        quic: Option<QuicSecrets>,
        peer_tp: Option<Bytes>,
        negotiated_group: Option<u16>,
        early_keys: Option<TrafficSecret>,
        early_data_accepted: Option<bool>,
        info: Option<SecurityInfo>,
        negotiated_aead: Option<Tls13Aead>,
        record_limits: Option<RecordSizeLimits>,
        alerts: Vec<AlertDescription>,
    }

    impl TlsEventSink for RecordingSink {
        fn handshake_data_ready(&mut self, data: &[u8]) {
            self.events.push(format!("outbound {} bytes", data.len()));
            self.outbound.push(Bytes::copy_from_slice(data));
        }
        fn handshake_complete(&mut self, info: SecurityInfo, quic: Option<QuicSecrets>) {
            self.events.push("handshake_complete".into());
            self.quic = quic;
            self.info = Some(info);
        }
        fn verification_requested(&mut self, req: VerifyRequest) {
            self.events
                .push(format!("verification_requested id={}", req.id));
        }
        fn peer_transport_parameters(&mut self, params: &[u8]) {
            self.peer_tp = Some(Bytes::copy_from_slice(params));
            self.events.push(format!("peer_tp {} bytes", params.len()));
        }
        fn quic_handshake_keys_ready(&mut self, aead: Tls13Aead, _client: TrafficSecret, _server: TrafficSecret) {
            self.negotiated_aead = Some(aead);
            self.events.push("handshake_keys".into());
        }
        fn quic_early_keys_ready(&mut self, aead: Tls13Aead, client_early: TrafficSecret) {
            self.negotiated_aead = Some(aead);
            self.early_keys = Some(client_early);
            self.events.push("early_keys".into());
        }
        fn application_traffic_keys_ready(&mut self, aead: Tls13Aead, _client: TrafficSecret, _server: TrafficSecret) {
            self.negotiated_aead = Some(aead);
        }
        fn early_data_accepted(&mut self, accepted: bool) {
            self.early_data_accepted = Some(accepted);
            self.events
                .push(format!("early_data_accepted={accepted}"));
        }
        fn key_exchange_group_negotiated(&mut self, group: u16) {
            self.negotiated_group = Some(group);
            self.events
                .push(format!("negotiated_group=0x{group:04x}"));
        }
        fn record_size_limit_negotiated(&mut self, limits: RecordSizeLimits) {
            self.record_limits = Some(limits);
            self.events.push(format!("record_size_limit send={} receive={}", limits.send, limits.receive));
        }
        fn protocol_error(&mut self, err: TlsProtocolError) {
            self.alerts.push(err.alert);
            self.events.push(format!("protocol_error: {}", err.message));
        }
        fn timeout(&mut self, _kind: super::super::sink::TlsTimerKind) {}
        fn peer_closed(&mut self) {
            self.events.push("peer_closed".into());
        }
    }

    fn test_server_credentials() -> ServerCredentials {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        ServerCredentials {
            cert_chain: vec![Bytes::copy_from_slice(cert.der())],
            signing_key_pkcs8: Bytes::from(key_pair.serialize_der()),
        }
    }

    fn take_outbound(sink: &mut RecordingSink) -> Vec<Bytes> {
        std::mem::take(&mut sink.outbound)
    }

    fn relay_server(server: &mut HandshakeEngine, outbound: Vec<Bytes>, sink: &mut RecordingSink) {
        for chunk in outbound {
            let mut input = chunk.as_ref();
            server.feed_handshake_data(&mut input, sink);
        }
    }

    fn relay_client(client: &mut HandshakeEngine, outbound: Vec<Bytes>, sink: &mut RecordingSink) {
        for chunk in outbound {
            let mut input = chunk.as_ref();
            client.feed_handshake_data(&mut input, sink);
        }
    }

    fn run_loopback(client_cfg: HandshakeConfig, server_cfg: HandshakeConfig) -> RecordingSink {
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        assert!(client.is_complete(), "client: {:?}", sink.events);
        assert!(server.is_complete(), "server: {:?}", sink.events);
        sink
    }

    fn client_config_with_trust(creds: &ServerCredentials, kx: KxPolicy, tp: Option<Bytes>) -> HandshakeConfig {
        let mut trust = TrustStore::new();
        trust.add_anchor(creds.cert_chain[0].clone());
        HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Quic,
            alpn: vec![Bytes::from_static(b"h3")],
            server_name: Some("localhost".into()),
            server: None,
            kx_policy: kx,
            local_transport_parameters: tp,
            trust_store: Some(trust),
            verify_override: None,
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        }
    }

    /// `[leaf, ca]` credentials: an ECDSA P-256 leaf issued by an Ed25519 CA,
    /// so the leaf's certificate signature scheme is `ed25519` (0x0807).
    fn ca_issued_server_credentials() -> ServerCredentials {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();
        ServerCredentials {
            cert_chain: vec![Bytes::copy_from_slice(leaf.der()), Bytes::copy_from_slice(ca.der())],
            signing_key_pkcs8: Bytes::from(leaf_key.serialize_der()),
        }
    }

    /// Feed a server the client's first flight after rewriting its
    /// `signature_algorithms_cert` to `offered` (`None` = untouched);
    /// returns the server's sink.
    fn server_reply_to_client_offering(
        creds: ServerCredentials,
        offered: Option<&[u16]>,
    ) -> RecordingSink {
        let mut client_sink = RecordingSink::default();
        let mut client = HandshakeEngine::new(client_config_with_trust(&creds, KxPolicy::classical_only(), None));
        client.start(&mut client_sink);
        let mut server = HandshakeEngine::new(server_config_for(creds, KxPolicy::classical_only()));
        let mut server_sink = RecordingSink::default();
        for chunk in take_outbound(&mut client_sink) {
            let chunk = match offered {
                Some(schemes) => Bytes::from(super::super::handshake::messages::rewrite_client_hello_sig_algs_cert(&chunk, schemes)),
                None => chunk,
            };
            let mut input = chunk.as_ref();
            server.feed_handshake_data(&mut input, &mut server_sink);
        }
        server_sink
    }

    fn protocol_errors(sink: &RecordingSink) -> Vec<&String> {
        sink.events.iter().filter(|e| e.starts_with("protocol_error")).collect()
    }

    /// RFC 8446 §4.2.3: a client that lists the certificate signature
    /// algorithms it can verify must not be sent a chain that needs one it
    /// didn't list.
    #[test]
    fn server_rejects_chain_needing_a_scheme_the_client_did_not_offer() {
        // The leaf is signed with ed25519; the client offers only ECDSA.
        let sink = server_reply_to_client_offering(ca_issued_server_credentials(), Some(&[0x0403, 0x0503]));
        let errs = protocol_errors(&sink);
        assert_eq!(errs.len(), 1, "{:?}", sink.events);
        assert!(errs[0].contains("signature_algorithms_cert"), "{errs:?}");
        assert!(sink.alerts.contains(&AlertDescription::HandshakeFailure), "{:?}", sink.alerts);
    }

    #[test]
    fn server_sends_chain_when_client_offers_the_scheme_it_needs() {
        let sink = server_reply_to_client_offering(ca_issued_server_credentials(), Some(&[0x0807]));
        assert!(protocol_errors(&sink).is_empty(), "{:?}", sink.events);
        let sink = server_reply_to_client_offering(ca_issued_server_credentials(), None);
        assert!(protocol_errors(&sink).is_empty(), "{:?}", sink.events);
    }

    /// A self-signed certificate's signature is never verified (§4.2.3), so
    /// the client's list can't rule it out.
    #[test]
    fn server_ignores_client_scheme_list_for_a_self_signed_chain() {
        let sink = server_reply_to_client_offering(test_server_credentials(), Some(&[0x0403]));
        assert!(protocol_errors(&sink).is_empty(), "{:?}", sink.events);
    }

    /// Self-signed Ed25519 credentials whose certificate carries a ~40 KiB
    /// pseudo-random extension: the size (and incompressibility) of a
    /// post-quantum chain, several TLS records long.
    fn pq_sized_server_credentials() -> ServerCredentials {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let mut filler = vec![0u8; 40_000];
        getrandom(&mut filler[..20_000]).unwrap(); // half random, half repetitive
        let mut content = vec![0x04];
        content.extend_from_slice(&[0x82, (filler.len() >> 8) as u8, filler.len() as u8]);
        content.extend_from_slice(&filler);
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 55555, 1], content));
        let cert = params.self_signed(&key_pair).unwrap();
        ServerCredentials {
            cert_chain: vec![Bytes::copy_from_slice(cert.der())],
            signing_key_pkcs8: Bytes::from(key_pair.serialize_der()),
        }
    }

    /// Drive a QUIC-mode handshake, feeding the client the server flight in
    /// `chunk` byte slices. Returns (server flight wire chunks, client done).
    fn compression_loopback(client_on: bool, server_on: bool, chunk: usize) -> (Vec<Bytes>, bool, bool) {
        let creds = pq_sized_server_credentials();
        let mut client_cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        client_cfg.certificate_compression = client_on;
        let mut server_cfg = server_config_for(creds, KxPolicy::classical_only());
        server_cfg.certificate_compression = server_on;
        let mut client = HandshakeEngine::new(client_cfg);
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client_sink = RecordingSink::default();
        let mut server_sink = RecordingSink::default();
        client.start(&mut client_sink);
        relay_server(&mut server, take_outbound(&mut client_sink), &mut server_sink);
        let flight = take_outbound(&mut server_sink);
        for msg in &flight {
            for piece in msg.chunks(chunk) {
                let mut input = piece;
                client.feed_handshake_data(&mut input, &mut client_sink);
            }
        }
        relay_server(&mut server, take_outbound(&mut client_sink), &mut server_sink);
        (flight, client.is_complete(), server.is_complete())
    }

    /// The handshake message types in a server flight (each chunk is one
    /// whole handshake message).
    fn message_types(flight: &[Bytes]) -> Vec<u8> {
        flight.iter().map(|m| m[0]).collect()
    }

    /// RFC 8879: a client that offers Brotli gets a `CompressedCertificate`
    /// (type 25) instead of `Certificate` (11), the handshake still
    /// completes (so the transcript hash covers the compressed form on both
    /// sides), and the flight is smaller.
    #[test]
    fn server_compresses_a_pq_sized_chain_for_a_client_that_offers_brotli() {
        let (plain, c1, s1) = compression_loopback(false, true, usize::MAX);
        assert!(c1 && s1, "baseline handshake");
        assert!(message_types(&plain).contains(&11) && !message_types(&plain).contains(&25));

        let (compressed, c2, s2) = compression_loopback(true, true, usize::MAX);
        assert!(c2 && s2, "handshake with certificate compression");
        let types = message_types(&compressed);
        assert!(types.contains(&25) && !types.contains(&11), "{types:?}");
        let total = |f: &[Bytes]| f.iter().map(|m| m.len()).sum::<usize>();
        assert!(total(&compressed) < total(&plain), "{} !< {}", total(&compressed), total(&plain));
    }

    /// The client inflates while the compressed message is still trickling
    /// in: 7-byte deliveries of a multi-record-sized flight still complete.
    #[test]
    fn client_completes_when_the_compressed_certificate_arrives_in_tiny_pieces() {
        let (flight, client_done, server_done) = compression_loopback(true, true, 7);
        assert!(message_types(&flight).contains(&25));
        assert!(client_done && server_done);
    }

    #[test]
    fn server_does_not_compress_unless_the_client_offered_it() {
        let (flight, c, s) = compression_loopback(false, true, usize::MAX);
        assert!(c && s);
        assert!(!message_types(&flight).contains(&25));
    }

    #[test]
    fn server_with_compression_disabled_sends_a_plain_certificate() {
        let (flight, c, s) = compression_loopback(true, false, usize::MAX);
        assert!(c && s);
        assert!(!message_types(&flight).contains(&25));
    }

    /// A client that never offered the extension must refuse a
    /// `CompressedCertificate` (RFC 8879 §4) with `illegal_parameter`.
    #[test]
    fn client_that_did_not_offer_compression_rejects_a_compressed_certificate() {
        let creds = pq_sized_server_credentials();
        let mut client_cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        client_cfg.certificate_compression = true;
        let mut server = HandshakeEngine::new(server_config_for(creds.clone(), KxPolicy::classical_only()));
        let mut off_cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        off_cfg.certificate_compression = false;
        // Same ClientHello offer as an enabled client, so the server compresses...
        let mut on_client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();
        on_client.start(&mut sink);
        let hello = take_outbound(&mut sink);
        let mut server_sink = RecordingSink::default();
        relay_server(&mut server, hello, &mut server_sink);
        let flight = take_outbound(&mut server_sink);
        assert!(message_types(&flight).contains(&25));
        // ...but a client configured off (which would never have offered) refuses it.
        let mut off_client = HandshakeEngine::new(off_cfg);
        let mut off_sink = RecordingSink::default();
        off_client.start(&mut off_sink);
        let _ = take_outbound(&mut off_sink);
        relay_client(&mut off_client, flight, &mut off_sink);
        assert!(!off_client.is_complete());
        assert!(off_sink.alerts.contains(&AlertDescription::IllegalParameter), "{:?} {:?}", off_sink.alerts, off_sink.events);
    }

    fn ml_dsa_credentials(level: crate::crypto::signature::MlDsaLevel) -> ServerCredentials {
        let id = crate::crypto::x509::generate_ml_dsa_self_signed(&["localhost"], level).unwrap();
        ServerCredentials { cert_chain: vec![id.cert_der], signing_key_pkcs8: id.pkcs8_der }
    }

    /// TLS 1.3 handshake whose server authenticates with an ML-DSA
    /// certificate and `CertificateVerify` - the chain and the handshake
    /// signature are both post-quantum - at every parameter set.
    #[test]
    fn full_1rtt_loopback_with_ml_dsa_server_credentials() {
        for level in crate::crypto::signature::MlDsaLevel::ALL {
            let creds = ml_dsa_credentials(level);
            let sink = run_loopback(
                client_config_with_trust(&creds, KxPolicy::classical_only(), None),
                server_config_for(creds, KxPolicy::classical_only()),
            );
            assert!(sink.events.iter().any(|e| e == "handshake_complete"), "{level:?}: {:?}", sink.events);
        }
    }

    /// Client authentication with an ML-DSA client certificate, too.
    #[test]
    fn mtls_with_ml_dsa_client_certificate() {
        use crate::crypto::signature::MlDsaLevel;
        let server_creds = ml_dsa_credentials(MlDsaLevel::MlDsa65);
        let client_creds = ml_dsa_credentials(MlDsaLevel::MlDsa44);
        let client_cfg = client_config_with_cert(&server_creds, client_creds.clone());
        let server_cfg = server_config_requiring_client_cert(server_creds, &client_creds, ClientAuthPolicy::Require);
        let sink = run_loopback(client_cfg, server_cfg);
        assert!(sink.events.iter().any(|e| e == "handshake_complete"), "{:?}", sink.events);
    }

    #[test]
    fn client_start_emits_client_hello() {
        let mut engine = HandshakeEngine::new(HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Quic,
            alpn: vec![Bytes::from_static(b"h3")],
            server_name: Some("example.com".into()),
            server: None,
            kx_policy: KxPolicy::classical_only(),
            local_transport_parameters: None,
            trust_store: None,
            verify_override: None,
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        });
        let mut sink = RecordingSink::default();
        engine.start(&mut sink);
        assert_eq!(sink.events.len(), 1);
        assert!(sink.outbound[0].len() > 40);
    }

    /// RFC 9001 §4.6 forbids `KeyUpdate` over QUIC entirely (QUIC has its
    /// own separate packet-level key update) — both the receive side and
    /// the caller-initiated `request_key_update` API must refuse it.
    #[test]
    fn key_update_is_rejected_over_quic() {
        let creds = test_server_credentials();
        let client_cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        let server_cfg = server_config_for(creds, KxPolicy::classical_only());
        let mut client = HandshakeEngine::new(client_cfg);
        let mut server = HandshakeEngine::new(server_cfg);
        let mut sink_c = RecordingSink::default();
        let mut sink_s = RecordingSink::default();
        client.start(&mut sink_c);
        relay_server(&mut server, take_outbound(&mut sink_c), &mut sink_s);
        relay_client(&mut client, take_outbound(&mut sink_s), &mut sink_c);
        relay_server(&mut server, take_outbound(&mut sink_c), &mut sink_s);
        assert!(client.is_complete() && server.is_complete());

        assert!(!server.request_key_update(&mut sink_s, false), "caller-initiated API must refuse on QUIC");

        let wire = build_key_update(key_update_request::NOT_REQUESTED).encode();
        let mut input = wire.as_ref();
        server.feed_handshake_data(&mut input, &mut sink_s);
        assert!(
            sink_s.events.iter().any(|e| e.contains("protocol_error") && e.contains("QUIC")),
            "{:?}",
            sink_s.events
        );
    }

    fn tcp_configs(creds: ServerCredentials) -> (HandshakeConfig, HandshakeConfig) {
        let mut trust = TrustStore::new();
        trust.add_anchor(creds.cert_chain[0].clone());
        let client = HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::TcpRecordLayer,
            alpn: vec![Bytes::from_static(b"test")],
            server_name: Some("localhost".into()),
            server: None,
            kx_policy: KxPolicy::classical_only(),
            local_transport_parameters: None,
            trust_store: Some(trust),
            verify_override: None,
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        };
        let server = HandshakeConfig {
            role: HandshakeRole::Server,
            mode: HandshakeMode::TcpRecordLayer,
            alpn: vec![Bytes::from_static(b"test")],
            server_name: None,
            server: Some(creds),
            kx_policy: KxPolicy::classical_only(),
            local_transport_parameters: None,
            trust_store: None,
            verify_override: None,
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        };
        (client, server)
    }

    /// RFC 8446 doesn't define any `KeyUpdateRequest` value beyond 0/1.
    #[test]
    fn key_update_with_malformed_kind_is_rejected() {
        let (client_cfg, server_cfg) = tcp_configs(test_server_credentials());
        let mut client = HandshakeEngine::new(client_cfg);
        let mut server = HandshakeEngine::new(server_cfg);
        let mut sink_c = RecordingSink::default();
        let mut sink_s = RecordingSink::default();
        client.start(&mut sink_c);
        relay_server(&mut server, take_outbound(&mut sink_c), &mut sink_s);
        relay_client(&mut client, take_outbound(&mut sink_s), &mut sink_c);
        relay_server(&mut server, take_outbound(&mut sink_c), &mut sink_s);
        assert!(client.is_complete() && server.is_complete());

        let wire = build_key_update(2).encode(); // undefined KeyUpdateRequest value
        let mut input = wire.as_ref();
        server.feed_handshake_data(&mut input, &mut sink_s);
        assert!(
            sink_s.events.iter().any(|e| e.contains("protocol_error") && e.contains("malformed")),
            "{:?}",
            sink_s.events
        );
    }

    #[test]
    fn full_1rtt_with_early_data_mints_and_resumes() {
        use std::sync::Arc;
        let creds = test_server_credentials();
        let store = ClientTicketStore::shared();
        let mut ticket_key = [0u8; 32];
        let _ = getrandom(&mut ticket_key);
        let mut client_cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        client_cfg.enable_early_data = true;
        client_cfg.max_early_data_size = u32::MAX;
        client_cfg.ticket_store = Some(Arc::clone(&store));
        let server_cfg = HandshakeConfig {
            role: HandshakeRole::Server,
            mode: HandshakeMode::Quic,
            alpn: vec![Bytes::from_static(b"h3")],
            server_name: None,
            server: Some(creds.clone()),
            kx_policy: KxPolicy::classical_only(),
            local_transport_parameters: None,
            trust_store: None,
            verify_override: None,
            enable_early_data: true,
            max_early_data_size: u32::MAX,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: Some(TicketKeys::single(ticket_key)),
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        };
        let mut server = HandshakeEngine::new(server_cfg.clone());
        let mut client = HandshakeEngine::new(client_cfg.clone());
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        // Drain any NST from server after complete.
        let nst = take_outbound(&mut sink);
        relay_client(&mut client, nst, &mut sink);
        assert!(client.is_complete(), "{:?}", sink.events);
        assert!(server.is_complete(), "{:?}", sink.events);
        assert!(store.get("localhost").is_some(), "ticket stored");

        // Second handshake with PSK.
        let mut server2 = HandshakeEngine::new(server_cfg);
        let mut client2 = HandshakeEngine::new(client_cfg);
        let mut sink2 = RecordingSink::default();
        client2.start(&mut sink2);
        assert!(sink2.events.iter().any(|e| e.contains("outbound")), "{:?}", sink2.events);
        // early keys should have been installed
        relay_server(&mut server2, take_outbound(&mut sink2), &mut sink2);
        relay_client(&mut client2, take_outbound(&mut sink2), &mut sink2);
        relay_server(&mut server2, take_outbound(&mut sink2), &mut sink2);
        assert!(client2.is_complete(), "resume client: {:?}", sink2.events);
        assert!(server2.is_complete(), "resume server: {:?}", sink2.events);
        assert_eq!(sink2.early_data_accepted, Some(true));
    }

    /// Run a 1-RTT handshake against a server in `mode` that issues 0-RTT
    /// tickets limited to `max_early_data_size`, and return the
    /// NewSessionTicket it sent as (advertised on the wire, sealed in the
    /// ticket payload).
    fn minted_ticket_early_data(mode: HandshakeMode, max_early_data_size: u32) -> (u32, u32) {
        use super::super::handshake::collect::parse_new_session_ticket;
        use super::super::handshake::ticket::open_ticket;
        let creds = test_server_credentials();
        let mut ticket_key = [0u8; 32];
        let _ = getrandom(&mut ticket_key);
        let mut client_cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        client_cfg.mode = mode;
        let mut server_cfg = server_config_for(creds, KxPolicy::classical_only());
        server_cfg.mode = mode;
        server_cfg.enable_early_data = true;
        server_cfg.max_early_data_size = max_early_data_size;
        server_cfg.ticket_key = Some(TicketKeys::single(ticket_key));
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        assert!(server.is_complete(), "server: {:?}", sink.events);
        let nst = take_outbound(&mut sink)
            .into_iter()
            .find(|m| m.first() == Some(&(HandshakeType::NewSessionTicket as u8)))
            .expect("server must send a NewSessionTicket");
        let parsed = parse_new_session_ticket(&nst[4..]).expect("well-formed NewSessionTicket");
        let keys = TicketKeys::single(ticket_key);
        let payload = open_ticket(keys.current(), &parsed.ticket).expect("our own sealed ticket opens");
        (parsed.max_early_data, payload.max_early_data_size)
    }

    /// RFC 9001 section 4.6.1: over QUIC the `early_data` extension in a
    /// NewSessionTicket is always 0xffffffff, whatever 0-RTT limit the
    /// server applies (that stays in the sealed ticket). Strict clients
    /// (quic-go, xquic) discard a ticket carrying any other value, so a
    /// QUIC server configured with a finite limit never got 0-RTT at all.
    #[test]
    fn quic_server_advertises_unlimited_early_data_in_new_session_ticket() {
        let (advertised, sealed) = minted_ticket_early_data(HandshakeMode::Quic, 1000);
        assert_eq!(advertised, u32::MAX, "the wire value must be 0xffffffff over QUIC");
        assert_eq!(sealed, 1000, "the real limit stays in the sealed ticket");
    }

    /// Off QUIC the configured limit is what TLS 1.3 clients read, and a
    /// server with no 0-RTT keeps omitting the extension.
    #[test]
    fn tcp_server_advertises_its_configured_early_data_limit() {
        assert_eq!(minted_ticket_early_data(HandshakeMode::TcpRecordLayer, 1000), (1000, 1000));
        assert_eq!(minted_ticket_early_data(HandshakeMode::Quic, 0), (u32::MAX, u32::MAX));
    }

    /// A ticket is cached under the client's `ticket_namespace` as well as
    /// the server name, so a client in another namespace (a different QUIC
    /// version, RFC 9369 section 5) never presents it.
    #[test]
    fn a_ticket_is_only_offered_within_its_namespace() {
        let store = ClientTicketStore::shared();
        let (client_cfg, server_cfg, _key) = mint_ticket_pair(&store);
        assert!(resume_once_report_resumed(client_cfg.clone(), server_cfg.clone()), "control: same namespace resumes");
        let mut other = client_cfg;
        other.ticket_namespace = 2;
        assert!(!resume_once_report_resumed(other, server_cfg), "another namespace must not find the ticket");
    }

    fn mint_ticket_pair(
        store: &std::sync::Arc<ClientTicketStore>,
    ) -> (HandshakeConfig, HandshakeConfig, [u8; 32]) {
        let creds = test_server_credentials();
        let mut ticket_key = [0u8; 32];
        let _ = getrandom(&mut ticket_key);
        let mut client_cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        client_cfg.enable_early_data = true;
        client_cfg.max_early_data_size = u32::MAX;
        client_cfg.ticket_store = Some(std::sync::Arc::clone(store));
        let server_tp = encode_initial_max_data(2_000_000);
        let server_cfg = HandshakeConfig {
            role: HandshakeRole::Server,
            mode: HandshakeMode::Quic,
            // Both "h3" (what every caller but the ALPN-mismatch test
            // resumes with) and "hq-interop" (what that one test
            // resumes with instead of the ticket-bound protocol) are
            // accepted, so a resumption offering a *different but still
            // mutually supported* protocol doesn't trip the new RFC
            // 7301 §3.2 zero-overlap rejection this session added.
            alpn: vec![Bytes::from_static(b"h3"), Bytes::from_static(b"hq-interop")],
            server_name: None,
            server: Some(creds),
            kx_policy: KxPolicy::classical_only(),
            local_transport_parameters: Some(server_tp),
            trust_store: None,
            verify_override: None,
            enable_early_data: true,
            max_early_data_size: u32::MAX,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: Some(TicketKeys::single(ticket_key)),
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        };
        let mut server = HandshakeEngine::new(server_cfg.clone());
        let mut client = HandshakeEngine::new(client_cfg.clone());
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        assert!(store.get("localhost").is_some());
        (client_cfg, server_cfg, ticket_key)
    }

    fn resume_once(
        client_cfg: HandshakeConfig,
        server_cfg: HandshakeConfig,
    ) -> (RecordingSink, RecordingSink) {
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink_c = RecordingSink::default();
        let mut sink_s = RecordingSink::default();
        client.start(&mut sink_c);
        // Feed CH to server using server sink so we can observe early_keys.
        for chunk in take_outbound(&mut sink_c) {
            let mut input = chunk.as_ref();
            server.feed_handshake_data(&mut input, &mut sink_s);
        }
        for chunk in take_outbound(&mut sink_s) {
            let mut input = chunk.as_ref();
            client.feed_handshake_data(&mut input, &mut sink_c);
        }
        for chunk in take_outbound(&mut sink_c) {
            let mut input = chunk.as_ref();
            server.feed_handshake_data(&mut input, &mut sink_s);
        }
        assert!(client.is_complete(), "client: {:?}", sink_c.events);
        assert!(server.is_complete(), "server: {:?}", sink_s.events);
        (sink_c, sink_s)
    }

    /// Like [`resume_once`], but reports whether the server actually
    /// treated this as a resumption (PSK accepted) rather than falling
    /// back to a full handshake — [`resume_once`]'s early-data-focused
    /// signals don't distinguish the two, and [`TicketKeys`] rotation
    /// tests need exactly that distinction.
    fn resume_once_report_resumed(client_cfg: HandshakeConfig, server_cfg: HandshakeConfig) -> bool {
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink_c = RecordingSink::default();
        let mut sink_s = RecordingSink::default();
        client.start(&mut sink_c);
        for chunk in take_outbound(&mut sink_c) {
            let mut input = chunk.as_ref();
            server.feed_handshake_data(&mut input, &mut sink_s);
        }
        for chunk in take_outbound(&mut sink_s) {
            let mut input = chunk.as_ref();
            client.feed_handshake_data(&mut input, &mut sink_c);
        }
        for chunk in take_outbound(&mut sink_c) {
            let mut input = chunk.as_ref();
            server.feed_handshake_data(&mut input, &mut sink_s);
        }
        assert!(client.is_complete(), "client: {:?}", sink_c.events);
        assert!(server.is_complete(), "server: {:?}", sink_s.events);
        server.resumed
    }

    /// A ticket sealed under the key just rotated away from must still
    /// resume — that's the whole point of [`TicketKeys`] keeping one
    /// previous key around.
    #[test]
    fn resumption_succeeds_after_one_ticket_key_rotation() {
        let store = ClientTicketStore::shared();
        let (client_cfg, mut server_cfg, key_a) = mint_ticket_pair(&store);
        let mut keys = TicketKeys::single(key_a);
        let mut key_b = [0u8; 32];
        let _ = getrandom(&mut key_b);
        keys.rotate(key_b);
        server_cfg.ticket_key = Some(keys);

        assert!(
            resume_once_report_resumed(client_cfg, server_cfg),
            "a ticket sealed under the just-rotated-away key must still resume"
        );
    }

    /// Once a key is rotated away from *twice*, it's no longer in the
    /// keyring at all, and a ticket sealed under it must fall back to a
    /// full handshake rather than fail outright.
    #[test]
    fn resumption_falls_back_once_ticket_key_ages_out_of_the_keyring() {
        let store = ClientTicketStore::shared();
        let (client_cfg, mut server_cfg, key_a) = mint_ticket_pair(&store);
        let mut keys = TicketKeys::single(key_a);
        let mut key_b = [0u8; 32];
        let _ = getrandom(&mut key_b);
        keys.rotate(key_b);
        let mut key_c = [0u8; 32];
        let _ = getrandom(&mut key_c);
        keys.rotate(key_c);
        server_cfg.ticket_key = Some(keys);

        assert!(
            !resume_once_report_resumed(client_cfg, server_cfg),
            "a ticket sealed under a now-two-generations-old key must fall back to a full handshake"
        );
    }

    #[test]
    fn resume_rejects_early_when_ticket_stale_for_freshness() {
        use std::time::{Duration, Instant};
        let store = ClientTicketStore::shared();
        let (client_cfg, mut server_cfg, _) = mint_ticket_pair(&store);
        // Age beyond freshness but within lifetime.
        {
            let mut t = store.get("localhost").unwrap();
            t.received_at = Instant::now() - Duration::from_secs(60);
            store.put("localhost", t);
        }
        server_cfg.max_early_data_freshness_ms = 10_000;
        let (sink_c, sink_s) = resume_once(client_cfg, server_cfg);
        assert_eq!(sink_c.early_data_accepted, Some(false));
        assert!(sink_s.early_keys.is_none(), "server must not install early keys");
        assert!(sink_c.events.iter().any(|e| e == "handshake_complete"));
    }

    #[test]
    fn anti_replay_blocks_second_early_data() {
        use std::sync::Arc;
        let store = ClientTicketStore::shared();
        let (client_cfg, mut server_cfg, _) = mint_ticket_pair(&store);
        let ar = AntiReplay::shared_default();
        server_cfg.anti_replay = Some(Arc::clone(&ar));
        let (sink_c1, sink_s1) = resume_once(client_cfg.clone(), server_cfg.clone());
        assert_eq!(sink_c1.early_data_accepted, Some(true));
        assert!(sink_s1.early_keys.is_some());
        let (sink_c2, sink_s2) = resume_once(client_cfg, server_cfg);
        assert_eq!(sink_c2.early_data_accepted, Some(false));
        assert!(sink_s2.early_keys.is_none());
        assert!(sink_c2.events.iter().any(|e| e == "handshake_complete"));
    }

    #[test]
    fn alpn_mismatch_rejects_early_data() {
        let store = ClientTicketStore::shared();
        let (mut client_cfg, server_cfg, _) = mint_ticket_pair(&store);
        // Ticket ALPN is h3; offer a different ALPN only.
        client_cfg.alpn = vec![Bytes::from_static(b"hq-interop")];
        let (sink_c, sink_s) = resume_once(client_cfg, server_cfg);
        assert_eq!(sink_c.early_data_accepted, Some(false));
        assert!(sink_s.early_keys.is_none());
        assert!(sink_c.events.iter().any(|e| e == "handshake_complete"));
    }

    /// RFC 7301 §3.2: a server with protocols configured that gets a
    /// ClientHello offering only non-overlapping ones SHALL refuse the
    /// connection, not silently complete with no negotiated protocol.
    #[test]
    fn server_rejects_handshake_on_zero_alpn_overlap() {
        let creds = test_server_credentials();
        let mut client_cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        client_cfg.alpn = vec![Bytes::from_static(b"hq-interop")];
        let server_cfg = server_config_for(creds, KxPolicy::classical_only());
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        assert!(!server.is_complete());
        assert!(!client.is_complete());
        assert!(
            sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "{:?}",
            sink.events
        );
    }

    /// RFC 7301 §3.2: a client MUST treat a server picking a protocol it
    /// never offered as an error. Our own server can never do this (its
    /// own `pick_alpn` only chooses from the client's offered list), so
    /// this exercises the client's defensive check directly against a
    /// hand-built `EncryptedExtensions`, standing in for a misbehaving or
    /// compromised peer.
    #[test]
    fn client_rejects_alpn_the_server_never_saw_offered() {
        let creds = test_server_credentials();
        let mut client = HandshakeEngine::new(client_config_with_trust(&creds, KxPolicy::classical_only(), None));
        let mut sink = RecordingSink::default();
        let ee = super::super::handshake::ParsedEncryptedExtensions {
            alpn: Some(Bytes::from_static(b"not-offered")),
            transport_parameters: None,
            early_data: false,
            record_size_limit: None,
            ech: None,
        };
        let ok = client.on_encrypted_extensions(ee, Bytes::new(), &mut sink);
        assert!(!ok);
        assert!(
            sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "{:?}",
            sink.events
        );
    }

    #[test]
    fn resume_rejects_early_when_transport_parameters_shrink() {
        let store = ClientTicketStore::shared();
        let (client_cfg, mut server_cfg, _) = mint_ticket_pair(&store);
        // Ticket sealed with initial_max_data=2_000_000; resume with a smaller offer.
        server_cfg.local_transport_parameters = Some(encode_initial_max_data(1_000_000));
        let (sink_c, sink_s) = resume_once(client_cfg, server_cfg);
        assert_eq!(sink_c.early_data_accepted, Some(false));
        assert!(sink_s.early_keys.is_none());
        assert!(sink_c.events.iter().any(|e| e == "handshake_complete"));
    }

    #[test]
    fn expired_ticket_cleared_from_store() {
        use std::time::{Duration, Instant};
        let store = ClientTicketStore::shared();
        let (client_cfg, _, _) = mint_ticket_pair(&store);
        {
            let mut t = store.get("localhost").unwrap();
            t.lifetime_secs = 1;
            t.received_at = Instant::now() - Duration::from_secs(5);
            store.put("localhost", t);
        }
        assert!(store.get("localhost").is_none());
        // ClientHello should not offer PSK.
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        assert!(sink.early_keys.is_none());
    }

    #[test]
    fn full_1rtt_client_server_loopback() {
        let creds = test_server_credentials();
        let sink = run_loopback(
            client_config_with_trust(&creds, KxPolicy::classical_only(), None),
            HandshakeConfig {
                role: HandshakeRole::Server,
                mode: HandshakeMode::Quic,
                alpn: vec![Bytes::from_static(b"h3")],
                server_name: None,
                server: Some(creds),
                kx_policy: KxPolicy::classical_only(),
                local_transport_parameters: None,
                trust_store: None,
                verify_override: None,
                enable_early_data: false,
                max_early_data_size: 0,
                max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
                ticket_key: None,
                ticket_store: None,
                anti_replay: None,
                ..Default::default()
            },
        );
        let quic = sink.quic.expect("quic secrets");
        assert!(quic.client_application_traffic_secret.is_some());
        assert_eq!(sink.negotiated_group, Some(NamedGroup::X25519.code()));
    }

    fn client_config_with_verify_override(
        verify: VerifyOverride,
        kx: KxPolicy,
    ) -> HandshakeConfig {
        HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Quic,
            alpn: vec![Bytes::from_static(b"h3")],
            server_name: Some("localhost".into()),
            server: None,
            kx_policy: kx,
            local_transport_parameters: None,
            trust_store: None,
            verify_override: Some(verify),
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        }
    }

    fn server_config_for(creds: ServerCredentials, kx: KxPolicy) -> HandshakeConfig {
        HandshakeConfig {
            role: HandshakeRole::Server,
            mode: HandshakeMode::Quic,
            alpn: vec![Bytes::from_static(b"h3")],
            server_name: None,
            server: Some(creds),
            kx_policy: kx,
            local_transport_parameters: None,
            trust_store: None,
            verify_override: None,
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        }
    }

    /// `server_resolver`, when set, is what actually decides credentials —
    /// not `server` (deliberately set to a third, different identity here
    /// to prove the resolver isn't just winning because `server` happens
    /// to be `None`), and it's consulted with the client's real SNI.
    #[test]
    fn server_resolver_picks_credentials_by_client_sni() {
        let creds_unused = test_server_credentials();
        let creds_default = test_server_credentials();
        let creds_b = test_server_credentials();
        let expected_chain = creds_b.cert_chain.clone();
        let default_for_resolver = creds_default.clone();
        let b_for_resolver = creds_b.clone();

        let mut server_cfg = server_config_for(creds_unused, KxPolicy::classical_only());
        server_cfg.server_resolver = Some(ServerCredentialsResolver(Arc::new(move |sni: Option<&str>| {
            if sni == Some("b.example") {
                Some(b_for_resolver.clone())
            } else {
                Some(default_for_resolver.clone())
            }
        })));

        let client_cfg = HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Quic,
            alpn: vec![Bytes::from_static(b"h3")],
            server_name: Some("b.example".into()),
            server: None,
            kx_policy: KxPolicy::classical_only(),
            local_transport_parameters: None,
            trust_store: None,
            verify_override: Some(VerifyOverride(Arc::new(move |chain, name| {
                chain == expected_chain.as_slice() && name == Some("b.example")
            }))),
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        };

        let sink = run_loopback(client_cfg, server_cfg);
        assert!(sink.events.iter().any(|e| e == "handshake_complete"), "{:?}", sink.events);
    }

    /// A client that sends no SNI at all still reaches the resolver
    /// (`None`, not skipped), and here that falls back to the default
    /// identity.
    #[test]
    fn server_resolver_receives_none_when_client_sends_no_sni() {
        let creds_default = test_server_credentials();
        let expected_chain = creds_default.cert_chain.clone();
        let for_resolver = creds_default.clone();

        let mut server_cfg = server_config_for(creds_default, KxPolicy::classical_only());
        server_cfg.server_resolver = Some(ServerCredentialsResolver(Arc::new(move |sni: Option<&str>| {
            assert_eq!(sni, None, "no SNI offered — resolver must see None, not be skipped");
            Some(for_resolver.clone())
        })));

        let client_cfg = HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Quic,
            alpn: vec![Bytes::from_static(b"h3")],
            server_name: None,
            server: None,
            kx_policy: KxPolicy::classical_only(),
            local_transport_parameters: None,
            trust_store: None,
            verify_override: Some(VerifyOverride(Arc::new(move |chain, _name| chain == expected_chain.as_slice()))),
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        };

        let sink = run_loopback(client_cfg, server_cfg);
        assert!(sink.events.iter().any(|e| e == "handshake_complete"), "{:?}", sink.events);
    }

    /// DANE-style custom verification: `verify_override` is checked instead of
    /// `trust_store` (server credentials generated fresh, so no fixed root
    /// would trust it — the point is that this connector doesn't need one).
    #[test]
    fn verify_override_accepts_when_callback_returns_true() {
        let creds = test_server_credentials();
        let expected_chain = creds.cert_chain.clone();
        let sink = run_loopback(
            client_config_with_verify_override(
                VerifyOverride(Arc::new(move |chain, name| {
                    chain == expected_chain.as_slice() && name == Some("localhost")
                })),
                KxPolicy::classical_only(),
            ),
            server_config_for(creds, KxPolicy::classical_only()),
        );
        assert!(sink.events.iter().any(|e| e == "handshake_complete"), "{:?}", sink.events);
    }

    #[test]
    fn verify_override_rejects_when_callback_returns_false() {
        let creds = test_server_credentials();
        let mut server = HandshakeEngine::new(server_config_for(creds.clone(), KxPolicy::classical_only()));
        let mut client = HandshakeEngine::new(client_config_with_verify_override(
            VerifyOverride(Arc::new(|_chain, _name| false)),
            KxPolicy::classical_only(),
        ));
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        assert!(!client.is_complete());
        assert!(
            sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "{:?}",
            sink.events
        );
    }

    /// No trust_store and no verify_override — the `insecure_connector`
    /// shape — must gate on `feed_verification_result` and actually resume
    /// (not just accept the gate, but successfully process whatever
    /// CertificateVerify/Finished bytes were already buffered in the same
    /// relayed chunk) once it's fed `ok: true`.
    #[test]
    fn deferred_verification_result_resumes_and_completes_handshake() {
        let creds = test_server_credentials();
        let server_cfg = server_config_for(creds, KxPolicy::classical_only());
        let client_cfg = HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Quic,
            alpn: vec![Bytes::from_static(b"h3")],
            server_name: Some("localhost".into()),
            server: None,
            kx_policy: KxPolicy::classical_only(),
            local_transport_parameters: None,
            trust_store: None,
            verify_override: None,
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        };
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);

        assert!(!client.is_complete(), "must gate before verification resolves");
        let req_id = sink
            .events
            .iter()
            .find_map(|e| e.strip_prefix("verification_requested id=").map(|s| s.parse::<u64>().unwrap()))
            .expect("verification_requested fired");

        client.feed_verification_result(VerifyResult { id: req_id, ok: true }, &mut sink);
        assert!(client.is_complete(), "must resume and finish after ok:true: {:?}", sink.events);

        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        assert!(server.is_complete(), "server: {:?}", sink.events);
    }

    #[test]
    fn full_1rtt_hybrid_pqc_and_transport_parameters() {
        let creds = test_server_credentials();
        let client_tp = encode_initial_max_data(1_048_576);
        let server_tp = encode_initial_max_data(2_097_152);
        let sink = run_loopback(
            client_config_with_trust(&creds, KxPolicy::pqc_first(), Some(client_tp)),
            HandshakeConfig {
                role: HandshakeRole::Server,
                mode: HandshakeMode::Quic,
                alpn: vec![Bytes::from_static(b"h3")],
                server_name: None,
                server: Some(creds),
                kx_policy: KxPolicy::pqc_first(),
                local_transport_parameters: Some(server_tp),
                trust_store: None,
                verify_override: None,
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        },
        );
        assert_eq!(
            sink.negotiated_group,
            Some(NamedGroup::X25519MLKEM768.code())
        );
        assert!(sink.peer_tp.is_some());
    }

    /// Both ends restricted to the classical NIST groups: the first
    /// preference, secp256r1, is negotiated with no HelloRetryRequest.
    #[test]
    fn nist_only_policy_negotiates_secp256r1() {
        let creds = test_server_credentials();
        let sink = run_loopback(
            client_config_with_trust(&creds, KxPolicy::nist_only(), None),
            server_config_for(creds, KxPolicy::nist_only()),
        );
        assert_eq!(sink.negotiated_group, Some(NamedGroup::SecP256r1.code()));
    }

    /// A server that only takes secp384r1 forces a HelloRetryRequest round
    /// trip against a client whose first share is secp256r1.
    #[test]
    fn nist_client_retries_onto_secp384r1_server() {
        let creds = test_server_credentials();
        let mut client = HandshakeEngine::new(client_config_with_trust(&creds, KxPolicy::nist_only(), None));
        let mut server = HandshakeEngine::new(server_config_for(creds, KxPolicy::new(vec![NamedGroup::SecP384r1])));
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        // The HelloRetryRequest costs one extra flight over `run_loopback`'s fixed three.
        for _ in 0..6 {
            relay_server(&mut server, take_outbound(&mut sink), &mut sink);
            relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        }
        assert!(client.is_complete() && server.is_complete(), "{:?}", sink.events);
        assert_eq!(sink.negotiated_group, Some(NamedGroup::SecP384r1.code()));
        assert_eq!(
            sink.events.iter().filter(|e| e.starts_with("negotiated_group=")).count(),
            2,
            "one per side, both after the retry: {:?}",
            sink.events
        );
    }

    /// A NIST-only server rejects a client that offers only X25519 and the
    /// hybrid groups, with no mutual group.
    #[test]
    fn nist_only_server_rejects_x25519_only_client() {
        let creds = test_server_credentials();
        let mut client_sink = RecordingSink::default();
        let mut client = HandshakeEngine::new(client_config_with_trust(&creds, KxPolicy::classical_only(), None));
        client.start(&mut client_sink);
        let mut server = HandshakeEngine::new(server_config_for(creds, KxPolicy::nist_only()));
        let mut server_sink = RecordingSink::default();
        relay_server(&mut server, take_outbound(&mut client_sink), &mut server_sink);
        assert!(!server.is_complete());
        assert!(
            server_sink.events.iter().any(|e| format!("{e:?}").contains("no mutually supported key exchange group")),
            "{:?}",
            server_sink.events
        );
    }

    fn with_suites(mut cfg: HandshakeConfig, suites: &[u16]) -> HandshakeConfig {
        cfg.cipher_suites = Some(suites.to_vec());
        cfg
    }

    /// TLS_AES_256_GCM_SHA384 end to end: SHA-384 transcript, key schedule
    /// and Finished on both sides, with the suite reported to the sink.
    #[test]
    fn aes_256_gcm_sha384_handshake_completes() {
        let creds = test_server_credentials();
        let suites = [AES_256_GCM_SHA384];
        let sink = run_loopback(
            with_suites(client_config_with_trust(&creds, KxPolicy::classical_only(), None), &suites),
            with_suites(server_config_for(creds, KxPolicy::classical_only()), &suites),
        );
        assert_eq!(sink.negotiated_aead, Some(Tls13Aead::Aes256GcmSha384));
        assert_eq!(Tls13Aead::Aes256GcmSha384.suite(), 0x1302);
        assert_eq!(Tls13Aead::Aes256GcmSha384.key_len(), 32);
    }

    /// The same suite across a HelloRetryRequest, which re-hashes
    /// ClientHello1 into the transcript with the suite's own hash.
    #[test]
    fn aes_256_gcm_sha384_handshake_completes_across_a_hello_retry_request() {
        let creds = test_server_credentials();
        let suites = [AES_256_GCM_SHA384];
        let mut client = HandshakeEngine::new(with_suites(
            client_config_with_trust(&creds, KxPolicy::nist_only(), None),
            &suites,
        ));
        let mut server = HandshakeEngine::new(with_suites(
            server_config_for(creds, KxPolicy::new(vec![NamedGroup::SecP384r1])),
            &suites,
        ));
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        for _ in 0..6 {
            relay_server(&mut server, take_outbound(&mut sink), &mut sink);
            relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        }
        assert!(client.is_complete() && server.is_complete(), "{:?}", sink.events);
        assert_eq!(sink.negotiated_aead, Some(Tls13Aead::Aes256GcmSha384));
        assert_eq!(sink.negotiated_group, Some(NamedGroup::SecP384r1.code()));
    }

    /// A server that prefers a SHA-384 suite cannot resume a SHA-256 ticket
    /// (RFC 8446 section 4.2.11: the PSK's hash must match the suite's), so
    /// it falls back to a full handshake rather than failing. The control
    /// shows the same ticket does resume when the server prefers SHA-256.
    #[test]
    fn sha384_server_preference_falls_back_to_a_full_handshake_for_a_sha256_ticket() {
        let store = ClientTicketStore::shared();
        let (client_cfg, server_cfg, _) = mint_ticket_pair(&store);
        let both = [AES_128_GCM_SHA256, AES_256_GCM_SHA384];
        let both_sha384_first = [AES_256_GCM_SHA384, AES_128_GCM_SHA256];

        assert!(
            resume_once_report_resumed(
                with_suites(client_cfg.clone(), &both),
                with_suites(server_cfg.clone(), &both),
            ),
            "control: SHA-256 preferred, the ticket resumes"
        );
        let (client_sink, server_sink) = resume_once(
            with_suites(client_cfg.clone(), &both_sha384_first),
            with_suites(server_cfg.clone(), &both_sha384_first),
        );
        assert_eq!(client_sink.negotiated_aead, Some(Tls13Aead::Aes256GcmSha384));
        assert_eq!(server_sink.negotiated_aead, Some(Tls13Aead::Aes256GcmSha384));
        assert!(
            !resume_once_report_resumed(
                with_suites(client_cfg, &both_sha384_first),
                with_suites(server_cfg, &both_sha384_first),
            ),
            "a SHA-384 suite never accepts a SHA-256 PSK"
        );
    }

    /// Tickets and binders are SHA-256 only, so a SHA-384 session mints no
    /// ticket; the control (a SHA-256 session) does.
    #[test]
    fn sha384_session_issues_no_ticket() {
        let control = ClientTicketStore::shared();
        let (client_cfg, server_cfg, _) = mint_ticket_pair(&control);
        assert!(control.get("localhost").is_some(), "control: SHA-256 session mints a ticket");

        let store = ClientTicketStore::shared();
        let mut client_cfg = with_suites(client_cfg, &[AES_256_GCM_SHA384]);
        client_cfg.ticket_store = Some(std::sync::Arc::clone(&store));
        let server_cfg = with_suites(server_cfg, &[AES_256_GCM_SHA384]);
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        assert!(client.is_complete() && server.is_complete(), "{:?}", sink.events);
        assert_eq!(sink.negotiated_aead, Some(Tls13Aead::Aes256GcmSha384));
        assert!(store.get("localhost").is_none(), "no ticket for a SHA-384 session");
    }

    /// 0-RTT data is protected with the first default suite before the server
    /// has chosen one, so a client whose suite list excludes it must not
    /// resume: no early keys are derived and no PSK is offered.
    #[test]
    fn client_restricted_to_other_suites_does_not_offer_a_ticket_or_early_data() {
        let store = ClientTicketStore::shared();
        let (client_cfg, _server_cfg, _) = mint_ticket_pair(&store);
        let early_keys_after_start = |cfg: HandshakeConfig| {
            let mut client = HandshakeEngine::new(cfg);
            let mut sink = RecordingSink::default();
            client.start(&mut sink);
            sink.early_keys
        };
        assert!(early_keys_after_start(client_cfg.clone()).is_some(), "control: default suites resume with 0-RTT");
        assert!(
            early_keys_after_start(with_suites(client_cfg, &[AES_256_GCM_SHA384])).is_none(),
            "an AES-256-only client must not send 0-RTT under AES-128"
        );
    }

    fn ecdsa_p256_credentials() -> ServerCredentials {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        ServerCredentials {
            cert_chain: vec![Bytes::copy_from_slice(cert.der())],
            signing_key_pkcs8: Bytes::from(key_pair.serialize_der()),
        }
    }

    fn with_schemes(mut cfg: HandshakeConfig, schemes: &[u16]) -> HandshakeConfig {
        cfg.signature_schemes = Some(schemes.to_vec());
        cfg
    }

    /// `signature_algorithms` extension data (u16-prefixed list) for `schemes`.
    fn sig_algs_ext_data(schemes: &[u16]) -> Vec<u8> {
        let mut data = ((2 * schemes.len()) as u16).to_be_bytes().to_vec();
        for s in schemes {
            data.extend_from_slice(&s.to_be_bytes());
        }
        data
    }

    /// Feed a server the client's first flight after rewriting its
    /// `signature_algorithms` to `offered`; returns the server's sink.
    fn server_reply_to_client_signature_algorithms(creds: ServerCredentials, offered: &[u16]) -> RecordingSink {
        use super::super::handshake::messages::{ext, rewrite_client_hello_extension};
        let mut client_sink = RecordingSink::default();
        let mut client = HandshakeEngine::new(client_config_with_trust(&creds, KxPolicy::classical_only(), None));
        client.start(&mut client_sink);
        let mut server = HandshakeEngine::new(server_config_for(creds, KxPolicy::classical_only()));
        let mut server_sink = RecordingSink::default();
        for chunk in take_outbound(&mut client_sink) {
            let chunk = Bytes::from(rewrite_client_hello_extension(&chunk, ext::SIGNATURE_ALGORITHMS, Some(&sig_algs_ext_data(offered))));
            let mut input = chunk.as_ref();
            server.feed_handshake_data(&mut input, &mut server_sink);
        }
        server_sink
    }

    /// RFC 8446 section 4.2.3: the CertificateVerify scheme must come from
    /// the client's `signature_algorithms`. An Ed25519 server key against a
    /// client that listed only ECDSA is refused before anything is signed.
    #[test]
    fn server_refuses_to_sign_with_a_scheme_the_client_did_not_offer() {
        let sink = server_reply_to_client_signature_algorithms(test_server_credentials(), &[0x0403, 0x0503]);
        let errs = protocol_errors(&sink);
        assert_eq!(errs.len(), 1, "{:?}", sink.events);
        assert!(errs[0].contains("signature_algorithms"), "{errs:?}");
        assert!(sink.alerts.contains(&AlertDescription::HandshakeFailure), "{:?}", sink.alerts);
        let sink = server_reply_to_client_signature_algorithms(test_server_credentials(), &[0x0807]);
        assert!(protocol_errors(&sink).is_empty(), "control: Ed25519 offered: {:?}", sink.events);
    }

    /// The ClientHello a restricted client sends carries its list, and a
    /// server restricted the same way completes with an ECDSA P-256 key.
    #[test]
    fn restricted_signature_schemes_complete_with_a_permitted_key() {
        let creds = ecdsa_p256_credentials();
        let schemes = [0x0403, 0x0503];
        let sink = run_loopback(
            with_schemes(client_config_with_trust(&creds, KxPolicy::classical_only(), None), &schemes),
            with_schemes(server_config_for(creds, KxPolicy::classical_only()), &schemes),
        );
        assert!(sink.events.iter().any(|e| e == "handshake_complete"), "{:?}", sink.events);
    }

    /// A server whose own list excludes its key's scheme refuses to sign, even
    /// for a client that would accept anything.
    #[test]
    fn server_restricted_away_from_its_key_scheme_fails_the_handshake() {
        let creds = test_server_credentials(); // Ed25519
        let mut client_sink = RecordingSink::default();
        let mut client = HandshakeEngine::new(client_config_with_trust(&creds, KxPolicy::classical_only(), None));
        client.start(&mut client_sink);
        let mut server = HandshakeEngine::new(with_schemes(
            server_config_for(creds, KxPolicy::classical_only()),
            &[0x0403, 0x0503],
        ));
        let mut server_sink = RecordingSink::default();
        relay_server(&mut server, take_outbound(&mut client_sink), &mut server_sink);
        assert!(!server.is_complete());
        assert!(server_sink.alerts.contains(&AlertDescription::HandshakeFailure), "{:?}", server_sink.events);
    }

    /// RFC 8446 section 4.4.3: a client that never offered the scheme a
    /// server used in CertificateVerify rejects it. The ClientHello is
    /// rewritten on the way to the server so the server signs with Ed25519.
    #[test]
    fn client_rejects_certificate_verify_scheme_outside_its_list() {
        use super::super::handshake::messages::{ext, rewrite_client_hello_extension};
        let creds = test_server_credentials(); // Ed25519
        let mut sink = RecordingSink::default();
        let mut client = HandshakeEngine::new(with_schemes(
            client_config_with_trust(&creds, KxPolicy::classical_only(), None),
            &[0x0403],
        ));
        let mut server = HandshakeEngine::new(server_config_for(creds, KxPolicy::classical_only()));
        client.start(&mut sink);
        let defaults = sig_algs_ext_data(super::super::handshake::verify::SUPPORTED_SIGNATURE_SCHEMES);
        for chunk in take_outbound(&mut sink) {
            let chunk = Bytes::from(rewrite_client_hello_extension(&chunk, ext::SIGNATURE_ALGORITHMS, Some(&defaults)));
            let mut input = chunk.as_ref();
            server.feed_handshake_data(&mut input, &mut sink);
        }
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        assert!(!client.is_complete());
        let errs = protocol_errors(&sink);
        assert_eq!(errs.len(), 1, "{:?}", sink.events);
        assert!(errs[0].contains("CertificateVerify") && errs[0].contains("not offered"), "{errs:?}");
        assert!(sink.alerts.contains(&AlertDescription::IllegalParameter), "{:?}", sink.alerts);
    }

    /// RFC 8446 section 4.4.2: a client whose key's scheme is not in the
    /// CertificateRequest's list sends an empty Certificate rather than
    /// signing with an unlisted scheme. With `Request` the handshake still
    /// completes (no client chain is verified); the control shows the same
    /// client does present its chain to an unrestricted server.
    #[test]
    fn client_omits_its_certificate_when_the_request_excludes_its_key_scheme() {
        let server_creds = ecdsa_p256_credentials();
        let client_creds = test_server_credentials(); // Ed25519
        let verifications = |server_cfg: HandshakeConfig| {
            let client_cfg = client_config_with_cert(&server_creds, client_creds.clone());
            let sink = run_loopback(client_cfg, server_cfg);
            sink.events.iter().filter(|e| e.starts_with("verification_requested")).count()
        };
        let unrestricted =
            server_config_requiring_client_cert(server_creds.clone(), &client_creds, ClientAuthPolicy::Request);
        let restricted = with_schemes(
            server_config_requiring_client_cert(server_creds.clone(), &client_creds, ClientAuthPolicy::Request),
            &[0x0403],
        );
        assert_eq!(verifications(unrestricted), 2, "control: client chain and server chain are both verified");
        assert_eq!(verifications(restricted), 1, "only the server chain: the client sent no certificate");
    }

    // ---- FIPS profile ----

    fn ecdsa_p384_credentials() -> ServerCredentials {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        ServerCredentials {
            cert_chain: vec![Bytes::copy_from_slice(cert.der())],
            signing_key_pkcs8: Bytes::from(key_pair.serialize_der()),
        }
    }

    fn fips(cfg: HandshakeConfig) -> HandshakeConfig {
        cfg.with_fips_profile().expect("test config is within the profile")
    }

    fn client_hello_of(cfg: HandshakeConfig) -> super::super::handshake::collect::ParsedClientHello {
        let mut sink = RecordingSink::default();
        let mut client = HandshakeEngine::new(cfg);
        client.start(&mut sink);
        let wire = take_outbound(&mut sink).concat();
        super::super::handshake::collect::parse_client_hello(&wire[4..]).expect("ClientHello")
    }

    /// The preset applies the whole profile and nothing else changes.
    #[test]
    fn fips_profile_sets_the_restrictions() {
        use crate::tls::fips;
        let cfg = HandshakeConfig::fips_profile();
        assert!(cfg.fips);
        assert_eq!(cfg.cipher_suites.as_deref(), Some(fips::TLS13_CIPHER_SUITES));
        assert_eq!(cfg.signature_schemes.as_deref(), Some(fips::TLS13_SIGNATURE_SCHEMES));
        assert_eq!(cfg.cert_signature_schemes.as_deref(), Some(fips::CERT_SIGNATURE_SCHEMES));
        assert_eq!(cfg.tls12_cipher_suites.as_deref(), Some(fips::TLS12_CIPHER_SUITES));
        assert_eq!(cfg.kx_policy.groups(), &[NamedGroup::SecP256r1, NamedGroup::SecP384r1]);
        // And outside FIPS mode nothing is restricted.
        let plain = HandshakeConfig::default();
        assert!(!plain.fips);
        assert!(plain.cipher_suites.is_none() && plain.signature_schemes.is_none());
        assert!(plain.cert_signature_schemes.is_none() && plain.tls12_cipher_suites.is_none());
    }

    /// A FIPS-mode client offers no X25519, hybrid group, ChaCha20-Poly1305,
    /// Ed25519 or ML-DSA anywhere in its ClientHello.
    #[test]
    fn fips_client_hello_offers_nothing_outside_the_profile() {
        let creds = test_server_credentials();
        let ch = client_hello_of(fips(client_config_with_trust(&creds, KxPolicy::classical_only(), None)));
        assert_eq!(ch.cipher_suites, vec![AES_128_GCM_SHA256, AES_256_GCM_SHA384]);
        assert_eq!(ch.supported_groups, vec![0x0017, 0x0018]);
        assert_eq!(ch.key_shares.iter().map(|(g, _)| *g).collect::<Vec<_>>(), vec![0x0017]);
        assert_eq!(ch.signature_algorithms, Some(vec![0x0403, 0x0503, 0x0804]));
        let cert_schemes = ch.signature_algorithms_cert.expect("signature_algorithms_cert");
        for banned in [0x0807u16, 0x0904, 0x0905, 0x0906] {
            assert!(!cert_schemes.contains(&banned), "0x{banned:04x} must not be offered");
        }
    }

    /// Profile handshakes interoperate with the ordinary engine as the peer
    /// (here a server that prefers X25519 and also speaks P-256; the default
    /// policy has no plain NIST group, so a profile client would find no
    /// group in common with it).
    #[test]
    fn fips_client_completes_against_an_unrestricted_server() {
        let creds = ecdsa_p256_credentials();
        let server_kx = KxPolicy::new(vec![NamedGroup::X25519, NamedGroup::SecP256r1]);
        let sink = run_loopback(
            fips(client_config_with_trust(&creds, KxPolicy::classical_only(), None)),
            server_config_for(creds, server_kx),
        );
        assert_eq!(sink.negotiated_group, Some(NamedGroup::SecP256r1.code()));
        assert_eq!(sink.negotiated_aead, Some(Tls13Aead::Aes128GcmSha256));
    }

    /// Both ends in FIPS mode, narrowed to AES-256-GCM-SHA384 over secp384r1
    /// with an ECDSA P-384 key: the strictest corner of the profile.
    #[test]
    fn fips_narrowed_to_aes_256_p384_completes() {
        let creds = ecdsa_p384_credentials();
        let narrow = |mut cfg: HandshakeConfig| {
            cfg.cipher_suites = Some(vec![AES_256_GCM_SHA384]);
            cfg.kx_policy = KxPolicy::new(vec![NamedGroup::SecP384r1]);
            cfg.signature_schemes = Some(vec![0x0503]);
            fips(cfg)
        };
        let sink = run_loopback(
            narrow(client_config_with_trust(&creds, KxPolicy::classical_only(), None)),
            narrow(server_config_for(creds, KxPolicy::classical_only())),
        );
        assert_eq!(sink.negotiated_aead, Some(Tls13Aead::Aes256GcmSha384));
        assert_eq!(sink.negotiated_group, Some(NamedGroup::SecP384r1.code()));
    }

    /// RFC 8446 section 4.1.1: with nothing in common the server fails with
    /// `handshake_failure`. A client offering only X25519 (default suites), or
    /// only ChaCha20-Poly1305, gets no handshake from a FIPS server.
    #[test]
    fn fips_server_rejects_clients_offering_only_non_profile_algorithms() {
        let creds = ecdsa_p256_credentials();
        let reject = |client: HandshakeConfig, needle: &str| {
            let mut sink = RecordingSink::default();
            let mut c = HandshakeEngine::new(client);
            c.start(&mut sink);
            let mut server = HandshakeEngine::new(fips(server_config_for(creds.clone(), KxPolicy::classical_only())));
            relay_server(&mut server, take_outbound(&mut sink), &mut sink);
            assert!(!server.is_complete());
            assert!(sink.alerts.contains(&AlertDescription::HandshakeFailure), "{:?}", sink.events);
            assert!(sink.events.iter().any(|e| e.contains(needle)), "{needle}: {:?}", sink.events);
        };
        let base = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        reject(base.clone(), "key exchange group");
        reject(with_suites(base.clone(), &[CHACHA20_POLY1305_SHA256]), "cipher suite");
        // Ed25519 only: the server's key (ECDSA) is not among the offered schemes.
        let mut ed_only = fips_group_client(&creds);
        ed_only.signature_schemes = Some(vec![0x0807]);
        reject(ed_only, "signature_algorithms");
    }

    /// A client already on the profile's groups, for tests that vary one more thing.
    fn fips_group_client(creds: &ServerCredentials) -> HandshakeConfig {
        client_config_with_trust(creds, KxPolicy::nist_only(), None)
    }

    /// A FIPS client rejects a server whose certificate chain is signed with
    /// Ed25519 (RFC 8446 section 4.2.3: `signature_algorithms_cert`), and a
    /// FIPS server rejects such a client chain.
    #[test]
    fn fips_client_rejects_a_chain_signed_with_ed25519() {
        let creds = ca_issued_server_credentials(); // leaf signed by an Ed25519 CA
        let mut trust = TrustStore::new();
        trust.add_anchor(creds.cert_chain[1].clone());
        let mut client_cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        client_cfg.trust_store = Some(trust);
        let mut sink = RecordingSink::default();
        let mut client = HandshakeEngine::new(fips(client_cfg));
        // The unrestricted server would happily send it; the FIPS client's
        // extension keeps it from doing so, so rewrite the extension away.
        let mut server = HandshakeEngine::new(server_config_for(creds, KxPolicy::nist_only()));
        client.start(&mut sink);
        use super::super::handshake::messages::{ext, rewrite_client_hello_extension};
        for chunk in take_outbound(&mut sink) {
            let chunk = Bytes::from(rewrite_client_hello_extension(&chunk, ext::SIGNATURE_ALGORITHMS_CERT, None));
            let mut input = chunk.as_ref();
            server.feed_handshake_data(&mut input, &mut sink);
        }
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        assert!(!client.is_complete());
        let errs = protocol_errors(&sink);
        assert!(errs.iter().any(|e| e.contains("signature_algorithms_cert")), "{:?}", sink.events);
        assert!(sink.alerts.contains(&AlertDescription::BadCertificate), "{:?}", sink.alerts);
    }

    /// Key logging records nothing in FIPS mode, even with a log attached
    /// directly (bypassing the builder's own refusal).
    #[test]
    fn fips_mode_never_writes_the_key_log() {
        #[derive(Default)]
        struct Capture(std::sync::Mutex<Vec<String>>);
        impl super::super::KeyLog for Capture {
            fn log(&self, label: &str, _client_random: &[u8; 32], _secret: &[u8]) {
                self.0.lock().unwrap().push(label.to_string());
            }
        }
        let creds = ecdsa_p256_credentials();
        let logged = |fips_mode: bool| {
            let log = std::sync::Arc::new(Capture::default());
            let attach = |mut cfg: HandshakeConfig| {
                cfg.key_log = Some(log.clone());
                cfg.fips = fips_mode;
                cfg
            };
            let mut client_cfg = client_config_with_trust(&creds, KxPolicy::nist_only(), None);
            client_cfg.fips = false; // attach() decides
            run_loopback(attach(client_cfg), server_config_for(creds.clone(), KxPolicy::nist_only()));
            let n = log.0.lock().unwrap().len();
            n
        };
        assert!(logged(false) > 0, "control: a normal handshake logs its secrets");
        assert_eq!(logged(true), 0, "FIPS mode logs nothing");
    }

    /// Enabling ECH, key logging, or a non-profile algorithm is rejected with a
    /// message that lists every offending item.
    #[test]
    fn widening_the_profile_is_rejected_with_every_offender_listed() {
        let creds = test_server_credentials();
        let mut cfg = client_config_with_trust(&creds, KxPolicy::pqc_first(), None);
        cfg.cipher_suites = Some(vec![AES_128_GCM_SHA256, CHACHA20_POLY1305_SHA256]);
        cfg.kx_policy = KxPolicy::new(vec![NamedGroup::SecP256r1, NamedGroup::X25519, NamedGroup::X25519MLKEM768]);
        cfg.signature_schemes = Some(vec![0x0403, 0x0807]);
        cfg.ech_client = Some(super::super::ech::EchClientConfig::grease_only());
        let err = cfg.with_fips_profile().expect_err("outside the profile");
        let msg = err.to_string();
        for needle in ["0x1303", "X25519", "X25519MLKEM768", "0x0807", "ech_client"] {
            assert!(msg.contains(needle), "{needle} missing from: {msg}");
        }
        assert!(!msg.contains("0x1301"), "in-profile items are not offenders: {msg}");
        assert_eq!(err.violations.len(), 5, "{msg}");

        let mut cfg = client_config_with_trust(&creds, KxPolicy::nist_only(), None);
        cfg.key_log = Some(super::super::KeyLogFile::open("/dev/null").unwrap());
        assert!(cfg.with_fips_profile().unwrap_err().to_string().contains("key_log"));
    }

    /// Narrowing is allowed; and a tightened config keeps its tightening.
    #[test]
    fn narrowing_the_profile_is_allowed_and_preserved() {
        let creds = test_server_credentials();
        let mut cfg = client_config_with_trust(&creds, KxPolicy::nist_only(), None);
        cfg.cipher_suites = Some(vec![AES_256_GCM_SHA384]);
        cfg.signature_schemes = Some(vec![0x0503]);
        let cfg = cfg.with_fips_profile().expect("narrower than the profile");
        assert_eq!(cfg.cipher_suites, Some(vec![AES_256_GCM_SHA384]));
        assert_eq!(cfg.signature_schemes, Some(vec![0x0503]));
        assert_eq!(cfg.kx_policy.groups(), &[NamedGroup::SecP256r1, NamedGroup::SecP384r1]);
    }

    /// Once in FIPS mode ECH cannot be switched on afterwards.
    #[test]
    fn fips_engine_refuses_ech_set_later() {
        let creds = test_server_credentials();
        let mut client = HandshakeEngine::new(fips(client_config_with_trust(&creds, KxPolicy::classical_only(), None)));
        assert!(!client.set_ech_client(Some(super::super::ech::EchClientConfig::grease_only())));
    }

    /// SHA-384 is opt-in: a default server does not accept a client that
    /// offers only `TLS_AES_256_GCM_SHA384`.
    #[test]
    fn server_rejects_a_client_that_offers_only_suites_it_does_not_allow() {
        let creds = test_server_credentials();
        let mut client = HandshakeEngine::new(with_suites(
            client_config_with_trust(&creds, KxPolicy::classical_only(), None),
            &[AES_256_GCM_SHA384],
        ));
        let mut server = HandshakeEngine::new(server_config_for(creds, KxPolicy::classical_only()));
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        assert!(!server.is_complete());
        assert!(
            sink.events.iter().any(|e| e.contains("no mutually supported cipher suite")),
            "the default server does not enable SHA-384: {:?}",
            sink.events
        );
    }

    #[test]
    fn client_event_sequence_bad_server_hello() {
        let mut engine = HandshakeEngine::new(HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Quic,
            alpn: vec![Bytes::from_static(b"h3")],
            server_name: None,
            server: None,
            kx_policy: KxPolicy::classical_only(),
            local_transport_parameters: None,
            trust_store: None,
            verify_override: None,
            enable_early_data: false,
            max_early_data_size: 0,
            max_early_data_freshness_ms: DEFAULT_MAX_EARLY_DATA_FRESHNESS_MS,
            ticket_key: None,
            ticket_store: None,
            anti_replay: None,
            ..Default::default()
        });
        let mut sink = RecordingSink::default();
        engine.start(&mut sink);
        let bad_sh = HandshakeMessage {
            msg_type: HandshakeType::ServerHello,
            body: Bytes::from(vec![0u8; 8]),
        };
        let enc = bad_sh.encode();
        let mut slice = enc.as_ref();
        engine.feed_handshake_data(&mut slice, &mut sink);
        assert!(
            sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "{:?}",
            sink.events
        );
    }

    // ---- mTLS (client certificate authentication) ----

    fn client_config_with_cert(
        server_creds: &ServerCredentials,
        client_creds: ServerCredentials,
    ) -> HandshakeConfig {
        let mut cfg = client_config_with_trust(server_creds, KxPolicy::classical_only(), None);
        cfg.client_credentials = Some(client_creds);
        cfg
    }

    fn server_config_requiring_client_cert(
        server_creds: ServerCredentials,
        client_creds: &ServerCredentials,
        policy: ClientAuthPolicy,
    ) -> HandshakeConfig {
        let mut cfg = server_config_for(server_creds, KxPolicy::classical_only());
        cfg.client_auth = policy;
        let mut trust = TrustStore::new();
        trust.add_anchor(client_creds.cert_chain[0].clone());
        cfg.client_trust_store = Some(trust);
        cfg
    }

    #[test]
    fn mtls_require_completes_when_client_presents_a_trusted_certificate() {
        let server_creds = test_server_credentials();
        let client_creds = test_server_credentials();
        let client_cfg = client_config_with_cert(&server_creds, client_creds.clone());
        let server_cfg =
            server_config_requiring_client_cert(server_creds, &client_creds, ClientAuthPolicy::Require);
        let sink = run_loopback(client_cfg, server_cfg);
        assert!(sink.events.iter().any(|e| e == "handshake_complete"), "{:?}", sink.events);
        // Server must have run its own verification_requested for the client's chain,
        // not just the (absent, server-role) one for a server chain.
        assert!(
            sink.events.iter().filter(|e| e.starts_with("verification_requested")).count() >= 1,
            "{:?}",
            sink.events
        );
    }

    /// The server side's `SecurityInfo` (the only role that runs
    /// mTLS verification) must expose the verified client certificate's
    /// fingerprint and chain — this is what SASL EXTERNAL
    /// (`hopf_auth::external`) keys off via `peer_certificate_fingerprint`.
    #[test]
    fn mtls_exposes_client_certificate_fingerprint_and_chain_on_the_server_side() {
        let server_creds = test_server_credentials();
        let client_creds = test_server_credentials();
        let expected_fp = crate::crypto::sha256_fingerprint_hex(&client_creds.cert_chain[0]);
        let client_cfg = client_config_with_cert(&server_creds, client_creds.clone());
        let server_cfg =
            server_config_requiring_client_cert(server_creds, &client_creds, ClientAuthPolicy::Require);
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink_c = RecordingSink::default();
        let mut sink_s = RecordingSink::default();
        client.start(&mut sink_c);
        relay_server(&mut server, take_outbound(&mut sink_c), &mut sink_s);
        relay_client(&mut client, take_outbound(&mut sink_s), &mut sink_c);
        relay_server(&mut server, take_outbound(&mut sink_c), &mut sink_s);
        assert!(client.is_complete(), "client: {:?}", sink_c.events);
        assert!(server.is_complete(), "server: {:?}", sink_s.events);

        let server_info = sink_s.info.expect("server SecurityInfo");
        assert_eq!(server_info.peer_certificate_fingerprint(), Some(expected_fp.as_str()));
        assert_eq!(
            server_info.peer_certificate_chain(),
            Some(client_creds.cert_chain.as_slice())
        );
        // Client side never runs mTLS verification of its own cert — its
        // SecurityInfo must not carry a client-certificate fingerprint.
        let client_info = sink_c.info.expect("client SecurityInfo");
        assert_eq!(client_info.peer_certificate_fingerprint(), None);
    }

    #[test]
    fn mtls_require_rejects_handshake_when_client_has_no_certificate() {
        let server_creds = test_server_credentials();
        let client_creds = test_server_credentials();
        // Client configured with no client_credentials at all.
        let client_cfg = client_config_with_trust(&server_creds, KxPolicy::classical_only(), None);
        let server_cfg =
            server_config_requiring_client_cert(server_creds, &client_creds, ClientAuthPolicy::Require);
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        assert!(!server.is_complete());
        assert!(
            sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "{:?}",
            sink.events
        );
    }

    #[test]
    fn mtls_request_completes_when_client_has_no_certificate() {
        let server_creds = test_server_credentials();
        let client_creds = test_server_credentials();
        let client_cfg = client_config_with_trust(&server_creds, KxPolicy::classical_only(), None);
        let server_cfg =
            server_config_requiring_client_cert(server_creds, &client_creds, ClientAuthPolicy::Request);
        let sink = run_loopback(client_cfg, server_cfg);
        assert!(sink.events.iter().any(|e| e == "handshake_complete"), "{:?}", sink.events);
    }

    #[test]
    fn mtls_rejects_untrusted_client_certificate() {
        let server_creds = test_server_credentials();
        let client_creds = test_server_credentials();
        let untrusted_client_creds = test_server_credentials(); // not the one in client_trust_store
        let client_cfg = client_config_with_cert(&server_creds, untrusted_client_creds);
        let server_cfg =
            server_config_requiring_client_cert(server_creds, &client_creds, ClientAuthPolicy::Require);
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        assert!(!server.is_complete());
        assert!(
            sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "{:?}",
            sink.events
        );
    }

    #[test]
    fn mtls_rejects_tampered_client_certificate_verify_signature() {
        let server_creds = test_server_credentials();
        let client_creds = test_server_credentials();
        let client_cfg = client_config_with_cert(&server_creds, client_creds.clone());
        let server_cfg =
            server_config_requiring_client_cert(server_creds, &client_creds, ClientAuthPolicy::Require);
        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);

        let mut outbound = take_outbound(&mut sink);
        // Client's second flight is [Certificate, CertificateVerify, Finished] in
        // one call — corrupt the last byte of the CertificateVerify message
        // (not the final Finished, which would just fail differently).
        assert!(outbound.len() >= 2, "expected a multi-message client flight: {outbound:?}");
        let cv_index = outbound.len() - 2;
        let mut corrupted = outbound[cv_index].to_vec();
        let n = corrupted.len();
        corrupted[n - 1] ^= 0xff;
        outbound[cv_index] = Bytes::from(corrupted);
        relay_client(&mut client, outbound, &mut sink);

        assert!(!server.is_complete());
        assert!(
            sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "{:?}",
            sink.events
        );
    }


    // ---- psk_key_exchange_modes (RFC 8446 section 4.2.9) ----

    /// `hello` with its `psk_key_exchange_modes` extension carrying `modes`
    /// (`None`: without the extension).
    fn with_psk_modes(hello: &[u8], modes: Option<&[u8]>) -> Bytes {
        use super::super::handshake::messages::{ext, rewrite_client_hello_extension};
        let data = modes.map(|m| {
            let mut d = vec![m.len() as u8];
            d.extend_from_slice(m);
            d
        });
        Bytes::from(rewrite_client_hello_extension(hello, ext::PSK_KEY_EXCHANGE_MODES, data.as_deref()))
    }

    /// RFC 8446 section 4.2.9: a ClientHello that offers `pre_shared_key`
    /// without `psk_key_exchange_modes` is rejected with
    /// `missing_extension`, not resumed or silently given a full handshake.
    #[test]
    fn server_rejects_pre_shared_key_without_psk_key_exchange_modes() {
        use super::super::handshake::collect::parse_client_hello;
        let store = ClientTicketStore::shared();
        let (client_cfg, server_cfg, _key) = mint_ticket_pair(&store);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut client_sink = RecordingSink::default();
        client.start(&mut client_sink);
        let hello = take_outbound(&mut client_sink).remove(0);
        assert!(
            parse_client_hello(&hello[4..]).unwrap().psk_identity.is_some(),
            "control: the client offers its ticket"
        );

        let mut server = HandshakeEngine::new(server_cfg);
        let mut sink = RecordingSink::default();
        let hello = with_psk_modes(&hello, None);
        server.feed_handshake_data(&mut hello.as_ref(), &mut sink);

        assert_eq!(sink.alerts, vec![AlertDescription::MissingExtension], "{:?}", sink.events);
        assert!(
            !sink.outbound.iter().any(|m| m.first() == Some(&(HandshakeType::ServerHello as u8))),
            "no ServerHello after the rejection: {:?}",
            sink.events
        );
    }

    /// Plays a TLS 1.3 client by hand against a ticket-issuing TCP-mode
    /// server, with `modes` as the ClientHello's `psk_key_exchange_modes`
    /// (`None`: without the extension), and returns what the server sent
    /// after the handshake completed.
    fn post_handshake_messages_with_psk_modes(modes: Option<&[u8]>) -> Vec<Bytes> {
        use super::super::handshake::collect::parse_server_hello;
        use super::super::handshake::key_schedule::derive_handshake_traffic_with_psk;
        use super::super::handshake::Transcript;
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let mut ticket_key = [0u8; 32];
        let _ = getrandom(&mut ticket_key);
        let mut server_cfg =
            tcp_config(server_config_for(test_server_credentials(), KxPolicy::classical_only()), None);
        server_cfg.ticket_key = Some(TicketKeys::single(ticket_key));
        let mut server = HandshakeEngine::new(server_cfg);
        let mut sink = RecordingSink::default();

        let kp = EphemeralKeyPair::generate().unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [3u8; 32],
            cipher_suites: SUPPORTED_CIPHER_SUITES.to_vec(),
            key_share: KeyShareEntry {
                group: NamedGroup::X25519.code(),
                share: Bytes::copy_from_slice(kp.public_key()),
            },
            supported_groups: vec![NamedGroup::X25519.code()],
            alpn: vec![],
            server_name: None,
            transport_parameters: None,
            early_data: false,
            psk: None,
            cookie: None,
            record_size_limit: None,
            legacy_version: 0x0303,
            compress_certificate: false,
            offer_tls12_fallback: false,
            signature_schemes: None,
            cert_signature_schemes: None,
            tls12_cipher_suites: None,
            extra_key_shares: Vec::new(),
        });
        let hello = with_psk_modes(&hello.encode(), modes);
        let mut transcript = Transcript::new();
        transcript.add_message(&hello);
        server.feed_handshake_data(&mut hello.as_ref(), &mut sink);
        assert!(sink.alerts.is_empty(), "{:?}", sink.events);

        // The server's flight: ServerHello, then everything through its
        // Finished, each a handshake message with its 4-byte header.
        let flight = take_outbound(&mut sink).concat();
        let mut messages: Vec<&[u8]> = Vec::new();
        let mut at = 0;
        while at + 4 <= flight.len() {
            let len = u32::from_be_bytes([0, flight[at + 1], flight[at + 2], flight[at + 3]]) as usize;
            messages.push(&flight[at..at + 4 + len]);
            at += 4 + len;
        }
        let sh = messages[0];
        assert_eq!(sh[0], HandshakeType::ServerHello as u8, "{:?}", sink.events);
        let parsed = parse_server_hello(&sh[4..]).expect("well-formed ServerHello");
        let shared = kp.agree(&parsed.key_share).unwrap();
        transcript.add_message(sh);
        let traffic = derive_handshake_traffic_with_psk(Tls13Hash::Sha256, None, &shared, &transcript.hash(Tls13Hash::Sha256), false);
        for m in &messages[1..] {
            transcript.add_message(m);
        }
        assert_eq!(messages.last().unwrap()[0], HandshakeType::Finished as u8, "{:?}", sink.events);

        let verify_data = compute_finished_verify_data(Tls13Hash::Sha256, &traffic.client, &transcript.hash(Tls13Hash::Sha256), false);
        let finished = build_finished(verify_data.as_bytes()).encode();
        server.feed_handshake_data(&mut finished.as_ref(), &mut sink);
        assert!(server.is_complete(), "{:?}", sink.events);
        take_outbound(&mut sink)
    }

    fn has_new_session_ticket(messages: &[Bytes]) -> bool {
        messages.iter().any(|m| m.first() == Some(&(HandshakeType::NewSessionTicket as u8)))
    }

    /// RFC 8446 section 4.2.9: a server issues a NewSessionTicket only to a
    /// client that said it can use one. This server resumes with
    /// `psk_dhe_ke` only, so a client that offered no modes at all, or
    /// `psk_ke` alone, gets no ticket.
    #[test]
    fn server_issues_no_ticket_to_a_client_that_did_not_offer_psk_dhe_ke() {
        use super::super::handshake::messages::PSK_DHE_KE;
        assert!(
            has_new_session_ticket(&post_handshake_messages_with_psk_modes(Some(&[PSK_DHE_KE]))),
            "control: a client offering psk_dhe_ke gets a ticket"
        );
        assert!(
            !has_new_session_ticket(&post_handshake_messages_with_psk_modes(None)),
            "no psk_key_exchange_modes: no ticket"
        );
        assert!(
            !has_new_session_ticket(&post_handshake_messages_with_psk_modes(Some(&[0]))),
            "psk_ke only: no ticket"
        );
    }

    // ---- record_size_limit (RFC 8449) ----

    /// A TCP-record-layer config with `record_size_limit` set.
    fn tcp_config(mut cfg: HandshakeConfig, limit: Option<u16>) -> HandshakeConfig {
        cfg.mode = HandshakeMode::TcpRecordLayer;
        cfg.record_size_limit = limit;
        cfg
    }

    /// A ClientHello carrying `client_limit`, fed to a server configured
    /// with `server_limit`; returns the server's sink and outbound bytes.
    fn server_sees_client_hello_with(client_limit: Option<u16>, server_limit: Option<u16>) -> RecordingSink {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let mut server = HandshakeEngine::new(tcp_config(
            server_config_for(test_server_credentials(), KxPolicy::classical_only()),
            server_limit,
        ));
        let mut sink = RecordingSink::default();
        let kp = EphemeralKeyPair::generate().unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [3u8; 32],
            cipher_suites: SUPPORTED_CIPHER_SUITES.to_vec(),
            key_share: KeyShareEntry {
                group: NamedGroup::X25519.code(),
                share: Bytes::copy_from_slice(kp.public_key()),
            },
            supported_groups: vec![NamedGroup::X25519.code()],
            alpn: vec![],
            server_name: None,
            transport_parameters: None,
            early_data: false,
            psk: None,
            cookie: None,
            record_size_limit: client_limit,
            legacy_version: 0x0303,
            compress_certificate: false,
            offer_tls12_fallback: false,
            signature_schemes: None,
            cert_signature_schemes: None,
            tls12_cipher_suites: None,
            extra_key_shares: Vec::new(),
        });
        let wire = hello.encode();
        server.feed_handshake_data(&mut wire.as_ref(), &mut sink);
        sink
    }

    /// The bytes of a `record_size_limit` extension carrying `v`, as it sits
    /// inside a message.
    fn rsl_ext(v: u16) -> [u8; 6] {
        let b = v.to_be_bytes();
        [0x00, 0x1c, 0x00, 0x02, b[0], b[1]]
    }

    fn outbound_contains(sink: &RecordingSink, needle: &[u8]) -> bool {
        sink.outbound.iter().any(|m| m.windows(needle.len()).any(|w| w == needle))
    }

    #[test]
    fn server_negotiates_and_answers_in_encrypted_extensions() {
        let sink = server_sees_client_hello_with(Some(1000), Some(4000));
        assert_eq!(
            sink.record_limits,
            Some(RecordSizeLimits { send: 1000, receive: 4000 }),
            "{:?}",
            sink.events
        );
        assert!(outbound_contains(&sink, &rsl_ext(4000)), "EncryptedExtensions must carry the server's own limit");
        assert!(sink.alerts.is_empty(), "{:?}", sink.events);
    }

    #[test]
    fn the_limit_is_announced_before_the_first_protected_record_is_written() {
        // EncryptedExtensions is itself a protected record the client's limit
        // applies to, so the record layer must hear about it first.
        let sink = server_sees_client_hello_with(Some(1000), Some(4000));
        let limit_at = sink.events.iter().position(|e| e.starts_with("record_size_limit")).unwrap();
        let first_flight_after = sink.events.iter().skip(limit_at).any(|e| e.starts_with("outbound"));
        assert!(first_flight_after, "{:?}", sink.events);
        let keys_at = sink.events.iter().position(|e| e == "handshake_keys").unwrap();
        let ee_at = sink.events.iter().enumerate().filter(|(_, e)| e.starts_with("outbound")).nth(1).map(|(i, _)| i).unwrap();
        assert!(limit_at < ee_at && keys_at < ee_at, "{:?}", sink.events);
    }

    #[test]
    fn server_accepts_a_client_value_above_the_protocol_maximum_and_caps_what_it_sends() {
        // RFC 8449 §4: a server MUST NOT reject a limit larger than TLS 1.3 can
        // carry (the client did not know which version would be chosen).
        let sink = server_sees_client_hello_with(Some(65535), Some(4000));
        assert_eq!(sink.record_limits, Some(RecordSizeLimits { send: 16385, receive: 4000 }), "{:?}", sink.events);
    }

    #[test]
    fn our_own_advertised_limit_is_clamped_to_the_extensions_bounds() {
        let sink = server_sees_client_hello_with(Some(1000), Some(10));
        assert_eq!(sink.record_limits.unwrap().receive, 64, "below the RFC floor");
        assert!(outbound_contains(&sink, &rsl_ext(64)));
        let sink = server_sees_client_hello_with(Some(1000), Some(60000));
        assert_eq!(sink.record_limits.unwrap().receive, 16385);
    }

    #[test]
    fn a_client_value_below_64_is_a_fatal_illegal_parameter() {
        for bad in [0u16, 1, 63] {
            let sink = server_sees_client_hello_with(Some(bad), Some(4000));
            assert_eq!(sink.alerts, [AlertDescription::IllegalParameter], "value {bad}: {:?}", sink.events);
            assert!(sink.record_limits.is_none());
            assert!(sink.outbound.is_empty(), "nothing of our flight goes out first: {:?}", sink.events);
        }
        // Exactly the floor is fine.
        let sink = server_sees_client_hello_with(Some(64), Some(4000));
        assert!(sink.alerts.is_empty(), "{:?}", sink.events);
        assert_eq!(sink.record_limits.unwrap().send, 64);
    }

    /// The extension exists for clients that cannot buffer full-size records,
    /// so a server that implements it must honour one even when its operator
    /// never configured a limit of its own; ignoring it would send that
    /// client records it has to reject. (Found against GnuTLS, which aborts on
    /// exactly that.) The server then answers with the protocol maximum, i.e.
    /// no restriction on what it will accept.
    #[test]
    fn a_server_with_no_limit_of_its_own_still_honours_and_answers_the_client() {
        let sink = server_sees_client_hello_with(Some(1000), None);
        assert_eq!(
            sink.record_limits,
            Some(RecordSizeLimits { send: 1000, receive: 16385 }),
            "{:?}",
            sink.events
        );
        assert!(outbound_contains(&sink, &rsl_ext(16385)), "answers with the protocol maximum");
        assert!(sink.alerts.is_empty(), "{:?}", sink.events);
    }

    #[test]
    fn an_illegal_client_value_is_refused_whether_or_not_the_server_configured_a_limit() {
        let sink = server_sees_client_hello_with(Some(63), None);
        assert_eq!(sink.alerts, [AlertDescription::IllegalParameter], "{:?}", sink.events);
        assert!(sink.record_limits.is_none());
    }

    #[test]
    fn a_server_on_quic_ignores_the_extension() {
        // QUIC has no record layer; nothing about it may be negotiated there.
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let mut cfg = server_config_for(test_server_credentials(), KxPolicy::classical_only());
        cfg.mode = HandshakeMode::Quic;
        let mut server = HandshakeEngine::new(cfg);
        let mut sink = RecordingSink::default();
        let kp = EphemeralKeyPair::generate().unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [3u8; 32],
            cipher_suites: SUPPORTED_CIPHER_SUITES.to_vec(),
            key_share: KeyShareEntry {
                group: NamedGroup::X25519.code(),
                share: Bytes::copy_from_slice(kp.public_key()),
            },
            supported_groups: vec![NamedGroup::X25519.code()],
            alpn: vec![],
            server_name: None,
            transport_parameters: None,
            early_data: false,
            psk: None,
            cookie: None,
            record_size_limit: Some(63),
            legacy_version: 0x0303,
            compress_certificate: false,
            offer_tls12_fallback: false,
            signature_schemes: None,
            cert_signature_schemes: None,
            tls12_cipher_suites: None,
            extra_key_shares: Vec::new(),
        });
        server.feed_handshake_data(&mut hello.encode().as_ref(), &mut sink);
        assert!(sink.alerts.is_empty(), "even an illegal value is ignored on QUIC: {:?}", sink.events);
        assert!(sink.record_limits.is_none());
        assert!(!outbound_contains(&sink, &[0x00, 0x1c, 0x00, 0x02]));
    }

    #[test]
    fn a_server_only_answers_a_client_that_asked() {
        // RFC 8446 §4.2: a server may not send an extension the client did not,
        // however it is configured.
        let sink = server_sees_client_hello_with(None, Some(4000));
        assert!(sink.record_limits.is_none());
        assert!(sink.alerts.is_empty(), "{:?}", sink.events);
        assert!(!outbound_contains(&sink, &[0x00, 0x1c, 0x00, 0x02]));
    }

    /// A client engine's first flight (its ClientHello), for `mode`/`limit`.
    fn client_hello_bytes(mode: HandshakeMode, limit: Option<u16>) -> RecordingSink {
        let creds = test_server_credentials();
        let mut cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        cfg.mode = mode;
        cfg.record_size_limit = limit;
        let mut client = HandshakeEngine::new(cfg);
        let mut sink = RecordingSink::default();
        client.start(&mut sink);
        sink
    }

    #[test]
    fn the_client_offers_the_extension_only_when_configured_and_never_on_quic() {
        let on = client_hello_bytes(HandshakeMode::TcpRecordLayer, Some(2000));
        assert!(outbound_contains(&on, &rsl_ext(2000)));
        let dtls = client_hello_bytes(HandshakeMode::Dtls, Some(2000));
        assert!(outbound_contains(&dtls, &rsl_ext(2000)), "DTLS 1.3 offers it too");
        let off = client_hello_bytes(HandshakeMode::TcpRecordLayer, None);
        assert!(!outbound_contains(&off, &[0x00, 0x1c, 0x00, 0x02]), "absent by default");
        let quic = client_hello_bytes(HandshakeMode::Quic, Some(2000));
        assert!(!outbound_contains(&quic, &[0x00, 0x1c, 0x00, 0x02]), "QUIC has no record layer");
    }

    /// Feed `client` a hand-built EncryptedExtensions carrying `raw` as its
    /// `record_size_limit` body.
    fn client_gets_ee_with(client_limit: Option<u16>, raw: Option<&[u8]>) -> (bool, RecordingSink) {
        let creds = test_server_credentials();
        let mut cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        cfg.mode = HandshakeMode::TcpRecordLayer;
        cfg.record_size_limit = client_limit;
        cfg.alpn = vec![];
        let mut client = HandshakeEngine::new(cfg);
        let mut sink = RecordingSink::default();
        let ee = super::super::handshake::ParsedEncryptedExtensions {
            alpn: None,
            transport_parameters: None,
            early_data: false,
            record_size_limit: raw.map(Bytes::copy_from_slice),
            ech: None,
        };
        let ok = client.on_encrypted_extensions(ee, Bytes::new(), &mut sink);
        (ok, sink)
    }

    #[test]
    fn the_client_applies_the_servers_limit() {
        let (ok, sink) = client_gets_ee_with(Some(3000), Some(&1500u16.to_be_bytes()));
        assert!(ok, "{:?}", sink.events);
        assert_eq!(sink.record_limits, Some(RecordSizeLimits { send: 1500, receive: 3000 }));
        // Above the protocol maximum is clamped rather than fatal.
        let (ok, sink) = client_gets_ee_with(Some(3000), Some(&40000u16.to_be_bytes()));
        assert!(ok);
        assert_eq!(sink.record_limits.unwrap().send, 16385);
    }

    #[test]
    fn the_client_ignores_a_server_that_sent_none_and_applies_no_limit() {
        let (ok, sink) = client_gets_ee_with(Some(3000), None);
        assert!(ok);
        assert!(sink.record_limits.is_none(), "not negotiated: neither direction is limited");
    }

    #[test]
    fn the_client_rejects_an_extension_it_never_offered() {
        let (ok, sink) = client_gets_ee_with(None, Some(&1500u16.to_be_bytes()));
        assert!(!ok);
        assert_eq!(sink.alerts, [AlertDescription::UnsupportedExtension]);
    }

    #[test]
    fn the_client_rejects_a_malformed_or_illegal_server_value() {
        let (ok, sink) = client_gets_ee_with(Some(3000), Some(&[0x05]));
        assert!(!ok);
        assert_eq!(sink.alerts, [AlertDescription::DecodeError], "one octet is not a uint16");
        let (ok, sink) = client_gets_ee_with(Some(3000), Some(&[0, 5, 0]));
        assert!(!ok);
        assert_eq!(sink.alerts, [AlertDescription::DecodeError], "three octets neither");
        let (ok, sink) = client_gets_ee_with(Some(3000), Some(&63u16.to_be_bytes()));
        assert!(!ok);
        assert_eq!(sink.alerts, [AlertDescription::IllegalParameter]);
    }

    #[test]
    fn engine_reports_the_negotiated_limits() {
        let creds = test_server_credentials();
        let mut cfg = client_config_with_trust(&creds, KxPolicy::classical_only(), None);
        cfg.mode = HandshakeMode::TcpRecordLayer;
        cfg.record_size_limit = Some(3000);
        cfg.alpn = vec![];
        let mut client = HandshakeEngine::new(cfg);
        assert_eq!(client.record_size_limits(), None);
        let mut sink = RecordingSink::default();
        let ee = super::super::handshake::ParsedEncryptedExtensions {
            alpn: None,
            transport_parameters: None,
            early_data: false,
            record_size_limit: Some(Bytes::copy_from_slice(&1500u16.to_be_bytes())),
            ech: None,
        };
        assert!(client.on_encrypted_extensions(ee, Bytes::new(), &mut sink));
        assert_eq!(client.record_size_limits(), Some(RecordSizeLimits { send: 1500, receive: 3000 }));
    }

    // ---- ChaCha20-Poly1305 cipher suite negotiation ----

    /// A normal client always offers both `SUPPORTED_CIPHER_SUITES` entries
    /// (AES-128-GCM first preference), so a Hopf-vs-Hopf loopback can't
    /// reach ChaCha20-Poly1305 negotiation deterministically — this drives
    /// the real `on_client_hello` selection logic directly with a
    /// ChaCha-only offer (as a peer that doesn't support AES-128-GCM would
    /// send) and inspects the real `ServerHello` wire bytes. Real
    /// negotiation against an independent peer is additionally proven by
    /// the `rustls` interop tests in `hopf-tls`.
    #[test]
    fn server_selects_chacha20_poly1305_when_its_the_only_offered_suite() {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let creds = test_server_credentials();
        let server_cfg = server_config_for(creds, KxPolicy::classical_only());
        let mut server = HandshakeEngine::new(server_cfg);
        let mut sink = RecordingSink::default();

        let kp = EphemeralKeyPair::generate().unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [3u8; 32],
            cipher_suites: vec![CHACHA20_POLY1305_SHA256],
            key_share: KeyShareEntry {
                group: NamedGroup::X25519.code(),
                share: Bytes::copy_from_slice(kp.public_key()),
            },
            supported_groups: vec![NamedGroup::X25519.code()],
            alpn: vec![],
            server_name: None,
            transport_parameters: None,
            early_data: false,
            psk: None,
            cookie: None,
            record_size_limit: None,
            legacy_version: 0x0303,
            compress_certificate: false,
            offer_tls12_fallback: false,
            signature_schemes: None,
            cert_signature_schemes: None,
            tls12_cipher_suites: None,
            extra_key_shares: Vec::new(),
        });
        let wire = hello.encode();
        let mut input = wire.as_ref();
        server.feed_handshake_data(&mut input, &mut sink);

        assert!(
            !sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "server must accept a ChaCha-only offer: {:?}",
            sink.events
        );
        let sh_wire = sink.outbound.first().expect("ServerHello emitted");
        let parsed = crate::tls::handshake::collect::parse_server_hello(&sh_wire[4..]).expect("valid ServerHello");
        assert_eq!(parsed.cipher_suite, CHACHA20_POLY1305_SHA256);
        assert_eq!(sink.negotiated_aead, Some(Tls13Aead::ChaCha20Poly1305Sha256));
    }

    #[test]
    fn server_rejects_client_hello_with_no_mutually_supported_cipher_suite() {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let creds = test_server_credentials();
        let server_cfg = server_config_for(creds, KxPolicy::classical_only());
        let mut server = HandshakeEngine::new(server_cfg);
        let mut sink = RecordingSink::default();

        let kp = EphemeralKeyPair::generate().unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [3u8; 32],
            cipher_suites: vec![0xffff], // unrecognized/unsupported
            key_share: KeyShareEntry {
                group: NamedGroup::X25519.code(),
                share: Bytes::copy_from_slice(kp.public_key()),
            },
            supported_groups: vec![NamedGroup::X25519.code()],
            alpn: vec![],
            server_name: None,
            transport_parameters: None,
            early_data: false,
            psk: None,
            cookie: None,
            record_size_limit: None,
            legacy_version: 0x0303,
            compress_certificate: false,
            offer_tls12_fallback: false,
            signature_schemes: None,
            cert_signature_schemes: None,
            tls12_cipher_suites: None,
            extra_key_shares: Vec::new(),
        });
        let wire = hello.encode();
        let mut input = wire.as_ref();
        server.feed_handshake_data(&mut input, &mut sink);

        assert!(
            sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "{:?}",
            sink.events
        );
    }

    /// Browsers send several key shares at once (RFC 8446 §4.2.8). When the
    /// server's preferred group is one the client already sent a share for,
    /// but not the first, the server must use that share. Asking for a retry
    /// with a group the client has already offered makes BoringSSL (WebKit,
    /// Chrome) abort the handshake with `WRONG_CURVE`.
    #[test]
    fn server_uses_a_later_key_share_instead_of_retrying_for_a_group_already_offered() {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let creds = test_server_credentials();
        let server_cfg = server_config_for(creds, KxPolicy::default());
        let mut server = HandshakeEngine::new(server_cfg);
        let mut sink = RecordingSink::default();

        let classical = EphemeralKeyPair::generate().unwrap();
        let hybrid = LocalKeyShare::generate(NamedGroup::X25519MLKEM768).unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [4u8; 32],
            cipher_suites: SUPPORTED_CIPHER_SUITES.to_vec(),
            key_share: KeyShareEntry {
                group: NamedGroup::X25519.code(),
                share: Bytes::copy_from_slice(classical.public_key()),
            },
            extra_key_shares: vec![KeyShareEntry {
                group: NamedGroup::X25519MLKEM768.code(),
                share: hybrid.client_share_bytes(),
            }],
            supported_groups: vec![NamedGroup::X25519MLKEM768.code(), NamedGroup::X25519.code()],
            ..ClientHelloParams::default()
        });
        let wire = hello.encode();
        let mut input = wire.as_ref();
        server.feed_handshake_data(&mut input, &mut sink);

        assert!(
            !sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "{:?}",
            sink.events
        );
        assert_eq!(
            sink.negotiated_group,
            Some(NamedGroup::X25519MLKEM768.code()),
            "the server must answer with a ServerHello for the group it prefers, not a HelloRetryRequest: {:?}",
            sink.events
        );
    }

    /// Feed a QUIC server with the given group policy and
    /// `accept_offered_key_share` setting a ClientHello that lists the
    /// hybrid group first in `supported_groups` but only carries an X25519
    /// key share; returns the server's sink after its first reply.
    fn server_reply_to_classical_share_only(accept_offered_key_share: bool) -> RecordingSink {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let mut server_cfg = server_config_for(test_server_credentials(), KxPolicy::pqc_first());
        server_cfg.accept_offered_key_share = accept_offered_key_share;
        let mut server = HandshakeEngine::new(server_cfg);
        let mut sink = RecordingSink::default();
        let classical = EphemeralKeyPair::generate().unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [5u8; 32],
            cipher_suites: SUPPORTED_CIPHER_SUITES.to_vec(),
            key_share: KeyShareEntry {
                group: NamedGroup::X25519.code(),
                share: Bytes::copy_from_slice(classical.public_key()),
            },
            supported_groups: vec![NamedGroup::X25519MLKEM768.code(), NamedGroup::X25519.code()],
            ..ClientHelloParams::default()
        });
        let wire = hello.encode();
        let mut input = wire.as_ref();
        server.feed_handshake_data(&mut input, &mut sink);
        assert!(!sink.events.iter().any(|e| e.starts_with("protocol_error")), "{:?}", sink.events);
        sink
    }

    /// The first message the server sent is a `HelloRetryRequest`: a
    /// ServerHello whose random is the RFC 8446 section 4.1.3 constant.
    fn first_reply_is_hello_retry_request(sink: &RecordingSink) -> bool {
        let first = sink.outbound.first().expect("server sent nothing");
        first[0] == HandshakeType::ServerHello as u8 && first[6..38] == HELLO_RETRY_REQUEST_RANDOM
    }

    /// With `accept_offered_key_share`, a server that would rather have a
    /// hybrid share uses the X25519 share the client did send instead of a
    /// `HelloRetryRequest` for the hybrid group: no extra round trip, and
    /// no question of which QUIC version the retry goes in (picoquic and
    /// ngtcp2 each offer a different group, so no fixed preference avoided
    /// the retry for both). Without it the retry is unchanged.
    #[test]
    fn server_accepts_an_offered_key_share_instead_of_retrying_when_configured() {
        use crate::crypto::kx::NamedGroup;
        let sink = server_reply_to_classical_share_only(true);
        assert!(
            !first_reply_is_hello_retry_request(&sink),
            "the server must answer with a ServerHello for the offered group: {:?}",
            sink.events
        );
        assert_eq!(sink.negotiated_group, Some(NamedGroup::X25519.code()), "{:?}", sink.events);

        let sink = server_reply_to_classical_share_only(false);
        assert!(first_reply_is_hello_retry_request(&sink), "the default still retries for the preferred group: {:?}", sink.events);
        assert_eq!(sink.negotiated_group, None, "{:?}", sink.events);
    }

    /// Full HelloRetryRequest round trip (RFC 8446 §4.1.4): the client
    /// offers a hybrid key share (its top preference), the server only
    /// accepts classical X25519, so the server's mutual-group selection
    /// disagrees with the client's single offered key_share — the server
    /// sends HRR instead of failing, the client regenerates its key share
    /// for X25519 and resends ClientHello, and the handshake completes
    /// normally from there. If the RFC 8446 §4.4.1 transcript substitution
    /// (`message_hash(Hash(CH1)) || HRR || CH2 || …`) were wrong on either
    /// side, the Finished MAC check inside `client_send_finished` /
    /// `on_client_finished` would fail and `is_complete()` would be false —
    /// so this test exercises that transcript handling directly, not just
    /// the retry message exchange.
    #[test]
    fn hello_retry_request_round_trip_on_key_share_group_mismatch() {
        use crate::crypto::kx::NamedGroup;
        let creds = test_server_credentials();
        let server_cfg = server_config_for(creds.clone(), KxPolicy::classical_only());
        let client_cfg = client_config_with_trust(&creds, KxPolicy::default(), None);

        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();

        client.start(&mut sink); // CH1: hybrid key_share
        relay_server(&mut server, take_outbound(&mut sink), &mut sink); // -> HelloRetryRequest (wants X25519)
        assert!(
            !sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "server must retry, not fail, on a recoverable group mismatch: {:?}",
            sink.events
        );
        assert!(!client.is_complete());
        assert!(!server.is_complete());

        relay_client(&mut client, take_outbound(&mut sink), &mut sink); // -> CH2: X25519 key_share
        relay_server(&mut server, take_outbound(&mut sink), &mut sink); // -> ServerHello..Finished
        relay_client(&mut client, take_outbound(&mut sink), &mut sink); // client completes, -> client Finished
        relay_server(&mut server, take_outbound(&mut sink), &mut sink); // server completes

        assert!(client.is_complete(), "client: {:?}", sink.events);
        assert!(server.is_complete(), "server: {:?}", sink.events);
        assert_eq!(sink.negotiated_group, Some(NamedGroup::X25519.code()));
    }

    /// RFC 8446 §4.1.4 forbids a server sending a second `HelloRetryRequest`
    /// — a client that receives one anyway must fail the handshake, not
    /// loop retrying forever.
    #[test]
    fn second_hello_retry_request_is_rejected() {
        use crate::crypto::kx::NamedGroup;
        let creds = test_server_credentials();
        let client_cfg = client_config_with_trust(&creds, KxPolicy::default(), None);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();

        client.start(&mut sink); // CH1
        take_outbound(&mut sink);

        let hrr = build_hello_retry_request(&[], AES_128_GCM_SHA256, NamedGroup::X25519.code(), None, 0x0303, None).encode();
        let mut input = hrr.as_ref();
        client.feed_handshake_data(&mut input, &mut sink);
        assert!(
            !sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "first HelloRetryRequest must be accepted: {:?}",
            sink.events
        );
        take_outbound(&mut sink);

        let hrr2 = build_hello_retry_request(&[], AES_128_GCM_SHA256, NamedGroup::X25519.code(), None, 0x0303, None).encode();
        let mut input2 = hrr2.as_ref();
        client.feed_handshake_data(&mut input2, &mut sink);
        assert!(
            sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "a second HelloRetryRequest must be rejected: {:?}",
            sink.events
        );
    }

    /// `HandshakeMode::Dtls` end to end at the raw handshake-message level
    /// (below any record/reassembly layer — Phase 6's `hopf-core::dtls`
    /// module, not yet built, is what will actually feed reassembled bytes
    /// in through this same `feed_handshake_data` boundary; this test
    /// exercises exactly that boundary directly, the same way `run_loopback`
    /// does for TLS). Confirms `legacy_version` is `0xfefd` on the wire
    /// (RFC 9147 §5.3), `SecurityInfo::protocol` reports `"DTLSv1.3"`, and
    /// the handshake — including transcript hash / Finished verification —
    /// completes correctly with the DTLS `legacy_cookie` field present.
    #[test]
    fn dtls_mode_handshake_completes_with_correct_legacy_version_and_protocol_name() {
        let creds = test_server_credentials();
        let mut trust = TrustStore::new();
        trust.add_anchor(creds.cert_chain[0].clone());
        let client_cfg = HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Dtls,
            alpn: vec![Bytes::from_static(b"h3")],
            server_name: Some("localhost".into()),
            server: None,
            kx_policy: KxPolicy::classical_only(),
            trust_store: Some(trust),
            ..Default::default()
        };
        let server_cfg = HandshakeConfig {
            role: HandshakeRole::Server,
            mode: HandshakeMode::Dtls,
            alpn: vec![Bytes::from_static(b"h3")],
            server: Some(creds),
            kx_policy: KxPolicy::classical_only(),
            ..Default::default()
        };

        let mut server = HandshakeEngine::new(server_cfg);
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();

        client.start(&mut sink);
        let ch1 = sink.outbound.first().expect("ClientHello emitted").clone();
        assert_eq!(&ch1[4..6], &0xfefdu16.to_be_bytes(), "DTLS legacy_version on the wire");
        // RFC 9147 §5.3: the `supported_versions` extension must carry
        // DTLS 1.3's own codepoint {0xfe, 0xfc}, not TLS 1.3's {0x03, 0x04}
        // — `legacy_version` alone being correct doesn't prove this, since
        // it's a separate field; this crate's builders used to hardcode
        // the TLS value here regardless of transport, which a real DTLS
        // 1.3 peer (confirmed: wolfSSL) correctly rejected with a
        // `protocol_version` alert. Invisible to hopf-vs-hopf loopback
        // since both sides made the identical mistake.
        assert!(
            ch1.windows(7).any(|w| w == [0x00, 0x2b, 0x00, 0x03, 0x02, 0xfe, 0xfc]),
            "ClientHello must carry DTLS 1.3's supported_versions codepoint: {}",
            ch1.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );

        relay_server(&mut server, take_outbound(&mut sink), &mut sink);
        relay_client(&mut client, take_outbound(&mut sink), &mut sink);
        relay_server(&mut server, take_outbound(&mut sink), &mut sink);

        assert!(client.is_complete(), "client: {:?}", sink.events);
        assert!(server.is_complete(), "server: {:?}", sink.events);
        assert_eq!(sink.info.as_ref().and_then(|i| i.protocol()), Some("DTLSv1.3"));
    }

    /// Raw DTLS 1.3 ClientHello wire bytes with a caller-chosen, possibly
    /// empty `key_share` list — `build_client_hello`/`ClientHelloParams`
    /// always send exactly one entry, so this hand-builds the shape a real
    /// peer legitimately sends when it defers its key share to a followup
    /// ClientHello after an expected cookie round trip (RFC 8446 §4.1.4
    /// permits zero entries; confirmed: wolfSSL's DTLS 1.3 client does
    /// exactly this).
    fn build_dtls_client_hello_raw(supported_groups: &[u16], key_share_entries: &[(u16, &[u8])]) -> Bytes {
        let mut ext = BytesMut::new();
        ext.extend_from_slice(&43u16.to_be_bytes()); // supported_versions
        ext.extend_from_slice(&3u16.to_be_bytes());
        ext.extend_from_slice(&[2, 0xfe, 0xfc]);
        let mut sg = BytesMut::new();
        sg.extend_from_slice(&((supported_groups.len() * 2) as u16).to_be_bytes());
        for g in supported_groups {
            sg.extend_from_slice(&g.to_be_bytes());
        }
        ext.extend_from_slice(&10u16.to_be_bytes()); // supported_groups
        ext.extend_from_slice(&(sg.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sg);
        let mut ks_list = BytesMut::new();
        for (g, share) in key_share_entries {
            ks_list.extend_from_slice(&g.to_be_bytes());
            ks_list.extend_from_slice(&(share.len() as u16).to_be_bytes());
            ks_list.extend_from_slice(share);
        }
        let mut ks = BytesMut::new();
        ks.extend_from_slice(&(ks_list.len() as u16).to_be_bytes());
        ks.extend_from_slice(&ks_list);
        ext.extend_from_slice(&51u16.to_be_bytes()); // key_share
        ext.extend_from_slice(&(ks.len() as u16).to_be_bytes());
        ext.extend_from_slice(&ks);

        let mut body = BytesMut::new();
        body.extend_from_slice(&0xfefdu16.to_be_bytes()); // legacy_version
        body.extend_from_slice(&[0x11u8; 32]); // random
        body.extend_from_slice(&[0]); // legacy_session_id
        body.extend_from_slice(&[0]); // DTLS legacy_cookie
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[1, 0]); // compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut msg = BytesMut::new();
        msg.extend_from_slice(&[HandshakeType::ClientHello as u8]);
        let len = body.len() as u32;
        msg.extend_from_slice(&len.to_be_bytes()[1..]);
        msg.extend_from_slice(&body);
        msg.freeze()
    }

    /// RFC 8446 §4.1.4: a ClientHello with no (or too few) `key_share`
    /// entries must be answered with a `HelloRetryRequest` requesting a
    /// mutually-supported group, not rejected outright. Regression test
    /// for a real bug: `MessageCollector::take_parsed` used to hard-reject
    /// any `ClientHello` whose `peer_key_share` was `None`, before
    /// `on_client_hello`'s own (correct) group-mismatch-triggers-HRR logic
    /// ever got a chance to run. Found via real interop (wolfSSL's DTLS
    /// 1.3 client sends exactly this shape) — hopf's own `kx_policy`
    /// always generates a key share for its top preference, so no
    /// loopback test ever exercised an empty one.
    #[test]
    fn server_sends_hello_retry_request_when_client_offers_no_key_share() {
        use crate::crypto::kx::NamedGroup;
        let creds = test_server_credentials();
        let server_cfg = HandshakeConfig {
            role: HandshakeRole::Server,
            mode: HandshakeMode::Dtls,
            server: Some(creds),
            kx_policy: KxPolicy::classical_only(),
            ..Default::default()
        };
        let mut server = HandshakeEngine::new(server_cfg);
        let mut sink = RecordingSink::default();

        let ch = build_dtls_client_hello_raw(&[NamedGroup::X25519.code()], &[]);
        let mut input = ch.as_ref();
        server.feed_handshake_data(&mut input, &mut sink);

        assert!(
            !sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "server must retry, not fail, on an empty key_share list: {:?}",
            sink.events
        );
        assert!(!server.is_complete());
        assert!(!sink.outbound.is_empty(), "server must have sent a HelloRetryRequest");
    }

    /// Raw cookie-only `HelloRetryRequest` wire bytes — `supported_versions`
    /// and `cookie` extensions only, no `key_share` at all. Real peers
    /// (confirmed: wolfSSL's DTLS 1.3 server) send exactly this when the
    /// client's already-offered group is fine and only the RFC 9147 §5.1
    /// anti-amplification cookie round trip is needed.
    fn build_cookie_only_hrr_raw(cookie: &[u8]) -> Bytes {
        let mut ext = BytesMut::new();
        ext.extend_from_slice(&43u16.to_be_bytes()); // supported_versions
        ext.extend_from_slice(&2u16.to_be_bytes());
        ext.extend_from_slice(&[0xfe, 0xfc]);
        ext.extend_from_slice(&44u16.to_be_bytes()); // cookie
        ext.extend_from_slice(&((cookie.len() + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
        ext.extend_from_slice(cookie);

        let mut body = BytesMut::new();
        body.extend_from_slice(&0xfefdu16.to_be_bytes());
        body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        body.extend_from_slice(&[0]); // legacy_session_id_echo
        body.extend_from_slice(&AES_128_GCM_SHA256.to_be_bytes());
        body.extend_from_slice(&[0]); // compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut msg = BytesMut::new();
        msg.extend_from_slice(&[HandshakeType::ServerHello as u8]);
        let len = body.len() as u32;
        msg.extend_from_slice(&len.to_be_bytes()[1..]);
        msg.extend_from_slice(&body);
        msg.freeze()
    }

    /// RFC 8446 §4.1.4: a server MUST NOT include `key_share` in its
    /// `HelloRetryRequest` unless it actually needs to change the group —
    /// a cookie-only HRR is valid and, over DTLS, common (RFC 9147 §5.1).
    /// Regression test for a real bug: `on_hello_retry_request` used to
    /// require `sh.selected_group` to decode as a valid `NamedGroup`
    /// unconditionally, failing with `IllegalParameter` whenever
    /// `key_share` was absent instead of keeping the already-offered
    /// group. Found via real interop (wolfSSL's DTLS 1.3 server sends
    /// exactly this) — hopf's own server never sends a cookie-only HRR
    /// today, so no loopback test ever exercised receiving one.
    #[test]
    fn client_accepts_a_cookie_only_hello_retry_request_and_reuses_its_offered_group() {
        let creds = test_server_credentials();
        let mut trust = TrustStore::new();
        trust.add_anchor(creds.cert_chain[0].clone());
        let client_cfg = HandshakeConfig {
            role: HandshakeRole::Client,
            mode: HandshakeMode::Dtls,
            server_name: Some("localhost".into()),
            trust_store: Some(trust),
            kx_policy: KxPolicy::classical_only(),
            ..Default::default()
        };
        let mut client = HandshakeEngine::new(client_cfg);
        let mut sink = RecordingSink::default();

        client.start(&mut sink); // CH1, offering X25519
        take_outbound(&mut sink);

        let hrr = build_cookie_only_hrr_raw(b"a cookie");
        let mut input = hrr.as_ref();
        client.feed_handshake_data(&mut input, &mut sink);

        assert!(
            !sink.events.iter().any(|e| e.starts_with("protocol_error")),
            "client must accept a cookie-only HelloRetryRequest: {:?}",
            sink.events
        );
        let ch2 = take_outbound(&mut sink);
        assert!(!ch2.is_empty(), "client must resend ClientHello2");
        assert!(
            ch2[0].windows(2).any(|w| w == crate::crypto::kx::NamedGroup::X25519.code().to_be_bytes()),
            "ClientHello2 must still offer the same (only) group it originally offered"
        );
    }
}

// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! TLS 1.3 handshake message framing (RFC 8446 §4) — no record layer.

use bytes::{Bytes, BytesMut};

use super::super::tls12::messages as tls12_messages;
use super::verify::SUPPORTED_SIGNATURE_SCHEMES;

/// Handshake message type (RFC 8446 §B.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HandshakeType {
    /// ClientHello.
    ClientHello = 1,
    /// ServerHello.
    ServerHello = 2,
    /// NewSessionTicket (post-handshake).
    NewSessionTicket = 4,
    /// EncryptedExtensions.
    EncryptedExtensions = 8,
    /// CertificateRequest (RFC 8446 §4.3.2 — mTLS).
    CertificateRequest = 13,
    /// Certificate.
    Certificate = 11,
    /// CertificateVerify.
    CertificateVerify = 15,
    /// Finished.
    Finished = 20,
    /// KeyUpdate (RFC 8446 §4.6.3 — post-handshake, TCP-TLS-1.3 only).
    KeyUpdate = 24,
}

/// The fixed `ServerHello.random` value that marks a message as a
/// `HelloRetryRequest` rather than a real `ServerHello` (RFC 8446 §4.1.3) —
/// `SHA-256("HelloRetryRequest")`. Wire-identical to `ServerHello`
/// (handshake type 2); this is the only thing that distinguishes them.
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// One TLS handshake message (type + body, without the 4-byte header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeMessage {
    /// Message type.
    pub msg_type: HandshakeType,
    /// Message body (not including type/length header).
    pub body: Bytes,
}

impl HandshakeMessage {
    /// Serialize with 1-byte type + 3-byte length prefix (RFC 8446 §4).
    pub fn encode(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(4 + self.body.len());
        out.extend_from_slice(&[self.msg_type as u8]);
        let len = self.body.len();
        out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        out.extend_from_slice(&self.body);
        out.freeze()
    }
}

/// TLS extension type constants used in Phase 2 / 0-RTT.
pub mod ext {
    /// Server Name Indication (RFC 6066).
    pub const SERVER_NAME: u16 = 0;
    /// Application-Layer Protocol Negotiation (RFC 7301).
    pub const ALPN: u16 = 16;
    /// Supported Groups (RFC 8446 §4.2.7).
    pub const SUPPORTED_GROUPS: u16 = 10;
    /// Key Share (RFC 8446 §4.2.8).
    pub const KEY_SHARE: u16 = 51;
    /// QUIC transport parameters (RFC 9001 §8.2).
    pub const QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;
    /// Supported Versions (RFC 8446 §4.2.1).
    pub const SUPPORTED_VERSIONS: u16 = 43;
    /// Early data indication (RFC 8446 §4.2.10).
    pub const EARLY_DATA: u16 = 42;
    /// Pre-shared key (RFC 8446 §4.2.11) — must be last in ClientHello.
    pub const PRE_SHARED_KEY: u16 = 41;
    /// PSK key exchange modes (RFC 8446 §4.2.9).
    pub const PSK_KEY_EXCHANGE_MODES: u16 = 45;
    /// Signature Algorithms (RFC 8446 §4.2.3) — MUST be sent in ClientHello.
    pub const SIGNATURE_ALGORITHMS: u16 = 13;
    /// Signature Algorithms Cert (RFC 8446 §4.2.3 / RFC 9846 §1.4) — which
    /// certificate-chain signature algorithms this engine can verify.
    /// Always sent. A server also reads the client's list and refuses to
    /// send a chain signed with a scheme outside it (see the engine's
    /// `on_client_hello`); local chain *verification* stays governed by the
    /// fixed `ACCEPTED_CERT_SIGNATURE_SCHEMES` allowlist regardless.
    pub const SIGNATURE_ALGORITHMS_CERT: u16 = 0x0032;
    /// `compress_certificate` (RFC 8879 §3): the certificate compression
    /// algorithms this endpoint can decompress.
    pub const COMPRESS_CERTIFICATE: u16 = 27;
    /// Cookie (RFC 8446 §4.2.2) — carried in `HelloRetryRequest`, echoed
    /// verbatim by the client in its followup ClientHello.
    pub const COOKIE: u16 = 44;
    /// Record Size Limit (RFC 8449): the largest protected-record plaintext
    /// this endpoint is willing to receive.
    pub const RECORD_SIZE_LIMIT: u16 = 0x001c;
    /// Encrypted Client Hello (RFC 9849 §5).
    pub const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
    /// `ech_outer_extensions` (RFC 9849 §5.1) - only ever inside an
    /// `EncodedClientHelloInner`, never on the wire.
    pub const ECH_OUTER_EXTENSIONS: u16 = 0xfd00;
}

/// Smallest `record_size_limit` value an endpoint may send (RFC 8449 §4).
pub const MIN_RECORD_SIZE_LIMIT: u16 = 64;
/// Largest TLS 1.3 `TLSInnerPlaintext`: 2^14 content octets plus the one
/// content-type octet (RFC 8446 §5.4), and so the largest meaningful
/// `record_size_limit` for TLS 1.3 / DTLS 1.3 (RFC 8449 §4).
pub const MAX_RECORD_SIZE_LIMIT_13: u16 = 16385;

/// Decode a `record_size_limit` extension body (RFC 8449 §4): exactly one
/// `uint16`. `None` if the length is wrong.
pub fn decode_record_size_limit(data: &[u8]) -> Option<u16> {
    match data {
        [a, b] => Some(u16::from_be_bytes([*a, *b])),
        _ => None,
    }
}

/// `psk_dhe_ke` (RFC 8446 §4.2.9).
pub const PSK_DHE_KE: u8 = 1;

/// One offered key share in ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyShareEntry {
    /// IANA group id.
    pub group: u16,
    /// Key exchange bytes.
    pub share: Bytes,
}

/// Optional PSK identity for a resumptive ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedPsk {
    /// Opaque ticket identity.
    pub identity: Bytes,
    /// Obfuscated ticket age (milliseconds).
    pub obfuscated_ticket_age: u32,
    /// Binder (filled after truncated-CH hash).
    pub binder: [u8; 32],
}

/// Inputs for building a TLS 1.3 ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloParams {
    /// Client random.
    pub random: [u8; 32],
    /// Cipher suites offered, in preference order (e.g.
    /// [`SUPPORTED_CIPHER_SUITES`](super::super::engine::SUPPORTED_CIPHER_SUITES)).
    pub cipher_suites: Vec<u16>,
    /// Key share for the preferred group.
    pub key_share: KeyShareEntry,
    /// Supported groups in preference order.
    pub supported_groups: Vec<u16>,
    /// ALPN protocol names.
    pub alpn: Vec<Bytes>,
    /// SNI hostname.
    pub server_name: Option<String>,
    /// QUIC transport parameters extension (RFC 9001), if any.
    pub transport_parameters: Option<Bytes>,
    /// Offer early data (empty early_data extension).
    pub early_data: bool,
    /// Optional single PSK offer. `psk_key_exchange_modes` (psk_dhe_ke) is
    /// offered either way, so the server knows it may issue a ticket.
    pub psk: Option<OfferedPsk>,
    /// Cookie echoed back verbatim after a `HelloRetryRequest` carried one
    /// (RFC 8446 §4.2.2) — `None` on an initial ClientHello.
    pub cookie: Option<Bytes>,
    /// `record_size_limit` (RFC 8449) to advertise: the largest protected
    /// record plaintext this endpoint will receive. `None` omits the
    /// extension.
    pub record_size_limit: Option<u16>,
    /// `legacy_version` wire field — `0x0303` for TLS (RFC 8446 §4.1.2),
    /// `0xfefd` for DTLS 1.3 (RFC 9147 §5.3, reusing DTLS 1.2's wire value
    /// for backward-compat framing). The real version is always negotiated
    /// via `supported_versions`, identical on both transports.
    pub legacy_version: u16,
    /// Offer `compress_certificate` (RFC 8879) with every algorithm in
    /// [`SUPPORTED_ALGORITHMS`](super::cert_compression::SUPPORTED_ALGORITHMS).
    pub compress_certificate: bool,
    /// When true, `supported_versions` lists TLS 1.3 then TLS 1.2 (or their
    /// DTLS twins) so a single `ClientHello` can be answered by either
    /// protocol version — and the hello also carries everything a
    /// conformant TLS 1.2 server demands before it will answer at all: the
    /// TLS 1.2 cipher suites after the 1.3 ones, `secp256r1` in
    /// `supported_groups`, and the `extended_master_secret`,
    /// `renegotiation_info` and `ec_point_formats` extensions. A TLS 1.3
    /// server ignores all of those (RFC 8446 §4.1.2, §4.2).
    pub offer_tls12_fallback: bool,
    /// Key shares sent in addition to [`Self::key_share`] (which stays first). Browsers
    /// offer several; a server may prefer any of them (RFC 8446 §4.2.8).
    pub extra_key_shares: Vec<KeyShareEntry>,
    /// `signature_algorithms` to advertise (RFC 8446 §4.2.3), in preference
    /// order; `None` offers [`SUPPORTED_SIGNATURE_SCHEMES`].
    pub signature_schemes: Option<Vec<u16>>,
    /// `signature_algorithms_cert` to advertise (certificate-chain
    /// signatures, RFC 8446 §4.2.3); `None` offers
    /// [`crate::crypto::x509::ACCEPTED_CERT_SIGNATURE_SCHEMES`].
    pub cert_signature_schemes: Option<Vec<u16>>,
    /// With [`Self::offer_tls12_fallback`], the TLS 1.2 suites to append after
    /// the TLS 1.3 ones; `None` offers the TLS 1.2 engine's full default list.
    pub tls12_cipher_suites: Option<Vec<u16>>,
}

impl Default for ClientHelloParams {
    fn default() -> Self {
        Self {
            random: [0; 32],
            cipher_suites: Vec::new(),
            key_share: KeyShareEntry { group: 0, share: Bytes::new() },
            supported_groups: Vec::new(),
            alpn: Vec::new(),
            server_name: None,
            transport_parameters: None,
            early_data: false,
            psk: None,
            cookie: None,
            record_size_limit: None,
            legacy_version: 0x0303,
            compress_certificate: false,
            offer_tls12_fallback: false,
            extra_key_shares: Vec::new(),
            signature_schemes: None,
            cert_signature_schemes: None,
            tls12_cipher_suites: None,
        }
    }
}

/// Build a TLS 1.3 `ClientHello`.
///
/// When [`ClientHelloParams::psk`] is set, binders must already be computed (or
/// zeros for a truncated build used only to measure binder offset). Prefer
/// [`build_client_hello_with_binder`] for the resumptive path.
pub fn build_client_hello(params: &ClientHelloParams) -> HandshakeMessage {
    let (msg, _) = build_client_hello_inner(params, true, None);
    msg
}

/// Build a `ClientHello` carrying an `encrypted_client_hello` extension
/// (RFC 9849 §5) whose body is `ech_extension` - the inner marker for a
/// ClientHelloInner, or the outer variant for a ClientHelloOuter. Placed after
/// every other extension, which ECH's outer construction requires (its
/// payload is computed last). A real ECH offer never carries a PSK; a GREASE
/// one may (then use [`build_client_hello_with_binder`]).
pub fn build_client_hello_with_ech(params: &ClientHelloParams, ech_extension: &[u8]) -> HandshakeMessage {
    let (msg, _) = build_client_hello_inner(params, true, Some(ech_extension));
    msg
}

/// Build a resumptive ClientHello: compute the binder over the truncated
/// form, then emit the complete message. `ech_extension` is an optional
/// (GREASE) `encrypted_client_hello` body, RFC 9849 §6.2; it precedes
/// `pre_shared_key`, so the binder covers it.
pub fn build_client_hello_with_binder(
    mut params: ClientHelloParams,
    ech_extension: Option<&[u8]>,
    compute_binder: impl FnOnce(&[u8; 32]) -> [u8; 32],
) -> HandshakeMessage {
    assert!(params.psk.is_some(), "psk required");
    // Placeholder binders for length accounting in truncated form.
    if let Some(psk) = params.psk.as_mut() {
        psk.binder = [0u8; 32];
    }
    let (_, truncated) = build_client_hello_inner(&params, false, ech_extension);
    let truncated = truncated.expect("psk required for truncated CH");
    let hash = {
        use aws_lc_rs::digest::{digest, SHA256};
        let d = digest(&SHA256, &truncated);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    };
    let binder = compute_binder(&hash);
    if let Some(psk) = params.psk.as_mut() {
        psk.binder = binder;
    }
    build_client_hello_inner(&params, true, ech_extension).0
}

fn build_client_hello_inner(
    params: &ClientHelloParams,
    include_binders: bool,
    ech_extension: Option<&[u8]>,
) -> (HandshakeMessage, Option<Bytes>) {
    let mut body = BytesMut::new();
    body.extend_from_slice(&params.legacy_version.to_be_bytes());
    body.extend_from_slice(&params.random);
    body.extend_from_slice(&[0]);
    // DTLS's ClientHello has one more fixed-position field TLS's doesn't:
    // `opaque legacy_cookie<0..255>`, right after `legacy_session_id`
    // (RFC 9147 §5.3) — always empty for DTLS 1.3, whose own cookie
    // exchange uses the `cookie` extension (RFC 8446 §4.2.2) instead, same
    // as TLS 1.3's HelloRetryRequest. `legacy_version` is the wire's own
    // discriminator for which shape follows, so no separate mode flag is
    // threaded through just for this.
    if params.legacy_version == 0xfefd {
        body.extend_from_slice(&[0]);
    }
    // With the TLS 1.2 fallback on offer, the 1.2 suites follow the 1.3
    // ones — a 1.3 server picks from its own list and never sees them as
    // more than noise, a 1.2 server has nothing else to pick from.
    let tls12_suites: &[u16] = if params.offer_tls12_fallback {
        params
            .tls12_cipher_suites
            .as_deref()
            .unwrap_or(super::super::tls12::engine::SUPPORTED_CIPHER_SUITES)
    } else {
        &[]
    };
    let suite_count = params.cipher_suites.len() + tls12_suites.len();
    body.extend_from_slice(&((suite_count * 2) as u16).to_be_bytes());
    for suite in params.cipher_suites.iter().chain(tls12_suites) {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]);

    let mut extensions = BytesMut::new();
    // RFC 9147 §5.3: DTLS 1.3's own `supported_versions` codepoint is
    // {0xfe, 0xfc}, not TLS 1.3's {0x03, 0x04} — `legacy_version` is this
    // message's own DTLS/TLS discriminator (see its use above).
    let real_version: [u8; 2] = if params.legacy_version == 0xfefd { [0xfe, 0xfc] } else { [0x03, 0x04] };
    let supported_versions: &[u8] = if params.offer_tls12_fallback {
        match params.legacy_version {
            0xfefd => &[0x04, 0xfe, 0xfc, 0xfe, 0xfd],
            0x0303 => &[0x04, 0x03, 0x04, 0x03, 0x03],
            _ => &[0x02, real_version[0], real_version[1]],
        }
    } else {
        &[0x02, real_version[0], real_version[1]]
    };
    push_extension(&mut extensions, ext::SUPPORTED_VERSIONS, supported_versions);
    {
        // The 1.2 engine's client side does ECDHE over X25519 (already in
        // every key-exchange policy that allows classical groups) and
        // secp256r1, which the TLS 1.3 policies never list as a plain
        // group — so a fallback offer appends it, last, for the 1.2 server
        // that supports nothing newer. A 1.3 server that picked it would
        // get no key share for it and fail the handshake, which is the same
        // outcome as having no group in common at all.
        let mut groups = params.supported_groups.clone();
        if params.offer_tls12_fallback && !groups.contains(&tls12_messages::NAMED_CURVE_SECP256R1) {
            groups.push(tls12_messages::NAMED_CURVE_SECP256R1);
        }
        push_extension(&mut extensions, ext::SUPPORTED_GROUPS, &encode_group_list(&groups));
    }
    if params.offer_tls12_fallback {
        // What the TLS 1.2 engine's own ClientHello always carries (see
        // `tls12::messages::build_client_hello`), and what its server side
        // insists on: Extended Master Secret (RFC 7627 §5.1, mandatory
        // there), the RFC 5746 secure-renegotiation signal (empty
        // `renegotiation_info`), and the point format we accept (RFC 8422
        // §5.1.2 — uncompressed only). Meaningless to TLS 1.3 and ignored by
        // it (RFC 8446 §4.1.2).
        push_extension(&mut extensions, tls12_messages::ext::EXTENDED_MASTER_SECRET, &[]);
        push_extension(&mut extensions, tls12_messages::ext::RENEGOTIATION_INFO, &[0]);
        push_extension(
            &mut extensions,
            tls12_messages::ext::EC_POINT_FORMATS,
            &[1, tls12_messages::EC_POINT_FORMAT_UNCOMPRESSED],
        );
    }
    push_extension(
        &mut extensions,
        ext::KEY_SHARE,
        &encode_key_share_list(&std::iter::once(params.key_share.clone()).chain(params.extra_key_shares.iter().cloned()).collect::<Vec<_>>()),
    );
    push_extension(
        &mut extensions,
        ext::SIGNATURE_ALGORITHMS,
        &encode_scheme_list(params.signature_schemes.as_deref().unwrap_or(SUPPORTED_SIGNATURE_SCHEMES)),
    );
    {
        // RFC 9846 §1.4: which certificate-chain signature algorithms this
        // engine can verify — always sent; see crypto::x509's matching
        // constant.
        let schemes = params
            .cert_signature_schemes
            .as_deref()
            .unwrap_or(crate::crypto::x509::ACCEPTED_CERT_SIGNATURE_SCHEMES);
        let mut bytes = BytesMut::with_capacity(2 * schemes.len());
        for scheme in schemes {
            bytes.extend_from_slice(&scheme.to_be_bytes());
        }
        let mut sig_algs_cert = BytesMut::with_capacity(2 + bytes.len());
        sig_algs_cert.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        sig_algs_cert.extend_from_slice(&bytes);
        push_extension(&mut extensions, ext::SIGNATURE_ALGORITHMS_CERT, &sig_algs_cert);
    }
    if params.compress_certificate {
        // `CertificateCompressionAlgorithm algorithms<2..2^8-2>`.
        let algs = super::cert_compression::SUPPORTED_ALGORITHMS;
        let mut body = BytesMut::with_capacity(1 + 2 * algs.len());
        body.extend_from_slice(&[(2 * algs.len()) as u8]);
        for a in algs {
            body.extend_from_slice(&a.to_be_bytes());
        }
        push_extension(&mut extensions, ext::COMPRESS_CERTIFICATE, &body);
    }
    if !params.alpn.is_empty() {
        let names: Vec<&[u8]> = params.alpn.iter().map(|p| p.as_ref()).collect();
        push_extension(&mut extensions, ext::ALPN, &encode_alpn_extension_data(&names));
    }
    if let Some(name) = &params.server_name {
        let host = name.as_bytes();
        let mut sni = BytesMut::new();
        // ServerNameList: list_len | NameType(1) | host_len | host (RFC 6066).
        sni.extend_from_slice(&(host.len() as u16 + 3).to_be_bytes());
        sni.extend_from_slice(&[0u8]); // host_name
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);
        push_extension(&mut extensions, ext::SERVER_NAME, &sni);
    }
    if let Some(tp) = &params.transport_parameters {
        push_extension(&mut extensions, ext::QUIC_TRANSPORT_PARAMETERS, tp);
    }
    if params.early_data {
        push_extension(&mut extensions, ext::EARLY_DATA, &[]);
    }
    if let Some(limit) = params.record_size_limit {
        push_extension(&mut extensions, ext::RECORD_SIZE_LIMIT, &limit.to_be_bytes());
    }
    // Always offered, not only when resuming (RFC 8446 section 4.2.9): a
    // server issues a NewSessionTicket only to a client that said it can
    // use one (picotls, NSS), so a first connection without this extension
    // never gets a ticket to resume with.
    push_extension(&mut extensions, ext::PSK_KEY_EXCHANGE_MODES, &[1, PSK_DHE_KE]);
    if let Some(cookie) = &params.cookie {
        push_extension(&mut extensions, ext::COOKIE, cookie);
    }
    if let Some(ech) = ech_extension {
        push_extension(&mut extensions, ext::ENCRYPTED_CLIENT_HELLO, ech);
    }

    let mut truncated_wire = None;
    if let Some(psk) = &params.psk {
        // pre_shared_key MUST be last (RFC 8446 §4.2.11).
        let mut identities = BytesMut::new();
        identities.extend_from_slice(&(psk.identity.len() as u16).to_be_bytes());
        identities.extend_from_slice(&psk.identity);
        identities.extend_from_slice(&psk.obfuscated_ticket_age.to_be_bytes());
        let mut id_list = BytesMut::new();
        id_list.extend_from_slice(&(identities.len() as u16).to_be_bytes());
        id_list.extend_from_slice(&identities);

        // One binder entry: 1-byte length + 32-byte binder.
        let binder_entries_len = 1 + 32;
        let binders_vector_len = binder_entries_len as u16; // length of binder entries only
        let ext_payload_len = id_list.len() + 2 + binder_entries_len;

        // The partial ClientHello ends where the binders list begins, so it
        // leaves out the list's own 2-byte length as well as the binders
        // (RFC 8446 section 4.2.11.2). The length fields in it still count
        // the whole list.
        let binders_list_len = 2 + binder_entries_len;
        let mut trunc_ext = extensions.clone();
        trunc_ext.extend_from_slice(&ext::PRE_SHARED_KEY.to_be_bytes());
        trunc_ext.extend_from_slice(&(ext_payload_len as u16).to_be_bytes());
        trunc_ext.extend_from_slice(&id_list);

        let full_ext_len = trunc_ext.len() + binders_list_len;
        let mut trunc_body = body.clone();
        trunc_body.extend_from_slice(&(full_ext_len as u16).to_be_bytes());
        trunc_body.extend_from_slice(&trunc_ext);
        let full_body_len = trunc_body.len() + binders_list_len;
        let mut trunc_msg = BytesMut::with_capacity(4 + trunc_body.len());
        trunc_msg.extend_from_slice(&[HandshakeType::ClientHello as u8]);
        trunc_msg.extend_from_slice(&[
            (full_body_len >> 16) as u8,
            (full_body_len >> 8) as u8,
            full_body_len as u8,
        ]);
        trunc_msg.extend_from_slice(&trunc_body);
        truncated_wire = Some(trunc_msg.freeze());

        if include_binders {
            let mut psk_payload = BytesMut::new();
            psk_payload.extend_from_slice(&id_list);
            psk_payload.extend_from_slice(&binders_vector_len.to_be_bytes());
            psk_payload.extend_from_slice(&[32u8]);
            psk_payload.extend_from_slice(&psk.binder);
            push_extension(&mut extensions, ext::PRE_SHARED_KEY, &psk_payload);
        }
    }

    if include_binders || params.psk.is_none() {
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
    }

    (
        HandshakeMessage {
            msg_type: HandshakeType::ClientHello,
            body: body.freeze(),
        },
        truncated_wire,
    )
}

/// ServerHello with optional selected PSK identity index (`None` for a
/// full, non-resumptive handshake). `legacy_session_id_echo` must be
/// exactly the `legacy_session_id` the client sent in its `ClientHello`
/// (RFC 8446 §4.1.3) — an empty client value is fine to echo as empty,
/// but a client using middlebox-compat mode (Appendix D.4) sends a
/// random 32 bytes and aborts if the echo doesn't match.
pub fn build_server_hello_ext(
    random: &[u8; 32],
    legacy_session_id_echo: &[u8],
    cipher_suite: u16,
    group: u16,
    key_share: &[u8],
    selected_identity: Option<u16>,
    legacy_version: u16,
) -> HandshakeMessage {
    let mut body = BytesMut::new();
    body.extend_from_slice(&legacy_version.to_be_bytes());
    body.extend_from_slice(random);
    body.extend_from_slice(&[legacy_session_id_echo.len() as u8]);
    body.extend_from_slice(legacy_session_id_echo);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.extend_from_slice(&[0]);

    let mut extensions = BytesMut::new();
    let real_version: [u8; 2] = if legacy_version == 0xfefd { [0xfe, 0xfc] } else { [0x03, 0x04] };
    push_extension(&mut extensions, ext::SUPPORTED_VERSIONS, &real_version);
    let mut ks = BytesMut::new();
    ks.extend_from_slice(&group.to_be_bytes());
    ks.extend_from_slice(&(key_share.len() as u16).to_be_bytes());
    ks.extend_from_slice(key_share);
    push_extension(&mut extensions, ext::KEY_SHARE, &ks);
    if let Some(idx) = selected_identity {
        push_extension(&mut extensions, ext::PRE_SHARED_KEY, &idx.to_be_bytes());
    }
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    HandshakeMessage {
        msg_type: HandshakeType::ServerHello,
        body: body.freeze(),
    }
}

/// Build a `HelloRetryRequest` (RFC 8446 §4.1.4) — wire-identical to
/// `ServerHello` (same handshake type, 2) but with `random` fixed to
/// [`HELLO_RETRY_REQUEST_RANDOM`] and a `key_share` extension carrying only
/// the requested `selected_group` (RFC 8446 §4.2.8's
/// `KeyShareHelloRetryRequest` — no key bytes, unlike a real `ServerHello`'s
/// `key_share`). `legacy_session_id_echo` follows the same rule as
/// [`build_server_hello_ext`]. `cookie`, when set, is echoed verbatim by the
/// client in its followup ClientHello.
/// `ech_confirmation`, when set, becomes an `encrypted_client_hello`
/// extension of 8 octets: `hrr_accept_confirmation` (RFC 9849 §7.2.1) when
/// ECH was accepted, or - for a client-facing server that rejected ECH -
/// optionally 8 random octets (§7.1).
pub fn build_hello_retry_request(
    legacy_session_id_echo: &[u8],
    cipher_suite: u16,
    selected_group: u16,
    cookie: Option<&[u8]>,
    legacy_version: u16,
    ech_confirmation: Option<&[u8; 8]>,
) -> HandshakeMessage {
    let mut body = BytesMut::new();
    body.extend_from_slice(&legacy_version.to_be_bytes());
    body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
    body.extend_from_slice(&[legacy_session_id_echo.len() as u8]);
    body.extend_from_slice(legacy_session_id_echo);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.extend_from_slice(&[0]);

    let mut extensions = BytesMut::new();
    let real_version: [u8; 2] = if legacy_version == 0xfefd { [0xfe, 0xfc] } else { [0x03, 0x04] };
    push_extension(&mut extensions, ext::SUPPORTED_VERSIONS, &real_version);
    push_extension(&mut extensions, ext::KEY_SHARE, &selected_group.to_be_bytes());
    if let Some(cookie) = cookie {
        push_extension(&mut extensions, ext::COOKIE, cookie);
    }
    if let Some(conf) = ech_confirmation {
        push_extension(&mut extensions, ext::ENCRYPTED_CLIENT_HELLO, conf);
    }
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    HandshakeMessage {
        msg_type: HandshakeType::ServerHello,
        body: body.freeze(),
    }
}

/// EncryptedExtensions with optional early_data acceptance (`false` for a
/// handshake that never offered/accepted 0-RTT). `alpn` is the negotiated protocol —
/// `None` when the client didn't offer the extension or none of its offers matched (RFC 8446
/// §4.2: a server MUST NOT send an extension the client didn't offer — `Some(b"h3")` when the
/// client sent no ALPN extension at all is a real, previously-shipped bug, not padding).
/// `ech_retry_configs`, when set, becomes an `encrypted_client_hello`
/// extension carrying an encoded `ECHConfigList` (RFC 9849 §7.1) - sent when
/// the server rejected (or could not decrypt) the client's ECH.
pub fn build_encrypted_extensions_ext(
    alpn: Option<&[u8]>,
    transport_parameters: Option<&[u8]>,
    early_data_accepted: bool,
    record_size_limit: Option<u16>,
    ech_retry_configs: Option<&[u8]>,
) -> HandshakeMessage {
    let mut extensions = BytesMut::new();
    if let Some(alpn) = alpn {
        push_extension(&mut extensions, ext::ALPN, &encode_alpn_extension_data(&[alpn]));
    }
    if let Some(tp) = transport_parameters {
        push_extension(&mut extensions, ext::QUIC_TRANSPORT_PARAMETERS, tp);
    }
    if early_data_accepted {
        push_extension(&mut extensions, ext::EARLY_DATA, &[]);
    }
    // RFC 8449 §4: in TLS 1.3 the server answers in EncryptedExtensions, and
    // only when the client sent the extension.
    if let Some(limit) = record_size_limit {
        push_extension(&mut extensions, ext::RECORD_SIZE_LIMIT, &limit.to_be_bytes());
    }
    if let Some(configs) = ech_retry_configs {
        push_extension(&mut extensions, ext::ENCRYPTED_CLIENT_HELLO, configs);
    }
    let mut body = BytesMut::new();
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    HandshakeMessage {
        msg_type: HandshakeType::EncryptedExtensions,
        body: body.freeze(),
    }
}

/// Build a NewSessionTicket (RFC 8446 §4.6.1) with optional early_data.
pub fn build_new_session_ticket(
    ticket_lifetime: u32,
    ticket_age_add: u32,
    ticket_nonce: &[u8],
    ticket: &[u8],
    max_early_data_size: u32,
) -> HandshakeMessage {
    let mut body = BytesMut::new();
    body.extend_from_slice(&ticket_lifetime.to_be_bytes());
    body.extend_from_slice(&ticket_age_add.to_be_bytes());
    body.extend_from_slice(&[ticket_nonce.len() as u8]);
    body.extend_from_slice(ticket_nonce);
    body.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    body.extend_from_slice(ticket);
    let mut extensions = BytesMut::new();
    if max_early_data_size > 0 {
        push_extension(
            &mut extensions,
            ext::EARLY_DATA,
            &max_early_data_size.to_be_bytes(),
        );
    }
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    HandshakeMessage {
        msg_type: HandshakeType::NewSessionTicket,
        body: body.freeze(),
    }
}

/// Build a TLS 1.3 `Certificate` message. `context` is the
/// `certificate_request_context` (RFC 8446 §4.4.2) — empty for the server's
/// own unsolicited `Certificate`, or the exact bytes echoed from a peer
/// `CertificateRequest` when this is a client's response to one.
pub fn build_certificate(context: &[u8], chain: &[&[u8]]) -> HandshakeMessage {
    let mut cert_list = BytesMut::new();
    for cert in chain {
        cert_list.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
        cert_list.extend_from_slice(cert);
        cert_list.extend_from_slice(&0u16.to_be_bytes());
    }
    let mut body = BytesMut::with_capacity(1 + context.len() + 3 + cert_list.len());
    body.extend_from_slice(&[context.len() as u8]);
    body.extend_from_slice(context);
    body.extend_from_slice(&(cert_list.len() as u32).to_be_bytes()[1..]);
    body.extend_from_slice(&cert_list);
    HandshakeMessage {
        msg_type: HandshakeType::Certificate,
        body: body.freeze(),
    }
}

/// `SignatureScheme supported_signature_algorithms<2..2^16-2>` extension data.
fn encode_scheme_list(schemes: &[u16]) -> BytesMut {
    let mut out = BytesMut::with_capacity(2 + 2 * schemes.len());
    out.extend_from_slice(&((2 * schemes.len()) as u16).to_be_bytes());
    for scheme in schemes {
        out.extend_from_slice(&scheme.to_be_bytes());
    }
    out
}

/// Build a `CertificateRequest` (RFC 8446 §4.3.2) listing `schemes` as the
/// acceptable `CertificateVerify` signature algorithms. `context` is opaque
/// and echoed back verbatim in the client's `Certificate` response's own
/// context field.
pub fn build_certificate_request(context: &[u8], schemes: &[u16]) -> HandshakeMessage {
    let mut body = BytesMut::new();
    body.extend_from_slice(&[context.len() as u8]);
    body.extend_from_slice(context);
    let mut extensions = BytesMut::new();
    push_extension(&mut extensions, ext::SIGNATURE_ALGORITHMS, &encode_scheme_list(schemes));
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    HandshakeMessage {
        msg_type: HandshakeType::CertificateRequest,
        body: body.freeze(),
    }
}

/// Build a `CertificateVerify` message.
pub fn build_certificate_verify(scheme: u16, signature: &[u8]) -> HandshakeMessage {
    let mut body = BytesMut::new();
    body.extend_from_slice(&scheme.to_be_bytes());
    body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    body.extend_from_slice(signature);
    HandshakeMessage {
        msg_type: HandshakeType::CertificateVerify,
        body: body.freeze(),
    }
}

/// Build a `Finished` message.
pub fn build_finished(verify_data: &[u8]) -> HandshakeMessage {
    HandshakeMessage {
        msg_type: HandshakeType::Finished,
        body: Bytes::copy_from_slice(verify_data),
    }
}

/// `KeyUpdateRequest` values (RFC 8446 §4.6.3).
pub mod key_update_request {
    /// `update_not_requested(0)`.
    pub const NOT_REQUESTED: u8 = 0;
    /// `update_requested(1)`.
    pub const REQUESTED: u8 = 1;
}

/// Build a `KeyUpdate` message — single-byte `KeyUpdateRequest` body
/// (RFC 8446 §4.6.3). Post-handshake: never part of the transcript hash.
pub fn build_key_update(kind: u8) -> HandshakeMessage {
    HandshakeMessage { msg_type: HandshakeType::KeyUpdate, body: Bytes::copy_from_slice(&[kind]) }
}

fn push_extension(out: &mut BytesMut, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// ALPN extension_data (RFC 7301 §3.1): `ProtocolNameList` — a 2-byte overall
/// length, then each protocol name as a 1-byte length + bytes.
fn encode_alpn_extension_data(protocols: &[&[u8]]) -> BytesMut {
    let mut names = BytesMut::new();
    for proto in protocols {
        names.extend_from_slice(&[proto.len() as u8]);
        names.extend_from_slice(proto);
    }
    let mut out = BytesMut::with_capacity(2 + names.len());
    out.extend_from_slice(&(names.len() as u16).to_be_bytes());
    out.extend_from_slice(&names);
    out
}

fn encode_group_list(groups: &[u16]) -> Bytes {
    let mut out = BytesMut::with_capacity(2 + groups.len() * 2);
    out.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        out.extend_from_slice(&g.to_be_bytes());
    }
    out.freeze()
}

fn encode_key_share_list(entries: &[KeyShareEntry]) -> Bytes {
    let mut body = BytesMut::new();
    for e in entries {
        body.extend_from_slice(&e.group.to_be_bytes());
        body.extend_from_slice(&(e.share.len() as u16).to_be_bytes());
        body.extend_from_slice(&e.share);
    }
    let mut out = BytesMut::with_capacity(2 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out.freeze()
}

/// Test helper: rewrite the `signature_algorithms_cert` extension of a
/// TCP-framed (non-DTLS) `ClientHello` handshake message - TLS 1.3 or
/// TLS 1.2, they share the layout - to carry exactly `schemes`, fixing up
/// the handshake and extensions-block lengths. Lets an engine test play a
/// client that can verify only some chain signature algorithms.
#[cfg(test)]
pub(crate) fn rewrite_client_hello_sig_algs_cert(hello: &[u8], schemes: &[u16]) -> Vec<u8> {
    let mut i = 4 + 2 + 32; // handshake header, legacy_version, random
    i += 1 + hello[i] as usize; // session id
    i += 2 + u16::from_be_bytes([hello[i], hello[i + 1]]) as usize; // cipher suites
    i += 1 + hello[i] as usize; // compression methods
    let ext_len_at = i;
    let ext_end = i + 2 + u16::from_be_bytes([hello[i], hello[i + 1]]) as usize;
    i += 2;
    let mut body = hello[..ext_len_at].to_vec();
    let mut exts = Vec::new();
    let mut found = false;
    while i < ext_end {
        let et = u16::from_be_bytes([hello[i], hello[i + 1]]);
        let el = u16::from_be_bytes([hello[i + 2], hello[i + 3]]) as usize;
        if et == ext::SIGNATURE_ALGORITHMS_CERT {
            found = true;
            exts.extend_from_slice(&et.to_be_bytes());
            exts.extend_from_slice(&((2 + 2 * schemes.len()) as u16).to_be_bytes());
            exts.extend_from_slice(&((2 * schemes.len()) as u16).to_be_bytes());
            for sc in schemes {
                exts.extend_from_slice(&sc.to_be_bytes());
            }
        } else {
            exts.extend_from_slice(&hello[i..i + 4 + el]);
        }
        i += 4 + el;
    }
    assert!(found, "ClientHello carries no signature_algorithms_cert");
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let len = body.len() - 4;
    body[1..4].copy_from_slice(&(len as u32).to_be_bytes()[1..]);
    body
}

/// Test helper: rewrite one extension of a TCP-framed `ClientHello`
/// handshake message, fixing up the handshake and extensions-block
/// lengths. `data` of `None` removes the extension; `Some` replaces its
/// `extension_data` (or appends the extension when it was absent). Lets an
/// engine test play a client that offers an extension this crate's own
/// builder always writes one way.
#[cfg(test)]
pub(crate) fn rewrite_client_hello_extension(hello: &[u8], ext_type: u16, data: Option<&[u8]>) -> Vec<u8> {
    let mut i = 4 + 2 + 32; // handshake header, legacy_version, random
    i += 1 + hello[i] as usize; // session id
    i += 2 + u16::from_be_bytes([hello[i], hello[i + 1]]) as usize; // cipher suites
    i += 1 + hello[i] as usize; // compression methods
    let ext_len_at = i;
    let ext_end = i + 2 + u16::from_be_bytes([hello[i], hello[i + 1]]) as usize;
    i += 2;
    let mut body = hello[..ext_len_at].to_vec();
    let mut exts = BytesMut::new();
    let mut found = false;
    while i < ext_end {
        let et = u16::from_be_bytes([hello[i], hello[i + 1]]);
        let el = u16::from_be_bytes([hello[i + 2], hello[i + 3]]) as usize;
        if et == ext_type {
            found = true;
            if let Some(d) = data {
                push_extension(&mut exts, et, d);
            }
        } else {
            exts.extend_from_slice(&hello[i..i + 4 + el]);
        }
        i += 4 + el;
    }
    if let (false, Some(d)) = (found, data) {
        push_extension(&mut exts, ext_type, d);
    }
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let len = body.len() - 4;
    body[1..4].copy_from_slice(&(len as u32).to_be_bytes()[1..]);
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::handshake::collect::parse_client_hello;

    #[test]
    fn client_hello_key_share_roundtrip() {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let kp = EphemeralKeyPair::generate().unwrap();
        let random = [1u8; 32];
        let hello = build_client_hello(&ClientHelloParams {
            random,
            cipher_suites: vec![0x1301],
            key_share: KeyShareEntry {
                group: NamedGroup::X25519.code(),
                share: Bytes::copy_from_slice(kp.public_key()),
            },
            supported_groups: vec![NamedGroup::X25519.code()],
            alpn: vec![Bytes::from_static(b"h3")],
            server_name: Some("localhost".into()),
            transport_parameters: None,
            early_data: false,
            psk: None,
            cookie: None,
            extra_key_shares: Vec::new(),
            record_size_limit: None,
            legacy_version: 0x0303,
            compress_certificate: false,
            offer_tls12_fallback: false,
            signature_schemes: None,
            cert_signature_schemes: None,
            tls12_cipher_suites: None,
        });
        let parsed = parse_client_hello(&hello.body).expect("parse client hello");
        assert!(parsed.peer_key_share.is_some());
        assert_eq!(parsed.key_share_group, Some(NamedGroup::X25519.code()));
    }

    /// With the TLS 1.2 fallback on offer, the hello must pass every check
    /// the TLS 1.2 engine's server side applies to a ClientHello before it
    /// answers — read back through that engine's own parser.
    #[test]
    fn fallback_client_hello_satisfies_a_tls12_server() {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        use crate::tls::tls12::engine::SUPPORTED_CIPHER_SUITES as TLS12_SUITES;
        let kp = EphemeralKeyPair::generate().unwrap();
        let params = ClientHelloParams {
            random: [1u8; 32],
            cipher_suites: vec![0x1301, 0x1303],
            key_share: KeyShareEntry {
                group: NamedGroup::X25519MLKEM768.code(),
                share: Bytes::copy_from_slice(kp.public_key()),
            },
            extra_key_shares: Vec::new(),
            supported_groups: vec![NamedGroup::X25519MLKEM768.code(), NamedGroup::X25519.code()],
            alpn: vec![Bytes::from_static(b"h2")],
            server_name: Some("localhost".into()),
            offer_tls12_fallback: true,
            ..Default::default()
        };
        let hello = build_client_hello(&params);
        let v12 = tls12_messages::parse_client_hello(&hello.body).expect("a TLS 1.2 server can read it");
        assert!(v12.extended_master_secret, "EMS is mandatory for the 1.2 engine's server");
        assert_eq!(v12.renegotiation_info.as_deref(), Some(&[0u8][..]), "RFC 5746 signal");
        assert_eq!(v12.supported_versions.as_deref(), Some(&[0x0304, 0x0303][..]));
        for suite in TLS12_SUITES {
            assert!(v12.cipher_suites.contains(suite), "1.2 suite {suite:#06x} missing");
        }
        assert_eq!(&v12.cipher_suites[..2], &[0x1301, 0x1303], "1.3 suites stay first");
        assert_eq!(v12.alpn, vec![Bytes::from_static(b"h2")]);
        assert_eq!(v12.server_name.as_deref(), Some("localhost"));
        // The TLS 1.3 reading of the same bytes is unchanged: key share and
        // groups as offered, with secp256r1 appended last for the fallback.
        let v13 = parse_client_hello(&hello.body).expect("parse client hello");
        assert_eq!(v13.key_share_group, Some(NamedGroup::X25519MLKEM768.code()));
        assert_eq!(
            v13.supported_groups,
            vec![NamedGroup::X25519MLKEM768.code(), NamedGroup::X25519.code(), tls12_messages::NAMED_CURVE_SECP256R1]
        );

        // Without the fallback, none of that is added.
        let plain = build_client_hello(&ClientHelloParams { offer_tls12_fallback: false, ..params });
        let v12 = tls12_messages::parse_client_hello(&plain.body).expect("still well-formed");
        assert!(!v12.extended_master_secret);
        assert!(v12.renegotiation_info.is_none());
        assert_eq!(v12.cipher_suites, vec![0x1301, 0x1303]);
        let v13 = parse_client_hello(&plain.body).expect("parse client hello");
        assert_eq!(v13.supported_groups, vec![NamedGroup::X25519MLKEM768.code(), NamedGroup::X25519.code()]);
    }

    /// DTLS's ClientHello (`legacy_version = 0xfefd`) carries one extra
    /// fixed-position field — `legacy_cookie` — right after
    /// `legacy_session_id`, which TLS's ClientHello doesn't have at all.
    /// Proves the writer emits it and the reader correctly skips it so
    /// every field after it (cipher_suites, key_share, …) still lands at
    /// the right offset — the one place `messages.rs`/`parser.rs` are
    /// mode-aware at all; everything else is transport-agnostic.
    #[test]
    fn dtls_client_hello_carries_and_skips_legacy_cookie_field() {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let kp = EphemeralKeyPair::generate().unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [2u8; 32],
            cipher_suites: vec![0x1301, 0x1303],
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
            extra_key_shares: Vec::new(),
            record_size_limit: None,
            legacy_version: 0xfefd,
            compress_certificate: false,
            offer_tls12_fallback: false,
            signature_schemes: None,
            cert_signature_schemes: None,
            tls12_cipher_suites: None,
        });
        // legacy_version(2) + random(32) + session_id_len(1)=0 +
        // legacy_cookie_len(1)=0: byte 35 is the cookie length prefix.
        assert_eq!(hello.body[35], 0, "empty legacy_cookie field present");
        let parsed = parse_client_hello(&hello.body).expect("parse DTLS-shaped client hello");
        assert!(parsed.peer_key_share.is_some());
        assert_eq!(parsed.key_share_group, Some(NamedGroup::X25519.code()));
        assert_eq!(parsed.cipher_suites, vec![0x1301, 0x1303]);
    }

    /// The body of extension `et` in a raw (non-DTLS) ClientHello body, or
    /// `None` when it is absent.
    fn client_hello_extension(body: &[u8], et: u16) -> Option<Vec<u8>> {
        let mut i = 2 + 32; // legacy_version, random
        i += 1 + body[i] as usize; // legacy_session_id
        i += 2 + u16::from_be_bytes([body[i], body[i + 1]]) as usize; // cipher_suites
        i += 1 + body[i] as usize; // compression_methods
        let ext_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
        let block = &body[i + 2..i + 2 + ext_len];
        let mut k = 0;
        while k + 4 <= block.len() {
            let t = u16::from_be_bytes([block[k], block[k + 1]]);
            let l = u16::from_be_bytes([block[k + 2], block[k + 3]]) as usize;
            k += 4;
            if t == et {
                return Some(block[k..k + l].to_vec());
            }
            k += l;
        }
        None
    }

    /// The server reads the modes a client offers (RFC 8446 section 4.2.9),
    /// and tells an absent extension from one listing no usable mode.
    #[test]
    fn parsed_client_hello_carries_psk_key_exchange_modes() {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let kp = EphemeralKeyPair::generate().unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [7u8; 32],
            cipher_suites: vec![0x1301],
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
        })
        .encode();
        let parsed = parse_client_hello(&hello[4..]).unwrap();
        assert_eq!(parsed.psk_key_exchange_modes, Some(vec![PSK_DHE_KE]));

        let without = rewrite_client_hello_extension(&hello, ext::PSK_KEY_EXCHANGE_MODES, None);
        assert_eq!(parse_client_hello(&without[4..]).unwrap().psk_key_exchange_modes, None);

        let psk_ke_only = rewrite_client_hello_extension(&hello, ext::PSK_KEY_EXCHANGE_MODES, Some(&[1, 0]));
        assert_eq!(parse_client_hello(&psk_ke_only[4..]).unwrap().psk_key_exchange_modes, Some(vec![0]));
    }

    /// `psk_key_exchange_modes` is offered on every ClientHello, not only
    /// when resuming (RFC 8446 section 4.2.9): servers built on picotls and
    /// NSS (picoquic, neqo) issue a NewSessionTicket only to a client that
    /// said it can use one with psk_dhe_ke, so a first connection without
    /// the extension never received a ticket to resume with.
    #[test]
    fn client_hello_always_offers_psk_key_exchange_modes() {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let kp = EphemeralKeyPair::generate().unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [8u8; 32],
            cipher_suites: vec![0x1301],
            key_share: KeyShareEntry { group: NamedGroup::X25519.code(), share: Bytes::copy_from_slice(kp.public_key()) },
            supported_groups: vec![NamedGroup::X25519.code()],
            psk: None,
            ..Default::default()
        });
        assert_eq!(
            client_hello_extension(&hello.body, ext::PSK_KEY_EXCHANGE_MODES),
            Some(vec![1, PSK_DHE_KE]),
            "a ClientHello with no PSK must still offer psk_dhe_ke"
        );
        // The hello is still well-formed for the server-side parser.
        assert!(parse_client_hello(&hello.body).is_some());
    }

    /// `signature_algorithms_cert` (RFC 9846 §1.4) is advertised; scans the
    /// raw body independently of the parser so the wire encoding itself is
    /// checked.
    #[test]
    fn client_hello_advertises_signature_algorithms_cert() {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let kp = EphemeralKeyPair::generate().unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [6u8; 32],
            cipher_suites: vec![0x1301],
            key_share: KeyShareEntry { group: NamedGroup::X25519.code(), share: Bytes::copy_from_slice(kp.public_key()) },
            supported_groups: vec![NamedGroup::X25519.code()],
            alpn: vec![],
            server_name: None,
            transport_parameters: None,
            early_data: false,
            psk: None,
            cookie: None,
            extra_key_shares: Vec::new(),
            record_size_limit: None,
            legacy_version: 0x0303,
            compress_certificate: false,
            offer_tls12_fallback: false,
            signature_schemes: None,
            cert_signature_schemes: None,
            tls12_cipher_suites: None,
        });
        // legacy_version(2) + random(32) + session_id_len(1) + cipher_suites_len(2)
        // + cipher_suites(2) + compression(2).
        let prefix_len = 2 + 32 + 1 + 2 + 2 + 2;
        let ext_len = u16::from_be_bytes([hello.body[prefix_len], hello.body[prefix_len + 1]]) as usize;
        let ext_block = &hello.body[prefix_len + 2..prefix_len + 2 + ext_len];
        let mut k = 0;
        let mut found = None;
        while k + 4 <= ext_block.len() {
            let et = u16::from_be_bytes([ext_block[k], ext_block[k + 1]]);
            let el = u16::from_be_bytes([ext_block[k + 2], ext_block[k + 3]]) as usize;
            k += 4;
            let data = &ext_block[k..k + el];
            if et == ext::SIGNATURE_ALGORITHMS_CERT {
                let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                let mut schemes = Vec::with_capacity(list_len / 2);
                let mut m = 2;
                while m + 2 <= 2 + list_len {
                    schemes.push(u16::from_be_bytes([data[m], data[m + 1]]));
                    m += 2;
                }
                found = Some(schemes);
                break;
            }
            k += el;
        }
        assert_eq!(found, Some(crate::crypto::x509::ACCEPTED_CERT_SIGNATURE_SCHEMES.to_vec()));
    }

    #[test]
    fn parse_client_hello_reads_signature_algorithms_cert() {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let kp = EphemeralKeyPair::generate().unwrap();
        let hello = build_client_hello(&ClientHelloParams {
            random: [7u8; 32],
            cipher_suites: vec![0x1301],
            key_share: KeyShareEntry { group: NamedGroup::X25519.code(), share: Bytes::copy_from_slice(kp.public_key()) },
            supported_groups: vec![NamedGroup::X25519.code()],
            alpn: vec![],
            server_name: None,
            transport_parameters: None,
            early_data: false,
            psk: None,
            cookie: None,
            extra_key_shares: Vec::new(),
            record_size_limit: None,
            legacy_version: 0x0303,
            compress_certificate: false,
            offer_tls12_fallback: false,
            signature_schemes: None,
            cert_signature_schemes: None,
            tls12_cipher_suites: None,
        });
        let parsed = parse_client_hello(&hello.body).expect("parse");
        assert_eq!(
            parsed.signature_algorithms_cert,
            Some(crate::crypto::x509::ACCEPTED_CERT_SIGNATURE_SCHEMES.to_vec())
        );
        let wire = hello.encode();
        let rewritten = rewrite_client_hello_sig_algs_cert(&wire, &[0x0403]);
        let parsed = parse_client_hello(&rewritten[4..]).expect("parse rewritten");
        assert_eq!(parsed.signature_algorithms_cert, Some(vec![0x0403]));
    }

    fn hello_params_with_schemes(schemes: Option<Vec<u16>>) -> ClientHelloParams {
        use crate::crypto::kx::{EphemeralKeyPair, NamedGroup};
        let kp = EphemeralKeyPair::generate().unwrap();
        ClientHelloParams {
            random: [7u8; 32],
            cipher_suites: vec![0x1301],
            key_share: KeyShareEntry { group: NamedGroup::X25519.code(), share: Bytes::copy_from_slice(kp.public_key()) },
            supported_groups: vec![NamedGroup::X25519.code()],
            signature_schemes: schemes,
            ..Default::default()
        }
    }

    /// The ClientHello's `signature_algorithms` is the configured list, in
    /// order, and the default list when none is configured.
    #[test]
    fn client_hello_signature_algorithms_follow_the_configured_schemes() {
        let hello = build_client_hello(&hello_params_with_schemes(Some(vec![0x0503, 0x0403])));
        let parsed = parse_client_hello(&hello.body).expect("parse");
        assert_eq!(parsed.signature_algorithms, Some(vec![0x0503, 0x0403]));
        let hello = build_client_hello(&hello_params_with_schemes(None));
        let parsed = parse_client_hello(&hello.body).expect("parse");
        assert_eq!(parsed.signature_algorithms, Some(SUPPORTED_SIGNATURE_SCHEMES.to_vec()));
    }

    #[test]
    fn certificate_request_lists_the_given_schemes() {
        let cr = build_certificate_request(&[], &[0x0403, 0x0804]);
        // extensions: u16 length, then signature_algorithms (13) holding a u16-prefixed list.
        let expected: &[u8] = &[0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04];
        assert!(
            cr.body.windows(expected.len()).any(|w| w == expected),
            "CertificateRequest lacks the signature_algorithms extension listing the given schemes"
        );
    }

    /// With the TLS 1.2 fallback on offer, the 1.2 suites that follow the 1.3
    /// ones are the configured list, not the full default.
    #[test]
    fn tls12_fallback_offers_the_configured_tls12_suites() {
        let mut params = hello_params_with_schemes(None);
        params.offer_tls12_fallback = true;
        params.tls12_cipher_suites = Some(vec![0xC02B]);
        let hello = build_client_hello(&params);
        let parsed = parse_client_hello(&hello.body).expect("parse");
        assert_eq!(parsed.cipher_suites, vec![0x1301, 0xC02B]);
        params.tls12_cipher_suites = None;
        let parsed = parse_client_hello(&build_client_hello(&params).body).expect("parse");
        assert!(parsed.cipher_suites.contains(&0xCCA9), "default offer is unchanged");
    }

    /// `signature_algorithms_cert` follows the configured list.
    #[test]
    fn client_hello_signature_algorithms_cert_follows_the_configured_schemes() {
        let mut params = hello_params_with_schemes(None);
        params.cert_signature_schemes = Some(vec![0x0403, 0x0503]);
        let parsed = parse_client_hello(&build_client_hello(&params).body).expect("parse");
        assert_eq!(parsed.signature_algorithms_cert, Some(vec![0x0403, 0x0503]));
    }
}

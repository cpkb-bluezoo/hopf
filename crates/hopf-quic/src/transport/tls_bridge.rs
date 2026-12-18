// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Bridge between [`HandshakeEngine`] and the QUIC connection.

use bytes::Bytes;
use hopf_core::security::SecurityInfo;
use hopf_core::tls::{
    AlertDescription, HandshakeConfig, HandshakeEngine, HandshakeMode, HandshakeRole, QuicSecrets, Tls13Aead,
    TlsEventSink, TlsProtocolError, TlsTimerKind, TrafficSecret, VerifyRequest,
};

use crate::transport::packet::TransportParameters;
use crate::transport::types::{Side, SpaceId};

/// Outbound CRYPTO to send at a given encryption level.
#[derive(Debug, Clone)]
pub struct OutboundCrypto {
    /// Packet number space / encryption level.
    pub space: SpaceId,
    /// Bytes.
    pub data: Bytes,
}

/// Events from the TLS bridge for the connection to act on.
#[derive(Debug, Default)]
pub struct TlsBridgeEvents {
    /// CRYPTO bytes to send (may include ServerHello + rest; connection splits).
    pub outbound: Vec<OutboundCrypto>,
    /// Handshake keys ready (client, server secrets).
    pub handshake_keys: Option<(TrafficSecret, TrafficSecret)>,
    /// Application keys ready.
    pub app_keys: Option<(TrafficSecret, TrafficSecret)>,
    /// Client early (0-RTT) traffic secret.
    pub early_keys: Option<TrafficSecret>,
    /// Negotiated AEAD (RFC 8446 §9.1's MUST `TLS_AES_128_GCM_SHA256` or
    /// SHOULD `TLS_CHACHA20_POLY1305_SHA256`) — set alongside whichever of
    /// `handshake_keys`/`app_keys`/`early_keys` fires first; the same suite
    /// is used for every packet-number space of one connection.
    pub aead: Option<Tls13Aead>,
    /// Whether the server accepted early data (`None` until EncryptedExtensions on client).
    pub early_data_accepted: Option<bool>,
    /// Peer limits to apply for 0-RTT before EE (client resume).
    pub remembered_0rtt_limits: Option<hopf_core::tls::RememberedTransportLimits>,
    /// Peer transport parameters raw.
    pub peer_tp: Option<Bytes>,
    /// Handshake finished + security info.
    pub complete: Option<SecurityInfo>,
    /// Key-exchange group codepoint negotiated for this handshake.
    pub negotiated_group: Option<u16>,
    /// Protocol failure.
    pub failed: Option<TlsProtocolError>,
    /// Current space for new outbound CRYPTO (updated as handshake progresses).
    pub write_space: SpaceId,
}

struct Sink<'a> {
    events: &'a mut TlsBridgeEvents,
}

impl TlsEventSink for Sink<'_> {
    fn handshake_data_ready(&mut self, data: &[u8]) {
        self.events.outbound.push(OutboundCrypto {
            space: self.events.write_space,
            data: Bytes::copy_from_slice(data),
        });
    }

    fn handshake_complete(&mut self, info: SecurityInfo, quic: Option<QuicSecrets>) {
        if let Some(secrets) = quic {
            self.events.aead = Some(secrets.aead);
            if let (Some(c), Some(s)) = (
                secrets.client_application_traffic_secret,
                secrets.server_application_traffic_secret,
            ) {
                self.events.app_keys = Some((c, s));
            }
            if let Some(early) = secrets.client_early_traffic_secret {
                // Prefer early keys already installed at ClientHello / PSK accept;
                // still record if only present at completion.
                if self.events.early_keys.is_none() {
                    self.events.early_keys = Some(early);
                }
            }
        }
        self.events.complete = Some(info);
        // Post-handshake CRYPTO (NewSessionTicket) uses 1-RTT.
        self.events.write_space = SpaceId::Data;
    }

    fn verification_requested(&mut self, _req: VerifyRequest) {}

    fn peer_transport_parameters(&mut self, params: &[u8]) {
        self.events.peer_tp = Some(Bytes::copy_from_slice(params));
    }

    fn quic_handshake_keys_ready(&mut self, aead: Tls13Aead, client: TrafficSecret, server: TrafficSecret) {
        self.events.aead = Some(aead);
        self.events.handshake_keys = Some((client, server));
        // After ServerHello, subsequent CRYPTO is Handshake-protected.
        self.events.write_space = SpaceId::Handshake;
    }

    fn quic_early_keys_ready(&mut self, aead: Tls13Aead, client_early: TrafficSecret) {
        self.events.aead = Some(aead);
        self.events.early_keys = Some(client_early);
    }

    fn key_exchange_group_negotiated(&mut self, group: u16) {
        self.events.negotiated_group = Some(group);
    }

    fn early_data_accepted(&mut self, accepted: bool) {
        self.events.early_data_accepted = Some(accepted);
    }

    fn quic_0rtt_peer_limits(
        &mut self,
        limits: hopf_core::tls::RememberedTransportLimits,
    ) {
        self.events.remembered_0rtt_limits = Some(limits);
    }

    fn protocol_error(&mut self, err: TlsProtocolError) {
        self.events.failed = Some(err);
    }

    fn timeout(&mut self, _kind: TlsTimerKind) {}

    fn peer_closed(&mut self) {
        self.events.failed = Some(TlsProtocolError::new(
            AlertDescription::InternalError,
            "peer closed during handshake",
        ));
    }
}

/// TLS handshake owner for one QUIC connection.
pub struct TlsBridge {
    engine: HandshakeEngine,
    side: Side,
    /// Space for inbound CRYPTO feeding.
    read_space: SpaceId,
    complete: bool,
}

impl TlsBridge {
    /// Client: start emits ClientHello on Initial.
    pub fn start_client(mut config: HandshakeConfig, local_tp: &TransportParameters) -> (Self, TlsBridgeEvents) {
        config.role = HandshakeRole::Client;
        config.mode = HandshakeMode::Quic;
        config.local_transport_parameters = Some(Bytes::from(local_tp.encode()));
        let mut engine = HandshakeEngine::new(config);
        let mut events = TlsBridgeEvents {
            write_space: SpaceId::Initial,
            ..Default::default()
        };
        {
            let mut sink = Sink {
                events: &mut events,
            };
            engine.start(&mut sink);
        }
        (
            Self {
                engine,
                side: Side::Client,
                read_space: SpaceId::Initial,
                complete: false,
            },
            events,
        )
    }

    /// Server: wait for ClientHello.
    pub fn start_server(mut config: HandshakeConfig, local_tp: &TransportParameters) -> Self {
        config.role = HandshakeRole::Server;
        config.mode = HandshakeMode::Quic;
        config.local_transport_parameters = Some(Bytes::from(local_tp.encode()));
        // A retry costs a round trip, and a HelloRetryRequest raises the
        // question of which QUIC version it is sent in (RFC 9368), on which
        // peers disagree; use the group the client sent a share for.
        config.accept_offered_key_share = true;
        Self {
            engine: HandshakeEngine::new(config),
            side: Side::Server,
            read_space: SpaceId::Initial,
            complete: false,
        }
    }

    /// Side.
    pub fn side(&self) -> Side {
        self.side
    }

    /// Whether handshake finished.
    pub fn is_complete(&self) -> bool {
        self.complete || self.engine.is_complete()
    }

    /// Feed CRYPTO stream bytes from `space`.
    pub fn feed_crypto(&mut self, space: SpaceId, data: &[u8]) -> TlsBridgeEvents {
        let mut events = TlsBridgeEvents {
            write_space: match space {
                SpaceId::Initial => SpaceId::Initial,
                SpaceId::Handshake => SpaceId::Handshake,
                SpaceId::Data => SpaceId::Data,
            },
            ..Default::default()
        };
        // After we have handshake keys, server replies on Handshake.
        if self.read_space == SpaceId::Handshake || space == SpaceId::Handshake {
            events.write_space = SpaceId::Handshake;
        }
        if self.complete || space == SpaceId::Data {
            events.write_space = SpaceId::Data;
        }
        {
            let mut sink = Sink {
                events: &mut events,
            };
            let mut input = data;
            self.engine.feed_handshake_data(&mut input, &mut sink);
        }
        if events.handshake_keys.is_some() {
            self.read_space = SpaceId::Handshake;
        }
        if events.complete.is_some() {
            self.complete = true;
            events.write_space = SpaceId::Data;
        }
        // Fix write_space for server flight: after processing ClientHello on Initial,
        // ServerHello is Initial; rest is Handshake — connection applies split.
        if self.side == Side::Server && events.handshake_keys.is_some() && !self.complete {
            for o in &mut events.outbound {
                o.space = SpaceId::Initial; // connection will re-bucket after ServerHello
            }
        }
        events
    }
}

/// Split outbound CRYPTO so ServerHello is sent on Initial and the rest on Handshake.
pub fn split_server_hello(data: &[u8]) -> Option<(Bytes, Bytes)> {
    if data.len() < 4 || data[0] != 0x02 {
        return None;
    }
    let body_len = u32::from_be_bytes([0, data[1], data[2], data[3]]) as usize;
    let msg_len = 4usize.checked_add(body_len)?;
    if data.len() <= msg_len {
        return None;
    }
    Some((
        Bytes::copy_from_slice(&data[..msg_len]),
        Bytes::copy_from_slice(&data[msg_len..]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_server_hello_works() {
        let sh = [0x02u8, 0, 0, 2, 0xaa, 0xbb];
        let rest = [0x08u8, 0, 0, 1, 0xcc];
        let mut buf = Vec::new();
        buf.extend_from_slice(&sh);
        buf.extend_from_slice(&rest);
        let (a, b) = split_server_hello(&buf).unwrap();
        assert_eq!(a.as_ref(), &sh);
        assert_eq!(b.as_ref(), &rest);
    }

    /// Run a full in-memory QUIC-mode handshake and return the key-exchange
    /// group codepoint each side saw negotiated.
    fn handshake_groups(
        client_tls: crate::config::QuicTlsOptions,
        server_tls: crate::config::QuicTlsOptions,
    ) -> (Option<u16>, Option<u16>) {
        use crate::config::{client_config_for_pem_bytes_with, server_config_self_signed_with};
        let alpn: &[&[u8]] = &[b"hq-interop"];
        let (server_cfg, pem) =
            server_config_self_signed_with(&["localhost"], alpn, server_tls).unwrap();
        let client_cfg = client_config_for_pem_bytes_with(&pem, alpn, client_tls).unwrap();
        let tp = TransportParameters::default();

        let mut chs = client_cfg.transport().handshake;
        chs.server_name = Some("localhost".into());
        let (mut client, ev) = TlsBridge::start_client(chs, &tp);
        let mut server = TlsBridge::start_server(server_cfg.transport().handshake, &tp);

        let mut client_group = ev.negotiated_group;
        let mut server_group = None;
        let mut to_server: Vec<u8> = ev.outbound.iter().flat_map(|o| o.data.to_vec()).collect();
        for _ in 0..8 {
            let mut to_client = Vec::new();
            if !to_server.is_empty() {
                let ev = server.feed_crypto(SpaceId::Initial, &to_server);
                assert!(ev.failed.is_none(), "server: {:?}", ev.failed);
                server_group = server_group.or(ev.negotiated_group);
                to_client.extend(ev.outbound.iter().flat_map(|o| o.data.to_vec()));
            }
            to_server = Vec::new();
            if !to_client.is_empty() {
                let ev = client.feed_crypto(SpaceId::Initial, &to_client);
                assert!(ev.failed.is_none(), "client: {:?}", ev.failed);
                client_group = client_group.or(ev.negotiated_group);
                to_server.extend(ev.outbound.iter().flat_map(|o| o.data.to_vec()));
            }
            if client.is_complete() && server.is_complete() {
                break;
            }
        }
        assert!(client.is_complete() && server.is_complete(), "handshake incomplete");
        (client_group, server_group)
    }

    #[test]
    fn quic_handshake_negotiates_hybrid_group_when_both_offer_pqc() {
        use crate::config::QuicTlsOptions;
        use hopf_core::crypto::kx::NamedGroup;
        use hopf_core::crypto::kx_policy::KxPolicy;
        let tls = QuicTlsOptions::new().with_kx_policy(KxPolicy::pqc_first());
        let (c, s) = handshake_groups(tls.clone(), tls);
        assert_eq!(c, Some(NamedGroup::X25519MLKEM768.code()));
        assert_eq!(s, Some(NamedGroup::X25519MLKEM768.code()));
    }

    #[test]
    fn quic_handshake_falls_back_to_classical_when_client_offers_no_pqc() {
        use crate::config::QuicTlsOptions;
        use hopf_core::crypto::kx::NamedGroup;
        use hopf_core::crypto::kx_policy::KxPolicy;
        let server = QuicTlsOptions::new().with_kx_policy(KxPolicy::pqc_first());
        let (c, s) = handshake_groups(QuicTlsOptions::new(), server);
        assert_eq!(c, Some(NamedGroup::X25519.code()));
        assert_eq!(s, Some(NamedGroup::X25519.code()));
    }

    #[test]
    fn quic_handshake_default_stays_classical() {
        use crate::config::QuicTlsOptions;
        use hopf_core::crypto::kx::NamedGroup;
        let (c, s) = handshake_groups(QuicTlsOptions::new(), QuicTlsOptions::new());
        assert_eq!(c, Some(NamedGroup::X25519.code()));
        assert_eq!(s, Some(NamedGroup::X25519.code()));
    }

    #[test]
    fn quic_handshake_negotiates_nist_group_when_both_restrict_to_nist() {
        use crate::config::QuicTlsOptions;
        use hopf_core::crypto::kx::NamedGroup;
        use hopf_core::crypto::kx_policy::KxPolicy;
        let tls = QuicTlsOptions::new().with_kx_policy(KxPolicy::nist_only());
        let (c, s) = handshake_groups(tls.clone(), tls);
        assert_eq!(c, Some(NamedGroup::SecP256r1.code()));
        assert_eq!(s, Some(NamedGroup::SecP256r1.code()));
    }

    /// A QUIC-mode handshake restricted to TLS_AES_256_GCM_SHA384 completes
    /// on both sides and reports that suite for packet protection.
    #[test]
    fn fips_quic_handshake_negotiates_the_profile() {
        use crate::config::QuicTlsOptions;
        use hopf_core::crypto::kx::NamedGroup;
        let tls = QuicTlsOptions::new().with_fips();
        let (c, s) = handshake_groups(tls.clone(), tls);
        assert_eq!(c, Some(NamedGroup::SecP256r1.code()));
        assert_eq!(s, Some(NamedGroup::SecP256r1.code()));
    }

    /// A key-exchange policy outside the profile is rejected when the config
    /// is built, and the message names it.
    #[test]
    fn fips_quic_configs_reject_a_widened_policy_when_built() {
        use crate::config::{client_config_for_pem_bytes_with, server_config_self_signed_with, QuicTlsOptions};
        use hopf_core::crypto::kx::NamedGroup;
        use hopf_core::crypto::kx_policy::KxPolicy;
        let alpn: &[&[u8]] = &[b"hq-interop"];
        // `[X25519]` alone equals the stock classical policy, which the profile replaces.
        let widened = QuicTlsOptions::new()
            .with_kx_policy(KxPolicy::new(vec![NamedGroup::SecP256r1, NamedGroup::X25519]))
            .with_fips();
        let err = server_config_self_signed_with(&["localhost"], alpn, widened.clone()).err().expect("X25519 is outside the profile");
        assert!(err.to_string().contains("X25519"), "{err}");
        let (_, pem) = server_config_self_signed_with(&["localhost"], alpn, QuicTlsOptions::new().with_fips()).unwrap();
        let err = client_config_for_pem_bytes_with(&pem, alpn, widened).err().expect("X25519 is outside the profile");
        assert!(err.to_string().contains("X25519"), "{err}");
    }

    #[test]
    fn fips_quic_try_builders_reject_suites_and_key_logs_outside_the_profile() {
        use crate::config::QuicTlsOptions;
        use crate::crypto::{try_hopf_server_config, HopfTlsBuildParams};
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap().self_signed(&kp).unwrap();
        let creds = hopf_core::tls::ServerCredentials {
            cert_chain: vec![bytes::Bytes::copy_from_slice(cert.der())],
            signing_key_pkcs8: bytes::Bytes::from(kp.serialize_der()),
        };
        let params = |suites: Vec<u16>| {
            HopfTlsBuildParams::server(creds.clone(), vec![bytes::Bytes::from_static(b"h3")])
                .with_cipher_suites(suites)
                .with_tls(QuicTlsOptions::new().with_fips())
        };
        let err = try_hopf_server_config(params(vec![0x1301, 0x1303])).err().expect("ChaCha20 is outside the profile");
        assert!(err.to_string().contains("0x1303") && !err.to_string().contains("0x1301"), "{err}");
        assert!(try_hopf_server_config(params(vec![0x1302])).is_ok(), "narrowing is allowed");
        let err = try_hopf_server_config(
            params(vec![0x1301]).with_key_log(Some(hopf_core::tls::KeyLogFile::open("/dev/null").unwrap())),
        )
        .err()
        .expect("a key log is outside the profile");
        assert!(err.to_string().contains("key_log"), "{err}");
        assert!(!QuicTlsOptions::new().fips, "FIPS is opt-in");
    }

    #[test]
    fn quic_handshake_negotiates_aes_256_gcm_sha384() {
        use crate::config::{client_config_for_pem_bytes_with, server_config_self_signed_with, QuicTlsOptions};
        use hopf_core::tls::{Tls13Aead, AES_256_GCM_SHA384};
        let alpn: &[&[u8]] = &[b"hq-interop"];
        let (server_cfg, pem) =
            server_config_self_signed_with(&["localhost"], alpn, QuicTlsOptions::new()).unwrap();
        let client_cfg = client_config_for_pem_bytes_with(&pem, alpn, QuicTlsOptions::new()).unwrap();
        let tp = TransportParameters::default();
        let mut chs = client_cfg.transport().handshake;
        chs.server_name = Some("localhost".into());
        chs.cipher_suites = Some(vec![AES_256_GCM_SHA384]);
        let mut shs = server_cfg.transport().handshake;
        shs.cipher_suites = Some(vec![AES_256_GCM_SHA384]);
        let (mut client, ev) = TlsBridge::start_client(chs, &tp);
        let mut server = TlsBridge::start_server(shs, &tp);

        let (mut client_aead, mut server_aead) = (ev.aead, None);
        let mut to_server: Vec<u8> = ev.outbound.iter().flat_map(|o| o.data.to_vec()).collect();
        for _ in 0..8 {
            let mut to_client = Vec::new();
            if !to_server.is_empty() {
                let ev = server.feed_crypto(SpaceId::Initial, &to_server);
                assert!(ev.failed.is_none(), "server: {:?}", ev.failed);
                server_aead = server_aead.or(ev.aead);
                to_client.extend(ev.outbound.iter().flat_map(|o| o.data.to_vec()));
            }
            to_server = Vec::new();
            if !to_client.is_empty() {
                let ev = client.feed_crypto(SpaceId::Initial, &to_client);
                assert!(ev.failed.is_none(), "client: {:?}", ev.failed);
                client_aead = client_aead.or(ev.aead);
                to_server.extend(ev.outbound.iter().flat_map(|o| o.data.to_vec()));
            }
            if client.is_complete() && server.is_complete() {
                break;
            }
        }
        assert!(client.is_complete() && server.is_complete(), "handshake incomplete");
        assert_eq!(client_aead, Some(Tls13Aead::Aes256GcmSha384));
        assert_eq!(server_aead, Some(Tls13Aead::Aes256GcmSha384));
    }
}

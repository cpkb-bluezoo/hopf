// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! One TCP TLS connection: pick TLS 1.2 or 1.3 from the first handshake
//! flight (prefer 1.3), then run exactly one record engine for the rest.

use bytes::Bytes;
use loopbuf::LoopBuf;

use super::engine::{
    handshake_config_tcp_record_layer, ClientAuthPolicy, HandshakeConfig, HandshakeRole,
    ServerCredentials, ServerCredentialsResolver,
};
use super::record::TlsRecordEngine;
use super::record::TlsRecordSink;
use super::tls12::engine::{Config as Tls12Config, Role as Tls12Role};
use super::tls12::record::Tls12RecordEngine;
use super::tcp_version_policy::TcpTlsVersionPolicy;
use super::version_pick::{find_client_hello_in_records, find_server_hello_in_records, PickedTls};
use super::TlsVariant;

/// Server credentials and policy shared by TLS 1.2 and 1.3 once version is picked.
pub(crate) struct ServerTlsMaterial {
    pub creds: Option<ServerCredentials>,
    pub alpn: Vec<Bytes>,
    pub client_auth: ClientAuthPolicy,
    pub client_trust_store: Option<crate::crypto::trust::TrustStore>,
    pub client_trust_source: Option<super::engine::ClientTrustSource>,
    pub client_verify_override: Option<super::engine::ClientVerifyOverride>,
    pub server_resolver: Option<ServerCredentialsResolver>,
    pub version_policy: TcpTlsVersionPolicy,
}

/// Per-connection knobs applied when a fixed-version or post-pick server engine is built.
#[derive(Default)]
pub(crate) struct ServerEngineExtras {
    pub alpn: Option<Vec<Bytes>>,
    pub require_supported_versions: bool,
    pub record_size_limit: Option<u16>,
    pub ech_server: Option<std::sync::Arc<super::ech::EchServerConfig>>,
    pub fips: bool,
}

impl ServerTlsMaterial {
    pub(crate) fn into_variant(self) -> TlsVariant {
        match self.version_policy {
            TcpTlsVersionPolicy::Negotiate => {
                TlsVariant::Negotiating(crate::tls::NegotiatingTls::new(NegotiatingTls::server(self)))
            }
            TcpTlsVersionPolicy::Tls13Only => {
                self.materialize(PickedTls::V13, &ServerEngineExtras::default())
            }
            TcpTlsVersionPolicy::Tls12Only => {
                self.materialize(PickedTls::V12, &ServerEngineExtras::default())
            }
        }
    }

    pub(crate) fn materialize(&self, pick: PickedTls, extras: &ServerEngineExtras) -> TlsVariant {
        let alpn = extras.alpn.clone().unwrap_or_else(|| self.alpn.clone());
        match pick {
            PickedTls::V13 => {
                let mut config = handshake_config_tcp_record_layer(HandshakeRole::Server, &[]);
                config.alpn = alpn;
                config.server = self.creds.clone();
                config.server_resolver = self.server_resolver.clone();
                config.client_auth = self.client_auth;
                config.client_trust_store = self.client_trust_store.clone();
                config.client_trust_source = self.client_trust_source.clone();
                config.client_verify_override = self.client_verify_override.clone();
                config.record_size_limit = extras.record_size_limit;
                config.ech_server = extras.ech_server.clone();
                if extras.fips {
                    config = config.with_fips_profile().expect("a freshly built TCP server config is within the profile");
                }
                TlsVariant::V13(TlsRecordEngine::new(config))
            }
            PickedTls::V12 => {
                let config = Tls12Config {
                    role: Tls12Role::Server,
                    server: self.creds.clone(),
                    alpn,
                    client_auth: self.client_auth,
                    client_trust_store: self.client_trust_store.clone(),
                    client_trust_source: self.client_trust_source.clone(),
                    client_verify_override: self.client_verify_override.clone(),
                    require_supported_versions: extras.require_supported_versions,
                    ..Default::default()
                };
                let config = if extras.fips {
                    config.with_fips_profile().expect("a freshly built TCP server config is within the profile")
                } else {
                    config
                };
                TlsVariant::V12(Tls12RecordEngine::new(config))
            }
        }
    }
}


/// Server-side version negotiation before a concrete record engine is chosen.
pub(crate) struct ServerNegotiator {
    material: ServerTlsMaterial,
    alpn: Option<Vec<Bytes>>,
    require_supported_versions: bool,
    record_size_limit: Option<u16>,
    ech_server: Option<std::sync::Arc<super::ech::EchServerConfig>>,
    fips: bool,
    version_policy: TcpTlsVersionPolicy,
    active: Option<Box<TlsVariant>>,
}

impl ServerNegotiator {
    pub(crate) fn new(material: ServerTlsMaterial) -> Self {
        let version_policy = material.version_policy;
        Self {
            material,
            alpn: None,
            require_supported_versions: false,
            record_size_limit: None,
            ech_server: None,
            fips: false,
            version_policy,
            active: None,
        }
    }

    fn materialize(&self, pick: PickedTls) -> TlsVariant {
        self.material.materialize(
            pick,
            &ServerEngineExtras {
                alpn: self.alpn.clone(),
                require_supported_versions: self.require_supported_versions,
                record_size_limit: self.record_size_limit,
                ech_server: self.ech_server.clone(),
                fips: self.fips,
            },
        )
    }

    /// Looks at the first flight in the ring (without consuming it) for the
    /// `ClientHello`, and once it has the version, makes the engine that
    /// will read the ring from then on.
    fn try_activate<S: TlsRecordSink + ?Sized>(&mut self, buf: &mut LoopBuf, sink: &mut S) -> Activation {
        if self.active.is_some() {
            return Activation::Active;
        }
        match find_client_hello_in_records(&super::peek_front(buf, FIRST_FLIGHT_LOOK)) {
            Ok(Some((pick, _))) => {
                if !self.version_policy.allows_server_pick(pick) {
                    sink.protocol_error(super::sink::TlsProtocolError::new(
                        super::sink::AlertDescription::ProtocolVersion,
                        "TLS version not permitted by local policy",
                    ));
                    return Activation::Failed;
                }
                let mut engine = self.materialize(pick);
                if let Some(alpn) = &self.alpn {
                    let refs: Vec<&[u8]> = alpn.iter().map(|p| p.as_ref()).collect();
                    engine.set_alpn(&refs);
                }
                engine.start(sink);
                self.active = Some(Box::new(engine));
                Activation::Active
            }
            Ok(None) => Activation::NeedMore,
            Err(()) => {
                sink.protocol_error(super::sink::TlsProtocolError::new(
                    super::sink::AlertDescription::ProtocolVersion,
                    "unsupported TLS version in ClientHello",
                ));
                Activation::Failed
            }
        }
    }
}

/// Client-side: emit a TLS 1.3-shaped `ClientHello` (with optional TLS 1.2
/// in `supported_versions`), then pick the engine from `ServerHello`.
pub(crate) struct ClientNegotiator {
    config_v13: HandshakeConfig,
    config_v12: Tls12Config,
    version_policy: TcpTlsVersionPolicy,
    v13_probe: Option<TlsRecordEngine>,
    active: Option<Box<TlsVariant>>,
}

impl ClientNegotiator {
    pub(crate) fn new(
        config_v13: HandshakeConfig,
        config_v12: Tls12Config,
        version_policy: TcpTlsVersionPolicy,
    ) -> Self {
        Self {
            config_v13,
            config_v12,
            version_policy,
            v13_probe: None,
            active: None,
        }
    }

    /// As [`ServerNegotiator::try_activate`], for the `ServerHello`.
    fn try_activate<S: TlsRecordSink + ?Sized>(&mut self, buf: &mut LoopBuf, sink: &mut S) -> Activation {
        if self.active.is_some() {
            return Activation::Active;
        }
        match find_server_hello_in_records(&super::peek_front(buf, FIRST_FLIGHT_LOOK)) {
            Ok(Some((pick, _))) => {
                if !self.version_policy.allows_client_pick(pick) {
                    sink.protocol_error(super::sink::TlsProtocolError::new(
                        super::sink::AlertDescription::ProtocolVersion,
                        "TLS version not permitted by local policy",
                    ));
                    return Activation::Failed;
                }
                let engine = match pick {
                    PickedTls::V13 => {
                        let probe = self.v13_probe.take().expect("client hello probe");
                        TlsVariant::V13(probe)
                    }
                    PickedTls::V12 => {
                        let probe = self.v13_probe.take().expect("client hello probe");
                        let ch = probe.client_hello_outbound_wire().expect("client hello wire");
                        let mut v12 = Tls12RecordEngine::new(self.config_v12.clone());
                        v12.engine_mut().client_note_client_hello_sent(&ch);
                        TlsVariant::V12(v12)
                    }
                };
                self.active = Some(Box::new(engine));
                Activation::Active
            }
            Ok(None) => Activation::NeedMore,
            Err(()) => {
                sink.protocol_error(super::sink::TlsProtocolError::new(
                    super::sink::AlertDescription::ProtocolVersion,
                    "unsupported TLS version in ServerHello",
                ));
                Activation::Failed
            }
        }
    }
}

/// What looking at the first flight came to.
enum Activation {
    /// The version is not known yet: more must arrive.
    NeedMore,
    /// An engine is making the connection's records.
    Active,
    /// The version is unacceptable; the error has been reported.
    Failed,
}

/// How much of the front of the ring is looked at for the hello: the
/// largest record plus a header, and a little more for a second.
const FIRST_FLIGHT_LOOK: usize = 2 * 16_645;

/// Combined negotiator stored in [`TlsVariant::Negotiating`].
///
/// Same one-time-per-connection allocation tradeoff as the DTLS engine
/// enums (see `dtls::driver::DtlsEngine`'s doc comment).
#[allow(clippy::large_enum_variant)]
pub(crate) enum NegotiatingTls {
    Server(ServerNegotiator),
    Client(ClientNegotiator),
}

impl NegotiatingTls {
    pub(crate) fn server(material: ServerTlsMaterial) -> Self {
        Self::Server(ServerNegotiator::new(material))
    }

    pub(crate) fn client(
        config_v13: HandshakeConfig,
        config_v12: Tls12Config,
        version_policy: TcpTlsVersionPolicy,
    ) -> Self {
        Self::Client(ClientNegotiator::new(config_v13, config_v12, version_policy))
    }

    pub(crate) fn start<S: TlsRecordSink + ?Sized>(&mut self, sink: &mut S) {
        match self {
            NegotiatingTls::Server(_) => {}
            NegotiatingTls::Client(c) => {
                if c.v13_probe.is_some() {
                    return;
                }
                let mut probe = TlsRecordEngine::new(c.config_v13.clone());
                probe.start(sink);
                c.v13_probe = Some(probe);
            }
        }
    }

    pub(crate) fn is_complete(&self) -> bool {
        match self {
            NegotiatingTls::Server(s) => s.active.as_ref().map(|e| e.is_complete()).unwrap_or(false),
            NegotiatingTls::Client(c) => c.active.as_ref().map(|e| e.is_complete()).unwrap_or(false),
        }
    }

    pub(crate) fn set_alpn(&mut self, protocols: &[&[u8]]) -> bool {
        let list: Vec<Bytes> = protocols.iter().map(|p| Bytes::copy_from_slice(p)).collect();
        match self {
            NegotiatingTls::Server(s) => {
                if let Some(active) = &mut s.active {
                    return active.set_alpn(protocols);
                }
                s.alpn = Some(list);
                true
            }
            NegotiatingTls::Client(c) => {
                if let Some(active) = &mut c.active {
                    return active.set_alpn(protocols);
                }
                c.config_v13.alpn = list.clone();
                c.config_v12.alpn = list;
                true
            }
        }
    }

    pub(crate) fn set_require_supported_versions(&mut self, required: bool) -> bool {
        match self {
            NegotiatingTls::Server(s) => {
                if let Some(active) = &mut s.active {
                    return active.set_require_supported_versions(required);
                }
                s.require_supported_versions = required;
                true
            }
            NegotiatingTls::Client(c) => c
                .active
                .as_mut()
                .map(|e| e.set_require_supported_versions(required))
                .unwrap_or(true),
        }
    }

    pub(crate) fn set_record_size_limit(&mut self, limit: Option<u16>) -> bool {
        match self {
            NegotiatingTls::Server(s) => {
                if let Some(active) = &mut s.active {
                    return active.set_record_size_limit(limit);
                }
                s.record_size_limit = limit;
                true
            }
            NegotiatingTls::Client(c) => {
                if let Some(active) = &mut c.active {
                    return active.set_record_size_limit(limit);
                }
                if c.v13_probe.is_some() {
                    return false;
                }
                c.config_v13.record_size_limit = limit;
                true
            }
        }
    }

    /// See [`TlsVariant::set_fips`]. Before the version is picked this holds
    /// *both* the TLS 1.3 and the TLS 1.2 config to the profile; either is left
    /// unchanged if the other is outside it.
    pub(crate) fn set_fips(&mut self) -> Result<(), super::fips::FipsProfileError> {
        use super::fips::FipsProfileError;
        match self {
            NegotiatingTls::Server(s) => {
                if let Some(active) = &mut s.active {
                    return active.set_fips();
                }
                if s.ech_server.is_some() {
                    return Err(FipsProfileError {
                        violations: vec!["ech_server: Encrypted Client Hello is not permitted".into()],
                    });
                }
                s.fips = true;
                Ok(())
            }
            NegotiatingTls::Client(c) => {
                if let Some(active) = &mut c.active {
                    return active.set_fips();
                }
                if c.v13_probe.is_some() {
                    return Err(FipsProfileError::too_late());
                }
                let v13 = c.config_v13.clone().with_fips_profile();
                let v12 = c.config_v12.clone().with_fips_profile();
                match (v13, v12) {
                    (Ok(v13), Ok(v12)) => {
                        c.config_v13 = v13;
                        c.config_v12 = v12;
                        Ok(())
                    }
                    (v13, v12) => {
                        let mut violations = v13.err().map(|e| e.violations).unwrap_or_default();
                        violations.extend(v12.err().map(|e| e.violations).unwrap_or_default());
                        Err(FipsProfileError { violations })
                    }
                }
            }
        }
    }

    pub(crate) fn set_ech_client(&mut self, config: super::ech::EchClientConfig) -> bool {
        match self {
            NegotiatingTls::Server(_) => false,
            NegotiatingTls::Client(c) => {
                if let Some(active) = &mut c.active {
                    return active.set_ech_client(config);
                }
                if c.config_v13.fips {
                    return false;
                }
                c.config_v13.ech_client = Some(config);
                true
            }
        }
    }

    pub(crate) fn set_ech_server(&mut self, config: std::sync::Arc<super::ech::EchServerConfig>) -> bool {
        match self {
            NegotiatingTls::Server(s) => {
                if let Some(active) = &mut s.active {
                    return active.set_ech_server(config);
                }
                if s.fips {
                    return false;
                }
                s.ech_server = Some(config);
                true
            }
            NegotiatingTls::Client(_) => false,
        }
    }

    /// Consumes at most one record of the ring; see
    /// [`TlsRecordEngine::feed_ciphertext`](super::TlsRecordEngine::feed_ciphertext).
    /// Until the version is known the first flight is only looked at.
    pub(crate) fn feed_ciphertext<S: TlsRecordSink + ?Sized>(&mut self, buf: &mut LoopBuf, sink: &mut S) -> bool {
        let (active, activation) = match self {
            NegotiatingTls::Server(s) => {
                let a = s.try_activate(buf, sink);
                (&mut s.active, a)
            }
            NegotiatingTls::Client(c) => {
                let a = c.try_activate(buf, sink);
                (&mut c.active, a)
            }
        };
        match activation {
            Activation::NeedMore => false,
            Activation::Failed => {
                // Nothing valid can follow; the error has been reported.
                buf.advance(buf.len());
                false
            }
            Activation::Active => {
                let engine = active.as_mut().expect("negotiating: no active engine");
                engine.feed_ciphertext(buf, sink)
            }
        }
    }

    pub(crate) fn send_application_data<S: TlsRecordSink + ?Sized>(&mut self, plaintext: &[u8], sink: &mut S) {
        let active = match self {
            NegotiatingTls::Server(s) => &mut s.active,
            NegotiatingTls::Client(c) => &mut c.active,
        };
        match active {
            Some(active) => active.send_application_data(plaintext, sink),
            // No version has been picked, so there is nothing to send it
            // with. Say so, as an engine does before its handshake is done.
            None => sink.protocol_error(super::sink::TlsProtocolError::new(
                super::sink::AlertDescription::InternalError,
                "application data sent before handshake completed",
            )),
        }
    }

    pub(crate) fn feed_verification_result<S: TlsRecordSink + ?Sized>(
        &mut self,
        result: super::sink::VerifyResult,
        sink: &mut S,
    ) {
        match self {
            NegotiatingTls::Server(s) => {
                if let Some(mut engine) = s.active.take() {
                    engine.feed_verification_result(result, sink);
                    s.active = Some(engine);
                }
            }
            NegotiatingTls::Client(c) => {
                if let Some(mut engine) = c.active.take() {
                    engine.feed_verification_result(result, sink);
                    c.active = Some(engine);
                }
            }
        }
    }

    pub(crate) fn send_close_notify<S: TlsRecordSink + ?Sized>(&mut self, sink: &mut S) {
        match self {
            NegotiatingTls::Server(s) => {
                if let Some(active) = &mut s.active {
                    active.send_close_notify(sink);
                }
            }
            NegotiatingTls::Client(c) => {
                if let Some(active) = &mut c.active {
                    active.send_close_notify(sink);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::tls::{connector_from_pem_bytes, TlsProtocolError, TlsRecordSink, VerifyRequest};
    use crate::SecurityInfo;

    #[derive(Default)]
    struct Errors(Vec<String>, usize);

    impl TlsRecordSink for Errors {
        fn ciphertext_ready(&mut self, data: &[u8]) {
            self.1 += data.len();
        }
        fn application_data(&mut self, _: &[u8]) {}
        fn handshake_complete(&mut self, _: SecurityInfo) {}
        fn verification_requested(&mut self, _: VerifyRequest) {}
        fn protocol_error(&mut self, err: TlsProtocolError) {
            self.0.push(err.message.to_string());
        }
        fn peer_closed(&mut self) {}
    }

    /// Until the peer has answered there is no engine to give the data to,
    /// which must be said rather than the data dropped.
    #[test]
    fn data_sent_before_a_version_is_picked_is_reported() {
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let connector = connector_from_pem_bytes(ca.cert.pem().as_bytes(), &[]).unwrap();
        let mut tls = connector.connect("localhost").unwrap();
        let mut sink = Errors::default();
        tls.start(&mut sink);
        let hello = sink.1;
        tls.send_application_data(b"too soon", &mut sink);
        assert_eq!(sink.0, ["application data sent before handshake completed"]);
        assert_eq!(sink.1, hello, "nothing of it went out");
    }
}

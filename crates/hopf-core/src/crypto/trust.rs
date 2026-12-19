// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Trust anchor storage and TLS server chain verification.

use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;

use super::cert::SpkiDer;
use super::x509::{
    matches_hostname, parse_certificate, verify_cert_signature, ParsedCertificate, OID_KP_CLIENT_AUTH,
    OID_KP_SERVER_AUTH,
};

/// A certificate's Subject field, DER-encoded (RDNSequence). Distinct from
/// [`SpkiDer`] so [`TrustStore::add_component_anchor`]'s two same-shaped
/// DER blobs can't be passed in the wrong order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectDer(Bytes);

impl SubjectDer {
    /// Wrap already-encoded Subject DER bytes.
    pub fn from_bytes(der: Bytes) -> Self {
        Self(der)
    }

    /// Borrow the DER bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A trust anchor known only by its subject and public key — no full
/// certificate. This is what compiled-in root bundles (e.g. `webpki-roots`)
/// provide, since a self-trusted anchor never needs its own signature or
/// validity checked to terminate chain building; it just can't participate
/// in the "the peer presented the anchor certificate itself" exact-match
/// shortcut that a full-DER anchor can (see [`TrustStore::add_anchor`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentAnchor {
    /// Anchor's Subject DER (as it appears in a cert it issued).
    pub subject_der: SubjectDer,
    /// Anchor's SubjectPublicKeyInfo DER.
    pub spki_der: SpkiDer,
}

/// Collection of trust anchors (typically self-signed root CAs) — either
/// full DER certificates or subject+SPKI-only [`ComponentAnchor`]s.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustStore {
    anchors: Vec<Bytes>,
    component_anchors: Vec<ComponentAnchor>,
}

/// Chain or hostname verification failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// No certificates in the peer chain.
    EmptyChain,
    /// Certificate could not be parsed.
    MalformedCertificate,
    /// No trusted issuer found for the chain.
    UnknownIssuer,
    /// Signature check failed.
    SignatureInvalid,
    /// Certificate is not yet valid.
    NotYetValid,
    /// Certificate has expired.
    Expired,
    /// SNI hostname does not match the leaf certificate.
    HostnameMismatch,
    /// The certificate's `extendedKeyUsage` does not permit the role it is
    /// being used in (for example a `serverAuth`-only certificate presented
    /// as a client certificate).
    ExtendedKeyUsageMismatch,
    /// A certificate in the chain issued another without being allowed to:
    /// it is not a certificate authority, its key may not sign
    /// certificates, or its path length constraint is exceeded.
    IssuerNotPermitted,
}

/// Which side of the connection the verified certificate authenticates.
/// Decides the `extendedKeyUsage` purpose the chain must permit
/// (RFC 5280 section 4.2.1.12; RFC 8446 section 4.4.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainRole {
    /// The certificate authenticates a server (`id-kp-serverAuth`).
    Server,
    /// The certificate authenticates a client (`id-kp-clientAuth`).
    Client,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyChain => write!(f, "empty certificate chain"),
            Self::MalformedCertificate => write!(f, "malformed certificate"),
            Self::UnknownIssuer => write!(f, "unknown issuer"),
            Self::SignatureInvalid => write!(f, "invalid certificate signature"),
            Self::NotYetValid => write!(f, "certificate not yet valid"),
            Self::Expired => write!(f, "certificate expired"),
            Self::HostnameMismatch => write!(f, "hostname mismatch"),
            Self::IssuerNotPermitted => write!(f, "issuer may not issue certificates"),
            Self::ExtendedKeyUsageMismatch => {
                write!(f, "certificate extended key usage does not permit this role")
            }
        }
    }
}

impl TrustStore {
    /// Empty store — caller must add anchors before verification.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a DER-encoded trust anchor.
    pub fn add_anchor(&mut self, der: Bytes) {
        self.anchors.push(der);
    }

    /// Add a DER-encoded trust anchor from an owned byte vector.
    pub fn add_anchor_der(&mut self, der: Vec<u8>) {
        self.add_anchor(Bytes::from(der));
    }

    /// Add a subject+SPKI-only trust anchor (see [`ComponentAnchor`]).
    pub fn add_component_anchor(&mut self, subject_der: SubjectDer, spki_der: SpkiDer) {
        self.component_anchors.push(ComponentAnchor { subject_der, spki_der });
    }

    /// Immutable view of stored full-DER anchors.
    pub fn anchors(&self) -> &[Bytes] {
        &self.anchors
    }

    /// Immutable view of stored component (subject+SPKI-only) anchors.
    pub fn component_anchors(&self) -> &[ComponentAnchor] {
        &self.component_anchors
    }

    /// Number of anchors (both full-DER and component).
    pub fn len(&self) -> usize {
        self.anchors.len() + self.component_anchors.len()
    }

    /// Whether the store has no anchors at all.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty() && self.component_anchors.is_empty()
    }

    /// Verify a TLS server certificate chain and optional SNI hostname.
    pub fn verify_server_chain(
        &self,
        chain: &[Bytes],
        server_name: Option<&str>,
    ) -> Result<(), VerifyError> {
        verify_server_chain(self, chain, server_name, SystemTime::now())
    }

    /// Verify a TLS client certificate chain (no hostname check). The leaf
    /// must be permitted to authenticate a client: see [`ChainRole::Client`].
    pub fn verify_client_chain(&self, chain: &[Bytes]) -> Result<(), VerifyError> {
        verify_chain(self, chain, None, ChainRole::Client, SystemTime::now())
    }
}

/// The public WebPKI root set: the OS's own trust store
/// ([`rustls_native_certs`]) when it can be read, falling back to a
/// vendored copy of Mozilla's CA root list ([`webpki_roots`]) otherwise.
pub fn public_trust_store() -> TrustStore {
    let native = rustls_native_certs::load_native_certs()
        .certs
        .into_iter()
        .map(|c| Bytes::copy_from_slice(c.as_ref()))
        .collect();
    public_trust_store_from(native)
}

/// [`public_trust_store`], given already-loaded native certs (full DER) —
/// split out so the fallback behavior is testable without depending on
/// what happens to be trusted on the machine running the test. A handful of
/// platform trust stores carry anchors this crate's minimal X.509 parser
/// can't parse (e.g. non-conformant self-issued roots); those are silently
/// skipped at verification time ([`verify_server_chain`]'s `filter_map`),
/// not here — an anchor that fails to parse is simply never matched, rather
/// than aborting the whole load over one bad entry.
pub fn public_trust_store_from(native_certs: Vec<Bytes>) -> TrustStore {
    let mut store = TrustStore::new();
    for der in native_certs {
        store.add_anchor(der);
    }
    if store.is_empty() {
        for anchor in webpki_roots::TLS_SERVER_ROOTS {
            store.add_component_anchor(
                SubjectDer::from_bytes(Bytes::copy_from_slice(anchor.subject.as_ref())),
                SpkiDer::from_bytes(Bytes::copy_from_slice(anchor.subject_public_key_info.as_ref())),
            );
        }
    }
    store
}

impl ChainRole {
    fn purpose(self) -> &'static [u8] {
        match self {
            Self::Server => &OID_KP_SERVER_AUTH,
            Self::Client => &OID_KP_CLIENT_AUTH,
        }
    }
}

/// Verify a TLS server chain against `store` at `now`.
pub fn verify_server_chain(
    store: &TrustStore,
    chain: &[Bytes],
    server_name: Option<&str>,
    now: SystemTime,
) -> Result<(), VerifyError> {
    verify_chain(store, chain, server_name, ChainRole::Server, now)
}

/// Verify a certificate chain against `store` at `now` for `role`.
pub fn verify_chain(
    store: &TrustStore,
    chain: &[Bytes],
    server_name: Option<&str>,
    role: ChainRole,
    now: SystemTime,
) -> Result<(), VerifyError> {
    if chain.is_empty() {
        return Err(VerifyError::EmptyChain);
    }
    if store.is_empty() {
        return Err(VerifyError::UnknownIssuer);
    }

    let now_secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let leaf = parse_certificate(&chain[0]).ok_or(VerifyError::MalformedCertificate)?;
    check_validity(&leaf, now_secs)?;

    if let Some(name) = server_name {
        if !name.is_empty() && !matches_hostname(&leaf, name) {
            return Err(VerifyError::HostnameMismatch);
        }
    }
    if !leaf.permits_ext_key_usage(role.purpose()) {
        return Err(VerifyError::ExtendedKeyUsageMismatch);
    }

    let intermediates: Vec<ParsedCertificate> = chain[1..]
        .iter()
        .filter_map(|der| parse_certificate(der))
        .collect();

    let parsed_anchors: Vec<ParsedCertificate> = store
        .anchors()
        .iter()
        .filter_map(|der| parse_certificate(der))
        .collect();
    let anchors: Vec<AnchorRef<'_>> = parsed_anchors
        .iter()
        .map(|a| AnchorRef {
            subject_der: &a.subject_der,
            spki_der: &a.spki_der,
            full_der: Some(&a.der),
        })
        .chain(store.component_anchors().iter().map(|a| AnchorRef {
            subject_der: a.subject_der.as_bytes(),
            spki_der: a.spki_der.as_bytes(),
            full_der: None,
        }))
        .collect();

    build_and_verify_chain(&leaf, &intermediates, &anchors, role, now_secs)?;
    Ok(())
}

/// A trust anchor as chain-building sees it — either a full parsed
/// certificate ([`TrustStore::add_anchor`]) or a [`ComponentAnchor`]; only
/// the former can satisfy the "peer presented the anchor itself" shortcut.
struct AnchorRef<'a> {
    subject_der: &'a [u8],
    spki_der: &'a [u8],
    full_der: Option<&'a [u8]>,
}

fn check_validity(cert: &ParsedCertificate, now: u64) -> Result<(), VerifyError> {
    if now < cert.not_before {
        return Err(VerifyError::NotYetValid);
    }
    if now > cert.not_after {
        return Err(VerifyError::Expired);
    }
    Ok(())
}

/// The longest path looked for, in intermediate certificates.
const MAX_INTERMEDIATES: usize = 8;
/// The most certificate signatures checked in looking for a path, however
/// many candidates the peer sends.
const MAX_SIGNATURE_CHECKS: usize = 64;

/// Find a path from `leaf` to a trust anchor (RFC 5280 section 6, RFC 4158).
///
/// A trust anchor is trusted out of band, so nothing but its name and key is
/// looked at. Every intermediate must be allowed to issue what it issued.
fn build_and_verify_chain(
    leaf: &ParsedCertificate,
    intermediates: &[ParsedCertificate],
    anchors: &[AnchorRef<'_>],
    role: ChainRole,
    now: u64,
) -> Result<(), VerifyError> {
    let mut search = PathSearch {
        intermediates,
        anchors,
        role,
        now,
        used: vec![false; intermediates.len()],
        checks_left: MAX_SIGNATURE_CHECKS,
    };
    search.from(leaf, 0, 0)
}

struct PathSearch<'a> {
    intermediates: &'a [ParsedCertificate],
    anchors: &'a [AnchorRef<'a>],
    role: ChainRole,
    now: u64,
    /// Which intermediates are already in the path being tried.
    used: Vec<bool>,
    checks_left: usize,
}

impl PathSearch<'_> {
    /// Complete the path above `current`, which has `depth` intermediates up
    /// to and including itself, `counted` of them not self-issued.
    fn from(&mut self, current: &ParsedCertificate, depth: usize, counted: u64) -> Result<(), VerifyError> {
        let anchors = self.anchors;
        if anchors.iter().any(|a| a.full_der == Some(current.der.as_ref())) {
            return Ok(());
        }
        // What to report if no candidate serves: the first thing that was
        // wrong with one, in preference to there being none.
        let mut failure = VerifyError::UnknownIssuer;
        let mut note = |e: VerifyError| {
            if failure == VerifyError::UnknownIssuer {
                failure = e;
            }
        };
        // An anchor ends the path, so those are tried first: the peer may
        // also offer a certificate of the same name signed by someone else.
        for anchor in anchors.iter().filter(|a| a.subject_der == current.issuer_der) {
            if self.signed_by(current, anchor.spki_der) {
                return Ok(());
            }
            note(VerifyError::SignatureInvalid);
        }
        if depth < MAX_INTERMEDIATES {
            let intermediates = self.intermediates;
            for (i, cert) in intermediates.iter().enumerate() {
                if self.used[i] || cert.subject_der != current.issuer_der {
                    continue;
                }
                if let Err(e) = self.may_issue(cert, counted) {
                    note(e);
                    continue;
                }
                if !self.signed_by(current, &cert.spki_der) {
                    note(VerifyError::SignatureInvalid);
                    continue;
                }
                self.used[i] = true;
                let self_issued = cert.subject_der == cert.issuer_der;
                let found = self.from(cert, depth + 1, counted + u64::from(!self_issued));
                self.used[i] = false;
                match found {
                    Ok(()) => return Ok(()),
                    Err(e) => note(e),
                }
            }
        }
        Err(failure)
    }

    /// Whether `cert` may stand above `below` intermediates.
    fn may_issue(&self, cert: &ParsedCertificate, below: u64) -> Result<(), VerifyError> {
        // RFC 5280 sections 4.2.1.3 and 4.2.1.9.
        if !cert.is_ca || !cert.key_cert_sign || cert.path_len.is_some_and(|max| below > max) {
            return Err(VerifyError::IssuerNotPermitted);
        }
        check_validity(cert, self.now)?;
        // RFC 5280 section 4.2.1.12: a CA that restricts its issuance with
        // `extendedKeyUsage` cannot vouch for a certificate in a role it
        // does not list.
        if !cert.permits_ext_key_usage(self.role.purpose()) {
            return Err(VerifyError::ExtendedKeyUsageMismatch);
        }
        Ok(())
    }

    fn signed_by(&mut self, cert: &ParsedCertificate, spki_der: &[u8]) -> bool {
        let Some(left) = self.checks_left.checked_sub(1) else {
            return false;
        };
        self.checks_left = left;
        verify_cert_signature(cert, spki_der)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// When native loading yields nothing usable (simulated here by passing
    /// an empty cert list, which is exactly what a native-certs read
    /// failure or an empty OS store degrades to), the public-trust store
    /// must fall back to the vendored webpki-roots list rather than
    /// silently trusting nothing at all.
    #[test]
    fn public_trust_store_falls_back_to_webpki_roots_when_native_yields_nothing() {
        let store = public_trust_store_from(Vec::new());
        assert_eq!(store.component_anchors().len(), webpki_roots::TLS_SERVER_ROOTS.len());
        assert!(store.anchors().is_empty());
        assert!(!store.is_empty());
    }

    /// Companion to the fallback test above: when native certs *are*
    /// present, they must be preferred outright — the fallback list must
    /// not also be merged in alongside them.
    #[test]
    fn public_trust_store_prefers_native_certs_over_the_fallback() {
        let (der, _) = ed25519_cert("example.invalid");
        let store = public_trust_store_from(vec![Bytes::copy_from_slice(&der)]);
        assert_eq!(store.anchors().len(), 1);
        assert!(store.component_anchors().is_empty());
    }

    fn ed25519_cert(dns: &str) -> (Vec<u8>, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![dns.into()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, dns);
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), key)
    }

    #[test]
    fn self_signed_anchor_accepts_leaf() {
        let (der, _) = ed25519_cert("localhost");
        let mut store = TrustStore::new();
        store.add_anchor(Bytes::copy_from_slice(&der));
        store
            .verify_server_chain(&[Bytes::copy_from_slice(&der)], Some("localhost"))
            .expect("valid");
    }

    #[test]
    fn wrong_hostname_rejected() {
        let (der, _) = ed25519_cert("example.com");
        let mut store = TrustStore::new();
        store.add_anchor(Bytes::copy_from_slice(&der));
        assert_eq!(
            store.verify_server_chain(&[Bytes::copy_from_slice(&der)], Some("localhost")),
            Err(VerifyError::HostnameMismatch)
        );
    }

    #[test]
    fn ca_signed_chain_to_trusted_root() {
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut root_params = rcgen::CertificateParams::new(vec![]).unwrap();
        root_params.distinguished_name = rcgen::DistinguishedName::new();
        root_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Hopf Test Root CA");
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).unwrap();

        let intermediate_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut intermediate_params = rcgen::CertificateParams::new(vec![]).unwrap();
        intermediate_params.distinguished_name = rcgen::DistinguishedName::new();
        intermediate_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Hopf Test Intermediate CA");
        intermediate_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let intermediate = intermediate_params
            .signed_by(&intermediate_key, &root, &root_key)
            .unwrap();

        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let leaf_params = rcgen::CertificateParams::new(vec!["secure.example".into()]).unwrap();
        let leaf = leaf_params
            .signed_by(&leaf_key, &intermediate, &intermediate_key)
            .unwrap();

        let mut store = TrustStore::new();
        store.add_anchor(Bytes::copy_from_slice(root.der()));

        store
            .verify_server_chain(
                &[
                    Bytes::copy_from_slice(leaf.der()),
                    Bytes::copy_from_slice(intermediate.der()),
                ],
                Some("secure.example"),
            )
            .expect("valid chain");
    }

    /// Same chain as [`ca_signed_chain_to_trusted_root`], but the root is
    /// registered as a [`ComponentAnchor`] (subject + SPKI only, no full
    /// DER) — the shape `webpki-roots`-style compiled-in bundles provide,
    /// since `TrustStore::add_anchor` needs a real parseable certificate.
    #[test]
    fn ca_signed_chain_to_component_anchor_root() {
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut root_params = rcgen::CertificateParams::new(vec![]).unwrap();
        root_params.distinguished_name = rcgen::DistinguishedName::new();
        root_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Hopf Test Root CA");
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).unwrap();

        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let leaf_params = rcgen::CertificateParams::new(vec!["secure.example".into()]).unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &root, &root_key).unwrap();

        let parsed_root = parse_certificate(root.der()).unwrap();
        let mut store = TrustStore::new();
        store.add_component_anchor(
            SubjectDer::from_bytes(parsed_root.subject_der.clone()),
            SpkiDer::from_bytes(parsed_root.spki_der.clone()),
        );

        store
            .verify_server_chain(&[Bytes::copy_from_slice(leaf.der())], Some("secure.example"))
            .expect("valid chain via component anchor");
    }

    #[test]
    fn unrelated_leaf_rejected() {
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut root_params = rcgen::CertificateParams::new(vec![]).unwrap();
        root_params.distinguished_name = rcgen::DistinguishedName::new();
        root_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Hopf Test Root CA");
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).unwrap();

        let (bad_leaf, _) = ed25519_cert("bad.example");

        let mut store = TrustStore::new();
        store.add_anchor(Bytes::copy_from_slice(root.der()));

        assert_eq!(
            store.verify_server_chain(&[Bytes::copy_from_slice(&bad_leaf)], Some("bad.example")),
            Err(VerifyError::UnknownIssuer)
        );
    }

    /// A root CA, and a leaf it signs carrying `usages` as its
    /// `extendedKeyUsage` (empty means the extension is absent).
    fn leaf_with_usages(usages: Vec<rcgen::ExtendedKeyUsagePurpose>) -> (TrustStore, Bytes) {
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut root_params = rcgen::CertificateParams::new(vec![]).unwrap();
        root_params.distinguished_name = rcgen::DistinguishedName::new();
        root_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Hopf Test Root CA");
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).unwrap();

        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut leaf_params = rcgen::CertificateParams::new(vec!["peer.example".into()]).unwrap();
        leaf_params.extended_key_usages = usages;
        let leaf = leaf_params.signed_by(&leaf_key, &root, &root_key).unwrap();

        let mut store = TrustStore::new();
        store.add_anchor(Bytes::copy_from_slice(root.der()));
        (store, Bytes::copy_from_slice(leaf.der()))
    }

    fn server_ok(usages: Vec<rcgen::ExtendedKeyUsagePurpose>) -> Result<(), VerifyError> {
        let (store, leaf) = leaf_with_usages(usages);
        store.verify_server_chain(&[leaf], Some("peer.example"))
    }

    fn client_ok(usages: Vec<rcgen::ExtendedKeyUsagePurpose>) -> Result<(), VerifyError> {
        let (store, leaf) = leaf_with_usages(usages);
        store.verify_client_chain(&[leaf])
    }

    #[test]
    fn server_role_requires_server_auth_when_the_extension_is_present() {
        use rcgen::ExtendedKeyUsagePurpose as Eku;
        assert_eq!(server_ok(vec![Eku::ServerAuth]), Ok(()));
        assert_eq!(server_ok(vec![Eku::ClientAuth, Eku::ServerAuth]), Ok(()));
        assert_eq!(
            server_ok(vec![Eku::ClientAuth]),
            Err(VerifyError::ExtendedKeyUsageMismatch)
        );
        assert_eq!(
            server_ok(vec![Eku::CodeSigning]),
            Err(VerifyError::ExtendedKeyUsageMismatch)
        );
    }

    #[test]
    fn client_role_requires_client_auth_when_the_extension_is_present() {
        use rcgen::ExtendedKeyUsagePurpose as Eku;
        assert_eq!(client_ok(vec![Eku::ClientAuth]), Ok(()));
        assert_eq!(client_ok(vec![Eku::ClientAuth, Eku::ServerAuth]), Ok(()));
        assert_eq!(
            client_ok(vec![Eku::ServerAuth]),
            Err(VerifyError::ExtendedKeyUsageMismatch)
        );
        assert_eq!(
            client_ok(vec![Eku::EmailProtection]),
            Err(VerifyError::ExtendedKeyUsageMismatch)
        );
    }

    #[test]
    fn absent_extension_or_any_extended_key_usage_is_accepted_in_either_role() {
        use rcgen::ExtendedKeyUsagePurpose as Eku;
        assert_eq!(server_ok(vec![]), Ok(()));
        assert_eq!(client_ok(vec![]), Ok(()));
        assert_eq!(server_ok(vec![Eku::Any]), Ok(()));
        assert_eq!(client_ok(vec![Eku::Any]), Ok(()));
    }

    /// root -> intermediate (with `ca_usages`) -> leaf (no extension).
    fn chain_with_ca_usages(
        ca_usages: Vec<rcgen::ExtendedKeyUsagePurpose>,
    ) -> (TrustStore, Vec<Bytes>) {
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut root_params = rcgen::CertificateParams::new(vec![]).unwrap();
        root_params.distinguished_name = rcgen::DistinguishedName::new();
        root_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Hopf Test Root CA");
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).unwrap();

        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.distinguished_name = rcgen::DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Hopf Test Intermediate CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        ca_params.extended_key_usages = ca_usages;
        let ca = ca_params.signed_by(&ca_key, &root, &root_key).unwrap();

        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let leaf_params = rcgen::CertificateParams::new(vec!["peer.example".into()]).unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();

        let mut store = TrustStore::new();
        store.add_anchor(Bytes::copy_from_slice(root.der()));
        (
            store,
            vec![Bytes::copy_from_slice(leaf.der()), Bytes::copy_from_slice(ca.der())],
        )
    }

    /// The intersection rule: an intermediate that carries the extension
    /// without the role's purpose cannot vouch for a leaf in that role.
    #[test]
    fn intermediate_extended_key_usage_must_permit_the_role() {
        use rcgen::ExtendedKeyUsagePurpose as Eku;
        let (store, chain) = chain_with_ca_usages(vec![Eku::ClientAuth]);
        assert_eq!(
            store.verify_server_chain(&chain, Some("peer.example")),
            Err(VerifyError::ExtendedKeyUsageMismatch)
        );
        assert_eq!(store.verify_client_chain(&chain), Ok(()));

        let (store, chain) = chain_with_ca_usages(vec![Eku::ServerAuth]);
        assert_eq!(
            store.verify_client_chain(&chain),
            Err(VerifyError::ExtendedKeyUsageMismatch)
        );
        assert_eq!(store.verify_server_chain(&chain, Some("peer.example")), Ok(()));

        let (store, chain) = chain_with_ca_usages(vec![]);
        assert_eq!(store.verify_server_chain(&chain, Some("peer.example")), Ok(()));
        assert_eq!(store.verify_client_chain(&chain), Ok(()));
    }

    // Path building.

    struct Made {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
        cert: rcgen::Certificate,
    }

    impl Made {
        fn der(&self) -> Bytes {
            Bytes::copy_from_slice(self.cert.der())
        }
    }

    fn params(name: &str) -> rcgen::CertificateParams {
        let mut params = rcgen::CertificateParams::new(vec![name.replace(' ', "-")]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        params
    }

    fn ca_params(name: &str) -> rcgen::CertificateParams {
        let mut params = params(name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
    }

    /// A certificate for `params`, self-signed without an issuer.
    fn make(params: rcgen::CertificateParams, issuer: Option<&Made>) -> Made {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = match issuer {
            Some(issuer) => params.clone().signed_by(&key, &issuer.cert, &issuer.key),
            None => params.clone().self_signed(&key),
        }
        .unwrap();
        Made { params, key, cert }
    }

    fn verify(root: &Made, chain: &[&Made], name: &str) -> Result<(), VerifyError> {
        let mut store = TrustStore::new();
        store.add_anchor(root.der());
        let chain: Vec<Bytes> = chain.iter().map(|c| c.der()).collect();
        store.verify_server_chain(&chain, Some(name))
    }

    /// Only a certificate authority may issue (RFC 5280 section 4.2.1.9):
    /// the holder of a certificate for one name must not be able to make one
    /// for another.
    #[test]
    fn an_end_entity_certificate_cannot_issue_another() {
        let root = make(ca_params("root"), None);
        let holder = make(params("holder.example"), Some(&root));
        let forged = make(params("victim.example"), Some(&holder));
        assert!(verify(&root, &[&forged, &holder], "victim.example").is_err());

        // Nor one that says outright that it is not an authority.
        let mut not_ca = params("holder.example");
        not_ca.is_ca = rcgen::IsCa::ExplicitNoCa;
        let holder = make(not_ca, Some(&root));
        let forged = make(params("victim.example"), Some(&holder));
        assert!(verify(&root, &[&forged, &holder], "victim.example").is_err());
    }

    #[test]
    fn an_authority_whose_key_may_not_sign_certificates_cannot_issue() {
        let root = make(ca_params("root"), None);
        let mut restricted = ca_params("restricted");
        restricted.key_usages = vec![rcgen::KeyUsagePurpose::CrlSign];
        let restricted = make(restricted, Some(&root));
        let leaf = make(params("leaf.example"), Some(&restricted));
        assert!(verify(&root, &[&leaf, &restricted], "leaf.example").is_err());
    }

    #[test]
    fn a_path_length_constraint_is_kept() {
        let root = make(ca_params("root"), None);
        let mut upper = ca_params("upper");
        upper.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let upper = make(upper, Some(&root));
        let lower = make(ca_params("lower"), Some(&upper));
        let leaf = make(params("leaf.example"), Some(&lower));
        assert!(verify(&root, &[&leaf, &lower, &upper], "leaf.example").is_err());
        // What the constraint allows.
        let direct = make(params("leaf.example"), Some(&upper));
        assert_eq!(verify(&root, &[&direct, &upper], "leaf.example"), Ok(()));
    }

    #[test]
    fn an_intermediate_outside_its_validity_is_rejected() {
        let root = make(ca_params("root"), None);
        let mut expired = ca_params("expired");
        expired.not_before = rcgen::date_time_ymd(2000, 1, 1);
        expired.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let expired = make(expired, Some(&root));
        let leaf = make(params("leaf.example"), Some(&expired));
        assert!(verify(&root, &[&leaf, &expired], "leaf.example").is_err());
    }

    /// A server may send a copy of a trusted root signed by an older one. The
    /// path ends at the trusted root all the same.
    #[test]
    fn a_cross_signed_root_does_not_hide_the_trusted_one() {
        let root = make(ca_params("root"), None);
        let older = make(ca_params("older"), None);
        let cross = root.params.clone().signed_by(&root.key, &older.cert, &older.key).unwrap();
        let cross = Made {
            params: root.params.clone(),
            key: rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap(),
            cert: cross,
        };
        let intermediate = make(ca_params("intermediate"), Some(&root));
        let leaf = make(params("leaf.example"), Some(&intermediate));
        assert_eq!(verify(&root, &[&leaf, &intermediate, &cross], "leaf.example"), Ok(()));
        // And the older root still serves those that trust only it.
        assert_eq!(verify(&older, &[&leaf, &intermediate, &cross], "leaf.example"), Ok(()));
    }

    /// Two certificates may share a name, as when an authority changes its
    /// key: each is tried.
    #[test]
    fn every_certificate_with_the_issuer_name_is_tried() {
        let root = make(ca_params("root"), None);
        let other_root = make(ca_params("other root"), None);
        let right = make(ca_params("intermediate"), Some(&root));
        let wrong_key = make(ca_params("intermediate"), Some(&root));
        let dead_end = make(ca_params("intermediate"), Some(&other_root));
        let leaf = make(params("leaf.example"), Some(&right));
        assert_eq!(verify(&root, &[&leaf, &wrong_key, &dead_end, &right], "leaf.example"), Ok(()));
    }
}

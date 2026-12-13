// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Address validation tokens (RFC 9000 section 8.1): those carried by a
//! Retry packet and those sent in NEW_TOKEN frames.
//!
//! A token is `kind || nonce || AES-256-GCM(payload)`, with the kind and the
//! client's IP address as additional data. The kind is in clear because a
//! server has to treat the two differently even when it cannot open one
//! (sections 8.1.2 and 8.1.3). The port is left out: a client's next
//! connection will usually come from another one.

use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::transport::version::QuicVersion;

const KIND_RETRY: u8 = 0xb1;
const KIND_NEW_TOKEN: u8 = 0x4e;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Issue time and QUIC version, which every token carries.
const FIXED_PAYLOAD_LEN: usize = 8 + 4;

/// How many NEW_TOKEN tokens are remembered as used.
const USED_TOKEN_CAPACITY: usize = 65_536;

/// Where a token says it came from. Unauthenticated until it is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenKind {
    /// Carried by a Retry packet.
    Retry,
    /// Sent in a NEW_TOKEN frame.
    NewToken,
}

/// The kind `token` claims to be, if it claims to be one of ours.
pub(crate) fn kind_of(token: &[u8]) -> Option<TokenKind> {
    match token.first() {
        Some(&KIND_RETRY) => Some(TokenKind::Retry),
        Some(&KIND_NEW_TOKEN) => Some(TokenKind::NewToken),
        _ => None,
    }
}

/// A token that has been opened and found current.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Opened {
    /// What identifies it, to refuse it a second time.
    pub(crate) nonce: [u8; NONCE_LEN],
    /// When it stops being acceptable, in milliseconds since the epoch.
    pub(crate) expires_ms: u64,
    /// The original Destination Connection ID of a Retry token.
    pub(crate) original_dst_cid: Vec<u8>,
}

/// Generate a random 32-byte token sealing key.
pub(crate) fn generate_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    let _ = SystemRandom::new().fill(&mut key);
    key
}

/// A token for a Retry packet, sent to a client at `client_ip` whose first
/// Initial was addressed to `original_dst_cid`.
pub(crate) fn seal_retry(
    key: &[u8; 32],
    version: QuicVersion,
    original_dst_cid: &[u8],
    client_ip: IpAddr,
    issued_at: SystemTime,
) -> Vec<u8> {
    seal(key, KIND_RETRY, version, original_dst_cid, client_ip, issued_at)
}

/// A token for a NEW_TOKEN frame, for later connections from `client_ip`.
pub(crate) fn seal_new_token(key: &[u8; 32], version: QuicVersion, client_ip: IpAddr, issued_at: SystemTime) -> Vec<u8> {
    seal(key, KIND_NEW_TOKEN, version, &[], client_ip, issued_at)
}

/// Open `token` as `kind`: sealed with `key` to `client_ip`, for `version`
/// (RFC 9369 section 5) and no older than `max_age`.
pub(crate) fn open(
    key: &[u8; 32],
    kind: TokenKind,
    version: QuicVersion,
    token: &[u8],
    client_ip: IpAddr,
    max_age: Duration,
) -> Option<Opened> {
    if kind_of(token) != Some(kind) || token.len() < 1 + NONCE_LEN + FIXED_PAYLOAD_LEN + TAG_LEN {
        return None;
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&token[1..1 + NONCE_LEN]);
    let mut sealed = token[1 + NONCE_LEN..].to_vec();
    let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).ok()?);
    let plain = aead
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&additional_data(token[0], client_ip)),
            &mut sealed,
        )
        .ok()?;
    if plain.len() < FIXED_PAYLOAD_LEN {
        return None;
    }
    let issued_ms = u64::from_be_bytes(plain[..8].try_into().ok()?);
    if u32::from_be_bytes(plain[8..FIXED_PAYLOAD_LEN].try_into().ok()?) != version.wire() {
        return None;
    }
    let max_age_ms = u64::try_from(max_age.as_millis()).unwrap_or(u64::MAX);
    let expires_ms = issued_ms.saturating_add(max_age_ms);
    if millis(SystemTime::now()) > expires_ms {
        return None;
    }
    Some(Opened {
        nonce,
        expires_ms,
        original_dst_cid: plain[FIXED_PAYLOAD_LEN..].to_vec(),
    })
}

fn seal(
    key: &[u8; 32],
    kind: u8,
    version: QuicVersion,
    original_dst_cid: &[u8],
    client_ip: IpAddr,
    issued_at: SystemTime,
) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    let _ = SystemRandom::new().fill(&mut nonce);

    let mut payload = Vec::with_capacity(FIXED_PAYLOAD_LEN + original_dst_cid.len());
    payload.extend_from_slice(&millis(issued_at).to_be_bytes());
    payload.extend_from_slice(&version.wire().to_be_bytes());
    payload.extend_from_slice(original_dst_cid);

    let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("token key"));
    let tag = aead
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&additional_data(kind, client_ip)),
            &mut payload,
        )
        .expect("token seal");

    let mut token = Vec::with_capacity(1 + NONCE_LEN + payload.len() + TAG_LEN);
    token.push(kind);
    token.extend_from_slice(&nonce);
    token.extend_from_slice(&payload);
    token.extend_from_slice(tag.as_ref());
    token
}

fn additional_data(kind: u8, ip: IpAddr) -> Vec<u8> {
    let mut aad = vec![kind];
    match ip {
        IpAddr::V4(v4) => aad.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => aad.extend_from_slice(&v6.octets()),
    }
    aad
}

fn millis(t: SystemTime) -> u64 {
    u64::try_from(t.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()).unwrap_or(u64::MAX)
}

/// NEW_TOKEN tokens already accepted, so that each is good for one
/// connection (RFC 9000 section 8.1.4).
///
/// Bounded: when full, the token nearest to expiry is forgotten and could be
/// accepted again, still only from the address it was issued to. The record
/// belongs to this process, so servers sharing a key do not share it.
#[derive(Debug)]
pub(crate) struct UsedTokens {
    capacity: usize,
    inner: Mutex<Used>,
}

#[derive(Debug, Default)]
struct Used {
    nonces: HashSet<[u8; NONCE_LEN]>,
    by_expiry: BTreeSet<(u64, [u8; NONCE_LEN])>,
}

impl Default for UsedTokens {
    fn default() -> Self {
        Self::with_capacity(USED_TOKEN_CAPACITY)
    }
}

impl UsedTokens {
    fn with_capacity(capacity: usize) -> Self {
        Self { capacity, inner: Mutex::new(Used::default()) }
    }

    /// Take `token` for use: `false` if it has been used already.
    pub(crate) fn claim(&self, token: &Opened) -> bool {
        let Ok(mut used) = self.inner.lock() else {
            return false;
        };
        if used.nonces.contains(&token.nonce) {
            return false;
        }
        let now = millis(SystemTime::now());
        while let Some(&(expires, nonce)) = used.by_expiry.first() {
            if expires >= now && used.nonces.len() < self.capacity {
                break;
            }
            used.by_expiry.pop_first();
            used.nonces.remove(&nonce);
        }
        used.nonces.insert(token.nonce);
        used.by_expiry.insert((token.expires_ms, token.nonce));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const HOUR: Duration = Duration::from_secs(3600);

    fn ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    #[test]
    fn a_retry_token_gives_back_the_original_connection_id() {
        let key = generate_key();
        let token = seal_retry(&key, QuicVersion::V1, &[7; 8], ip(), SystemTime::now());
        assert_eq!(kind_of(&token), Some(TokenKind::Retry));
        let opened = open(&key, TokenKind::Retry, QuicVersion::V1, &token, ip(), HOUR).expect("opens");
        assert_eq!(opened.original_dst_cid, [7; 8]);
    }

    /// RFC 9000 section 8.1.1: a token of one kind is no good as the other,
    /// even with its kind octet rewritten.
    #[test]
    fn the_two_kinds_are_not_interchangeable() {
        let key = generate_key();
        let mut token = seal_retry(&key, QuicVersion::V1, &[7; 8], ip(), SystemTime::now());
        assert!(open(&key, TokenKind::NewToken, QuicVersion::V1, &token, ip(), HOUR).is_none());
        token[0] = KIND_NEW_TOKEN;
        assert!(open(&key, TokenKind::NewToken, QuicVersion::V1, &token, ip(), HOUR).is_none());
    }

    #[test]
    fn a_token_is_refused_from_another_address_key_or_age() {
        let key = generate_key();
        let token = seal_new_token(&key, QuicVersion::V1, ip(), SystemTime::now());
        assert!(open(&key, TokenKind::NewToken, QuicVersion::V1, &token, ip(), HOUR).is_some());
        let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert!(open(&key, TokenKind::NewToken, QuicVersion::V1, &token, other, HOUR).is_none());
        assert!(open(&generate_key(), TokenKind::NewToken, QuicVersion::V1, &token, ip(), HOUR).is_none());
        let old = seal_new_token(&key, QuicVersion::V1, ip(), SystemTime::now() - 2 * HOUR);
        assert!(open(&key, TokenKind::NewToken, QuicVersion::V1, &old, ip(), HOUR).is_none());
    }

    /// RFC 9369 section 5: a token is good only for the version whose
    /// connection issued it.
    #[test]
    fn a_token_is_only_valid_for_the_version_it_was_issued_in() {
        let key = generate_key();
        let token = seal_new_token(&key, QuicVersion::V2, ip(), SystemTime::now());
        assert!(open(&key, TokenKind::NewToken, QuicVersion::V2, &token, ip(), HOUR).is_some());
        assert!(open(&key, TokenKind::NewToken, QuicVersion::V1, &token, ip(), HOUR).is_none());
    }

    #[test]
    fn a_cut_or_foreign_token_is_refused() {
        let key = generate_key();
        let token = seal_new_token(&key, QuicVersion::V1, ip(), SystemTime::now());
        for bad in [&token[..token.len() - 1], &token[..5], &[][..], b"not one of ours"] {
            assert!(open(&key, TokenKind::NewToken, QuicVersion::V1, bad, ip(), HOUR).is_none());
        }
        assert_eq!(kind_of(b"not one of ours"), None);
    }

    fn opened(n: u8, expires_ms: u64) -> Opened {
        Opened { nonce: [n; NONCE_LEN], expires_ms, original_dst_cid: Vec::new() }
    }

    #[test]
    fn a_token_is_claimed_once() {
        let used = UsedTokens::default();
        let token = opened(1, u64::MAX);
        assert!(used.claim(&token));
        assert!(!used.claim(&token));
    }

    #[test]
    fn the_record_is_bounded_and_forgets_the_nearest_to_expiry() {
        let used = UsedTokens::with_capacity(2);
        let far = u64::MAX;
        assert!(used.claim(&opened(1, far - 2)));
        assert!(used.claim(&opened(2, far - 1)));
        assert!(used.claim(&opened(3, far)));
        assert!(!used.claim(&opened(2, far - 1)), "still remembered");
        assert!(used.claim(&opened(1, far - 2)), "forgotten to make room");
    }
}

// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! 1-RTT packet keys across key updates (RFC 9001 section 6).

use std::sync::Arc;
use std::time::{Duration, Instant};

use hopf_core::tls::{Tls13Aead, TrafficSecret};

use crate::transport::packet::protection::{next_secret, PacketKeys};
use crate::transport::types::Side;
use crate::transport::version::QuicVersion;

/// Why a 1-RTT packet was not opened.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OpenError {
    /// It does not authenticate: the packet is dropped.
    Unauthentic,
    /// The peer broke the rules for key updates: KEY_UPDATE_ERROR.
    KeyUpdate(&'static str),
    /// More packets have failed to authenticate than the AEAD allows
    /// (section 6.6): AEAD_LIMIT_REACHED.
    IntegrityLimit,
}

/// A packet that opened.
pub(crate) struct Opened {
    /// Its plaintext.
    pub payload: Vec<u8>,
    /// It was protected with the keys of the previous generation.
    pub previous_keys: bool,
}

/// Read keys of the generation before the current one.
struct Previous {
    keys: PacketKeys,
    /// Highest packet number opened with them.
    highest: Option<u64>,
    /// Set once a packet of the current generation arrives (section 6.5).
    discard_at: Option<Instant>,
}

/// The 1-RTT keys of a connection, in both directions.
pub(crate) struct OneRttKeys {
    version: QuicVersion,
    aead: Tls13Aead,
    /// The first secrets, which header protection keeps using.
    header_secrets: (TrafficSecret, TrafficSecret),
    local_secret: TrafficSecret,
    /// Secret of the read keys after the current ones.
    next_remote_secret: TrafficSecret,
    /// Keys for the packets we send.
    local: Arc<PacketKeys>,
    /// Keys for the peer's packets of the current generation.
    remote: PacketKeys,
    /// The generation after that, derived ahead of time so that a changed
    /// Key Phase bit takes no longer to check (section 6.3).
    next_remote: PacketKeys,
    previous: Option<Previous>,
    generation: u64,
    /// Lowest packet number we have sent with the current keys.
    first_sent: u64,
    /// Packets protected with the current keys.
    sent: u64,
    /// Lowest and highest packet numbers opened with the current keys.
    received: Option<(u64, u64)>,
    /// We have acknowledged since receiving with the current keys, so the
    /// peer may update again.
    peer_may_update: bool,
    /// When the peer first acknowledged a packet of the current keys.
    acked_at: Option<Instant>,
    /// Packets that failed to authenticate, under any keys.
    failed: u64,
}

/// Packets one key may protect (section 6.6). ChaCha20-Poly1305's limit is
/// beyond the packet number space.
fn confidentiality_limit(aead: Tls13Aead) -> u64 {
    match aead {
        Tls13Aead::Aes128GcmSha256 | Tls13Aead::Aes256GcmSha384 => 1 << 23,
        Tls13Aead::ChaCha20Poly1305Sha256 => u64::MAX,
    }
}

/// Packets that may fail to authenticate over a connection (section 6.6).
fn integrity_limit(aead: Tls13Aead) -> u64 {
    match aead {
        Tls13Aead::Aes128GcmSha256 | Tls13Aead::Aes256GcmSha384 => 1 << 52,
        Tls13Aead::ChaCha20Poly1305Sha256 => 1 << 36,
    }
}

impl OneRttKeys {
    pub(crate) fn new(
        version: QuicVersion,
        side: Side,
        aead: Tls13Aead,
        client_secret: TrafficSecret,
        server_secret: TrafficSecret,
    ) -> Self {
        let (local_secret, remote_secret) = match side {
            Side::Client => (client_secret, server_secret),
            Side::Server => (server_secret, client_secret),
        };
        let next_remote_secret = next_secret(version, aead, &remote_secret);
        Self {
            version,
            aead,
            header_secrets: (local_secret, remote_secret),
            local_secret,
            next_remote_secret,
            local: Arc::new(PacketKeys::from_secret(version, aead, local_secret.as_bytes())),
            remote: PacketKeys::from_secret(version, aead, remote_secret.as_bytes()),
            next_remote: PacketKeys::updated(version, aead, &next_remote_secret, &remote_secret),
            previous: None,
            generation: 0,
            first_sent: 0,
            sent: 0,
            received: None,
            peer_may_update: false,
            acked_at: None,
            failed: 0,
        }
    }

    /// The Key Phase bit of the packets we send.
    pub(crate) fn key_phase(&self) -> bool {
        self.generation % 2 == 1
    }

    /// The keys to protect the next packet with.
    pub(crate) fn local(&self) -> Arc<PacketKeys> {
        self.local.clone()
    }

    /// Remove header protection, whose key no update changes.
    pub(crate) fn unprotect_header(&self, pn_offset: usize, packet: &mut [u8]) -> bool {
        self.remote.protect_header(pn_offset, packet, false)
    }

    /// Open the payload of packet `pn`, following the peer's key update if
    /// it has made one. `next_pn` is the next packet number we will send.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open(
        &mut self,
        key_phase: bool,
        pn: u64,
        header: &[u8],
        ciphertext: &[u8],
        next_pn: u64,
        now: Instant,
        pto: Duration,
    ) -> Result<Opened, OpenError> {
        if self.previous.as_ref().is_some_and(|p| p.discard_at.is_some_and(|t| now >= t)) {
            self.previous = None;
        }
        // Decryption is in place and spoils the buffer when it fails.
        let attempt = |keys: &PacketKeys| {
            let mut payload = ciphertext.to_vec();
            let len = keys.decrypt(pn, header, &mut payload).ok()?;
            payload.truncate(len);
            Some(payload)
        };

        if key_phase == self.key_phase() {
            if let Some(payload) = attempt(&self.remote) {
                if self.previous.as_ref().is_some_and(|p| p.highest.is_some_and(|h| pn < h)) {
                    return Err(OpenError::KeyUpdate("old keys used after newer ones"));
                }
                self.received = Some(self.received.map_or((pn, pn), |(low, high)| (low.min(pn), high.max(pn))));
                if let Some(previous) = &mut self.previous {
                    previous.discard_at.get_or_insert(now + pto * 3);
                }
                return Ok(Opened { payload, previous_keys: false });
            }
        } else {
            // The other phase is the previous generation or the next one:
            // the packet number says which to try (section 6.5).
            let reordered = self.received.is_none_or(|(low, _)| pn < low);
            if let Some(previous) = &mut self.previous {
                if reordered {
                    if let Some(payload) = attempt(&previous.keys) {
                        previous.highest = previous.highest.max(Some(pn));
                        return Ok(Opened { payload, previous_keys: true });
                    }
                    // We updated and the peer has not followed yet, so it
                    // cannot have gone further than that.
                    if self.received.is_none() {
                        return self.unauthentic();
                    }
                }
            }
            if let Some(payload) = attempt(&self.next_remote) {
                if self.generation > 0 && !self.peer_may_update {
                    return Err(OpenError::KeyUpdate("consecutive key updates"));
                }
                if self.received.is_some_and(|(_, high)| pn < high) {
                    return Err(OpenError::KeyUpdate("old keys used after newer ones"));
                }
                self.advance(next_pn);
                self.received = Some((pn, pn));
                if let Some(previous) = &mut self.previous {
                    previous.discard_at = Some(now + pto * 3);
                }
                return Ok(Opened { payload, previous_keys: false });
            }
            if !reordered && self.previous.as_ref().is_some_and(|p| attempt(&p.keys).is_some()) {
                return Err(OpenError::KeyUpdate("old keys used after newer ones"));
            }
        }
        self.unauthentic()
    }

    fn unauthentic(&mut self) -> Result<Opened, OpenError> {
        self.failed += 1;
        if self.failed > integrity_limit(self.aead) {
            return Err(OpenError::IntegrityLimit);
        }
        Err(OpenError::Unauthentic)
    }

    /// Move both directions to the next generation of keys.
    fn advance(&mut self, next_pn: u64) {
        self.local_secret = next_secret(self.version, self.aead, &self.local_secret);
        self.local = Arc::new(PacketKeys::updated(self.version, self.aead, &self.local_secret, &self.header_secrets.0));
        let following = next_secret(self.version, self.aead, &self.next_remote_secret);
        let following_keys = PacketKeys::updated(self.version, self.aead, &following, &self.header_secrets.1);
        let current = std::mem::replace(&mut self.next_remote, following_keys);
        self.next_remote_secret = following;
        self.previous = Some(Previous {
            keys: std::mem::replace(&mut self.remote, current),
            highest: self.received.map(|(_, high)| high),
            discard_at: None,
        });
        self.generation += 1;
        self.first_sent = next_pn;
        self.sent = 0;
        self.received = None;
        self.peer_may_update = false;
        self.acked_at = None;
    }

    /// Before sending packet `next_pn` of a connection whose handshake is
    /// confirmed: update our keys if `interval` packets have gone out under
    /// them, or by default well before the AEAD's limit, and section 6.1
    /// allows it.
    pub(crate) fn maybe_update(&mut self, interval: Option<u64>, next_pn: u64, now: Instant, pto: Duration) {
        if !self.due(interval) {
            return;
        }
        // A further update waits for the peer to have acknowledged this
        // one, and three probe timeouts after that (section 6.5).
        if self.generation > 0 && self.acked_at.is_none_or(|t| now < t + pto * 3) {
            return;
        }
        self.advance(next_pn);
    }

    fn due(&self, interval: Option<u64>) -> bool {
        self.sent >= interval.unwrap_or(confidentiality_limit(self.aead) / 2)
    }

    /// An update is due and only an acknowledgement is missing. A packet
    /// carrying nothing but an ACK would never bring one.
    pub(crate) fn needs_ack(&self, interval: Option<u64>) -> bool {
        self.generation > 0 && self.acked_at.is_none() && self.due(interval)
    }

    /// Whether the current keys can protect nothing more (section 6.6).
    pub(crate) fn exhausted(&self) -> bool {
        self.sent >= confidentiality_limit(self.aead)
    }

    /// A packet has been protected with the current keys.
    pub(crate) fn on_sent(&mut self) {
        self.sent += 1;
    }

    /// An ACK frame has been sent.
    pub(crate) fn on_ack_sent(&mut self) {
        if self.received.is_some() {
            self.peer_may_update = true;
        }
    }

    /// The peer acknowledged packets up to `largest` in a packet protected
    /// with the current keys, or (`previous_keys`) with the ones before.
    pub(crate) fn on_ack_received(&mut self, largest: u64, previous_keys: bool, now: Instant) -> Result<(), &'static str> {
        if largest < self.first_sent {
            return Ok(());
        }
        // Section 6.2: a peer updates its keys before acknowledging ours.
        if previous_keys {
            return Err("new keys acknowledged under old ones");
        }
        self.acked_at.get_or_insert(now);
        Ok(())
    }
}

#[cfg(test)]
impl OneRttKeys {
    /// Key updates so far.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Pretend `count` packets have gone out under the current keys.
    pub(crate) fn set_sent(&mut self, count: u64) {
        self.sent = count;
    }
}

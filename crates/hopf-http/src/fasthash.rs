// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! A cheap hasher for maps whose keys are stream ids or fixed header names.
//!
//! The standard library's keyed hasher resists collision attacks at a cost
//! on every lookup, and request handling looks up several times a request.
//! The maps using this one hold stream ids, which a peer can choose only up
//! to the stream limit this endpoint grants, or names from a fixed table
//! that are looked up and never inserted from the wire, so they need not
//! resist it.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// 2^64 divided by the golden ratio, rounded to an odd number.
const MULTIPLIER: u64 = 0x9e37_79b9_7f4a_7c15;

/// Multiply-and-rotate hashing of integers and byte strings.
#[derive(Default)]
pub(crate) struct FastHasher {
    state: u64,
}

impl FastHasher {
    fn mix(&mut self, word: u64) {
        self.state = (self.state.rotate_left(5) ^ word).wrapping_mul(MULTIPLIER);
    }
}

impl Hasher for FastHasher {
    fn finish(&self) -> u64 {
        // The table indexes by the low bits, which multiplication leaves as
        // regular as the keys: bring the well-mixed high bits down.
        self.state.rotate_left(26)
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            self.mix(u64::from_le_bytes(chunk.try_into().expect("eight bytes")));
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            let mut word = [0u8; 8];
            word[..rest.len()].copy_from_slice(rest);
            // The length keeps "a" and "a\0" apart.
            self.mix(u64::from_le_bytes(word) ^ ((rest.len() as u64) << 56));
        }
    }

    fn write_u8(&mut self, n: u8) {
        self.mix(u64::from(n));
    }

    fn write_u32(&mut self, n: u32) {
        self.mix(u64::from(n));
    }

    fn write_u64(&mut self, n: u64) {
        self.mix(n);
    }

    fn write_usize(&mut self, n: usize) {
        self.mix(n as u64);
    }
}

/// A map hashed with [`FastHasher`].
pub(crate) type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::{BuildHasher, Hash};

    fn hash_of<T: Hash + ?Sized>(value: &T) -> u64 {
        BuildHasherDefault::<FastHasher>::default().hash_one(value)
    }

    #[test]
    fn stream_ids_spread_over_the_table() {
        // Client-initiated bidirectional ids are multiples of four.
        let low: std::collections::HashSet<u64> = (0u64..64).map(|n| hash_of(&(n * 4)) & 0x3f).collect();
        assert!(low.len() > 32, "only {} distinct low indexes", low.len());
    }

    #[test]
    fn strings_differing_in_length_or_content_hash_apart() {
        let names = [
            "", "a", "a\0", "ab", ":status", ":path", "content-type", "content-length",
            "content-encoding", "accept-encoding", "x-forwarded-for", "x-forwarded-fo",
        ];
        let hashes: std::collections::HashSet<u64> = names.iter().map(|n| hash_of(*n)).collect();
        assert_eq!(hashes.len(), names.len());
        assert_eq!(hash_of("content-type"), hash_of(&String::from("content-type")));
    }

    #[test]
    fn a_map_finds_what_was_inserted() {
        let mut map: FastMap<&str, usize> = FastMap::default();
        for (i, name) in ["date", "server", "etag", "age", "vary"].into_iter().enumerate() {
            map.insert(name, i);
        }
        assert_eq!(map.get("etag"), Some(&2));
        assert_eq!(map.get("eta"), None);
    }
}

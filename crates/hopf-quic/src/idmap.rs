// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Hash maps for keys that are small integers the endpoint itself hands out
//! or bounds: stream IDs, connection handles and packet numbers.
//!
//! The standard library's default hasher is keyed and collision resistant,
//! which costs a good deal on every lookup, and the busiest paths look up
//! several times a packet. These keys do not need it: a peer can pick stream
//! IDs only up to the stream limit this endpoint grants, handles are a
//! counter, and the number of entries is bounded either way.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

/// Multiplier of the Fibonacci hash: 2^64 divided by the golden ratio, odd.
const MULTIPLIER: u64 = 0x9e37_79b9_7f4a_7c15;

/// Hashes an integer key by multiplication, which spreads consecutive keys
/// across the high bits, and turns those to the low ones.
#[derive(Default)]
pub(crate) struct IdHasher {
    state: u64,
}

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        // Multiplication leaves the low bits as poor as the key's own, and
        // stream IDs are multiples of four; the table indexes by them.
        self.state.rotate_left(26)
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }

    fn write_u8(&mut self, n: u8) {
        self.write_u64(u64::from(n));
    }

    fn write_u32(&mut self, n: u32) {
        self.write_u64(u64::from(n));
    }

    fn write_u64(&mut self, n: u64) {
        self.state = (self.state.rotate_left(5) ^ n).wrapping_mul(MULTIPLIER);
    }

    fn write_usize(&mut self, n: usize) {
        self.write_u64(n as u64);
    }
}

/// A hash map keyed by an integer or a wrapper around one.
pub(crate) type IdMap<K, V> = HashMap<K, V, BuildHasherDefault<IdHasher>>;

/// A hash set of integers.
pub(crate) type IdSet<T> = HashSet<T, BuildHasherDefault<IdHasher>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consecutive_keys_spread_over_the_table() {
        // hashbrown indexes by the low bits and tags by the high seven.
        let mut low = std::collections::HashSet::new();
        let mut high = std::collections::HashSet::new();
        for key in 0u64..64 {
            let mut hasher = IdHasher::default();
            hasher.write_u64(key * 4);
            let hash = hasher.finish();
            low.insert(hash & 0x3f);
            high.insert(hash >> 57);
        }
        assert!(low.len() > 32, "only {} distinct low indexes", low.len());
        assert!(high.len() > 32, "only {} distinct tags", high.len());
    }

    #[test]
    fn a_map_finds_what_was_inserted() {
        let mut map: IdMap<u64, u64> = IdMap::default();
        for key in 0..1000 {
            map.insert(key * 4, key);
        }
        assert!((0..1000).all(|key| map.get(&(key * 4)) == Some(&key)));
        assert_eq!(map.get(&2), None);
    }
}

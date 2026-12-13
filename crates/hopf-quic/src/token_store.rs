//! Where a client keeps the address validation tokens servers send it in
//! NEW_TOKEN frames, to present on a later connection so that the server need
//! not demand a Retry round trip (RFC 9000 section 8.1.3).

use std::collections::VecDeque;
use std::sync::Mutex;

use bytes::Bytes;

use crate::config::QuicVersion;

/// Servers a [`MemoryTokenStore`] remembers by default.
const DEFAULT_SERVERS: usize = 256;

/// Tokens a [`MemoryTokenStore`] keeps per server and version by default.
const DEFAULT_PER_SERVER: usize = 4;

/// A client's store of address validation tokens. Install one with
/// [`QuicClientConfig::token_store`](crate::QuicClientConfig::token_store),
/// for example to keep tokens between runs of a program.
///
/// Both methods are called from the connection's I/O thread, so they must not
/// block.
pub trait TokenStore: Send + Sync {
    /// Keep a token that `server_name` sent on a connection speaking
    /// `version`.
    fn insert(&self, server_name: &str, version: QuicVersion, token: Bytes);

    /// Remove and return a token to present to `server_name` on a connection
    /// speaking `version`. A token is good for one attempt, and only for the
    /// version that issued it (RFC 9000 section 8.1.3, RFC 9369 section 5).
    fn take(&self, server_name: &str, version: QuicVersion) -> Option<Bytes>;
}

struct Entry {
    server_name: String,
    version: QuicVersion,
    /// Oldest first; never empty.
    tokens: VecDeque<Bytes>,
}

/// A bounded [`TokenStore`] in memory: the default for a client.
///
/// When a server's share is full its oldest token is dropped, and when there
/// are too many servers, the one heard from longest ago.
pub struct MemoryTokenStore {
    servers: usize,
    per_server: usize,
    /// Least recently added to first.
    entries: Mutex<VecDeque<Entry>>,
}

impl MemoryTokenStore {
    /// A store for up to 256 servers, with 4 tokens each.
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_SERVERS, DEFAULT_PER_SERVER)
    }

    /// A store for up to `servers` servers, with `per_server` tokens each.
    /// Either limit at zero keeps nothing.
    pub fn with_limits(servers: usize, per_server: usize) -> Self {
        Self { servers, per_server, entries: Mutex::new(VecDeque::new()) }
    }
}

impl Default for MemoryTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

fn position(entries: &VecDeque<Entry>, server_name: &str, version: QuicVersion) -> Option<usize> {
    entries.iter().position(|e| e.version == version && e.server_name == server_name)
}

impl TokenStore for MemoryTokenStore {
    fn insert(&self, server_name: &str, version: QuicVersion, token: Bytes) {
        if self.servers == 0 || self.per_server == 0 {
            return;
        }
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        let mut entry = position(&entries, server_name, version)
            .and_then(|at| entries.remove(at))
            .unwrap_or_else(|| Entry { server_name: server_name.to_string(), version, tokens: VecDeque::new() });
        if !entry.tokens.contains(&token) {
            if entry.tokens.len() == self.per_server {
                entry.tokens.pop_front();
            }
            entry.tokens.push_back(token);
        }
        if entries.len() == self.servers {
            entries.pop_front();
        }
        entries.push_back(entry);
    }

    fn take(&self, server_name: &str, version: QuicVersion) -> Option<Bytes> {
        let mut entries = self.entries.lock().ok()?;
        let at = position(&entries, server_name, version)?;
        // The newest has the longest left to live.
        let token = entries[at].tokens.pop_back();
        if entries[at].tokens.is_empty() {
            entries.remove(at);
        }
        token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(n: u8) -> Bytes {
        Bytes::copy_from_slice(&[n; 16])
    }

    #[test]
    fn a_token_is_given_out_once_newest_first() {
        let store = MemoryTokenStore::new();
        store.insert("a.example", QuicVersion::V1, token(1));
        store.insert("a.example", QuicVersion::V1, token(2));
        assert_eq!(store.take("a.example", QuicVersion::V1), Some(token(2)));
        assert_eq!(store.take("a.example", QuicVersion::V1), Some(token(1)));
        assert_eq!(store.take("a.example", QuicVersion::V1), None);
    }

    #[test]
    fn a_token_is_kept_to_its_server_and_version() {
        let store = MemoryTokenStore::new();
        store.insert("a.example", QuicVersion::V1, token(1));
        assert_eq!(store.take("b.example", QuicVersion::V1), None);
        assert_eq!(store.take("a.example", QuicVersion::V2), None);
        assert_eq!(store.take("a.example", QuicVersion::V1), Some(token(1)));
    }

    #[test]
    fn the_oldest_token_and_the_quietest_server_are_dropped() {
        let store = MemoryTokenStore::with_limits(2, 2);
        for n in 1..=3 {
            store.insert("a.example", QuicVersion::V1, token(n));
        }
        store.insert("b.example", QuicVersion::V1, token(4));
        // Heard from again, so "b" is now the quietest.
        store.insert("a.example", QuicVersion::V1, token(5));
        store.insert("c.example", QuicVersion::V1, token(6));
        assert_eq!(store.take("b.example", QuicVersion::V1), None);
        assert_eq!(store.take("c.example", QuicVersion::V1), Some(token(6)));
        assert_eq!(store.take("a.example", QuicVersion::V1), Some(token(5)));
        assert_eq!(store.take("a.example", QuicVersion::V1), Some(token(3)));
        assert_eq!(store.take("a.example", QuicVersion::V1), None);
    }

    #[test]
    fn a_repeated_token_is_kept_once() {
        let store = MemoryTokenStore::new();
        store.insert("a.example", QuicVersion::V1, token(1));
        store.insert("a.example", QuicVersion::V1, token(1));
        assert_eq!(store.take("a.example", QuicVersion::V1), Some(token(1)));
        assert_eq!(store.take("a.example", QuicVersion::V1), None);
    }

    #[test]
    fn a_store_with_no_room_keeps_nothing() {
        for store in [MemoryTokenStore::with_limits(0, 2), MemoryTokenStore::with_limits(2, 0)] {
            store.insert("a.example", QuicVersion::V1, token(1));
            assert_eq!(store.take("a.example", QuicVersion::V1), None);
        }
    }
}

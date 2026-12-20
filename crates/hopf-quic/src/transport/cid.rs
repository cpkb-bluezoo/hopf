// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Connection ID demux helpers.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::transport::types::{ConnectionHandle, ConnectionId};

/// Which of a listener's serving threads holds each connection ID, so that
/// a datagram reaching the wrong one can be passed on. Written as
/// connections come and go; read only for a datagram its thread does not
/// know.
#[derive(Debug, Default)]
pub struct CidRouter {
    owners: RwLock<HashMap<ConnectionId, usize>>,
}

impl CidRouter {
    /// The thread holding `cid`.
    pub fn owner(&self, cid: &ConnectionId) -> Option<usize> {
        self.owners.read().unwrap().get(cid).copied()
    }
}

/// Map of local CIDs → connection handles.
#[derive(Debug, Default)]
pub struct CidMap {
    by_cid: HashMap<ConnectionId, ConnectionHandle>,
    /// The table of the listener's threads and which of them this map is.
    shared: Option<(Arc<CidRouter>, usize)>,
}

impl CidMap {
    /// Record in `router`, as thread number `thread`, what is held here.
    pub fn share(&mut self, router: Arc<CidRouter>, thread: usize) {
        self.shared = Some((router, thread));
    }

    /// The other thread holding `cid`, when it is not held here.
    pub fn owner_elsewhere(&self, cid: &ConnectionId) -> Option<usize> {
        let (router, thread) = self.shared.as_ref()?;
        if self.by_cid.contains_key(cid) {
            return None;
        }
        router.owner(cid).filter(|owner| owner != thread)
    }

    /// Insert a mapping.
    pub fn insert(&mut self, cid: ConnectionId, handle: ConnectionHandle) {
        if let Some((router, thread)) = &self.shared {
            router.owners.write().unwrap().insert(cid.clone(), *thread);
        }
        self.by_cid.insert(cid, handle);
    }

    /// Lookup by DCID.
    pub fn get(&self, cid: &ConnectionId) -> Option<ConnectionHandle> {
        self.by_cid.get(cid).copied()
    }

    /// Remove a CID.
    pub fn remove(&mut self, cid: &ConnectionId) {
        if self.by_cid.remove(cid).is_some() {
            self.unshare([cid]);
        }
    }

    /// Remove all CIDs for a handle.
    pub fn remove_handle(&mut self, handle: ConnectionHandle) {
        let gone: Vec<ConnectionId> =
            self.by_cid.iter().filter(|(_, h)| **h == handle).map(|(cid, _)| cid.clone()).collect();
        self.by_cid.retain(|_, h| *h != handle);
        self.unshare(&gone);
    }

    /// Take out of the shared table those of `cids` it has as this thread's.
    fn unshare<'a>(&self, cids: impl IntoIterator<Item = &'a ConnectionId>) {
        let Some((router, thread)) = &self.shared else {
            return;
        };
        let mut owners = router.owners.write().unwrap();
        for cid in cids {
            if owners.get(cid) == Some(thread) {
                owners.remove(cid);
            }
        }
    }
}

// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Shared PUBLISH-spooling helpers used by both the TCP control handler
//! ([`super::control::MqttControlHandler`]) and the WebSocket bridge
//! (`super::ws::MqttWsHandler`, feature `websocket`).
//!
//! A message is handed to its subscribers once its payload is complete (see
//! [`BrokerState::publish`]). Until then the payload is collected here,
//! bounded by `max_publish_payload`, and all the recipients then share it.
//! A retained message is also written to a temp file as it arrives, which the
//! retained store keeps; a publisher that outruns the disk has its connection
//! paused.
//!
//! Chunk writes are offloaded to [`hopf_core::StorageExecutor`] (issue
//! #187) rather than done inline on the reactor thread — `feed` only
//! enqueues and returns immediately. Writes to the same file must land in
//! order, and `StorageExecutor::submit_on` doesn't guarantee same-thread/
//! ordered execution across separate calls, so chunks are drained one at a
//! time: the next chunk's write is only submitted once the previous one's
//! completion callback confirms it landed (`drain_next_publish_chunk`) —
//! mirrors `hopf_smtp::server::spool`/`hopf_imap`'s `AppendSpoolState`.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use hopf_core::{Bytes, ConnHandle, Runtime, StorageError};

use crate::codec::packet::{PublishHeader, QoS};
use crate::codec::Properties;
use crate::server::broker::{BrokerState, SubscriberId};
use crate::server::spool_file::SpoolHandle;

pub(crate) fn unique_spool_path() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "hopf-mqtt-spool-{}-{}-{}.tmp",
        std::process::id(),
        nanos,
        n
    ))
}

/// A publisher with more than this waiting to be written stops being read.
const SPOOL_HIGH: usize = 256 * 1024;
/// And is read again once it is down to this.
const SPOOL_LOW: usize = 64 * 1024;

/// How much of one connection's retained payloads has still to be written.
#[derive(Default)]
pub(crate) struct SpoolBacklog {
    queued: usize,
    paused: bool,
}

/// The tasks to pause and resume are queued with the lock held, so that they
/// cannot be run in the wrong order.
fn backlog_grew(backlog: &Mutex<SpoolBacklog>, by: usize, handle: &ConnHandle) {
    let mut b = backlog.lock().unwrap();
    b.queued += by;
    if b.queued > SPOOL_HIGH && !b.paused {
        b.paused = true;
        handle.with_endpoint(|ep| ep.pause_read());
    }
}

fn backlog_shrank(backlog: &Mutex<SpoolBacklog>, by: usize, handle: &ConnHandle) {
    let mut b = backlog.lock().unwrap();
    b.queued = b.queued.saturating_sub(by);
    if b.paused && b.queued <= SPOOL_LOW {
        b.paused = false;
        handle.with_endpoint(|ep| {
            ep.resume_read();
            ep.poke_handler();
        });
    }
}

/// Shared, mutex-guarded spool-write state — separate from [`PendingPublish`]
/// so the storage-pool write callback (which only ever gets a cloned
/// `Arc`, never `&mut PendingPublish`) can safely reach it.
#[derive(Default)]
struct SpoolWriteState {
    file: Option<File>,
    /// Removed once nothing holds it: a delivery, the retained store, or this
    /// state, which a publisher that goes away mid-payload drops.
    path: Option<SpoolHandle>,
    bytes_written: u64,
    /// Set once a write fails — subsequent chunks are dropped and deferred/
    /// retained delivery for this publish is simply skipped in `finish`.
    error: bool,
    queue: VecDeque<Vec<u8>>,
    /// The publisher's connection's count of what has still to be written.
    backlog: Arc<Mutex<SpoolBacklog>>,
    /// One write in flight at a time — set while a chunk is submitted to
    /// the storage pool, cleared once its callback lands and the queue is
    /// empty.
    draining: bool,
    /// Set by [`PendingPublish::finish_when_ready`] when the queue isn't
    /// already empty at that point — run once, right here on the storage
    /// thread, the moment the queue actually empties. Used by the
    /// WebSocket bridge (`server::ws`), which has no `poke_handler`-style
    /// hook to re-enter its own handler the way TCP's
    /// `MqttControlHandler`/`sync_pending_publish_finish` does, so the
    /// callback must be fully self-contained (safe to run from any
    /// thread, no `&mut` handler access) — see that call site.
    on_drained: Option<Box<dyn FnOnce() + Send>>,
}

/// Appends `chunk` to the spool file, creating it for the first.
///
/// The connection thread takes the lock for every chunk of the payload, so it
/// is held only to take the file and to put it back, never while the disk is
/// at work. `draining` keeps this the only writer.
fn write_chunk(
    state: &Mutex<SpoolWriteState>,
    chunk: &[u8],
    runtime: &Arc<Runtime>,
    handle: &ConnHandle,
) -> std::io::Result<()> {
    let taken = state.lock().unwrap().file.take();
    let mut file = match taken {
        Some(file) => file,
        None => {
            let path = unique_spool_path();
            let file = File::create(&path)?;
            let spool = SpoolHandle::new(path, Arc::clone(runtime), handle.clone());
            state.lock().unwrap().path = Some(spool);
            file
        }
    };
    let written = file.write_all(chunk);
    state.lock().unwrap().file = Some(file);
    written
}

/// Drain the next queued chunk (if any) by submitting its write to the
/// storage pool; on completion, either drains the next one or clears
/// `draining` once the queue is empty. Free function (not a method) since
/// it needs to re-invoke itself from inside a `'static` storage callback,
/// which only has cloned `Arc`s/a `ConnHandle`, not `&mut PendingPublish`.
fn drain_next_publish_chunk(state: Arc<Mutex<SpoolWriteState>>, runtime: Arc<Runtime>, handle: ConnHandle) {
    let chunk = {
        let mut g = state.lock().unwrap();
        match g.queue.pop_front() {
            Some(c) => c,
            None => {
                g.draining = false;
                let on_drained = g.on_drained.take();
                drop(g);
                if let Some(cb) = on_drained {
                    cb();
                }
                return;
            }
        }
    };
    let chunk_len = chunk.len() as u64;
    let backlog = Arc::clone(&state.lock().unwrap().backlog);
    let op_state = Arc::clone(&state);
    let cb_state = Arc::clone(&state);
    let cb_runtime = Arc::clone(&runtime);
    let cb_handle = handle.clone();
    let op_runtime = Arc::clone(&runtime);
    let op_handle = handle.clone();
    runtime.storage().submit_on(
        handle,
        move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            write_chunk(&op_state, &chunk, &op_runtime, &op_handle)?;
            Ok(())
        },
        move |result: Result<(), StorageError>| {
            let ok = result.is_ok();
            let mut done = chunk_len as usize;
            let on_drained = {
                let mut g = cb_state.lock().unwrap();
                if result.is_err() {
                    g.error = true;
                    done += g.queue.iter().map(Vec::len).sum::<usize>();
                    g.queue.clear();
                    g.draining = false;
                    // Nothing will call `drain_next_publish_chunk` again
                    // (below, only on `ok`) to reach the queue-empty branch
                    // that normally fires this — take it here instead, or
                    // a WebSocket-bridge publish deferred via
                    // `finish_when_ready` would hang forever on a write
                    // error.
                    g.on_drained.take()
                } else {
                    g.bytes_written += chunk_len;
                    None
                }
            };
            backlog_shrank(&backlog, done, &cb_handle);
            cb_handle.with_endpoint(|ep| {
                // Lets `sync_pending_publish_finish` (issue #187) re-check
                // readiness promptly once this was the last outstanding
                // write, instead of waiting for the client's next input to
                // trigger another `receive()`.
                ep.poke_handler();
            });
            if let Some(cb) = on_drained {
                cb();
            }
            if ok {
                drain_next_publish_chunk(cb_state, cb_runtime, cb_handle);
            }
        },
    );
}

/// One in-progress PUBLISH from the client.
pub(crate) struct PendingPublish {
    pub(crate) header: PublishHeader,
    publisher: SubscriberId,
    /// The payload, if there is anyone to hand it to.
    payload: Option<Vec<u8>>,
    spool_state: Option<Arc<Mutex<SpoolWriteState>>>,
    backlog: Arc<Mutex<SpoolBacklog>>,
    runtime: Arc<Runtime>,
    handle: ConnHandle,
}

impl PendingPublish {
    /// Begin receiving the payload of `header`. `runtime`/`handle` are the
    /// publisher's own connection, used to offload spool writes (issue #187),
    /// and `backlog` is that connection's count of them.
    pub(crate) fn begin(
        broker: &BrokerState,
        publisher: SubscriberId,
        header: PublishHeader,
        backlog: Arc<Mutex<SpoolBacklog>>,
        runtime: Arc<Runtime>,
        handle: ConnHandle,
    ) -> Self {
        let payload = broker
            .has_subscribers(&header.topic)
            .then(|| Vec::with_capacity(header.payload_len as usize));
        Self {
            header,
            publisher,
            payload,
            spool_state: None,
            backlog,
            runtime,
            handle,
        }
    }

    /// Feed one payload chunk: collect it for the subscribers, and queue it for
    /// the spool if the message is to be retained.
    pub(crate) fn feed(&mut self, data: &[u8]) {
        if let Some(payload) = &mut self.payload {
            payload.extend_from_slice(data);
        }
        if !self.header.retain {
            return;
        }
        let state = self.spool_state.get_or_insert_with(|| {
            Arc::new(Mutex::new(SpoolWriteState {
                backlog: Arc::clone(&self.backlog),
                ..Default::default()
            }))
        });
        let mut g = state.lock().unwrap();
        if g.error {
            return;
        }
        g.queue.push_back(data.to_vec());
        let should_start = !g.draining;
        if should_start {
            g.draining = true;
        }
        drop(g);
        backlog_grew(&self.backlog, data.len(), &self.handle);
        if should_start {
            drain_next_publish_chunk(Arc::clone(state), Arc::clone(&self.runtime), self.handle.clone());
        }
    }

    /// True once every queued chunk has landed (or there was never
    /// anything to spool) — `finish` must not run until this is `true`.
    pub(crate) fn is_ready(&self) -> bool {
        match &self.spool_state {
            None => true,
            Some(s) => {
                let g = s.lock().unwrap();
                !g.draining && g.queue.is_empty()
            }
        }
    }

    /// Hand the message to its subscribers, and retain it if asked. Must only
    /// be called once [`Self::is_ready`] is `true`.
    pub(crate) fn finish(self, broker: &BrokerState) {
        let PendingPublish { header, publisher, payload, spool_state, .. } = self;
        if let Some(payload) = payload {
            broker.publish(
                Some(publisher),
                &header.topic,
                Bytes::from(payload),
                header.qos,
                header.retain,
                &header.properties,
            );
        }
        if header.retain {
            let (path, bytes_written, error) = match &spool_state {
                None => (None, 0, false),
                Some(s) => {
                    let g = s.lock().unwrap();
                    (g.path.clone(), g.bytes_written, g.error)
                }
            };
            // A payload that could not be written is not retained.
            if !error {
                let spooled = path.filter(|_| bytes_written > 0).map(|sh| (sh, bytes_written));
                broker.retain(&header.topic, header.qos, spooled, header.properties);
            }
        }
    }

    /// Like [`Self::finish`], but self-scheduling: if every queued chunk
    /// has already landed, runs `self.finish(&broker)` (and `on_finished`)
    /// immediately; otherwise both run later, directly from the storage
    /// callback that drains the last queued write, once it does. For a
    /// caller with no way to re-enter its own handler later (issue #187 —
    /// the WebSocket bridge has no `poke_handler`-equivalent hook), so
    /// `on_finished` must itself be safe to run from any thread with no
    /// `&mut` handler access — e.g. a `ConnHandle::send` plus `Arc`-shared
    /// bookkeeping, the way `server::ws`'s `end_publish` builds it.
    ///
    /// Only `server::ws` (feature `websocket`) calls this today — gated
    /// the same way so a default build doesn't warn about it as unused.
    #[cfg(feature = "websocket")]
    pub(crate) fn finish_when_ready(self, broker: Arc<BrokerState>, on_finished: impl FnOnce() + Send + 'static) {
        let Some(state) = self.spool_state.clone() else {
            self.finish(&broker);
            on_finished();
            return;
        };
        let mut g = state.lock().unwrap();
        if !g.draining && g.queue.is_empty() {
            drop(g);
            self.finish(&broker);
            on_finished();
            return;
        }
        g.on_drained = Some(Box::new(move || {
            self.finish(&broker);
            on_finished();
        }));
    }
}

/// Publish a payload that's already fully known in memory — used for the
/// CONNECT Will message, which (unlike a client PUBLISH) is decoded whole
/// as part of CONNECT and never arrives in wire chunks. A retained one is
/// written to its file off the reactor thread (issue #187).
#[allow(clippy::too_many_arguments)]
pub(crate) fn publish_whole(
    broker: &Arc<BrokerState>,
    publisher: Option<SubscriberId>,
    topic: &str,
    payload: &[u8],
    qos: QoS,
    retain: bool,
    properties: &Properties,
    runtime: Arc<Runtime>,
    handle: ConnHandle,
) {
    let payload = Bytes::copy_from_slice(payload);
    broker.publish(publisher, topic, payload.clone(), qos, retain, properties);
    if !retain {
        return;
    }
    if payload.is_empty() {
        broker.retain(topic, qos, None, properties.clone());
        return;
    }

    let topic_owned = topic.to_string();
    let properties_owned = properties.clone();
    let broker = Arc::clone(broker);
    let runtime_for_op = Arc::clone(&runtime);
    let handle_for_op = handle.clone();
    runtime.storage().submit_on(
        handle,
        move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let path = unique_spool_path();
            let mut f = File::create(&path)?;
            // Owned before it is written, so that a failed write leaves nothing.
            let sh = SpoolHandle::new(path, runtime_for_op, handle_for_op);
            f.write_all(&payload)?;
            drop(f);
            broker.retain(&topic_owned, qos, Some((sh, payload.len() as u64)), properties_owned);
            Ok(())
        },
        |_: Result<(), StorageError>| {},
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::encode::{encode_publish, PublishFields};
    use crate::codec::packet::{ProtocolVersion, SubscribeFilter};
    use crate::server::broker::{Delivery, UNLIMITED_RECEIVE_MAXIMUM};
    use hopf_core::RuntimeConfig;

    fn test_runtime_and_handle() -> (Arc<Runtime>, ConnHandle) {
        let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
        let handle = ConnHandle::from_execute(Arc::new(|task| task()));
        (rt, handle)
    }

    #[cfg(feature = "integration")]
    fn wait_for(pred: impl Fn() -> bool, max_ms: u64) -> bool {
        for _ in 0..(max_ms / 5).max(1) {
            if pred() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        pred()
    }

    #[cfg(feature = "integration")]
    fn retained_header(topic: &str, payload_len: u32) -> PublishHeader {
        PublishHeader {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: true,
            topic: topic.to_string(),
            packet_id: 0,
            properties: Properties::new(),
            payload_len,
        }
    }

    /// Issue #187: many `feed()` calls, each offloaded independently, must
    /// still land on disk in submission order (mirrors the equivalent
    /// `hopf-smtp`/`hopf-imap` "many chunks in order" tests).
    #[cfg(feature = "integration")]
    #[test]
    fn feed_chunks_land_in_order_despite_offloading() {
        let (rt, handle) = test_runtime_and_handle();
        let broker = BrokerState::new();
        let (publisher, _, _) = broker.register(
            "pub", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, handle.clone(),
        );

        let mut expected = Vec::new();
        for i in 0..20 {
            expected.extend_from_slice(format!("chunk{i:02}-").as_bytes());
        }
        let mut pending = PendingPublish::begin(
            &broker,
            publisher,
            retained_header("t/retain", expected.len() as u32),
            Arc::default(),
            Arc::clone(&rt),
            handle.clone(),
        );
        for i in 0..20 {
            pending.feed(format!("chunk{i:02}-").as_bytes());
        }
        assert!(
            wait_for(|| pending.is_ready(), 2000),
            "spool writes must eventually drain"
        );
        pending.finish(&broker);

        let snap = broker.retained_matching("t/retain");
        assert_eq!(snap.len(), 1);
        let path = snap[0].1.path.as_ref().expect("spooled").path().to_path_buf();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            expected,
            "chunks must land on disk in submission order despite being offloaded"
        );
    }

    /// A publish that is not retained never spools — `is_ready()` is `true`
    /// throughout.
    #[test]
    fn only_a_retained_publish_is_spooled() {
        let (rt, handle) = test_runtime_and_handle();
        let broker = BrokerState::new();
        let (publisher, _, _) = broker.register(
            "pub", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, handle.clone(),
        );
        let header = PublishHeader {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: "t/plain".to_string(),
            packet_id: 0,
            properties: Properties::new(),
            payload_len: 5,
        };
        let mut pending = PendingPublish::begin(&broker, publisher, header, Arc::default(), rt, handle);
        assert!(pending.is_ready());
        pending.feed(b"hello");
        assert!(pending.is_ready(), "nothing is queued for spooling");
        pending.finish(&broker);
        assert!(broker.retained_matching("t/plain").is_empty());
    }

    /// A subscriber to `t/#` at `qos`, whose connection has had its CONNACK.
    fn subscriber(broker: &BrokerState, handle: &ConnHandle, name: &str, qos: QoS) -> SubscriberId {
        let (id, _, _) = broker.register(
            name, ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, handle.clone(),
        );
        broker
            .subscribe(id, &SubscribeFilter {
                topic_filter: "t/#".to_string(),
                max_qos: qos,
                no_local: false,
                retain_as_published: false,
                retain_handling: Default::default(),
            })
            .unwrap();
        broker.go_live(id);
        id
    }

    /// Every packet the connection of `id` would be given now, with its
    /// payload.
    fn given(broker: &BrokerState, id: SubscriberId) -> Vec<(Vec<u8>, Bytes)> {
        std::iter::from_fn(|| match broker.next_delivery(id, usize::MAX) {
            Some(Delivery::Send { header, payload }) => Some((header, payload)),
            _ => None,
        })
        .collect()
    }

    fn packets(broker: &BrokerState, id: SubscriberId) -> Vec<Vec<u8>> {
        given(broker, id)
            .into_iter()
            .map(|(mut packet, payload)| {
                packet.extend_from_slice(&payload);
                packet
            })
            .collect()
    }

    fn header(topic: &str, qos: QoS, payload_len: u32) -> PublishHeader {
        PublishHeader {
            dup: false,
            qos,
            retain: false,
            topic: topic.to_string(),
            packet_id: 1,
            properties: Properties::new(),
            payload_len,
        }
    }

    fn whole_publish(topic: &str, qos: QoS, packet_id: u16, payload: &[u8]) -> Vec<u8> {
        encode_publish(
            &PublishFields {
                topic,
                qos,
                dup: false,
                retain: false,
                packet_id,
                props: &Properties::new(),
                version: ProtocolVersion::V311,
            },
            payload,
        )
    }

    /// Issue #557: two publishers whose payloads arrive in turns must not
    /// have their packets mixed on the subscriber's connection.
    #[test]
    fn concurrent_publishes_are_delivered_as_whole_packets() {
        let (rt, handle) = test_runtime_and_handle();
        let broker = BrokerState::new();
        let sub = subscriber(&broker, &handle, "sub", QoS::AtMostOnce);
        let (a, _, _) = broker.register(
            "a", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, handle.clone(),
        );
        let (b, _, _) = broker.register(
            "b", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, handle.clone(),
        );

        let mut first = PendingPublish::begin(
            &broker, a, header("t/a", QoS::AtMostOnce, 6), Arc::default(), Arc::clone(&rt), handle.clone(),
        );
        let mut second = PendingPublish::begin(
            &broker, b, header("t/b", QoS::AtMostOnce, 6), Arc::default(), Arc::clone(&rt), handle.clone(),
        );
        first.feed(b"aaa");
        second.feed(b"bbb");
        first.feed(b"AAA");
        second.feed(b"BBB");
        first.finish(&broker);
        second.finish(&broker);

        assert_eq!(
            packets(&broker, sub),
            [
                whole_publish("t/a", QoS::AtMostOnce, 0, b"aaaAAA"),
                whole_publish("t/b", QoS::AtMostOnce, 0, b"bbbBBB"),
            ]
        );
    }

    /// A publisher that goes away mid-payload must not leave a subscriber
    /// with part of a packet, which would corrupt all that follows.
    #[test]
    fn an_abandoned_publish_delivers_nothing() {
        let (rt, handle) = test_runtime_and_handle();
        let broker = BrokerState::new();
        let sub = subscriber(&broker, &handle, "sub", QoS::AtMostOnce);
        let (publisher, _, _) = broker.register(
            "pub", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, handle.clone(),
        );

        let mut pending = PendingPublish::begin(
            &broker, publisher, header("t/a", QoS::AtMostOnce, 6), Arc::default(), rt, handle,
        );
        pending.feed(b"aaa");
        drop(pending);

        assert!(packets(&broker, sub).is_empty());
    }

    #[test]
    fn every_recipient_shares_one_copy_of_the_payload() {
        let (rt, handle) = test_runtime_and_handle();
        let broker = BrokerState::new();
        let one = subscriber(&broker, &handle, "one", QoS::AtMostOnce);
        let two = subscriber(&broker, &handle, "two", QoS::AtLeastOnce);
        let (publisher, _, _) = broker.register(
            "pub", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, handle.clone(),
        );

        let mut pending = PendingPublish::begin(
            &broker, publisher, header("t/a", QoS::AtLeastOnce, 20_000), Arc::default(), rt, handle,
        );
        pending.feed(&[b'x'; 20_000]);
        assert!(pending.is_ready(), "only a retained message waits for the disk");
        pending.finish(&broker);

        let (first, second) = (given(&broker, one), given(&broker, two));
        assert_eq!(first[0].1.as_ptr(), second[0].1.as_ptr());
        assert_eq!(first[0].1.len(), 20_000);
    }

    /// The connection thread takes the spool lock for every chunk of a
    /// PUBLISH, so the lock must be free while the disk is written.
    #[cfg(unix)]
    #[test]
    fn the_spool_is_not_locked_while_it_is_being_written() {
        use std::io::Read;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        const CHUNK: usize = 4 << 20;
        let (rt, handle) = test_runtime_and_handle();
        // The "file" is a socket, so the write lasts until it is read.
        let (mut disk, file) = UnixStream::pair().unwrap();
        let state = Arc::new(Mutex::new(SpoolWriteState {
            file: Some(File::from(OwnedFd::from(file))),
            queue: VecDeque::from([vec![b'x'; CHUNK]]),
            draining: true,
            ..Default::default()
        }));
        drain_next_publish_chunk(Arc::clone(&state), rt, handle);
        disk.read_exact(&mut [0; 1]).unwrap();

        assert!(state.try_lock().is_ok(), "the lock is held across the write");
        disk.read_exact(&mut vec![0; CHUNK - 1]).unwrap();
    }
    /// A publisher that goes away mid-payload must not leave its spool file
    /// behind.
    #[cfg(feature = "integration")]
    #[test]
    fn an_abandoned_publish_leaves_no_spool_file() {
        let (rt, handle) = test_runtime_and_handle();
        let broker = BrokerState::new();
        let (publisher, _, _) = broker.register(
            "pub", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, handle.clone(),
        );
        let mut pending = PendingPublish::begin(&broker, publisher, retained_header("t/a", 100), Arc::default(), rt, handle);
        pending.feed(b"half a mess");
        assert!(wait_for(|| pending.is_ready(), 2000));
        let path = pending.spool_state.as_ref().unwrap().lock().unwrap().path.as_ref().unwrap().path().to_path_buf();
        assert!(path.exists());
        drop(pending);
        let gone = wait_for(|| !path.exists(), 2000);
        let _ = std::fs::remove_file(&path);
        assert!(gone, "the spool file was left behind");
    }
}

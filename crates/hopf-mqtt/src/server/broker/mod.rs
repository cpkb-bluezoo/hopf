// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Broker state: topics, subscriptions, retained messages, cross-reactor
//! fan-out, and (MQTT 5.0) Receive Maximum flow control + Session Expiry.
//!
//! [`BrokerState`] is held behind `Arc` and shared by every connection's
//! [`crate::server::MqttControlHandler`], regardless of which reactor owns
//! that connection. Publishing never touches a subscriber's `Endpoint` from
//! another thread: the message joins that session's queue (see `session`),
//! sharing its payload with every other recipient, and the connection is
//! poked. The connection then takes messages from its queue as it has room
//! to send them, so a subscriber that reads slowly is sent to slowly, and
//! costs no more than its queue's limits.
//!
//! **Session persistence** for the Session Expiry window keeps
//! [`SubscriberId`], topic subscriptions, and the packet-id counter as an
//! "orphan" (see [`BrokerState::orphan`]) until resume or
//! [`BrokerState::expire_orphan`]. QoS ≥ 1 publishes matching an orphaned
//! subscriber are kept in [`crate::server::store::MqttMessageStore`] and
//! taken back on resume.

mod retained;
mod session;
mod topic;

pub use retained::{RetainedMessage, RetainedSnapshot, RetainedStore};
pub use topic::{validate_topic_name, MatchOptions, TopicTree};
pub(crate) use session::{Delivery, RetainedDue};

use session::{cost, Entry, Limits, SessionQueue};

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use hopf_core::{Bytes, ConnHandle, Runtime, StorageError, WRITE_HIGH_WATER};

use crate::codec::packet::Will;
use crate::codec::{Properties, ProtocolVersion, QoS, SubscribeFilter};
use crate::server::expiry::{adjust_remaining_expiry, expiry_deadline, is_expired};
use crate::server::spool_file::SpoolHandle;
use crate::server::store::{InMemoryMessageStore, MqttMessageStore, QueuedMessage};

/// Effectively-unlimited Receive Maximum (MQTT 5.0 default when the CONNECT
/// property is absent, and the value used for v3.1.1 connections, which
/// have no flow control concept).
pub const UNLIMITED_RECEIVE_MAXIMUM: u16 = u16::MAX;

/// Messages one session may have unless
/// [`BrokerState::with_session_limits`] says otherwise.
pub const DEFAULT_MAX_SESSION_MESSAGES: usize = 10_000;

/// Bytes of message one session may have unless
/// [`BrokerState::with_session_limits`] says otherwise.
pub const DEFAULT_MAX_SESSION_BYTES: usize = 16 * 1024 * 1024;

/// Opaque identifier for one connected (or orphaned) MQTT session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubscriberId(pub(crate) u64);

/// The parts of a subscriber's state that change on reconnect/resume.
struct ConnState {
    /// `None` while orphaned (disconnected, Session Expiry still pending).
    conn: Option<ConnHandle>,
    version: ProtocolVersion,
    receive_maximum: u16,
    queue: SessionQueue,
}

struct Subscriber {
    state: Mutex<ConnState>,
    client_id: String,
    next_packet_id: AtomicU16,
    /// Bumped every time this subscriber is orphaned, so a stale expiry
    /// timer from an earlier orphan episode can't reap a session that has
    /// since been resumed (and possibly orphaned again).
    expiry_epoch: AtomicU64,
}

/// Pending Will Delay publish, keyed by client id.
struct DelayedWill {
    will: Will,
    /// Cancels a stale timer after reconnect / clean-start replacement.
    epoch: u64,
}

/// Shared broker state: topic subscriptions, retained messages, and the
/// registry used for cross-reactor publish fan-out, session takeover, and
/// session resume.
pub struct BrokerState {
    next_subscriber_id: AtomicU64,
    topics: RwLock<TopicTree>,
    retained: RwLock<RetainedStore>,
    subscribers: RwLock<HashMap<SubscriberId, Subscriber>>,
    /// Client id -> current subscriber, for session-takeover / resume lookup.
    sessions: RwLock<HashMap<String, SubscriberId>>,
    /// Unclean-disconnect Wills waiting on Will Delay Interval.
    delayed_wills: Mutex<HashMap<String, DelayedWill>>,
    next_will_epoch: AtomicU64,
    limits: Limits,
    /// Messages dropped because a session was full.
    dropped: AtomicU64,
    /// Offline QoS ≥ 1 queues and in-flight retransmission bookkeeping.
    pub store: Arc<dyn MqttMessageStore>,
}

impl Default for BrokerState {
    fn default() -> Self {
        Self {
            next_subscriber_id: AtomicU64::new(0),
            topics: RwLock::new(TopicTree::default()),
            retained: RwLock::new(RetainedStore::default()),
            subscribers: RwLock::new(HashMap::new()),
            sessions: RwLock::new(HashMap::new()),
            delayed_wills: Mutex::new(HashMap::new()),
            next_will_epoch: AtomicU64::new(0),
            limits: Limits { messages: DEFAULT_MAX_SESSION_MESSAGES, bytes: DEFAULT_MAX_SESSION_BYTES },
            dropped: AtomicU64::new(0),
            store: Arc::new(InMemoryMessageStore::new()),
        }
    }
}

impl BrokerState {
    /// Shared, empty broker state with an in-memory message store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Shared broker state using a custom [`MqttMessageStore`].
    pub fn with_store(store: Arc<dyn MqttMessageStore>) -> Self {
        Self {
            store,
            ..Self::default()
        }
    }

    /// Limit what each session may have waiting to be sent, sent and not yet
    /// acknowledged, or kept while it is offline: so many messages, and so
    /// many bytes of topic, properties and payload. A message for a session
    /// that is full is dropped, and counted in [`Self::dropped_messages`];
    /// one is always admitted to a session that has nothing.
    pub fn with_session_limits(mut self, max_messages: usize, max_bytes: usize) -> Self {
        self.limits = Limits { messages: max_messages, bytes: max_bytes };
        self
    }

    /// How many messages have been dropped because a session was full. One
    /// message dropped for two sessions counts twice.
    pub fn dropped_messages(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Register a newly-CONNECTed session for `client_id`.
    ///
    /// - If no session exists for `client_id`, or `clean_start` is set, or
    ///   an existing session is still **live** (a genuine takeover of an
    ///   active connection), this starts a fresh session: any previous
    ///   subscriptions are dropped, and `session_present` is `false`. The
    ///   previous connection's [`ConnHandle`] is returned so the caller can
    ///   close it, if it was live.
    /// - If an existing session is **orphaned** (disconnected, Session
    ///   Expiry still pending) and `clean_start` is false, this *resumes*
    ///   it: the same [`SubscriberId`], topic subscriptions, and packet-id
    ///   counter carry over, `session_present` is `true`, and no
    ///   [`ConnHandle`] is returned (there was nothing live to evict).
    pub fn register(
        &self,
        client_id: &str,
        version: ProtocolVersion,
        receive_maximum: u16,
        clean_start: bool,
        conn: ConnHandle,
    ) -> (SubscriberId, Option<ConnHandle>, bool) {
        // Reconnect / takeover cancels any pending Will Delay for this client.
        self.cancel_delayed_will(client_id);

        if !clean_start {
            let existing_id = self.sessions.read().unwrap().get(client_id).copied();
            if let Some(existing_id) = existing_id {
                let subs = self.subscribers.read().unwrap();
                if let Some(sub) = subs.get(&existing_id) {
                    let mut state = sub.state.lock().unwrap();
                    if state.conn.is_none() {
                        state.conn = Some(conn);
                        state.version = version;
                        state.receive_maximum = receive_maximum;
                        state.queue.attach();
                        return (existing_id, None, true);
                    }
                }
            }
        }

        let id = SubscriberId(self.next_subscriber_id.fetch_add(1, Ordering::Relaxed));
        let old_id = self.sessions.write().unwrap().insert(client_id.to_string(), id);
        let evicted_conn = if let Some(old_id) = old_id {
            self.topics.write().unwrap().unsubscribe_all(old_id);
            self.store.clear_offline(old_id);
            self.subscribers
                .write()
                .unwrap()
                .remove(&old_id)
                .and_then(|s| s.state.into_inner().unwrap().conn)
        } else {
            None
        };

        self.subscribers.write().unwrap().insert(
            id,
            Subscriber {
                state: Mutex::new(ConnState {
                    conn: Some(conn),
                    version,
                    receive_maximum,
                    queue: SessionQueue::default(),
                }),
                client_id: client_id.to_string(),
                next_packet_id: AtomicU16::new(1),
                expiry_epoch: AtomicU64::new(0),
            },
        );
        (id, evicted_conn, false)
    }

    /// Tear down a session immediately: drop its subscriptions and registry
    /// entry. Used when there's no Session Expiry to honour (Clean
    /// Session/Start, `session_expiry == 0`, or v3.1.1).
    pub fn unregister(&self, id: SubscriberId) {
        self.topics.write().unwrap().unsubscribe_all(id);
        self.store.clear_offline(id);
        // A statement of its own, so that the lock is released here.
        let removed = self.subscribers.write().unwrap().remove(&id);
        if let Some(sub) = removed {
            self.forget_client(&sub.client_id, id);
        }
    }

    /// Remove `client_id`'s entry if it still names the session `id`.
    fn forget_client(&self, client_id: &str, id: SubscriberId) {
        let mut sessions = self.sessions.write().unwrap();
        if sessions.get(client_id) == Some(&id) {
            sessions.remove(client_id);
        }
    }

    /// Mark a session orphaned (disconnected, but its Session Expiry
    /// interval hasn't elapsed) instead of tearing it down: subscriptions
    /// and packet-id state stay live for a possible [`Self::register`]
    /// resume. What was unacked or not yet sent at QoS 1/2 goes to the store
    /// for delivery on resume. Returns the epoch to pass to
    /// [`Self::expire_orphan`]'s timer.
    pub fn orphan(&self, id: SubscriberId) -> u64 {
        let subs = self.subscribers.read().unwrap();
        let Some(sub) = subs.get(&id) else {
            return 0;
        };
        let mut state = sub.state.lock().unwrap();
        state.conn = None;
        let epoch = sub.expiry_epoch.fetch_add(1, Ordering::Relaxed) + 1;

        // What was sent and not acknowledged, oldest first, then what had
        // still to be sent.
        let mut unacked: Vec<_> = self
            .store
            .due_retransmits(std::time::Duration::ZERO)
            .into_iter()
            .filter(|(sid, _, _)| *sid == id)
            .collect();
        unacked.sort_by_key(|(_, _, msg)| msg.received_at);
        let waiting = state.queue.detach();
        let mut keep = Vec::with_capacity(unacked.len() + waiting.len());
        for (_, packet_id, msg) in unacked {
            self.store.ack_inflight(id, packet_id);
            keep.push(msg);
        }
        keep.extend(waiting.into_iter().filter(|m| m.qos != QoS::AtMostOnce));
        for msg in keep {
            state.queue.stored_offline(cost(&msg));
            self.store.enqueue_offline(id, msg);
        }
        epoch
    }

    /// Reap an orphaned session if it's still orphaned under the same
    /// epoch [`Self::orphan`] returned (i.e. it wasn't resumed, or was
    /// resumed and orphaned again before this timer fired). `self_arc` is
    /// `self` as an `Arc` — needed to offload a delayed Will's spool write
    /// (issue #187), which must move an owned `Arc<BrokerState>` into a
    /// `'static` storage closure; a plain `&self` can't provide that.
    pub fn expire_orphan(
        &self,
        self_arc: &Arc<BrokerState>,
        id: SubscriberId,
        epoch: u64,
        runtime: Arc<Runtime>,
        handle: ConnHandle,
    ) {
        let removed = {
            // Checked and removed under one write lock, so that a resume
            // cannot come between.
            let mut subs = self.subscribers.write().unwrap();
            let still_this_orphan = subs.get(&id).is_some_and(|sub| {
                sub.state.lock().unwrap().conn.is_none()
                    && sub.expiry_epoch.load(Ordering::Relaxed) == epoch
            });
            if still_this_orphan {
                subs.remove(&id)
            } else {
                None
            }
        };
        let Some(sub) = removed else {
            return;
        };
        self.topics.write().unwrap().unsubscribe_all(id);
        self.store.clear_offline(id);
        // No lock may be held from here: publishing takes others.
        self.forget_client(&sub.client_id, id);
        // Session lifetime ended — publish any Will still waiting on delay
        // (MQTT: Will Delay capped by Session Expiry means the Will fires
        // when the session expires if it hasn't already).
        self.fire_delayed_will(self_arc, &sub.client_id, u64::MAX, runtime, handle);
    }

    /// Park `will` for `client_id` until [`Self::fire_delayed_will`]. Returns
    /// the epoch the caller must pass to the timer callback.
    pub fn park_delayed_will(&self, client_id: &str, will: Will) -> u64 {
        let epoch = self.next_will_epoch.fetch_add(1, Ordering::Relaxed) + 1;
        self.delayed_wills.lock().unwrap().insert(
            client_id.to_string(),
            DelayedWill { will, epoch },
        );
        epoch
    }

    /// Drop a parked Will Delay (reconnect / clean disconnect / takeover).
    pub fn cancel_delayed_will(&self, client_id: &str) {
        self.delayed_wills.lock().unwrap().remove(client_id);
    }

    /// Publish a parked Will if it is still pending under `epoch`.
    /// Pass `u64::MAX` to fire regardless of epoch (session expiry path).
    /// `self_arc` — see [`Self::expire_orphan`]'s doc comment.
    pub fn fire_delayed_will(
        &self,
        self_arc: &Arc<BrokerState>,
        client_id: &str,
        epoch: u64,
        runtime: Arc<Runtime>,
        handle: ConnHandle,
    ) {
        let will = {
            let mut map = self.delayed_wills.lock().unwrap();
            match map.get(client_id) {
                Some(dw) if epoch == u64::MAX || dw.epoch == epoch => {
                    map.remove(client_id).map(|dw| dw.will)
                }
                _ => None,
            }
        };
        if let Some(will) = will {
            crate::server::publish_spool::publish_whole(
                self_arc,
                None,
                &will.topic,
                &will.payload,
                will.qos,
                will.retain,
                &will.properties,
                runtime,
                handle,
            );
        }
    }

    /// Look up the client id for a live or orphaned subscriber.
    pub fn client_id(&self, id: SubscriberId) -> Option<String> {
        self.subscribers
            .read()
            .unwrap()
            .get(&id)
            .map(|s| s.client_id.clone())
    }

    /// Whether `id` currently has a live connection (not orphaned).
    pub fn is_connected(&self, id: SubscriberId) -> bool {
        self.subscribers
            .read()
            .unwrap()
            .get(&id)
            .is_some_and(|sub| sub.state.lock().unwrap().conn.is_some())
    }

    /// Subscribe `id` to `filter`. Errors on a malformed filter. Returns
    /// whether this is a brand new subscription (see
    /// [`TopicTree::subscribe`] / MQTT 5.0 Retain Handling `1`).
    pub fn subscribe(&self, id: SubscriberId, filter: &SubscribeFilter) -> Result<bool, &'static str> {
        self.topics
            .write()
            .unwrap()
            .subscribe(&filter.topic_filter, id, MatchOptions::from_filter(filter))
    }

    /// Unsubscribe `id` from `filter`. Returns whether it was subscribed.
    pub fn unsubscribe(&self, id: SubscriberId, filter: &str) -> bool {
        self.topics.write().unwrap().unsubscribe(filter, id)
    }

    /// Whether a publish to `topic` would go to anyone.
    pub(crate) fn has_subscribers(&self, topic: &str) -> bool {
        !self.topics.write().unwrap().matching_subscribers(topic).is_empty()
    }

    /// Hand a message to every session subscribed to `topic`, the publisher's
    /// own included unless it asked for No Local. `publisher` is `None` for
    /// messages with no originating subscriber (e.g. Will messages). Retaining
    /// is separate: see [`Self::retain`]; `retain` here only sets the flag of
    /// those deliveries that asked for Retain As Published.
    ///
    /// The payload is shared by all the recipients, not copied. A session that
    /// is full does not get the message (see
    /// [`Self::with_session_limits`]); neither the publisher nor the other
    /// sessions are held up by it. An orphaned session gets QoS ≥ 1 messages
    /// into the store.
    pub fn publish(
        &self,
        publisher: Option<SubscriberId>,
        topic: &str,
        payload: Bytes,
        qos: QoS,
        retain: bool,
        properties: &Properties,
    ) {
        let now = Instant::now();
        // Message Expiry Interval of 0 (or already elapsed) → drop before fan-out.
        if is_expired(properties, now, now) {
            return;
        }
        let matches = self.topics.write().unwrap().matching_subscribers(topic);
        for (sub_id, opts) in matches {
            if opts.no_local && Some(sub_id) == publisher {
                continue;
            }
            let msg = QueuedMessage {
                topic: topic.to_string(),
                payload: payload.clone(),
                qos: min_qos(qos, opts.max_qos),
                retain: retain && opts.retain_as_published,
                properties: properties.clone(),
                received_at: now,
            };
            self.enqueue(sub_id, msg);
        }
    }

    fn enqueue(&self, id: SubscriberId, msg: QueuedMessage) {
        let wake = {
            let subscribers = self.subscribers.read().unwrap();
            let Some(sub) = subscribers.get(&id) else {
                return;
            };
            let mut state = sub.state.lock().unwrap();
            if state.conn.is_none() && msg.qos == QoS::AtMostOnce {
                return;
            }
            if !state.queue.admits(cost(&msg), self.limits) {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if state.conn.is_none() {
                state.queue.stored_offline(cost(&msg));
                // Under the lock, so that a resume cannot come between.
                self.store.enqueue_offline(id, msg);
                return;
            }
            state.queue.push(msg);
            wake_up(&mut state)
        };
        if let Some(conn) = wake {
            conn.poke();
        }
    }

    /// Run `f` on the session `id`, and poke its connection if that gives it
    /// something to do.
    fn with_queue(&self, id: SubscriberId, f: impl FnOnce(&mut SessionQueue) -> bool) {
        let wake = {
            let subscribers = self.subscribers.read().unwrap();
            let Some(sub) = subscribers.get(&id) else {
                return;
            };
            let mut state = sub.state.lock().unwrap();
            if f(&mut state.queue) {
                wake_up(&mut state)
            } else {
                None
            }
        };
        if let Some(conn) = wake {
            conn.poke();
        }
    }

    /// CONNACK has gone to `id`: what is queued for it may follow.
    pub(crate) fn go_live(&self, id: SubscriberId) {
        self.with_queue(id, |queue| {
            queue.live = true;
            false
        });
    }

    /// The next thing the connection of `id`, which has `room` to send in, is
    /// to do, if anything can be done now.
    pub(crate) fn next_delivery(&self, id: SubscriberId, room: usize) -> Option<Delivery> {
        let subscribers = self.subscribers.read().unwrap();
        let sub = subscribers.get(&id)?;
        let mut state = sub.state.lock().unwrap();
        if state.conn.is_none() || !state.queue.live {
            return None;
        }
        let version = state.version;
        let receive_maximum = usize::from(state.receive_maximum);

        if let Some((packet_id, msg)) = state.queue.next_resend() {
            let header = publish_header(&msg, version, packet_id, true);
            // Restart its retransmission timer.
            self.store.track_inflight(id, packet_id, msg.clone());
            return Some(Delivery::Send { header, payload: msg.payload });
        }

        if state.queue.loading {
            // Nothing may overtake what is being read; its arrival will bring
            // the connection back.
            state.queue.woken = false;
            return None;
        }
        let qos = match state.queue.front() {
            None => {
                state.queue.woken = false;
                return None;
            }
            Some(Entry::Retained(_)) => {
                state.queue.loading = true;
                state.queue.woken = false;
                return match state.queue.pop() {
                    Some(Entry::Retained(due)) => Some(Delivery::Load(due)),
                    _ => None,
                };
            }
            Some(Entry::Message(msg)) => {
                // Room for the header must leave some for the payload, which
                // is then taken whole, unless nothing at all is queued.
                if msg.topic.len() + msg.properties.encoded_len() + 16 >= room && room < WRITE_HIGH_WATER {
                    return Some(Delivery::NoRoom);
                }
                msg.qos
            }
        };
        if qos != QoS::AtMostOnce && state.queue.in_flight() >= receive_maximum {
            // An acknowledgement will bring the connection back to it.
            state.queue.woken = false;
            return None;
        }
        let Some(Entry::Message(msg)) = state.queue.pop() else {
            return None;
        };
        let packet_id = if qos == QoS::AtMostOnce {
            0
        } else {
            let mut id = next_packet_id(&sub.next_packet_id);
            while state.queue.is_unacked(id) {
                id = next_packet_id(&sub.next_packet_id);
            }
            id
        };
        let header = publish_header(&msg, version, packet_id, false);
        if qos != QoS::AtMostOnce {
            state.queue.sent(packet_id, cost(&msg));
            self.store.track_inflight(id, packet_id, msg.clone());
        }
        Some(Delivery::Send { header, payload: msg.payload })
    }

    /// Whether anything is queued for `id` that could be sent.
    pub(crate) fn has_deliveries(&self, id: SubscriberId) -> bool {
        let subscribers = self.subscribers.read().unwrap();
        let Some(sub) = subscribers.get(&id) else {
            return false;
        };
        let state = sub.state.lock().unwrap();
        state.queue.live && state.queue.has_more()
    }

    /// Read the retained message [`Self::next_delivery`] asked for, off the
    /// connection's thread.
    pub(crate) fn load_retained(self: &Arc<Self>, id: SubscriberId, due: RetainedDue, runtime: &Arc<Runtime>, handle: ConnHandle) {
        let broker = Arc::clone(self);
        let path = due.msg.path.clone();
        let len = due.msg.payload_len;
        runtime.storage().submit_on(
            handle,
            move || -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
                let payload = match &path {
                    Some(spool) => read_spool_payload(spool.path()),
                    None => Some(Vec::new()),
                };
                Ok(payload.filter(|p| p.len() as u64 == len))
            },
            move |result: Result<Option<Vec<u8>>, StorageError>| {
                broker.loaded(id, due, result.ok().flatten());
            },
        );
    }

    fn loaded(&self, id: SubscriberId, due: RetainedDue, payload: Option<Vec<u8>>) {
        let now = Instant::now();
        let mut properties = due.msg.properties.clone();
        let mut expired = false;
        if let Some(at) = due.msg.expires_at {
            expired = now >= at;
            let remaining = at.saturating_duration_since(now).as_secs();
            properties.set_u32(
                crate::codec::properties::property::MESSAGE_EXPIRY_INTERVAL,
                u32::try_from(remaining.max(1)).unwrap_or(u32::MAX),
            );
        }
        let msg = payload.filter(|_| !expired).map(|payload| QueuedMessage {
            topic: due.topic,
            payload: payload.into(),
            qos: min_qos(due.msg.qos, due.max_qos),
            retain: true,
            properties,
            received_at: now,
        });
        self.with_queue(id, |queue| {
            queue.loading = false;
            if let Some(msg) = msg {
                queue.push_loaded(msg);
            }
            true
        });
    }

    /// A subscriber acked delivery of one QoS 1 (PUBACK) or QoS 2 (PUBCOMP)
    /// message we sent it.
    pub(crate) fn acknowledged(&self, id: SubscriberId, packet_id: u16) {
        self.store.ack_inflight(id, packet_id);
        self.with_queue(id, |queue| {
            queue.acknowledged(packet_id);
            false
        });
    }

    /// A subscriber has a QoS 2 message we sent it (PUBREC), which is now only
    /// to be released. Returns whether the packet id was awaiting that.
    pub(crate) fn released(&self, id: SubscriberId, packet_id: u16) -> bool {
        self.store.ack_inflight(id, packet_id);
        let mut known = false;
        self.with_queue(id, |queue| {
            known = queue.released(packet_id);
            false
        });
        known
    }

    /// Take back what the store kept for a session that has resumed.
    fn restore(&self, id: SubscriberId, messages: Vec<QueuedMessage>) {
        let subscribers = self.subscribers.read().unwrap();
        let Some(sub) = subscribers.get(&id) else {
            return;
        };
        let mut state = sub.state.lock().unwrap();
        if state.conn.is_none() {
            // It has gone again: the store keeps them.
            for msg in messages {
                self.store.enqueue_offline(id, msg);
            }
            return;
        }
        let now = Instant::now();
        let messages = messages
            .into_iter()
            .map(|mut m| {
                // The store has counted off the time they waited.
                m.received_at = now;
                m
            })
            .collect();
        state.queue.restore(messages);
    }

    /// Take back the messages the store kept for `id` (session resume).
    pub fn drain_offline(&self, id: SubscriberId) {
        let messages = self.store.take_offline(id);
        self.restore(id, messages);
    }

    /// Async counterpart of [`Self::drain_offline`] (issue #216) — reads
    /// the offline queue off the reactor thread via
    /// [`MqttMessageStore::take_offline_async`], calling `done` once it is
    /// back in the session's queue. `handle` is the resuming connection's own
    /// `ConnHandle`, threaded through so a store that offloads (e.g.
    /// `FileBackedMessageStore`) routes completion back to that connection's
    /// reactor rather than an unrelated one.
    pub fn drain_offline_async(
        self: &Arc<Self>,
        id: SubscriberId,
        handle: ConnHandle,
        done: Box<dyn FnOnce() + Send>,
    ) {
        let broker = Arc::clone(self);
        self.store.take_offline_async(
            id,
            handle,
            Box::new(move |messages| {
                broker.restore(id, messages);
                done();
            }),
        );
    }

    /// Queue for sending again the QoS 1/2 publishes to `id` whose in-flight
    /// timer has elapsed. Returns how many.
    pub fn retransmit_due(&self, id: SubscriberId, older_than: std::time::Duration) -> usize {
        let mut n = 0;
        let due = self.store.due_retransmits(older_than);
        self.with_queue(id, |queue| {
            for (sub_id, packet_id, msg) in due {
                if sub_id == id && queue.resend(packet_id, msg) {
                    n += 1;
                }
            }
            n > 0
        });
        n
    }

    /// Set or clear the retained message for `topic`, handing off ownership
    /// of `spool`'s handle (if any) to the retained-message store — see
    /// [`RetainedStore::publish`]. No blocking I/O here: replacing or
    /// clearing an entry just drops an `SpoolHandle`, which self-offloads
    /// its own file deletion (issue #187) once nothing else — including any
    /// in-flight [`Self::deliver_retained`] read — still holds a clone.
    pub fn retain(&self, topic: &str, qos: QoS, spool: Option<(SpoolHandle, u64)>, properties: Properties) {
        let now = Instant::now();
        let expires_at = expiry_deadline(&properties, now);
        if expires_at.is_some_and(|d| now >= d) {
            // Expired at retain time — clear any prior retained message.
            self.retained
                .write()
                .unwrap()
                .publish(topic, qos, None, 0, properties, None);
            return;
        }
        let (handle, len) = match spool {
            Some((h, l)) => (Some(h), l),
            None => (None, 0),
        };
        self.retained
            .write()
            .unwrap()
            .publish(topic, qos, handle, len, properties, expires_at);
    }

    /// Retained messages matching a freshly-subscribed `filter`, to deliver
    /// immediately (MQTT 3.1.1 §3.8.4). Expired retained messages are purged.
    pub fn retained_matching(&self, filter: &str) -> Vec<(String, RetainedSnapshot)> {
        self.retained.write().unwrap().matching(filter)
    }

    /// Queue one retained message for a newly-subscribed session at `max_qos`
    /// (the RETAIN flag is always set on this delivery path, independent of
    /// Retain As Published — that option only affects live fan-out via
    /// [`Self::publish`]). The payload is read only once the connection is
    /// ready to send it; the entry's `SpoolHandle` clone keeps the file alive
    /// until then even if the retained message is replaced or cleared. These
    /// do not count against the session's limits, having nothing in memory.
    pub fn deliver_retained(&self, id: SubscriberId, topic: &str, msg: &RetainedSnapshot, max_qos: QoS) {
        if msg.expires_at.is_some_and(|d| Instant::now() >= d) {
            return;
        }
        let due = RetainedDue { topic: topic.to_string(), msg: msg.clone(), max_qos };
        self.with_queue(id, |queue| {
            queue.push_retained(due);
            true
        });
    }
}

/// Mark `state`'s connection as told there is something for it, returning it
/// to be poked if it had not been.
fn wake_up(state: &mut ConnState) -> Option<ConnHandle> {
    if !state.queue.live || state.queue.woken {
        return None;
    }
    let conn = state.conn.clone()?;
    state.queue.woken = true;
    Some(conn)
}

fn publish_header(msg: &QueuedMessage, version: ProtocolVersion, packet_id: u16, dup: bool) -> Vec<u8> {
    let mut properties = msg.properties.clone();
    let _ = adjust_remaining_expiry(&mut properties, msg.received_at, Instant::now());
    let fields = crate::codec::encode::PublishFields {
        topic: &msg.topic,
        qos: msg.qos,
        dup,
        retain: msg.retain,
        packet_id,
        props: &properties,
        version,
    };
    crate::codec::encode::encode_publish_header(&fields, msg.payload.len() as u64)
}

/// Read a spool file into memory.
fn read_spool_payload(path: &Path) -> Option<Vec<u8>> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn min_qos(a: QoS, b: QoS) -> QoS {
    if a.value() <= b.value() {
        a
    } else {
        b
    }
}

fn next_packet_id(counter: &AtomicU16) -> u16 {
    let id = counter.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        counter.fetch_add(1, Ordering::Relaxed)
    } else {
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::packet::SubscribeFilter;
    use hopf_core::ConnHandle;

    fn noop_handle() -> ConnHandle {
        ConnHandle::from_execute(std::sync::Arc::new(|task| task()))
    }

    fn test_runtime() -> Arc<Runtime> {
        Arc::new(Runtime::start(hopf_core::RuntimeConfig::default()).unwrap())
    }

    fn filter(topic_filter: &str, max_qos: QoS) -> SubscribeFilter {
        SubscribeFilter {
            topic_filter: topic_filter.to_string(),
            max_qos,
            no_local: false,
            retain_as_published: false,
            retain_handling: 0,
        }
    }

    #[test]
    fn session_takeover_evicts_old_connection() {
        let broker = BrokerState::new();
        let (id1, evicted1, present1) =
            broker.register("client-a", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, noop_handle());
        assert!(evicted1.is_none());
        assert!(!present1);
        broker.subscribe(id1, &filter("a/b", QoS::AtMostOnce)).unwrap();

        let (id2, evicted2, present2) =
            broker.register("client-a", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, noop_handle());
        assert!(evicted2.is_some());
        assert!(!present2);
        assert_ne!(id1, id2);

        // Old subscriptions are gone after a clean-start takeover.
        assert!(broker.topics.write().unwrap().matching_subscribers("a/b").is_empty());
    }

    #[test]
    fn unregister_drops_subscriptions() {
        let broker = BrokerState::new();
        let (id, _, _) =
            broker.register("c1", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, noop_handle());
        broker.subscribe(id, &filter("x/y", QoS::AtLeastOnce)).unwrap();
        broker.unregister(id);
        assert!(broker.topics.write().unwrap().matching_subscribers("x/y").is_empty());
    }

    #[test]
    fn orphan_then_resume_preserves_subscriptions_and_reports_session_present() {
        let broker = BrokerState::new();
        let (id, _, _) =
            broker.register("c1", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, false, noop_handle());
        broker.subscribe(id, &filter("x/y", QoS::AtLeastOnce)).unwrap();

        let epoch = broker.orphan(id);
        assert!(epoch > 0);
        // Orphaned: publish shouldn't be delivered anywhere, but the
        // subscription itself is still registered.
        assert_eq!(broker.topics.write().unwrap().matching_subscribers("x/y").len(), 1);

        let (resumed_id, evicted, present) =
            broker.register("c1", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, false, noop_handle());
        assert_eq!(resumed_id, id);
        assert!(evicted.is_none());
        assert!(present);
        assert_eq!(broker.topics.write().unwrap().matching_subscribers("x/y").len(), 1);
    }

    #[test]
    fn expire_orphan_reaps_only_matching_epoch() {
        let broker = Arc::new(BrokerState::new());
        let (id, _, _) =
            broker.register("c1", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, false, noop_handle());
        broker.subscribe(id, &filter("x/y", QoS::AtMostOnce)).unwrap();
        let epoch = broker.orphan(id);

        // A resume bumps things back to live; the stale timer must not reap it.
        broker.register("c1", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, false, noop_handle());
        broker.expire_orphan(&broker, id, epoch, test_runtime(), noop_handle());
        assert_eq!(broker.topics.write().unwrap().matching_subscribers("x/y").len(), 1);

        // Orphan again (new epoch) and reap for real.
        let epoch2 = broker.orphan(id);
        broker.expire_orphan(&broker, id, epoch2, test_runtime(), noop_handle());
        assert!(broker.topics.write().unwrap().matching_subscribers("x/y").is_empty());
    }

    /// A session that expires with a delayed Will publishes it while other
    /// connections are closing.
    #[test]
    fn a_will_sent_on_expiry_does_not_deadlock_with_a_closing_session() {
        let broker = Arc::new(BrokerState::new());
        let watcher = live(&broker, "watcher", UNLIMITED_RECEIVE_MAXIMUM, QoS::AtMostOnce);
        let (expiring, _, _) =
            broker.register("expiring", ProtocolVersion::V5, UNLIMITED_RECEIVE_MAXIMUM, false, noop_handle());
        let (closing, _, _) =
            broker.register("closing", ProtocolVersion::V5, UNLIMITED_RECEIVE_MAXIMUM, true, noop_handle());
        let epoch = broker.orphan(expiring);
        broker.park_delayed_will(
            "expiring",
            Will {
                topic: "t".to_string(),
                payload: b"gone".to_vec(),
                qos: QoS::AtMostOnce,
                retain: false,
                properties: Properties::new(),
            },
        );
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let wait_until = |done: &dyn Fn() -> bool| {
            while !done() {
                assert!(Instant::now() < deadline, "stuck");
                std::thread::yield_now();
            }
        };
        let (finished, both) = std::sync::mpsc::channel();

        // Holds the expiry back just before it publishes the Will.
        let wills = broker.delayed_wills.lock().unwrap();
        let (b, done, runtime) = (Arc::clone(&broker), finished.clone(), test_runtime());
        std::thread::spawn(move || {
            b.expire_orphan(&b, expiring, epoch, runtime, noop_handle());
            done.send(()).unwrap();
        });
        wait_until(&|| match broker.sessions.try_read() {
            Ok(sessions) => !sessions.contains_key("expiring"),
            Err(_) => true,
        });
        let b = Arc::clone(&broker);
        let closer = std::thread::spawn(move || {
            b.unregister(closing);
            finished.send(()).unwrap();
        });
        // It has either finished or is stuck holding the subscribers.
        wait_until(&|| closer.is_finished() || broker.subscribers.try_read().is_err());
        drop(wills);

        for _ in 0..2 {
            both.recv_timeout(std::time::Duration::from_secs(5)).expect("deadlocked");
        }
        assert_eq!(taken(&broker, watcher), [b"gone".to_vec()]);
    }

    /// A client reconnecting as its session expires gets either the old
    /// session or a new one, and keeps it.
    #[test]
    fn a_session_resumed_as_it_expires_is_not_removed() {
        let broker = Arc::new(BrokerState::new());
        let runtime = test_runtime();
        let pause = || std::thread::sleep(std::time::Duration::from_millis(5));
        for round in 0..20 {
            let name = format!("c{round}");
            let connect = || {
                broker.register(&name, ProtocolVersion::V5, UNLIMITED_RECEIVE_MAXIMUM, false, noop_handle())
            };
            let (id, _, _) = connect();
            let epoch = broker.orphan(id);
            let (resumed, _, present) = std::thread::scope(|scope| {
                // The expiry, then the reconnect, are left to queue for the
                // session's lock.
                let subscribers = broker.subscribers.read().unwrap();
                let state = subscribers[&id].state.lock().unwrap();
                scope.spawn(|| broker.expire_orphan(&broker, id, epoch, Arc::clone(&runtime), noop_handle()));
                pause();
                let resume = scope.spawn(connect);
                pause();
                drop(state);
                drop(subscribers);
                resume.join().unwrap()
            });
            assert!(
                broker.is_connected(resumed),
                "round {round}: the session was removed under its new connection (session present: {present})"
            );
        }
    }

    #[test]
    fn clean_start_ignores_orphaned_session() {
        let broker = BrokerState::new();
        let (id, _, _) =
            broker.register("c1", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, false, noop_handle());
        broker.subscribe(id, &filter("x/y", QoS::AtMostOnce)).unwrap();
        broker.orphan(id);

        let (id2, _, present) =
            broker.register("c1", ProtocolVersion::V311, UNLIMITED_RECEIVE_MAXIMUM, true, noop_handle());
        assert_ne!(id, id2);
        assert!(!present);
        assert!(broker.topics.write().unwrap().matching_subscribers("x/y").is_empty());
    }

    /// The packet id and payload of each message the connection of `id` would
    /// be given now.
    fn taken(broker: &BrokerState, id: SubscriberId) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| match broker.next_delivery(id, usize::MAX) {
            Some(Delivery::Send { payload, .. }) => Some(payload.to_vec()),
            _ => None,
        })
        .collect()
    }

    /// A live session subscribed to `t`.
    fn live(broker: &BrokerState, name: &str, receive_maximum: u16, qos: QoS) -> SubscriberId {
        let (id, _, _) = broker.register(name, ProtocolVersion::V5, receive_maximum, false, noop_handle());
        broker.subscribe(id, &filter("t", qos)).unwrap();
        broker.go_live(id);
        id
    }

    fn send(broker: &BrokerState, payload: &'static [u8], qos: QoS) {
        broker.publish(None, "t", Bytes::from_static(payload), qos, false, &Properties::new());
    }

    #[test]
    fn receive_maximum_caps_in_flight_qos1_deliveries() {
        let broker = BrokerState::new();
        let id = live(&broker, "sub", 1, QoS::AtLeastOnce);
        send(&broker, b"one", QoS::AtLeastOnce);
        send(&broker, b"two", QoS::AtLeastOnce);
        assert_eq!(taken(&broker, id), [b"one".to_vec()]);
        broker.acknowledged(id, 1);
        assert_eq!(taken(&broker, id), [b"two".to_vec()]);
    }

    #[test]
    fn nothing_follows_until_connack_has_gone() {
        let broker = BrokerState::new();
        let (id, _, _) = broker.register("sub", ProtocolVersion::V5, UNLIMITED_RECEIVE_MAXIMUM, true, noop_handle());
        broker.subscribe(id, &filter("t", QoS::AtMostOnce)).unwrap();
        send(&broker, b"early", QoS::AtMostOnce);
        assert!(taken(&broker, id).is_empty());
        broker.go_live(id);
        assert_eq!(taken(&broker, id), [b"early".to_vec()]);
    }

    #[test]
    fn a_full_session_drops_new_messages_and_no_one_elses() {
        let broker = BrokerState::new().with_session_limits(2, 1024);
        let full = live(&broker, "full", UNLIMITED_RECEIVE_MAXIMUM, QoS::AtMostOnce);
        for payload in [b"one", b"two"] {
            send(&broker, payload, QoS::AtMostOnce);
        }
        let other = live(&broker, "other", UNLIMITED_RECEIVE_MAXIMUM, QoS::AtMostOnce);
        send(&broker, b"three", QoS::AtMostOnce);
        assert_eq!(broker.dropped_messages(), 1);
        assert_eq!(taken(&broker, full), [b"one".to_vec(), b"two".to_vec()]);
        assert_eq!(taken(&broker, other), [b"three".to_vec()]);
        // There is room again.
        send(&broker, b"four", QoS::AtMostOnce);
        assert_eq!(taken(&broker, full), [b"four".to_vec()]);
    }

    #[test]
    fn a_session_is_bounded_in_bytes_but_takes_one_message_however_large() {
        let broker = BrokerState::new().with_session_limits(100, 8);
        let id = live(&broker, "sub", UNLIMITED_RECEIVE_MAXIMUM, QoS::AtMostOnce);
        send(&broker, b"far more than eight", QoS::AtMostOnce);
        send(&broker, b"x", QoS::AtMostOnce);
        assert_eq!(broker.dropped_messages(), 1);
        assert_eq!(taken(&broker, id), [b"far more than eight".to_vec()]);
    }

    #[test]
    fn what_is_unacknowledged_counts_against_the_session() {
        let broker = BrokerState::new().with_session_limits(1, 1024);
        let id = live(&broker, "sub", UNLIMITED_RECEIVE_MAXIMUM, QoS::ExactlyOnce);
        send(&broker, b"one", QoS::ExactlyOnce);
        assert_eq!(taken(&broker, id).len(), 1);
        send(&broker, b"two", QoS::ExactlyOnce);
        assert_eq!(broker.dropped_messages(), 1);
        assert!(broker.released(id, 1));
        send(&broker, b"three", QoS::ExactlyOnce);
        assert_eq!(broker.dropped_messages(), 2, "held until PUBCOMP");
        broker.acknowledged(id, 1);
        send(&broker, b"four", QoS::ExactlyOnce);
        assert_eq!(taken(&broker, id), [b"four".to_vec()]);
    }

    #[test]
    fn an_offline_session_keeps_no_more_than_its_limit() {
        let broker = BrokerState::new().with_session_limits(2, 1024);
        let id = live(&broker, "c1", UNLIMITED_RECEIVE_MAXIMUM, QoS::AtLeastOnce);
        send(&broker, b"sent", QoS::AtLeastOnce);
        assert_eq!(taken(&broker, id).len(), 1);
        broker.orphan(id);
        for payload in [b"one", b"two"] {
            send(&broker, payload, QoS::AtLeastOnce);
        }
        assert_eq!(broker.dropped_messages(), 1);
        broker.register("c1", ProtocolVersion::V5, UNLIMITED_RECEIVE_MAXIMUM, false, noop_handle());
        broker.drain_offline(id);
        broker.go_live(id);
        assert_eq!(taken(&broker, id), [b"sent".to_vec(), b"one".to_vec()]);
    }

    #[test]
    fn an_unacknowledged_message_is_sent_again_marked_and_with_the_same_id() {
        let broker = BrokerState::new();
        let id = live(&broker, "sub", UNLIMITED_RECEIVE_MAXIMUM, QoS::AtLeastOnce);
        send(&broker, b"one", QoS::AtLeastOnce);
        let header = |broker: &BrokerState| match broker.next_delivery(id, usize::MAX) {
            Some(Delivery::Send { header, .. }) => header,
            _ => panic!("nothing to send"),
        };
        let first = header(&broker);
        assert_eq!(broker.retransmit_due(id, std::time::Duration::ZERO), 1);
        assert_eq!(broker.retransmit_due(id, std::time::Duration::ZERO), 0, "queued already");
        let mut again = header(&broker);
        assert_eq!(again[0], first[0] | 0x08, "DUP");
        again[0] = first[0];
        assert_eq!(again, first);
        broker.acknowledged(id, 1);
        assert_eq!(broker.retransmit_due(id, std::time::Duration::ZERO), 0);
    }

    #[test]
    fn nothing_overtakes_a_retained_message_being_read() {
        let broker = BrokerState::new();
        let id = live(&broker, "sub", UNLIMITED_RECEIVE_MAXIMUM, QoS::AtMostOnce);
        broker.retain("t", QoS::AtMostOnce, None, Properties::new());
        let retained = RetainedSnapshot {
            qos: QoS::AtMostOnce,
            path: None,
            payload_len: 0,
            properties: Properties::new(),
            expires_at: None,
        };
        broker.deliver_retained(id, "t", &retained, QoS::AtMostOnce);
        let Some(Delivery::Load(due)) = broker.next_delivery(id, usize::MAX) else {
            panic!("expected the retained message to be read first");
        };
        send(&broker, b"newer", QoS::AtMostOnce);
        assert!(taken(&broker, id).is_empty(), "overtook the retained message");
        broker.loaded(id, due, Some(Vec::new()));
        assert_eq!(taken(&broker, id), [Vec::new(), b"newer".to_vec()]);
    }

    #[test]
    fn no_local_suppresses_delivery_to_publisher() {
        let broker = BrokerState::new();
        let (id, _, _) = broker.register("c1", ProtocolVersion::V5, UNLIMITED_RECEIVE_MAXIMUM, true, noop_handle());
        broker
            .subscribe(
                id,
                &SubscribeFilter {
                    topic_filter: "t".into(),
                    max_qos: QoS::AtMostOnce,
                    no_local: true,
                    retain_as_published: false,
                    retain_handling: 0,
                },
            )
            .unwrap();
        // No assertion on delivery here (no_local is exercised end-to-end in
        // the integration tests); this just checks registration succeeds
        // with no_local set and the match options carry it through.
        let matches = broker.topics.write().unwrap().matching_subscribers("t");
        assert!(matches[0].1.no_local);
        broker.go_live(id);
        broker.publish(Some(id), "t", Bytes::from_static(b"x"), QoS::AtMostOnce, false, &Properties::new());
        assert!(!broker.has_deliveries(id));
    }

    #[test]
    fn an_offline_will_is_queued_and_drained_on_resume() {
        let broker = Arc::new(BrokerState::new());
        let id = live(&broker, "c1", UNLIMITED_RECEIVE_MAXIMUM, QoS::AtLeastOnce);
        broker.orphan(id);

        crate::server::publish_spool::publish_whole(
            &broker,
            None,
            "t",
            b"offline",
            QoS::AtLeastOnce,
            false,
            &Properties::new(),
            test_runtime(),
            noop_handle(),
        );

        let (resumed, _, present) =
            broker.register("c1", ProtocolVersion::V5, UNLIMITED_RECEIVE_MAXIMUM, false, noop_handle());
        assert!(present);
        assert_eq!(resumed, id);
        broker.drain_offline(id);
        broker.go_live(id);
        assert_eq!(taken(&broker, id), [b"offline".to_vec()]);
        assert!(broker.store.take_offline(id).is_empty());
    }

    #[test]
    fn packet_id_allocation_skips_zero_and_increments() {
        let counter = AtomicU16::new(0);
        let first = next_packet_id(&counter);
        assert_ne!(first, 0);
        let second = next_packet_id(&counter);
        assert_ne!(second, 0);
        assert_ne!(first, second);
    }
}

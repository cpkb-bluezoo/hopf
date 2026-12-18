// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! The bidirectional byte relay shared by every SOCKS command that ends in
//! two established connections forwarding to each other — CONNECT (client
//! ↔ dialed target) and BIND (client ↔ accepted peer) alike.
//!
//! Each direction stops reading its source while the destination has no room,
//! so a fast sender goes at the pace of a slow receiver instead of filling
//! this process with what has not been sent.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hopf_core::{Bytes, ConnHandle, Endpoint};

use crate::metrics::SocksServerMetrics;

/// A source stops being read once this much of what it sent has yet to find
/// room at the destination...
const PAUSE_AT: usize = 256 * 1024;
/// ...and is read again when no more than this has.
const RESUME_AT: usize = 64 * 1024;

/// One direction of a relay.
#[derive(Default)]
pub(crate) struct Flow(Mutex<FlowState>);

#[derive(Default)]
struct FlowState {
    /// Read from the source, and the destination has not had room since.
    outstanding: usize,
    /// The part of that which the destination has been given.
    given: usize,
    paused: bool,
}

impl Flow {
    /// `n` bytes have been read. Whether to stop reading.
    fn read(&self, n: usize) -> bool {
        let mut state = self.0.lock().unwrap();
        state.outstanding += n;
        state.paused |= state.outstanding >= PAUSE_AT;
        state.paused
    }

    fn give(&self, n: usize) {
        self.0.lock().unwrap().given += n;
    }

    /// The destination has room, so what it was given has gone. Whether to
    /// start reading again.
    fn gone(&self) -> bool {
        let mut state = self.0.lock().unwrap();
        let given = std::mem::take(&mut state.given);
        state.outstanding -= given;
        let resume = state.paused && state.outstanding <= RESUME_AT;
        state.paused &= !resume;
        resume
    }
}

/// Activity/lifecycle tracking for one established relay, independent of
/// how the two connections it forwards between came to exist.
///
/// Both legs' `disconnected()` (and, for the leg still mid-setup when the
/// other vanishes, an ordinary handler-initiated `close()`) can observe
/// the end of the same session — `established`/`released` together ensure
/// [`Self::release_once`] only ever decrements the active-relay counter
/// for a session that actually got as far as [`Self::mark_established`],
/// and only once. Without the `established` gate, a session that never
/// got that far (e.g. the client disconnects while a CONNECT dial or a
/// BIND accept-wait is still in flight, and the losing side's own cleanup
/// path closes the connection) would still reach a teardown callback and
/// decrement a counter it never incremented — an unsigned underflow, not
/// just an off-by-one.
pub(crate) struct RelayActivity {
    /// Set by traffic in either direction; cleared and checked by the
    /// self-rearming idle timer armed in [`arm_idle_timer`].
    activity: AtomicBool,
    /// Set exactly once, by [`Self::mark_established`].
    established: AtomicBool,
    /// Guards the active-relay counter decrement.
    released: AtomicBool,
    /// From the client to the other leg.
    pub(crate) upstream: Arc<Flow>,
    /// From the other leg to the client.
    pub(crate) downstream: Arc<Flow>,
}

impl RelayActivity {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            activity: AtomicBool::new(false),
            established: AtomicBool::new(false),
            released: AtomicBool::new(false),
            upstream: Arc::default(),
            downstream: Arc::default(),
        })
    }

    fn mark(&self) {
        self.activity.store(true, Ordering::Release);
    }

    /// Call exactly once, when both legs are actually up and relaying —
    /// increments the active-relay counter and arms
    /// [`Self::release_once`] to eventually decrement it.
    pub(crate) fn mark_established(&self, metrics: &SocksServerMetrics) {
        self.established.store(true, Ordering::Release);
        SocksServerMetrics::add(&metrics.active_relays, 1);
    }

    /// Decrement the active-relay counter exactly once, for a relay that
    /// reached [`Self::mark_established`] — however many teardown paths
    /// end up observing its end. A no-op for a session that never got
    /// that far.
    pub(crate) fn release_once(&self, metrics: &SocksServerMetrics) {
        if self.established.load(Ordering::Acquire) && !self.released.swap(true, Ordering::AcqRel) {
            metrics.active_relays.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Forward what `from` has received to `to`, marking activity and adding to
/// `counter` — the two legs of a relay call this symmetrically (client
/// forwards to the other leg's handle with the "upstream" counter and flow,
/// the other leg forwards back with the "downstream" ones), so which is which
/// is entirely up to the caller. `from` stops being read if `to` falls behind.
pub(crate) fn forward(
    activity: &Arc<RelayActivity>,
    flow: &Arc<Flow>,
    from: &mut dyn Endpoint,
    to: &ConnHandle,
    counter: &AtomicU64,
    data: &[u8],
) {
    if data.is_empty() {
        return;
    }
    activity.mark();
    SocksServerMetrics::add(counter, data.len() as u64);
    let data = Bytes::copy_from_slice(data);
    if flow.read(data.len()) {
        from.pause_read();
    }
    // Resuming is always queued to the source's thread, so it cannot overtake
    // the pause above, which is made from inside its `receive`.
    let source = from.handle();
    let flow = Arc::clone(flow);
    let activity = Arc::clone(activity);
    to.with_endpoint(move |to| {
        if !to.is_open() {
            return;
        }
        flow.give(data.len());
        to.send_bytes(data);
        if to.write_room() > 0 {
            went(&activity, &flow, &source);
        } else {
            // Replaces the one an earlier chunk registered; what that one was
            // waiting for is counted in the flow.
            to.on_write_ready(Some(Box::new(move |_| went(&activity, &flow, &source))));
        }
    });
}

/// The destination has room again.
fn went(activity: &RelayActivity, flow: &Flow, source: &ConnHandle) {
    // A relay draining to a slow receiver is not idle.
    activity.mark();
    if flow.gone() {
        source.with_endpoint(|source| {
            source.resume_read();
            source.poke_handler();
        });
    }
}

/// Arm (or re-arm) the self-rearming relay idle timer: fires after
/// `timeout`, and either finds activity since the last tick (clears the
/// flag and reschedules) or finds none (closes both legs and stops).
pub(crate) fn arm_idle_timer(activity: Arc<RelayActivity>, a: ConnHandle, b: ConnHandle, timeout: Duration) {
    let activity2 = Arc::clone(&activity);
    let a2 = a.clone();
    let b2 = b.clone();
    // The returned `TimerHandle` is deliberately not retained: there is
    // nothing to cancel it for (a closed connection makes `close()` here a
    // harmless no-op, and letting one superseded tick fire is cheaper than
    // threading a handle through both legs' teardown paths).
    let _ = a.schedule_timer(
        timeout,
        Box::new(move || {
            if activity2.activity.swap(false, Ordering::AcqRel) {
                arm_idle_timer(activity2, a2, b2, timeout);
            } else {
                a2.close();
                b2.close();
            }
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use hopf_core::testing::Peer;
    use hopf_core::{LoopBuf, ProtocolHandler};
    use std::io;

    struct Quiet;

    impl ProtocolHandler for Quiet {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, _buf: &mut LoopBuf) {}
    }

    #[test]
    fn the_source_is_not_read_while_the_destination_has_no_room() {
        let mut source = Peer::connect(Quiet, |_| false);
        let mut destination = Peer::connect(Quiet, |_| false);
        let to = destination.endpoint().handle();
        let activity = RelayActivity::new();
        let counter = AtomicU64::new(0);
        let chunk = vec![b'x'; 100 * 1024];
        let relay = |source: &mut Peer<Quiet>, destination: &mut Peer<Quiet>| {
            forward(&activity, &activity.upstream, source.endpoint(), &to, &counter, &chunk);
            destination.pump();
            source.pump();
        };

        relay(&mut source, &mut destination);
        relay(&mut source, &mut destination);
        assert!(!source.is_read_paused(), "paused with little waiting");
        relay(&mut source, &mut destination);
        assert!(source.is_read_paused(), "read on with the destination full");

        // The destination takes what it was sent.
        assert_eq!(destination.take_bytes().len(), 3 * 100 * 1024);
        destination.drain();
        source.pump();
        assert!(!source.is_read_paused(), "never read again");
    }
}

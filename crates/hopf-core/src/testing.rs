// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Test support (feature `testing`): drive a [`ProtocolHandler`] in-process,
//! with no sockets and no reactor.
//!
//! A [`Peer`] stands in for the connection. It records everything the handler
//! sends, feeds it the bytes a test writes, and plays the reactor's part for
//! work the handler hands to the storage pool: the callbacks a worker posts
//! with [`ConnHandle::with_endpoint`] are queued, and run against the
//! recording endpoint on the test's own thread, so a whole session can be
//! scripted and its replies asserted on. Timers the handler schedules fire
//! on that thread too, once they are due and while the peer is being pumped
//! (a handler that waits for one reports itself busy, as it does for the
//! storage pool, so the peer keeps pumping until it has gone off).
//!
//! [`Endpoint::fail`] behaves as it does on a real connection: the connection
//! is closed, and when the failure comes from a callback posted with
//! [`ConnHandle::with_endpoint`] (a timer, say) the handler's `error` is
//! called with it. A failure raised from inside one of the handler's own
//! callbacks closes the connection without calling `error`, as on a real
//! connection, where the handler is busy at that point.
//!
//! ```ignore
//! let mut peer = Peer::connect(handler, |h| h.is_busy());
//! assert!(peer.take().starts_with("+OK"));
//! assert_eq!(peer.run("NOOP\r\n"), "+OK\r\n");
//! ```

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::endpoint::Endpoint;
use crate::handle::{ConnHandle, ConnHandleBackend};
use crate::handler::ProtocolHandler;
use crate::peer_addr::PeerAddr;
use crate::security::SecurityInfo;
use crate::{LoopBuf, StartTlsError, TimerHandle};

type Job = Box<dyn FnOnce(&mut dyn Endpoint) + Send>;

/// A timer the handler scheduled, run by [`Peer::pump`] when it is due.
struct Timer {
    due: Instant,
    cancelled: Arc<AtomicBool>,
    callback: Box<dyn FnOnce() + Send>,
}

/// What the connection has seen, shared by the endpoint and its handle.
pub struct Wire {
    /// When the connection was made, for [`Peer::elapsed`].
    created: Instant,
    /// Time the test has skipped: the connection's clock is the real one plus
    /// this, so a timer can be reached without waiting for it.
    warp: Mutex<Duration>,
    out: Mutex<Vec<u8>>,
    jobs: Mutex<VecDeque<Job>>,
    timers: Mutex<Vec<Timer>>,
    poked: AtomicBool,
    /// The callback the handler asked to run once its output is drained.
    write_ready: Mutex<Option<crate::endpoint::WriteReadyCallback>>,
    paused: AtomicBool,
    closed: AtomicBool,
    /// The handler has asked for TLS to begin ([`Endpoint::start_tls`]).
    tls_started: AtomicBool,
    /// Errors passed to [`Endpoint::fail`] and not yet given to the handler.
    failures: Mutex<Vec<io::Error>>,
}

impl Wire {
    fn new() -> Self {
        Self {
            created: Instant::now(),
            warp: Mutex::new(Duration::ZERO),
            out: Mutex::default(),
            jobs: Mutex::default(),
            timers: Mutex::default(),
            poked: AtomicBool::new(false),
            write_ready: Mutex::new(None),
            paused: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            tls_started: AtomicBool::new(false),
            failures: Mutex::default(),
        }
    }

    fn now(&self) -> Instant {
        Instant::now() + *self.warp.lock().unwrap()
    }

    /// Skips ahead to the earliest timer that has not been cancelled; false
    /// if there is none.
    fn skip_to_next_timer(&self) -> bool {
        let next = {
            let mut timers = self.timers.lock().unwrap();
            timers.retain(|t| !t.cancelled.load(Ordering::Relaxed));
            timers.iter().map(|t| t.due).min()
        };
        let Some(due) = next else { return false };
        let now = self.now();
        if due > now {
            *self.warp.lock().unwrap() += due - now;
        }
        true
    }

    fn add_timer(&self, delay: Duration, callback: Box<dyn FnOnce() + Send>) -> TimerHandle {
        let cancelled = Arc::new(AtomicBool::new(false));
        self.timers.lock().unwrap().push(Timer {
            due: self.now() + delay,
            cancelled: Arc::clone(&cancelled),
            callback,
        });
        TimerHandle::from_cancel(move || cancelled.store(true, Ordering::Relaxed))
    }

    /// Run the timers that are due, oldest first; a cancelled one is dropped.
    fn fire_due_timers(&self) {
        let now = self.now();
        let mut due = Vec::new();
        {
            let mut timers = self.timers.lock().unwrap();
            let mut i = 0;
            while i < timers.len() {
                if timers[i].cancelled.load(Ordering::Relaxed) {
                    timers.remove(i);
                } else if timers[i].due <= now {
                    due.push(timers.remove(i));
                } else {
                    i += 1;
                }
            }
        }
        due.sort_by_key(|t| t.due);
        for timer in due {
            (timer.callback)();
        }
    }
}

struct Backend(Arc<Wire>);

impl ConnHandleBackend for Backend {
    fn with_endpoint(&self, task: Job) {
        self.0.jobs.lock().unwrap().push_back(task);
    }

    fn execute(&self, task: Box<dyn FnOnce() + Send>) {
        task();
    }

    fn is_probably_open(&self) -> bool {
        !self.0.closed.load(Ordering::Relaxed)
    }

    fn schedule_timer(&self, delay: Duration, callback: Box<dyn FnOnce() + Send>) -> TimerHandle {
        self.0.add_timer(delay, callback)
    }
}

/// A plaintext [`Endpoint`] that records what is sent to it.
pub struct TestEndpoint(Arc<Wire>);

impl Endpoint for TestEndpoint {
    fn send(&mut self, data: &[u8]) {
        self.0.out.lock().unwrap().extend_from_slice(data);
    }
    fn is_open(&self) -> bool {
        !self.0.closed.load(Ordering::Relaxed)
    }
    fn is_closing(&self) -> bool {
        self.0.closed.load(Ordering::Relaxed)
    }
    fn close(&mut self) {
        self.0.closed.store(true, Ordering::Relaxed);
    }
    fn local_addr(&self) -> io::Result<PeerAddr> {
        Ok(PeerAddr::Inet("127.0.0.1:143".parse().unwrap()))
    }
    fn remote_addr(&self) -> io::Result<PeerAddr> {
        Ok(PeerAddr::Inet("127.0.0.1:9999".parse().unwrap()))
    }
    fn security_info(&self) -> &SecurityInfo {
        static PLAINTEXT: std::sync::OnceLock<SecurityInfo> = std::sync::OnceLock::new();
        PLAINTEXT.get_or_init(SecurityInfo::plaintext)
    }
    fn start_tls(&mut self) -> Result<(), StartTlsError> {
        // The handshake is the test's to complete, with [`Peer::secure`].
        self.0.tls_started.store(true, Ordering::Relaxed);
        Ok(())
    }
    fn pause_read(&mut self) {
        self.0.paused.store(true, Ordering::Relaxed);
    }
    fn resume_read(&mut self) {
        self.0.paused.store(false, Ordering::Relaxed);
    }
    /// What has not been taken by the test counts as queued.
    fn write_room(&self) -> usize {
        if self.0.closed.load(Ordering::Relaxed) {
            return 0;
        }
        crate::endpoint::WRITE_HIGH_WATER.saturating_sub(self.0.out.lock().unwrap().len())
    }
    fn on_write_ready(&mut self, callback: Option<crate::endpoint::WriteReadyCallback>) {
        *self.0.write_ready.lock().unwrap() = callback;
    }
    fn execute(&self, task: Box<dyn FnOnce() + Send>) {
        task();
    }
    fn schedule_timer(&self, delay: Duration, callback: Box<dyn FnOnce() + Send>) -> TimerHandle {
        self.0.add_timer(delay, callback)
    }
    fn handle(&self) -> ConnHandle {
        ConnHandle::from_backend(Arc::new(Backend(Arc::clone(&self.0))))
    }
    fn poke_handler(&mut self) {
        self.0.poked.store(true, Ordering::Relaxed);
    }
    /// As on a real connection: the connection is closed, and the error is
    /// kept for the handler (see the module documentation).
    fn fail(&mut self, err: io::Error) {
        self.0.failures.lock().unwrap().push(err);
        self.0.closed.store(true, Ordering::Relaxed);
    }
}

/// A handler connected to a recording endpoint.
pub struct Peer<H: ProtocolHandler> {
    /// The handler under test.
    pub handler: H,
    endpoint: TestEndpoint,
    wire: Arc<Wire>,
    input: LoopBuf,
    /// Is the handler waiting for something it started (a storage operation,
    /// a queued command)? The peer keeps playing the reactor until it is not.
    busy: fn(&H) -> bool,
    /// Is the handler waiting only for a timer it set? If so, and nothing
    /// else is going on, the peer skips ahead to the timer instead of waiting.
    timed: fn(&H) -> bool,
    /// The last `receive` consumed nothing: the handler is waiting for more
    /// bytes (a partial line it leaves in the ring), so it is not run again
    /// until some arrive, it is poked, or a job has run.
    stalled: bool,
}

impl<H: ProtocolHandler> Peer<H> {
    /// Connects `handler` (its `connected` runs, and whatever it starts is
    /// seen through). `busy` says whether it is still working.
    pub fn connect(handler: H, busy: fn(&H) -> bool) -> Self {
        Self::connect_timed(handler, busy, |_| false)
    }

    /// As [`Self::connect`], for a handler that can also be waiting for a timer
    /// (`timed`): `busy` says whether it is waiting for something that happens
    /// on its own, such as a storage operation, which the peer waits for; when
    /// only `timed` holds, the peer skips the clock ahead to the next timer, so
    /// that a test does not wait out a delay. [`Self::elapsed`] says how far
    /// the clock was moved.
    pub fn connect_timed(handler: H, busy: fn(&H) -> bool, timed: fn(&H) -> bool) -> Self {
        let wire = Arc::new(Wire::new());
        let mut peer = Self {
            handler,
            endpoint: TestEndpoint(Arc::clone(&wire)),
            wire,
            input: LoopBuf::with_capacity(1 << 20),
            busy,
            timed,
            stalled: false,
        };
        peer.handler.connected(&mut peer.endpoint);
        peer.pump();
        peer
    }

    /// How long the connection has been up by its own clock: the real time
    /// that has passed plus the time skipped to reach a timer.
    pub fn elapsed(&self) -> Duration {
        self.wire.now() - self.wire.created
    }

    /// Moves the clock on by `by`, runs the timers that fall due, and sees
    /// through what they start.
    pub fn advance(&mut self, by: Duration) {
        *self.wire.warp.lock().unwrap() += by;
        self.pump();
    }

    /// Everything the handler has written since the last call.
    pub fn take(&mut self) -> String {
        String::from_utf8_lossy(&std::mem::take(&mut *self.wire.out.lock().unwrap())).into_owned()
    }

    /// Everything the handler has written since the last call, as bytes: for
    /// binary protocols, where `take` would mangle what is not UTF-8.
    pub fn take_bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut *self.wire.out.lock().unwrap())
    }

    /// As [`Self::run`], for binary input and output.
    pub fn run_bytes(&mut self, wire: &[u8]) -> Vec<u8> {
        self.input.extend_from_slice(wire);
        self.stalled = false;
        self.pump();
        self.take_bytes()
    }

    /// As [`Self::run_chunked`], for binary input and output.
    pub fn run_chunked_bytes(&mut self, wire: &[u8], chunk: usize) -> Vec<u8> {
        for piece in wire.chunks(chunk) {
            self.input.extend_from_slice(piece);
            self.stalled = false;
            self.pump();
        }
        self.take_bytes()
    }

    /// Writes `wire` and returns what the handler answered by the time it is idle.
    pub fn run(&mut self, wire: &str) -> String {
        self.input.extend_from_slice(wire.as_bytes());
        self.stalled = false;
        self.pump();
        self.take()
    }

    /// Writes `wire` in chunks of `chunk` bytes, waiting for idle after each.
    pub fn run_chunked(&mut self, wire: &str, chunk: usize) -> String {
        for piece in wire.as_bytes().chunks(chunk) {
            self.input.extend_from_slice(piece);
            self.stalled = false;
            self.pump();
        }
        self.take()
    }

    /// Writes `bytes` and lets the handler see them once, without waiting for it
    /// to finish: for tests that step through what it does.
    pub fn write_and_receive_once(&mut self, bytes: &[u8]) {
        self.input.extend_from_slice(bytes);
        self.stalled = false;
        self.handler.receive(&mut self.endpoint, &mut self.input);
    }

    /// The network takes everything the handler has sent: the callback it
    /// registered with [`Endpoint::on_write_ready`], if any, runs, and whatever
    /// that starts is seen through. Until this is called the output is taken to
    /// be queued, as it is when the peer reads slowly.
    pub fn drain(&mut self) {
        let callback = self.wire.write_ready.lock().unwrap().take();
        if let Some(callback) = callback {
            callback(&mut self.endpoint);
        }
        self.pump();
    }

    /// The peer goes away: the handler is told, and whatever it starts in answer
    /// (closing a mailbox, say) is seen through.
    pub fn disconnect(&mut self) {
        self.handler.disconnected(&mut self.endpoint);
        self.pump();
    }

    /// The connection fails: the handler is told, and whatever it starts in
    /// answer is seen through.
    pub fn fail(&mut self, err: &std::io::Error) {
        self.handler.error(&mut self.endpoint, err);
        self.pump();
    }

    /// The connection becomes secure: the handler is told, and whatever it
    /// starts in answer is seen through.
    pub fn secure(&mut self, info: &crate::SecurityInfo) {
        self.handler.security_established(&mut self.endpoint, info);
        self.pump();
    }

    /// Has the handler asked for TLS to begin? The handshake is not run: a
    /// test completes it with [`Self::secure`].
    pub fn tls_started(&self) -> bool {
        self.wire.tls_started.load(Ordering::Relaxed)
    }

    /// Has the handler closed the connection?
    pub fn is_closed(&self) -> bool {
        self.wire.closed.load(Ordering::Relaxed)
    }

    /// Whether the handler has stopped the connection being read: what the
    /// peer writes while this is so waits, as it would in the kernel.
    pub fn is_read_paused(&self) -> bool {
        self.wire.paused.load(Ordering::Relaxed)
    }

    /// The endpoint, for a test that calls the handler's own methods.
    pub fn endpoint(&mut self) -> &mut TestEndpoint {
        &mut self.endpoint
    }

    /// Plays the reactor until the handler has nothing left to do. A handler
    /// that is waiting for room to write has none until [`Self::drain`].
    pub fn pump(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            self.wire.fire_due_timers();
            loop {
                let job = self.wire.jobs.lock().unwrap().pop_front();
                match job {
                    Some(job) => {
                        self.stalled = false;
                        // A failure raised while the handler was in one of its
                        // own callbacks is not delivered to it.
                        self.wire.failures.lock().unwrap().clear();
                        job(&mut self.endpoint);
                        let failures = std::mem::take(&mut *self.wire.failures.lock().unwrap());
                        for err in failures {
                            self.handler.error(&mut self.endpoint, &err);
                        }
                    }
                    None => break,
                }
            }
            let poked = self.wire.poked.swap(false, Ordering::Relaxed);
            let paused = self.wire.paused.load(Ordering::Relaxed);
            if poked || (!paused && !self.stalled && !self.input.is_empty()) {
                let before = self.input.len();
                self.handler.receive(&mut self.endpoint, &mut self.input);
                self.stalled = !poked && self.input.len() == before;
                continue;
            }
            // A handler that waits for room to write is waiting for the peer,
            // which takes what it is sent only when the test says so with
            // `drain`.
            let waiting = self.wire.write_ready.lock().unwrap().is_some();
            let working = ((self.busy)(&self.handler) && !waiting) || !self.wire.jobs.lock().unwrap().is_empty();
            if !working {
                if (self.timed)(&self.handler) && self.wire.skip_to_next_timer() {
                    continue;
                }
                return;
            }
            assert!(Instant::now() < deadline, "the handler never went idle; output so far: {:?}", self.take());
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

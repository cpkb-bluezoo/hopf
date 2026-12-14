// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Bounded pool for blocking storage / filesystem work (Gumdrop `StorageExecutor`).

use std::error::Error as StdError;
use std::fmt;
use std::io::{self, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use bytes::Bytes;

use crate::endpoint::Endpoint;
use crate::handle::ConnHandle;

/// Failure from a storage submission or blocking operation.
#[derive(Debug)]
pub enum StorageError {
    /// The bounded queue was full — fail-fast backpressure (never block the reactor).
    Rejected,
    /// The blocking operation returned an error.
    Task(Box<dyn StdError + Send + Sync>),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected => write!(f, "storage executor queue is full"),
            Self::Task(e) => write!(f, "storage task failed: {e}"),
        }
    }
}

impl StdError for StorageError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Task(e) => Some(e.as_ref()),
            Self::Rejected => None,
        }
    }
}

/// Configuration for [`StorageExecutor`].
#[derive(Clone, Debug)]
pub struct StorageConfig {
    /// Fixed number of storage worker threads.
    pub threads: usize,
    /// Bounded queue capacity; submissions beyond this are rejected.
    pub queue_capacity: usize,
}

impl Default for StorageConfig {
    fn default() -> Self {
        let n = std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(4);
        Self {
            threads: n.max(4),
            queue_capacity: 4096,
        }
    }
}

type Job = Box<dyn FnOnce() + Send>;

/// Shared, bounded thread pool for blocking work that must not run on a reactor.
pub struct StorageExecutor {
    tx: Sender<Job>,
    joins: Vec<JoinHandle<()>>,
    /// Approximate queued + running jobs (for diagnostics / tests) — also
    /// the admission gate `submit_on` reserves a slot against, in place of
    /// relying on a bounded channel's own capacity.
    pending: Arc<AtomicUsize>,
    capacity: usize,
}

impl StorageExecutor {
    /// Create a pool with the given size and queue capacity.
    pub fn new(config: StorageConfig) -> Self {
        assert!(config.threads >= 1, "threads must be at least 1");
        assert!(
            config.queue_capacity >= 1,
            "queue_capacity must be at least 1"
        );
        let (tx, rx) = mpsc::channel::<Job>();
        let rx = Arc::new(std::sync::Mutex::new(rx));
        let pending = Arc::new(AtomicUsize::new(0));
        let mut joins = Vec::with_capacity(config.threads);
        for i in 0..config.threads {
            let rx = Arc::clone(&rx);
            let join = thread::Builder::new()
                .name(format!("hopf-storage-{}", i + 1))
                .spawn(move || storage_worker(rx))
                .expect("spawn storage worker");
            joins.push(join);
        }
        Self {
            tx,
            joins,
            pending,
            // `pending` counts queued *and* running jobs together, so the
            // gate must allow for `threads` running concurrently on top of
            // `queue_capacity` buffered — matching the old bounded-channel
            // behavior, where a job already dequeued by a worker no longer
            // counted against the channel's own buffer capacity.
            capacity: config.threads + config.queue_capacity,
        }
    }

    /// Run `op` on a storage thread; deliver `callback` on `endpoint`'s reactor.
    ///
    /// On queue saturation, `callback` is invoked on the reactor with
    /// [`StorageError::Rejected`] — the blocking work is never run on the
    /// reactor thread.
    pub fn submit<T, Op, Cb>(&self, endpoint: &dyn Endpoint, op: Op, callback: Cb)
    where
        T: Send + 'static,
        Op: FnOnce() -> Result<T, Box<dyn StdError + Send + Sync>> + Send + 'static,
        Cb: FnOnce(Result<T, StorageError>) + Send + 'static,
    {
        self.submit_on(endpoint.handle(), op, callback);
    }

    /// Like [`submit`](Self::submit) but using an existing [`ConnHandle`].
    pub fn submit_on<T, Op, Cb>(&self, handle: ConnHandle, op: Op, callback: Cb)
    where
        T: Send + 'static,
        Op: FnOnce() -> Result<T, Box<dyn StdError + Send + Sync>> + Send + 'static,
        Cb: FnOnce(Result<T, StorageError>) + Send + 'static,
    {
        // Reserve a slot against capacity before `callback` is moved
        // anywhere. Deciding accept/reject up front like this — rather than
        // building the job first and finding out whether it fit — means
        // exactly one of "the job runs" or "it's rejected" ever needs
        // `callback`, so it can move by value into whichever one actually
        // happens instead of living behind an Arc<Mutex<Option<_>>> shared
        // between both.
        let mut cur = self.pending.load(Ordering::Relaxed);
        loop {
            if cur >= self.capacity {
                handle.execute(Box::new(move || callback(Err(StorageError::Rejected))));
                return;
            }
            match self.pending.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }

        let pending = Arc::clone(&self.pending);
        let handle_for_job = handle.clone();
        let job: Job = Box::new(move || {
            let result = match op() {
                Ok(v) => Ok(v),
                Err(e) => Err(StorageError::Task(e)),
            };
            handle_for_job.execute(Box::new(move || callback(result)));
            pending.fetch_sub(1, Ordering::Relaxed);
        });

        if self.tx.send(job).is_err() {
            // Every worker thread has exited — unreachable in practice:
            // `storage_worker` catches job panics, so the only way the
            // shared receiver ever drops is total pool death, and
            // `shutdown` takes `self` by value, so no `submit_on` call can
            // be in flight while it runs. `callback` is trapped inside the
            // unsent `job` at this point (running it would also run `op`),
            // so it's simply never invoked; just release the slot.
            self.pending.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Like [`submit_on`](Self::submit_on), but `op` also receives a
    /// [`ConnHandle`] clone it can use to push chunks (`.send(chunk)`) to
    /// the connection as it goes, instead of assembling a whole result to
    /// hand back through `callback`. `callback` still fires once at the
    /// end, with `op`'s own return value (typically `()` or a small
    /// summary — never the streamed content itself).
    ///
    /// `op`'s pushed chunks and the final `callback` all land on the
    /// connection's reactor thread in the order `op` made the calls (`send`
    /// is fire-and-forget but FIFO per sending thread, and `callback` is
    /// queued after `op` returns) — no extra synchronization needed between
    /// them.
    pub fn submit_streamed<T, Op, Cb>(&self, handle: ConnHandle, op: Op, callback: Cb)
    where
        T: Send + 'static,
        Op: FnOnce(&ConnHandle) -> Result<T, Box<dyn StdError + Send + Sync>> + Send + 'static,
        Cb: FnOnce(Result<T, StorageError>) + Send + 'static,
    {
        let stream_handle = handle.clone();
        self.submit_on(handle, move || op(&stream_handle), callback);
    }

    /// Send everything `source` has to `endpoint`, in constant memory: a block
    /// is read on a storage thread, queued on the connection's thread with
    /// [`Endpoint::send_bytes`], and the next is read only once there is room
    /// again. So a peer that reads slowly is read for slowly.
    ///
    /// `on_end` runs on the connection's thread with the number of bytes sent,
    /// once all of them are queued, or with why the source could not be read
    /// (what was read before has been sent). Nothing is closed for either. If
    /// the connection closes first, `on_end` is dropped without being called:
    /// the protocol handler hears of that through `disconnected`.
    ///
    /// The transfer takes over [`Endpoint::on_write_ready`] until it ends, and
    /// nothing else should be written to the connection meanwhile. A part of a
    /// file is sent by seeking it first and wrapping it in [`Read::take`].
    pub fn send_from<R, F>(self: &Arc<Self>, endpoint: &mut dyn Endpoint, source: R, on_end: F)
    where
        R: Read + Send + 'static,
        F: FnOnce(&mut dyn Endpoint, io::Result<u64>) + Send + 'static,
    {
        let transfer = Transfer {
            executor: Arc::clone(self),
            handle: endpoint.handle(),
            source,
            sent: 0,
            on_end: Box::new(on_end),
        };
        transfer.wait_for_room(endpoint);
    }

    /// Approximate number of queued or running jobs.
    pub fn pending_count(&self) -> usize {
        self.pending.load(Ordering::Relaxed)
    }

    /// Shut down workers. Pending results may be dropped.
    pub fn shutdown(self) {
        drop(self.tx);
        for join in self.joins {
            let _ = join.join();
        }
    }
}

/// How much [`StorageExecutor::send_from`] reads at a time.
const TRANSFER_BLOCK: usize = 64 * 1024;

type TransferEnd = Box<dyn FnOnce(&mut dyn Endpoint, io::Result<u64>) + Send>;

/// A source on its way to a connection. It is in one place at a time: waiting
/// for room, being read, or being queued.
struct Transfer<R> {
    executor: Arc<StorageExecutor>,
    handle: ConnHandle,
    source: R,
    sent: u64,
    on_end: TransferEnd,
}

impl<R: Read + Send + 'static> Transfer<R> {
    fn wait_for_room(self, endpoint: &mut dyn Endpoint) {
        endpoint.on_write_ready(Some(Box::new(move |_| self.read())));
    }

    fn read(self) {
        let executor = Arc::clone(&self.executor);
        let handle = self.handle.clone();
        // The job takes the transfer to the storage thread; it is still here if
        // the pool will not take the job.
        let here = Arc::new(Mutex::new(Some(self)));
        let there = Arc::clone(&here);
        let back = handle.clone();
        executor.submit_on(
            handle,
            move || {
                let mut transfer = there.lock().unwrap_or_else(|e| e.into_inner()).take();
                let block = transfer.as_mut().map(Transfer::read_block);
                Ok(transfer.zip(block))
            },
            move |result| match result {
                Ok(Some((transfer, block))) => back.with_endpoint(move |ep| transfer.queue(ep, block)),
                Ok(None) => {}
                Err(e) => {
                    if let Some(transfer) = here.lock().unwrap_or_else(|e| e.into_inner()).take() {
                        back.with_endpoint(move |ep| (transfer.on_end)(ep, Err(io::Error::other(e.to_string()))));
                    }
                }
            },
        );
    }

    /// The next block; empty at the end of the source.
    fn read_block(&mut self) -> io::Result<Vec<u8>> {
        let source = &mut self.source;
        catch_unwind(AssertUnwindSafe(move || {
            let mut block = vec![0; TRANSFER_BLOCK];
            let n = loop {
                match source.read(&mut block) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    result => break result?,
                }
            };
            block.truncate(n);
            // A short block is not to hold a whole one's memory while queued.
            if n < TRANSFER_BLOCK / 2 {
                block.shrink_to_fit();
            }
            Ok(block)
        }))
        .unwrap_or_else(|_| Err(io::Error::other("the source panicked while being read")))
    }

    fn queue(mut self, endpoint: &mut dyn Endpoint, block: io::Result<Vec<u8>>) {
        if !endpoint.is_open() {
            return;
        }
        match block {
            Err(e) => (self.on_end)(endpoint, Err(e)),
            Ok(block) if block.is_empty() => (self.on_end)(endpoint, Ok(self.sent)),
            Ok(block) => {
                self.sent += block.len() as u64;
                endpoint.send_bytes(Bytes::from(block));
                self.wait_for_room(endpoint);
            }
        }
    }
}

fn storage_worker(rx: Arc<std::sync::Mutex<Receiver<Job>>>) {
    loop {
        let job = {
            let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
            match guard.recv() {
                Ok(job) => job,
                Err(RecvError) => break,
            }
        };
        // A panicking `op` or callback must not shrink the pool by one
        // thread — `submit_on`'s admission gate assumes the pool stays at
        // its configured size for the assumption that `tx.send` can't fail
        // while any worker is still alive to hold `rx`.
        let _ = catch_unwind(AssertUnwindSafe(job));
    }
}

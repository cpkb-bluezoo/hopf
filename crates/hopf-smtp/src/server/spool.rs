// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! [`SpoolPipeline`] — spool a transaction body to a local temp file as
//! chunks arrive, instead of growing an in-memory buffer for the whole
//! message.
//!
//! Used by both [`crate::LocalDeliveryHandler`] and
//! [`crate::SimpleRelayHandler`]: peak memory during DATA reception is
//! O(chunk size), not O(message size), and delivery (to one mailbox, or
//! fanned out to several outbound MX connections) streams back off the
//! spooled file afterward rather than replaying an in-memory copy.
//!
//! This is a bounded, transient staging file for the single already-in-flight
//! transaction. [`crate::LocalDeliveryHandler`] deletes it right after use and
//! does not retry. [`crate::SimpleRelayHandler`] hands it over to the relay's
//! durable queue (`RelayQueue`), which is what keeps the message across a
//! failed delivery or a restart.
//!
//! Chunk writes are offloaded to [`hopf_core::StorageExecutor`] (issue
//! #184) rather than done inline on the reactor thread — `message_content`
//! only enqueues and returns immediately. Writes to the same file must
//! land in order, and `StorageExecutor::submit_on` doesn't guarantee
//! same-thread/ordered execution across separate calls, so chunks are
//! drained one at a time: the next chunk's write is only submitted once
//! the previous one's completion callback confirms it landed (`drain_next`).

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use hopf_core::{ConnHandle, Runtime, StorageError};
use rmimeparser::EmailAddress;

use crate::server::pipeline::SmtpPipeline;

/// How much may wait to be written before the client is held back, and how
/// little must wait before it is let go on. A client that sends faster than
/// the disk writes is slowed by flow control, not by memory.
const BACKLOG_HIGH: usize = 256 * 1024;
const BACKLOG_LOW: usize = 64 * 1024;

/// A spool file, removed when this is dropped unless it has been moved away by
/// then. Whoever is to read the message holds it until they have.
#[derive(Debug)]
pub(crate) struct SpoolFile(PathBuf);

impl SpoolFile {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self(path)
    }
}

impl std::ops::Deref for SpoolFile {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Shared, mutex-guarded spool state — separate from [`SpoolPipeline`]
/// itself so the storage-pool write callback (which only ever gets a
/// cloned `Arc`, never `&mut SpoolPipeline`) can safely reach it.
#[derive(Default)]
struct SpoolState {
    file: Option<File>,
    /// The file, until it is taken over. A client that goes away mid-message
    /// drops the state with it.
    path: Option<SpoolFile>,
    error: Option<String>,
    queue: VecDeque<Vec<u8>>,
    /// Bytes waiting in `queue`.
    queued: usize,
    /// The connection is not being read, because more is waiting to be
    /// written than the disk has kept up with.
    paused: bool,
    /// One write in flight at a time — set while a chunk is submitted to
    /// the storage pool, cleared once its callback lands and the queue is
    /// empty.
    draining: bool,
    /// The transaction was reset: a write still in progress discards what it
    /// was writing to.
    discarded: bool,
}

/// Spools message content to a local temp file, created lazily on first
/// content byte.
pub(crate) struct SpoolPipeline {
    state: Arc<Mutex<SpoolState>>,
    runtime: Arc<Runtime>,
    handle: ConnHandle,
}

impl SpoolPipeline {
    pub(crate) fn new(runtime: Arc<Runtime>, handle: ConnHandle) -> Self {
        Self {
            state: Arc::default(),
            runtime,
            handle,
        }
    }

    /// Hand over the spool file, if content has arrived: it is the caller's
    /// from now on, and outlives this pipeline for as long as they keep it.
    pub(crate) fn take_file(&self) -> Option<SpoolFile> {
        self.state.lock().unwrap().path.take()
    }

    #[cfg(test)]
    fn path(&self) -> Option<PathBuf> {
        self.state.lock().unwrap().path.as_deref().map(Path::to_path_buf)
    }

    /// The first write error, if any (subsequent writes are dropped silently
    /// once set; callers must check this before trusting the spooled file).
    pub(crate) fn error(&self) -> Option<String> {
        self.state.lock().unwrap().error.clone()
    }
}

/// Appends `chunk` to the spool file, creating it for the first.
///
/// The connection thread takes the lock for every chunk it receives, so it is
/// held only to take the file and to put it back, never while the disk is at
/// work. `draining` keeps this the only writer.
fn write_chunk(state: &Mutex<SpoolState>, chunk: &[u8]) -> std::io::Result<()> {
    let taken = state.lock().unwrap().file.take();
    let mut file = match taken {
        Some(file) => file,
        None => {
            let path = unique_spool_path();
            let file = File::create(&path)?;
            let spool = SpoolFile::new(path);
            let mut g = state.lock().unwrap();
            if g.discarded {
                return Ok(());
            }
            g.path = Some(spool);
            file
        }
    };
    let written = file.write_all(chunk);
    state.lock().unwrap().file = Some(file);
    written
}

/// Drain the next queued chunk (if any) by submitting its write to the
/// storage pool; on completion, either drains the next one or clears
/// `draining` once the queue is empty. Free function (not a `SpoolPipeline`
/// method) since it needs to re-invoke itself from inside a `'static`
/// storage callback, which only has cloned `Arc`s/`ConnHandle`, not `&self`.
fn drain_next(state: Arc<Mutex<SpoolState>>, runtime: Arc<Runtime>, handle: ConnHandle) {
    let chunk = {
        let mut g = state.lock().unwrap();
        match g.queue.pop_front() {
            Some(c) => {
                g.queued -= c.len();
                c
            }
            None => {
                g.draining = false;
                return;
            }
        }
    };
    let op_state = Arc::clone(&state);
    let cb_state = Arc::clone(&state);
    let cb_runtime = Arc::clone(&runtime);
    let cb_handle = handle.clone();
    runtime.storage().submit_on(
        handle.clone(),
        move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            write_chunk(&op_state, &chunk)?;
            Ok(())
        },
        move |result: Result<(), StorageError>| {
            let ok = result.is_ok();
            {
                let mut g = cb_state.lock().unwrap();
                if let Err(e) = &result {
                    g.error = Some(e.to_string());
                    g.queue.clear();
                    g.queued = 0;
                    g.draining = false;
                }
                // The disk has caught up: the client goes on. The task is
                // queued with the lock held, so it cannot overtake the one
                // that paused the connection.
                if g.paused && g.queued <= BACKLOG_LOW {
                    g.paused = false;
                    cb_handle.with_endpoint(|ep| ep.resume_read());
                }
            }
            cb_handle.with_endpoint(|ep| {
                // Lets `SmtpControlHandler::sync_pending_finish` (issue
                // #184) re-check `is_pending()` promptly once this was the
                // last outstanding write, instead of waiting for the
                // client's next input to trigger another `receive()`.
                ep.poke_handler();
            });
            if ok {
                drain_next(cb_state, cb_runtime, cb_handle);
            }
        },
    );
}

impl SmtpPipeline for SpoolPipeline {
    fn mail_from(&mut self, _sender: Option<&EmailAddress>) {}
    fn rcpt_to(&mut self, _recipient: &EmailAddress) {}

    fn message_content(&mut self, chunk: &[u8]) -> bool {
        let mut g = self.state.lock().unwrap();
        if g.error.is_some() {
            return false;
        }
        g.queued += chunk.len();
        g.queue.push_back(chunk.to_vec());
        if !g.paused && g.queued > BACKLOG_HIGH {
            g.paused = true;
            self.handle.with_endpoint(|ep| ep.pause_read());
        }
        let should_start = !g.draining;
        if should_start {
            g.draining = true;
        }
        drop(g);
        if should_start {
            drain_next(
                Arc::clone(&self.state),
                Arc::clone(&self.runtime),
                self.handle.clone(),
            );
        }
        true
    }

    fn end_data(&mut self) {}

    fn reset(&mut self) {
        // The next transaction starts with a state of its own: a write still
        // in progress keeps the old one, and has no effect on it.
        let old = std::mem::take(&mut self.state);
        let mut g = old.lock().unwrap();
        g.discarded = true;
        g.queue.clear();
        g.queued = 0;
        if g.paused {
            g.paused = false;
            self.handle.with_endpoint(|ep| ep.resume_read());
        }
        g.file = None;
        let spool = g.path.take();
        drop(g);
        drop(spool);
    }

    fn is_pending(&self) -> bool {
        let g = self.state.lock().unwrap();
        g.draining || !g.queue.is_empty()
    }
}

pub(crate) fn unique_spool_path() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "hopf-smtp-spool-{}-{}-{}.tmp",
        std::process::id(),
        nanos,
        n
    ))
}

/// Shares a [`SpoolPipeline`] as the transaction [`SmtpPipeline`] between a
/// handler (which reads `path()`/`error()` after `end_data`) and whatever
/// object is actually registered via `MailFromHandler::pipeline()`.
pub(crate) struct SpoolPipelineHandle(pub(crate) Arc<Mutex<SpoolPipeline>>);

impl SmtpPipeline for SpoolPipelineHandle {
    fn mail_from(&mut self, sender: Option<&EmailAddress>) {
        self.0.lock().unwrap().mail_from(sender);
    }
    fn rcpt_to(&mut self, recipient: &EmailAddress) {
        self.0.lock().unwrap().rcpt_to(recipient);
    }
    fn message_content(&mut self, chunk: &[u8]) -> bool {
        self.0.lock().unwrap().message_content(chunk)
    }
    fn end_data(&mut self) {
        self.0.lock().unwrap().end_data();
    }
    fn reset(&mut self) {
        self.0.lock().unwrap().reset();
    }
    fn is_pending(&self) -> bool {
        self.0.lock().unwrap().is_pending()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hopf_core::RuntimeConfig;

    fn test_runtime_and_handle() -> (Arc<Runtime>, ConnHandle) {
        let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
        let handle = ConnHandle::from_execute(Arc::new(|task| task()));
        (rt, handle)
    }

    /// Spin-wait up to `max_ms` for `pipeline.is_pending()` to clear.
    fn wait_drained(pipeline: &SpoolPipeline, max_ms: u64) {
        for _ in 0..(max_ms / 5).max(1) {
            if !pipeline.is_pending() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!pipeline.is_pending(), "spool writes never drained within {max_ms}ms");
    }

    #[cfg(feature = "integration")]
    #[test]
    fn writes_content_to_a_temp_file_in_order_and_cleans_up_on_reset() {
        let (rt, handle) = test_runtime_and_handle();
        let mut pipeline = SpoolPipeline::new(rt, handle);
        assert!(pipeline.message_content(b"one"));
        assert!(pipeline.message_content(b"-two"));
        assert!(pipeline.message_content(b"-three"));
        wait_drained(&pipeline, 2000);
        let path = pipeline.path().expect("spool file created lazily");
        assert!(path.exists());
        assert_eq!(std::fs::read(&path).unwrap(), b"one-two-three");
        pipeline.reset();
        assert!(!path.exists(), "reset must remove the spool file");
    }

    /// A client that sends faster than the disk writes is held back: the
    /// connection stops being read once 256 KiB waits, and is read again when
    /// the writes have caught up.
    #[cfg(feature = "integration")]
    #[test]
    fn a_backlog_of_writes_holds_the_client_back_until_the_disk_catches_up() {
        use hopf_core::testing::Peer;
        use hopf_core::storage::StorageConfig;
        use hopf_core::{Endpoint, NopHandler};

        let rt = Arc::new(
            Runtime::start(RuntimeConfig {
                storage: StorageConfig { threads: 1, queue_capacity: 64 },
                ..RuntimeConfig::default()
            })
            .unwrap(),
        );
        let mut peer = Peer::connect(NopHandler, |_| false);
        let handle = peer.endpoint().handle();
        // The only storage thread is kept busy, so nothing is written.
        let (release, gate) = std::sync::mpsc::channel::<()>();
        rt.storage().submit_on(
            handle.clone(),
            move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
                let _ = gate.recv();
                Ok(())
            },
            |_| {},
        );
        let mut pipeline = SpoolPipeline::new(Arc::clone(&rt), handle);
        for _ in 0..3 {
            assert!(pipeline.message_content(&[b'x'; 64 * 1024]));
        }
        peer.pump();
        assert!(!peer.is_read_paused(), "128 KiB waiting is not yet a backlog");
        assert!(pipeline.message_content(&[b'x'; 192 * 1024]));
        peer.pump();
        assert!(peer.is_read_paused(), "320 KiB waiting must hold the client back");

        release.send(()).unwrap();
        wait_drained(&pipeline, 5000);
        peer.pump();
        assert!(!peer.is_read_paused(), "the client goes on when the writes have caught up");
        let path = pipeline.path().unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 384 * 1024);
        pipeline.reset();
    }

    #[test]
    fn message_content_reports_false_once_a_write_error_is_latched() {
        let (rt, handle) = test_runtime_and_handle();
        let mut pipeline = SpoolPipeline::new(rt, handle);
        assert!(pipeline.message_content(b"first chunk succeeds"));
        wait_drained(&pipeline, 2000);
        // Simulate an unrecoverable spool error without needing a real
        // full disk: latch it directly, exactly as a real write failure
        // would via `drain_next`'s callback `Err` branch.
        pipeline.state.lock().unwrap().error = Some("disk full".to_string());
        assert!(
            !pipeline.message_content(b"more"),
            "message_content must report false once the pipeline can no longer accept content"
        );
    }

    #[test]
    fn empty_message_never_creates_a_file() {
        let (rt, handle) = test_runtime_and_handle();
        let pipeline = SpoolPipeline::new(rt, handle);
        assert!(pipeline.path().is_none());
    }

    #[test]
    fn is_pending_reflects_outstanding_queued_writes() {
        let (rt, handle) = test_runtime_and_handle();
        let mut pipeline = SpoolPipeline::new(rt, handle);
        assert!(!pipeline.is_pending(), "nothing queued yet");
        pipeline.message_content(b"chunk");
        wait_drained(&pipeline, 2000);
        assert!(!pipeline.is_pending(), "must clear once the write lands");
    }
    /// The connection thread takes the spool lock for every chunk it receives,
    /// and to reset, so the lock must be free while the disk is written.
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
        let mut pipeline = SpoolPipeline::new(rt, handle);
        pipeline.state.lock().unwrap().file = Some(File::from(OwnedFd::from(file)));
        assert!(pipeline.message_content(&vec![b'x'; CHUNK]));
        disk.read_exact(&mut [0; 1]).unwrap();

        assert!(pipeline.state.try_lock().is_ok(), "the lock is held across the write");
        assert!(pipeline.message_content(b"more"), "the client goes on being heard");
        pipeline.reset();
        assert!(!pipeline.is_pending(), "a reset abandons the write in progress");
        assert!(pipeline.path().is_none());

        disk.read_exact(&mut vec![0; CHUNK - 1]).unwrap();
        // The abandoned write ends without reaching the next transaction.
        assert_eq!(disk.read(&mut [0; 16]).unwrap(), 0);
        assert!(!pipeline.is_pending());
        assert!(pipeline.error().is_none());
    }
    /// A client that goes away half way through DATA takes its handler, and
    /// with it the pipeline, away with it: the spool file must go too.
    #[cfg(feature = "integration")]
    #[test]
    fn a_half_received_message_leaves_no_spool_file() {
        let (rt, handle) = test_runtime_and_handle();
        let mut pipeline = SpoolPipeline::new(rt, handle);
        assert!(pipeline.message_content(b"half a mess"));
        wait_drained(&pipeline, 2000);
        let path = pipeline.path().unwrap();
        assert!(path.exists());
        drop(pipeline);
        for _ in 0..400 {
            if !path.exists() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let _ = std::fs::remove_file(&path);
        panic!("the spool file was left behind");
    }

    /// A delivery can still be under way when the client has gone: the file is
    /// the delivery's from the moment it takes it.
    #[cfg(feature = "integration")]
    #[test]
    fn a_spool_file_taken_over_outlives_its_pipeline() {
        let (rt, handle) = test_runtime_and_handle();
        let mut pipeline = SpoolPipeline::new(rt, handle);
        assert!(pipeline.message_content(b"a whole message"));
        wait_drained(&pipeline, 2000);
        let spool = pipeline.take_file().unwrap();
        pipeline.reset();
        drop(pipeline);
        assert_eq!(std::fs::read(&*spool).unwrap(), b"a whole message");
        let path = spool.to_path_buf();
        drop(spool);
        assert!(!path.exists());
    }
}

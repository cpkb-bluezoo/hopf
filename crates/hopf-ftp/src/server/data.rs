// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Data-connection bridge and handler (PASV accept / active dial).

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use hopf_core::{ConnHandle, Endpoint, Feed, FeedReader, GenReader, ProtocolHandler, StorageError, StorageExecutor};
use hopf_otel::{RequestTimer, Span, FtpServerMetrics as OtelFtpMetrics};

use crate::server::ascii::{AsciiNewlineDenormalizer, AsciiNewlineNormalizer};
use crate::server::handler::TransferObserver;
use crate::server::metrics::FtpServerMetrics;
use crate::server::reply::reply;
use crate::server::utf8::encode_text;


/// OTel timing/span for one data transfer; finished from the data plane.
pub struct TransferTelemetry {
    timer: RequestTimer,
    span: Option<Span>,
    otel: Option<Arc<OtelFtpMetrics>>,
    direction: &'static str,
}

impl TransferTelemetry {
    /// Build for a transfer that has just been queued on the control connection.
    pub fn start(
        direction: &'static str,
        otel: Option<Arc<OtelFtpMetrics>>,
        span: Option<Span>,
    ) -> Self {
        Self {
            timer: RequestTimer::start(),
            span,
            otel,
            direction,
        }
    }

    /// Record duration / size and end the span.
    pub fn finish(self, ok: bool, bytes: u64) {
        let outcome = if ok { "ok" } else { "fail" };
        if let Some(span) = self.span {
            span.set_attribute("ftp.transfer.direction", self.direction);
            span.set_attribute("outcome", outcome);
            if ok {
                span.set_status_ok();
            } else {
                span.set_status_error(outcome);
            }
            span.end();
        }
        if let Some(m) = &self.otel {
            m.transfer_completed(self.direction, outcome, self.timer.elapsed(), bytes);
        }
    }
}

/// Outbound (server→client) transfer.
pub enum OutboundTransfer {
    /// RETR file body.
    Retr {
        /// TYPE A.
        ascii: bool,
        /// Reader.
        reader: Box<dyn Read + Send>,
        /// NVFS path (for the transfer observer).
        path: String,
        /// Progress/completion observer, if the app wants one.
        observer: Option<Arc<dyn TransferObserver>>,
        /// Optional OTel transfer instrumentation.
        telemetry: Option<TransferTelemetry>,
    },
    /// A directory listing, made a few lines at a time as the connection has
    /// room for them (see [`listing`]).
    Listing {
        /// The lines, as they go on the wire.
        source: Box<dyn Read + Send>,
        /// Optional OTel transfer instrumentation.
        telemetry: Option<TransferTelemetry>,
    },
}

/// A directory listing from its `entries`: `line` makes the text of one (a
/// line, without its CRLF) and `utf8` says how it is encoded. It is read a few
/// kilobytes at a time, so no formatted listing is held or queued.
pub fn listing<T: Send + 'static>(
    entries: Vec<T>,
    utf8: bool,
    line: impl Fn(&T) -> String + Send + 'static,
) -> Box<dyn Read + Send> {
    let mut at = 0;
    Box::new(GenReader::new(move |out: &mut Vec<u8>| {
        while at < entries.len() && out.len() < 16 * 1024 {
            let mut text = line(&entries[at]);
            text.push_str("\r\n");
            out.extend_from_slice(&encode_text(&text, utf8));
            at += 1;
        }
        at < entries.len()
    }))
}

/// A file as TYPE I sends it: as it is, the observer told of each block.
struct ObservedRead {
    inner: Box<dyn Read + Send>,
    observer: Option<Arc<dyn TransferObserver>>,
    path: String,
    total: u64,
}

impl Read for ObservedRead {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.total += n as u64;
            if let Some(obs) = &self.observer {
                obs.transfer_progress(&self.path, false, &buf[..n], self.total);
            }
        }
        Ok(n)
    }
}

/// A file as TYPE A sends it: line ends made CRLF, the observer told of what
/// goes on the wire.
struct AsciiRetr {
    norm: AsciiNewlineNormalizer,
    observer: Option<Arc<dyn TransferObserver>>,
    path: String,
    total: u64,
}

impl AsciiRetr {
    fn report(&mut self, produced: &[u8]) {
        if produced.is_empty() {
            return;
        }
        self.total += produced.len() as u64;
        if let Some(obs) = &self.observer {
            obs.transfer_progress(&self.path, false, produced, self.total);
        }
    }
}

impl Feed for AsciiRetr {
    fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        self.norm.feed(input, out);
        let produced = out[start..].to_vec();
        self.report(&produced);
    }

    fn finish(&mut self, out: &mut Vec<u8>) {
        let start = out.len();
        self.norm.finish(out);
        let produced = out[start..].to_vec();
        self.report(&produced);
    }
}

/// Everything the data connection needs to drive one STOR/APPE/STOU upload.
pub struct StorTransfer {
    /// TYPE A — denormalize network CRLF to local LF while writing.
    pub ascii: bool,
    /// NVFS path (for the transfer observer / quota accounting).
    pub path: String,
    /// Writer to stream bytes into.
    pub writer: Box<dyn Write + Send>,
    /// Progress/completion observer, if the app wants one.
    pub observer: Option<Arc<dyn TransferObserver>>,
    /// Quota manager + username to record usage against, once the upload
    /// completes successfully.
    pub quota: Option<(Arc<dyn hopf_core::QuotaManager>, String)>,
    /// Optional OTel transfer instrumentation.
    pub telemetry: Option<TransferTelemetry>,
}

/// Shared state between control and one data connection.
pub struct DataBridge {
    inner: Mutex<DataBridgeState>,
}

struct DataBridgeState {
    data_handle: Option<ConnHandle>,
    /// Which data connection `data_handle` is: each one that arms is given the
    /// next number, so that a connection that closes late is not taken for the
    /// one a later transfer is using.
    data_seq: u64,
    /// How the transfer being sent ends, with whether it was sent and how many
    /// octets were, and which data connection it is on. It is taken by
    /// whichever comes first: the end of the source, or the connection closing.
    inflight: Option<(u64, Box<dyn FnOnce(bool, u64) + Send>)>,
    control_handle: Option<ConnHandle>,
    outbound: Option<OutboundTransfer>,
    stor: Option<StorTransfer>,
    /// Set by [`DataBridge::abort`]; completion paths skip control replies.
    aborted: bool,
    metrics: Arc<FtpServerMetrics>,
    storage: Arc<StorageExecutor>,
}

impl DataBridge {
    /// Create an empty bridge.
    pub fn new(storage: Arc<StorageExecutor>, metrics: Arc<FtpServerMetrics>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(DataBridgeState {
                data_handle: None,
                data_seq: 0,
                inflight: None,
                control_handle: None,
                outbound: None,
                stor: None,
                aborted: false,
                metrics,
                storage,
                },
            ),
        })
    }

    /// Bind the control ConnHandle (for 226 replies after transfer).
    pub fn set_control(&self, handle: ConnHandle) {
        self.inner.lock().unwrap().control_handle = Some(handle);
    }

    /// Storage pool this bridge's transfers offload to — also used by
    /// [`FtpDataHandler`] to offload STOR upload writes (issue #224).
    pub fn storage(&self) -> Arc<StorageExecutor> {
        Arc::clone(&self.inner.lock().unwrap().storage)
    }

    /// Queue RETR / LIST; starts when the data peer is connected.
    pub fn queue_outbound(self: &Arc<Self>, transfer: OutboundTransfer) {
        {
            let mut g = self.inner.lock().unwrap();
            g.aborted = false;
            g.outbound = Some(transfer);
        }
        self.try_start_outbound();
    }

    /// Queue a STOR / APPE / STOU upload for the data handler.
    pub fn queue_stor(&self, transfer: StorTransfer) {
        let mut g = self.inner.lock().unwrap();
        g.aborted = false;
        g.stor = Some(transfer);
    }

    /// Whether [`Self::abort`] has been called for the current transfer.
    pub fn was_aborted(&self) -> bool {
        self.inner.lock().unwrap().aborted
    }

    /// Cancel any queued/in-flight transfer and close the data connection.
    ///
    /// Returns `true` if a transfer was in progress (RFC 959: reply 426 then
    /// 226). Completion callbacks skip their own control replies after this.
    pub fn abort(&self) -> bool {
        let (in_progress, handle) = {
            let mut g = self.inner.lock().unwrap();
            let in_progress =
                g.outbound.is_some() || g.stor.is_some() || g.data_handle.is_some();
            g.aborted = true;
            g.outbound = None;
            g.stor = None;
            (in_progress, g.data_handle.take())
        };
        if let Some(h) = handle {
            h.close();
        }
        in_progress
    }

    /// Data peer connected. Returns the number to tell [`Self::on_data_closed`]
    /// with when it closes.
    pub fn on_data_connected(self: &Arc<Self>, handle: ConnHandle) -> u64 {
        let seq = {
            let mut g = self.inner.lock().unwrap();
            g.data_seq += 1;
            g.data_handle = Some(handle);
            g.data_seq
        };
        self.try_start_outbound();
        seq
    }

    /// Take the queued STOR transfer (data handler, at arm time).
    pub fn take_stor_transfer(&self) -> Option<StorTransfer> {
        self.inner.lock().unwrap().stor.take()
    }

    /// The data connection numbered `seq` (0 if it never armed) closed. A
    /// transfer still being sent on it has not been sent.
    pub fn on_data_closed(&self, seq: u64) {
        let ended = {
            let mut g = self.inner.lock().unwrap();
            if seq == 0 || seq != g.data_seq {
                return;
            }
            g.data_handle = None;
            match g.inflight.take() {
                Some((on, end)) if on == seq => Some(end),
                other => {
                    g.inflight = other;
                    None
                }
            }
        };
        if let Some(end) = ended {
            end(false, 0);
        }
    }

    /// Whether the data connection numbered `seq` is the newest one.
    fn is_current(&self, seq: u64) -> bool {
        self.inner.lock().unwrap().data_seq == seq
    }

    /// The source of the transfer on the data connection has been sent, or
    /// cannot be read.
    fn outbound_ended(&self, ok: bool, bytes: u64) {
        let end = self.inner.lock().unwrap().inflight.take();
        if let Some((_, end)) = end {
            end(ok, if ok { bytes } else { 0 });
        }
    }

    /// Finish STOR successfully.
    pub fn stor_complete(&self, bytes: u64) {
        let g = self.inner.lock().unwrap();
        if g.aborted {
            return;
        }
        FtpServerMetrics::add(&g.metrics.bytes_in, bytes);
        if let Some(c) = &g.control_handle {
            c.send(reply(226, "Transfer complete"));
        }
    }

    /// Finish STOR with error.
    pub fn stor_failed(&self) {
        let g = self.inner.lock().unwrap();
        if g.aborted {
            return;
        }
        if let Some(c) = &g.control_handle {
            c.send(reply(426, "Transfer aborted"));
        }
    }

    fn send_transfer_reply(control: &Option<ConnHandle>, aborted: bool, ok: bool) {
        if aborted {
            return;
        }
        if let Some(c) = control {
            if ok {
                c.send(reply(226, "Transfer complete"));
            } else {
                c.send(reply(426, "Transfer aborted"));
            }
        }
    }

    fn try_start_outbound(self: &Arc<Self>) {
        let (transfer, data, seq, control, storage, metrics) = {
            let mut g = self.inner.lock().unwrap();
            let transfer = match g.outbound.take() {
                Some(t) => t,
                None => return,
            };
            let data = match g.data_handle.clone() {
                Some(h) => h,
                None => {
                    g.outbound = Some(transfer);
                    return;
                }
            };
            (
                transfer,
                data,
                g.data_seq,
                g.control_handle.clone(),
                Arc::clone(&g.storage),
                Arc::clone(&g.metrics),
            )
        };
        let bridge = Arc::clone(self);

        // What ends the transfer, once and whichever way it ends.
        let (source, end): (Box<dyn Read + Send>, Box<dyn FnOnce(bool, u64) + Send>) = match transfer {
            OutboundTransfer::Retr {
                ascii,
                reader,
                path,
                observer,
                telemetry,
            } => {
                let source: Box<dyn Read + Send> = if ascii {
                    Box::new(FeedReader::new(
                        reader,
                        AsciiRetr {
                            norm: AsciiNewlineNormalizer::new(),
                            observer: observer.clone(),
                            path: path.clone(),
                            total: 0,
                        },
                    ))
                } else {
                    Box::new(ObservedRead { inner: reader, observer: observer.clone(), path: path.clone(), total: 0 })
                };
                let end_bridge = Arc::clone(self);
                (
                    source,
                    Box::new(move |ok, n| {
                        let aborted = end_bridge.was_aborted();
                        FtpServerMetrics::add(&metrics.bytes_out, n);
                        if let Some(obs) = &observer {
                            obs.transfer_completed(&path, false, n, ok);
                        }
                        Self::send_transfer_reply(&control, aborted, ok);
                        if let Some(t) = telemetry {
                            t.finish(ok && !aborted, n);
                        }
                    }),
                )
            }
            OutboundTransfer::Listing { source, telemetry } => {
                if bridge.was_aborted() {
                    if let Some(t) = telemetry {
                        t.finish(false, 0);
                    }
                    data.close();
                    return;
                }
                let end_bridge = Arc::clone(self);
                (
                    source,
                    Box::new(move |ok, n| {
                        let aborted = end_bridge.was_aborted();
                        FtpServerMetrics::add(&metrics.bytes_out, n);
                        if let Some(t) = telemetry {
                            t.finish(ok && !aborted, n);
                        }
                        Self::send_transfer_reply(&control, aborted, ok);
                    }),
                )
            }
        };
        self.inner.lock().unwrap().inflight = Some((seq, end));
        // Sent as the data connection has room for it: a block is read on a
        // storage thread only once the one before it has been queued.
        data.with_endpoint(move |ep| {
            storage.send_from(ep, source, move |ep, result| {
                // Every byte is queued by now: a connection that is no longer
                // open has dropped part of what was sent.
                let ok = result.is_ok() && ep.is_open();
                ep.close();
                bridge.outbound_ended(ok, result.unwrap_or(0));
            });
        });
    }
}

/// An upload is not read while more than this many octets wait to be written,
/// and is read again when the writes have caught up to `STOR_BACKLOG_LOW`.
const STOR_BACKLOG_HIGH: usize = 256 * 1024;
const STOR_BACKLOG_LOW: usize = 64 * 1024;

/// Ordered, offloaded write queue for one STOR/APPE/STOU upload (issue
/// #224) — `FtpDataHandler::receive` only ever enqueues; the actual
/// `Write::write_all` calls run on the storage pool, one chunk at a time,
/// in submission order (writes to the same writer must land in order;
/// `StorageExecutor::submit_on` gives no cross-call ordering guarantee on
/// its own) — mirrors `hopf_mqtt::server::publish_spool`'s
/// `SpoolWriteState`/`drain_next_publish_chunk`.
struct StorWriteState {
    /// Taken out by the job that is writing, so that the lock is never held
    /// while the disk is busy.
    writer: Option<Box<dyn Write + Send>>,
    /// NVFS path / observer, duplicated from `FtpDataHandler` so the
    /// storage-pool completion callback (which only ever gets a cloned
    /// `Arc`, never `&FtpDataHandler`) can report per-chunk progress once
    /// each chunk's write has actually landed, not just been received.
    path: String,
    observer: Option<Arc<dyn TransferObserver>>,
    queue: VecDeque<Vec<u8>>,
    /// Octets received and not yet written.
    queued: usize,
    /// The data connection is not being read, as too much is waiting.
    paused: bool,
    /// One write in flight at a time — set while a chunk is submitted to
    /// the storage pool, cleared once its callback lands and the queue is
    /// empty.
    draining: bool,
    /// Set once a write fails — remaining queued chunks are dropped
    /// rather than written after a gap.
    error: bool,
    bytes_written: u64,
    /// Set by [`finish_stor_when_drained`] when the queue isn't already
    /// empty at that point — run once, right here on the storage thread,
    /// the moment the queue actually empties. Carries `(bytes_written,
    /// had_error)` for the caller to decide success/failure.
    on_drained: Option<Box<dyn FnOnce(u64, bool) + Send>>,
}

/// Queue `chunk` for `state`, kicking off the drain if nothing else is
/// already in flight. A no-op once `state` has latched an error, or for
/// an empty chunk (nothing to write). Returns whether so much is now waiting
/// to be written that the connection should not be read until it has been.
fn enqueue_stor_chunk(state: &Arc<Mutex<StorWriteState>>, storage: &Arc<StorageExecutor>, handle: &ConnHandle, chunk: Vec<u8>) -> bool {
    if chunk.is_empty() {
        return false;
    }
    let mut g = state.lock().unwrap();
    if g.error {
        return false;
    }
    g.queued += chunk.len();
    let pause = g.queued > STOR_BACKLOG_HIGH;
    g.paused |= pause;
    g.queue.push_back(chunk);
    let should_start = !g.draining;
    if should_start {
        g.draining = true;
    }
    drop(g);
    if should_start {
        drain_next_stor_chunk(Arc::clone(state), Arc::clone(storage), handle.clone());
    }
    pause
}

/// Drain the next queued chunk (if any) by submitting its write to the
/// storage pool; on completion, either drains the next one, or — once the
/// queue is empty — runs `on_drained` if [`finish_stor_when_drained`] set
/// one while writes were still in flight. Free function (not a method)
/// since it needs to re-invoke itself from inside a `'static` storage
/// callback, which only has cloned `Arc`s/a `ConnHandle`.
fn drain_next_stor_chunk(state: Arc<Mutex<StorWriteState>>, storage: Arc<StorageExecutor>, handle: ConnHandle) {
    let chunk = {
        let mut g = state.lock().unwrap();
        if g.error {
            g.queue.clear();
            g.queued = 0;
            g.writer = None;
            g.draining = false;
            // Nothing more will be written: what still arrives is dropped, so
            // the connection is read to its end.
            if std::mem::take(&mut g.paused) {
                handle.with_endpoint(|ep| ep.resume_read());
            }
            if let Some(cb) = g.on_drained.take() {
                let bytes = g.bytes_written;
                drop(g);
                cb(bytes, true);
            }
            return;
        }
        match g.queue.pop_front() {
            Some(c) => c,
            None => {
                g.draining = false;
                if let Some(cb) = g.on_drained.take() {
                    let bytes = g.bytes_written;
                    drop(g);
                    cb(bytes, false);
                }
                return;
            }
        }
    };
    let op_state = Arc::clone(&state);
    let cb_state = Arc::clone(&state);
    let cb_storage = Arc::clone(&storage);
    let cb_handle = handle.clone();
    storage.submit_on(
        handle,
        move || -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
            let mut w = op_state.lock().unwrap().writer.take().ok_or("writer already closed")?;
            // Flushed after every chunk (not just the last) — simpler than
            // a separate final flush job, and correct for any writer
            // (buffered or not): `std::fs::File::flush` is a no-op, so
            // this costs nothing for the common case.
            let written = w.write_all(&chunk).and_then(|()| w.flush());
            op_state.lock().unwrap().writer = Some(w);
            written?;
            Ok(chunk)
        },
        move |result: Result<Vec<u8>, StorageError>| {
            match result {
                Ok(chunk) => {
                    let mut g = cb_state.lock().unwrap();
                    g.queued = g.queued.saturating_sub(chunk.len());
                    if g.paused && g.queued <= STOR_BACKLOG_LOW {
                        g.paused = false;
                        cb_handle.with_endpoint(|ep| ep.resume_read());
                    }
                    g.bytes_written += chunk.len() as u64;
                    if let Some(obs) = &g.observer {
                        obs.transfer_progress(&g.path, true, &chunk, g.bytes_written);
                    }
                }
                Err(_) => {
                    let mut g = cb_state.lock().unwrap();
                    g.error = true;
                    g.writer = None;
                }
            }
            drain_next_stor_chunk(cb_state, cb_storage, cb_handle);
        },
    );
}

/// Run `on_finished(bytes_written, had_error)` once every queued write for
/// `state` has landed — immediately, inline, if nothing is currently
/// draining; otherwise deferred until the last chunk's completion callback
/// picks it up. Mirrors `hopf_mqtt::server::publish_spool::PendingPublish::finish_when_ready`.
fn finish_stor_when_drained(state: Arc<Mutex<StorWriteState>>, on_finished: Box<dyn FnOnce(u64, bool) + Send>) {
    let mut g = state.lock().unwrap();
    if !g.draining && g.queue.is_empty() {
        let bytes = g.bytes_written;
        let had_error = g.error;
        drop(g);
        on_finished(bytes, had_error);
        return;
    }
    g.on_drained = Some(on_finished);
}

/// Protocol handler for one data connection.
pub struct FtpDataHandler {
    bridge: Arc<DataBridge>,
    /// When true, wait for [`ProtocolHandler::security_established`] before arming.
    expect_tls: bool,
    /// The only peer address this data connection may actually come
    /// from/go to — the control connection's remote IP for PASV/EPSV, or
    /// the PORT/EPRT-supplied dial target for active mode (already
    /// verified against the control peer unless `allow_active_bounce`).
    /// Checked again here, independent of transport, so a PASV listener
    /// never hands transfer data to a third party that merely guessed or
    /// observed the ephemeral port.
    expected_peer: IpAddr,
    armed: bool,
    /// The number [`DataBridge::on_data_connected`] gave this connection, 0
    /// until it arms.
    seq: u64,
    /// This connection's own `ConnHandle`, captured at [`Self::arm`] time —
    /// used (issue #224) to dispatch offloaded STOR chunk writes to the
    /// storage pool. Always `Some` once `receive`/`disconnected` can run
    /// (the reactor only calls them after `connected`/`security_established`,
    /// which always call `arm`).
    data_handle: Option<ConnHandle>,
    storage: Arc<StorageExecutor>,
    stor_state: Option<Arc<Mutex<StorWriteState>>>,
    stor_path: String,
    stor_observer: Option<Arc<dyn TransferObserver>>,
    stor_quota: Option<(Arc<dyn hopf_core::QuotaManager>, String)>,
    stor_ascii: bool,
    stor_denorm: AsciiNewlineDenormalizer,
    stor_telemetry: Option<TransferTelemetry>,
}

impl FtpDataHandler {
    /// Create for an accepted/dialed data socket.
    pub fn new(bridge: Arc<DataBridge>, expect_tls: bool, expected_peer: IpAddr) -> Self {
        let storage = bridge.storage();
        Self {
            bridge,
            expect_tls,
            expected_peer,
            armed: false,
            seq: 0,
            data_handle: None,
            storage,
            stor_state: None,
            stor_path: String::new(),
            stor_observer: None,
            stor_quota: None,
            stor_ascii: false,
            stor_denorm: AsciiNewlineDenormalizer::new(),
            stor_telemetry: None,
        }
    }

    /// Pull in a queued [`StorTransfer`], if one is waiting and we haven't
    /// already got one — the data connection can arm (or start receiving,
    /// for active mode) before the control connection has actually queued
    /// the transfer, so both [`Self::arm`] and
    /// [`ProtocolHandler::receive`](ProtocolHandler) retry this.
    fn take_stor(&mut self) {
        if self.stor_state.is_none() {
            if let Some(t) = self.bridge.take_stor_transfer() {
                self.stor_path = t.path.clone();
                self.stor_observer = t.observer.clone();
                self.stor_quota = t.quota;
                self.stor_ascii = t.ascii;
                self.stor_denorm = AsciiNewlineDenormalizer::new();
                self.stor_telemetry = t.telemetry;
                self.stor_state = Some(Arc::new(Mutex::new(StorWriteState {
                    writer: Some(t.writer),
                    path: t.path,
                    observer: t.observer,
                    queue: VecDeque::new(),
                    queued: 0,
                    paused: false,
                    draining: false,
                    error: false,
                    bytes_written: 0,
                    on_drained: None,
                })));
            }
        }
    }

    fn arm(&mut self, endpoint: &mut dyn Endpoint) {
        if self.armed {
            return;
        }
        match endpoint.remote_addr() {
            Ok(peer) if peer.as_socket_addr().is_some_and(|a| a.ip() == self.expected_peer) => {}
            _ => {
                // Wrong peer (or unknown) — never wire this connection
                // into the transfer, and drop it outright.
                endpoint.close();
                return;
            }
        }
        self.armed = true;
        let handle = endpoint.handle();
        self.data_handle = Some(handle.clone());
        self.seq = self.bridge.on_data_connected(handle);
        self.take_stor();
    }
}

impl ProtocolHandler for FtpDataHandler {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        if !self.expect_tls {
            self.arm(endpoint);
        }
    }

    fn security_established(
        &mut self,
        endpoint: &mut dyn Endpoint,
        _info: &hopf_core::SecurityInfo,
    ) {
        if self.expect_tls {
            self.arm(endpoint);
        }
    }

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            self.take_stor();
            if let Some(state) = &self.stor_state {
                let handle = self.data_handle.clone().expect("receive() only runs after arm()");
                let chunk = if self.stor_ascii {
                    let mut out = Vec::with_capacity(data.len());
                    self.stor_denorm.feed(data, &mut out);
                    out
                } else {
                    data.to_vec()
                };
                // A client that sends faster than the disk writes is held back
                // by flow control, not by memory.
                if enqueue_stor_chunk(state, &self.storage, &handle, chunk) {
                    endpoint.pause_read();
                }
            }
            *data = &[];
        });
    }

    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {
        let seq = self.seq;
        // An upload queued after this connection opened, on which nothing has
        // arrived: an empty file.
        if self.armed && self.bridge.is_current(seq) {
            self.take_stor();
        }
        let Some(state) = self.stor_state.take() else {
            self.bridge.on_data_closed(seq);
            return;
        };
        if self.stor_ascii {
            let mut tail = Vec::new();
            self.stor_denorm.finish(&mut tail);
            if !tail.is_empty() {
                let handle = self.data_handle.clone().expect("disconnected() only runs after arm()");
                enqueue_stor_chunk(&state, &self.storage, &handle, tail);
            }
        }
        let bridge = Arc::clone(&self.bridge);
        let observer = self.stor_observer.clone();
        let path = self.stor_path.clone();
        let quota = self.stor_quota.clone();
        let telemetry = self.stor_telemetry.take();
        finish_stor_when_drained(
            state,
            Box::new(move |bytes_written, had_error| {
                let aborted = bridge.was_aborted();
                let ok = !had_error && !aborted;
                if let Some(obs) = &observer {
                    obs.transfer_completed(&path, true, bytes_written, ok);
                }
                if ok {
                    if let Some((qm, user)) = &quota {
                        qm.record_bytes_added(user, bytes_written);
                    }
                    bridge.stor_complete(bytes_written);
                } else if had_error {
                    bridge.stor_failed();
                }
                if let Some(t) = telemetry {
                    t.finish(ok, bytes_written);
                }
                bridge.on_data_closed(seq);
            }),
        );
    }

    fn error(&mut self, endpoint: &mut dyn Endpoint, _err: &std::io::Error) {
        if let Some(state) = self.stor_state.take() {
            let bytes_written = {
                let mut g = state.lock().unwrap();
                g.error = true;
                g.bytes_written
            };
            if let Some(obs) = &self.stor_observer {
                obs.transfer_completed(&self.stor_path, true, bytes_written, false);
            }
            if let Some(t) = self.stor_telemetry.take() {
                t.finish(false, bytes_written);
            }
            self.bridge.stor_failed();
        }
        endpoint.close();
        self.bridge.on_data_closed(self.seq);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hopf_core::storage::StorageConfig;
    use hopf_core::{SecurityInfo, StartTlsError, TimerHandle, WriteReadyCallback};
    use std::net::SocketAddr;
    use std::time::Duration;

    /// Minimal [`Endpoint`] double that just reports a fixed remote
    /// address and tracks whether [`Endpoint::close`] was called — enough
    /// to drive [`FtpDataHandler::arm`]'s peer check deterministically,
    /// without needing a real socket pair or an actual mismatched-source-IP
    /// network setup (loopback connections from the same test process all
    /// share one source address, so a real end-to-end version of this test
    /// isn't practically constructable without extra platform-specific
    /// socket plumbing).
    struct FakeEndpoint {
        remote: SocketAddr,
        closed: bool,
        security: SecurityInfo,
    }

    impl FakeEndpoint {
        fn new(remote: SocketAddr) -> Self {
            Self {
                remote,
                closed: false,
                security: SecurityInfo::plaintext(),
            }
        }
    }

    impl Endpoint for FakeEndpoint {
        fn write_room(&self) -> usize {
            hopf_core::WRITE_HIGH_WATER
        }
        fn send(&mut self, _data: &[u8]) {}
        fn is_open(&self) -> bool {
            !self.closed
        }
        fn is_closing(&self) -> bool {
            false
        }
        fn close(&mut self) {
            self.closed = true;
        }
        fn local_addr(&self) -> std::io::Result<hopf_core::PeerAddr> {
            Ok(hopf_core::PeerAddr::Inet("127.0.0.1:21".parse().unwrap()))
        }
        fn remote_addr(&self) -> std::io::Result<hopf_core::PeerAddr> {
            Ok(self.remote.into())
        }
        fn security_info(&self) -> &SecurityInfo {
            &self.security
        }
        fn start_tls(&mut self) -> Result<(), StartTlsError> {
            Err(StartTlsError::Unsupported)
        }
        fn pause_read(&mut self) {}
        fn resume_read(&mut self) {}
        fn on_write_ready(&mut self, _callback: Option<WriteReadyCallback>) {}
        fn execute(&self, task: Box<dyn FnOnce() + Send>) {
            task();
        }
        fn schedule_timer(&self, _delay: Duration, _callback: Box<dyn FnOnce() + Send>) -> TimerHandle {
            TimerHandle::from_cancel(|| {})
        }
        fn handle(&self) -> ConnHandle {
            ConnHandle::from_execute(Arc::new(|task| task()))
        }
    }

    fn test_bridge() -> Arc<DataBridge> {
        let storage = Arc::new(StorageExecutor::new(StorageConfig::default()));
        let metrics = FtpServerMetrics::shared();
        DataBridge::new(storage, metrics)
    }

    /// Issue #3 (1): a data connection whose actual peer doesn't match the
    /// control connection's remote address must never be armed — this is
    /// what stops a third party that merely guesses/observes an open PASV
    /// port from reading or injecting transfer data.
    #[test]
    fn arm_rejects_data_connection_from_wrong_peer() {
        let bridge = test_bridge();
        let expected: IpAddr = "10.0.0.1".parse().unwrap();
        let mut handler = FtpDataHandler::new(Arc::clone(&bridge), false, expected);
        let mut ep = FakeEndpoint::new("10.0.0.99:4000".parse().unwrap());

        handler.connected(&mut ep);

        assert!(!handler.armed, "must not arm for a mismatched peer");
        assert!(ep.closed, "must close the connection outright");
    }

    #[test]
    fn arm_accepts_data_connection_from_matching_peer() {
        let bridge = test_bridge();
        let expected: IpAddr = "10.0.0.1".parse().unwrap();
        let mut handler = FtpDataHandler::new(Arc::clone(&bridge), false, expected);
        let mut ep = FakeEndpoint::new("10.0.0.1:4000".parse().unwrap());

        handler.connected(&mut ep);

        assert!(handler.armed, "must arm for a matching peer");
        assert!(!ep.closed);
    }

    /// Same check, but on the TLS-handshake-completion path (PROT P /
    /// `require_tls_for_data`) rather than plain `connected()`.
    #[test]
    fn arm_rejects_wrong_peer_on_security_established_path_too() {
        let bridge = test_bridge();
        let expected: IpAddr = "10.0.0.1".parse().unwrap();
        let mut handler = FtpDataHandler::new(Arc::clone(&bridge), true, expected);
        let mut ep = FakeEndpoint::new("10.0.0.99:4000".parse().unwrap());

        handler.connected(&mut ep); // expect_tls: does nothing yet
        assert!(!handler.armed);
        assert!(!ep.closed);

        handler.security_established(&mut ep, &SecurityInfo::plaintext());
        assert!(!handler.armed, "must not arm for a mismatched peer");
        assert!(ep.closed);
    }

    fn wait_for(mut pred: impl FnMut() -> bool, max_ms: u64) -> bool {
        for _ in 0..(max_ms / 5).max(1) {
            if pred() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        pred()
    }

    #[derive(Default)]
    struct RecordingObserver {
        progress: Mutex<Vec<Vec<u8>>>,
        completed: Mutex<Option<(u64, bool)>>,
    }

    impl TransferObserver for RecordingObserver {
        fn transfer_progress(&self, _path: &str, _upload: bool, data: &[u8], _total: u64) {
            self.progress.lock().unwrap().push(data.to_vec());
        }
        fn transfer_completed(&self, _path: &str, _upload: bool, total: u64, success: bool) {
            *self.completed.lock().unwrap() = Some((total, success));
        }
    }

    /// A `Write` whose `write` call fails starting from its `fail_at_call`th
    /// invocation — lets a test force a write failure partway through an
    /// upload without needing a real full disk.
    struct FailingWriter {
        calls: usize,
        fail_at_call: usize,
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.calls += 1;
            if self.calls >= self.fail_at_call {
                return Err(std::io::Error::other("disk full"));
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Issue #224: STOR chunk writes must land off the reactor thread, in
    /// submission order, across many `receive()` calls — proven by feeding
    /// 20 distinct chunks and checking the resulting file byte-for-byte,
    /// not just "eventually all bytes arrived" (which alone wouldn't catch
    /// a reordering bug).
    #[cfg(feature = "integration")]
    #[test]
    fn stor_writes_land_off_thread_in_order_across_many_chunks() {
        let bridge = test_bridge();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upload.bin");
        let observer = Arc::new(RecordingObserver::default());
        bridge.queue_stor(StorTransfer {
            ascii: false,
            path: "upload.bin".to_string(),
            writer: Box::new(std::fs::File::create(&path).unwrap()),
            observer: Some(Arc::clone(&observer) as Arc<dyn TransferObserver>),
            quota: None,
            telemetry: None,
        });

        let expected: IpAddr = "10.0.0.1".parse().unwrap();
        let mut handler = FtpDataHandler::new(Arc::clone(&bridge), false, expected);
        let mut ep = FakeEndpoint::new("10.0.0.1:4000".parse().unwrap());
        handler.connected(&mut ep);
        assert!(handler.armed);

        let mut expected_bytes = Vec::new();
        for i in 0..20u8 {
            let chunk = vec![i; 500];
            expected_bytes.extend_from_slice(&chunk);
            let mut data: &[u8] = &chunk;
            hopf_core::forward_slice(&mut handler, &mut ep, &mut data);
        }
        handler.disconnected(&mut ep);

        assert!(
            wait_for(
                || std::fs::read(&path).map(|b| b.len()).unwrap_or(0) == expected_bytes.len(),
                3000
            ),
            "all chunks must eventually land on disk"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            expected_bytes,
            "bytes must land in submission order despite being offloaded per chunk"
        );
        assert!(
            wait_for(|| observer.completed.lock().unwrap().is_some(), 3000),
            "transfer_completed must eventually fire"
        );
        assert_eq!(*observer.completed.lock().unwrap(), Some((expected_bytes.len() as u64, true)));
    }

    /// Issue #224 (found while fixing it): a genuine write failure partway
    /// through an upload must be reported as a failure — the old
    /// synchronous code (`let _ = w.write_all(...)`) silently ignored
    /// write errors and would have reported success regardless.
    #[test]
    fn stor_write_failure_is_reported_as_failure_not_silently_dropped() {
        let bridge = test_bridge();
        let observer = Arc::new(RecordingObserver::default());
        bridge.queue_stor(StorTransfer {
            ascii: false,
            path: "upload.bin".to_string(),
            writer: Box::new(FailingWriter { calls: 0, fail_at_call: 2 }),
            observer: Some(Arc::clone(&observer) as Arc<dyn TransferObserver>),
            quota: None,
            telemetry: None,
        });

        let expected: IpAddr = "10.0.0.1".parse().unwrap();
        let mut handler = FtpDataHandler::new(Arc::clone(&bridge), false, expected);
        let mut ep = FakeEndpoint::new("10.0.0.1:4000".parse().unwrap());
        handler.connected(&mut ep);

        // First chunk succeeds (call 1), second chunk fails (call 2).
        let mut first: &[u8] = b"first chunk ok";
        hopf_core::forward_slice(&mut handler, &mut ep, &mut first);
        let mut second: &[u8] = b"second chunk fails";
        hopf_core::forward_slice(&mut handler, &mut ep, &mut second);
        handler.disconnected(&mut ep);

        assert!(
            wait_for(|| observer.completed.lock().unwrap().is_some(), 3000),
            "transfer_completed must eventually fire even on a write failure"
        );
        let (total, success) = observer.completed.lock().unwrap().unwrap();
        assert!(!success, "a real write failure must be reported as failure, not silently as success");
        assert_eq!(total, "first chunk ok".len() as u64, "reported total must reflect only what actually landed");
    }
}

#[cfg(test)]
mod stor_tests {
    use super::*;
    use hopf_core::storage::StorageConfig;
    use hopf_core::testing::Peer;
    use std::sync::Condvar;

    /// A file that takes nothing until it is opened, like a disk that is
    /// slower than the network.
    #[derive(Clone, Default)]
    struct Disk {
        open: Arc<(Mutex<bool>, Condvar)>,
        written: Arc<Mutex<usize>>,
        fails: bool,
    }

    impl Disk {
        fn open(&self) {
            *self.open.0.lock().unwrap() = true;
            self.open.1.notify_all();
        }
    }

    impl Write for Disk {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            // Not for ever: a connection thread that waits for this write
            // would otherwise hang the test instead of failing it.
            let (open, _) = self
                .open
                .1
                .wait_timeout_while(self.open.0.lock().unwrap(), std::time::Duration::from_secs(10), |open| !*open)
                .unwrap();
            if !*open {
                return Err(std::io::Error::other("the disk was never opened"));
            }
            if self.fails {
                return Err(std::io::Error::other("disk full"));
            }
            *self.written.lock().unwrap() += data.len();
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Opens the disk when a test ends, however it ends, so that no storage
    /// thread is left waiting for it.
    struct OpenAtEnd(Disk);

    impl Drop for OpenAtEnd {
        fn drop(&mut self) {
            self.0.open();
        }
    }

    /// What the observer was told at the end: octets and success.
    #[derive(Default)]
    struct Ended(Mutex<Option<(u64, bool)>>);

    impl TransferObserver for Ended {
        fn transfer_completed(&self, _path: &str, _upload: bool, total: u64, success: bool) {
            *self.0.lock().unwrap() = Some((total, success));
        }
    }

    fn upload(disk: &Disk, ended: &Arc<Ended>) -> StorTransfer {
        StorTransfer {
            ascii: false,
            path: "/up".into(),
            writer: Box::new(disk.clone()),
            observer: Some(Arc::clone(ended) as Arc<dyn TransferObserver>),
            quota: None,
            telemetry: None,
        }
    }

    fn bridge() -> Arc<DataBridge> {
        DataBridge::new(
            Arc::new(StorageExecutor::new(StorageConfig::default())),
            FtpServerMetrics::shared(),
        )
    }

    fn data_connection(bridge: &Arc<DataBridge>) -> Peer<FtpDataHandler> {
        let handler = FtpDataHandler::new(Arc::clone(bridge), false, "127.0.0.1".parse().unwrap());
        Peer::connect(handler, |h| {
            h.stor_state.as_ref().is_some_and(|s| s.lock().unwrap().draining)
        })
    }

    /// Waits for what the storage pool is doing to come back.
    fn settle(peer: &mut Peer<FtpDataHandler>, done: impl Fn(&mut Peer<FtpDataHandler>) -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !done(peer) {
            assert!(std::time::Instant::now() < deadline, "the storage pool never answered");
            std::thread::yield_now();
            peer.pump();
        }
    }

    fn send_blocks(peer: &mut Peer<FtpDataHandler>, blocks: usize) {
        for _ in 0..blocks {
            peer.write_and_receive_once(&[b'u'; 64 * 1024]);
        }
    }

    #[test]
    fn an_upload_that_outruns_the_disk_is_held_back() {
        let (bridge, disk, ended) = (bridge(), Disk::default(), Arc::new(Ended::default()));
        bridge.queue_stor(upload(&disk, &ended));
        let mut peer = data_connection(&bridge);
        let _open = OpenAtEnd(disk.clone());

        send_blocks(&mut peer, 4);
        assert!(!peer.is_read_paused(), "a small backlog is taken as it comes");
        send_blocks(&mut peer, 1);
        assert!(peer.is_read_paused(), "more than 256 KiB waiting must hold the client back");

        disk.open();
        settle(&mut peer, |p| !p.is_read_paused());
        peer.disconnect();
        settle(&mut peer, |_| ended.0.lock().unwrap().is_some());
        assert_eq!(*ended.0.lock().unwrap(), Some((5 * 64 * 1024, true)));
        assert_eq!(*disk.written.lock().unwrap(), 5 * 64 * 1024);
    }

    #[test]
    fn a_disk_that_fails_lets_the_client_go_on() {
        let (bridge, ended) = (bridge(), Arc::new(Ended::default()));
        let disk = Disk { fails: true, ..Disk::default() };
        bridge.queue_stor(upload(&disk, &ended));
        let mut peer = data_connection(&bridge);
        let _open = OpenAtEnd(disk.clone());

        send_blocks(&mut peer, 5);
        assert!(peer.is_read_paused());
        disk.open();
        settle(&mut peer, |p| !p.is_read_paused());
        peer.disconnect();
        settle(&mut peer, |_| ended.0.lock().unwrap().is_some());
        assert_eq!(*ended.0.lock().unwrap(), Some((0, false)));
    }

    /// A client in passive mode connects the data channel before it sends STOR,
    /// and an empty file sends nothing on it: the upload is still completed.
    #[test]
    fn an_empty_upload_on_a_connection_that_was_already_open_completes() {
        let (bridge, disk, ended) = (bridge(), Disk::default(), Arc::new(Ended::default()));
        let mut peer = data_connection(&bridge);
        let _open = OpenAtEnd(disk.clone());
        disk.open();
        bridge.queue_stor(upload(&disk, &ended));
        peer.disconnect();
        settle(&mut peer, |_| ended.0.lock().unwrap().is_some());
        assert_eq!(*ended.0.lock().unwrap(), Some((0, true)));
    }
}

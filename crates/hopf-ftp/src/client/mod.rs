// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Async FTP / FTPS client built on the hopf-core [`Runtime`].
//!
//! Create an [`FtpClient`] with the desired host / credentials / timeouts,
//! then call [`FtpClient::connect`] with a [`FtpPipeline`] implementation.
//! The connection and pipeline run asynchronously; completion is signalled
//! via callbacks queued through [`FtpSessionWrite`].
//!
//! # Quick example
//!
//! ```no_run
//! use std::io::{self, Read};
//! use std::sync::Arc;
//! use hopf_core::{Runtime, RuntimeConfig};
//! use hopf_ftp::{FtpClient, FtpGet, MessageReceiveCallback};
//!
//! #[derive(Default)]
//! struct PrintSize(usize);
//! impl MessageReceiveCallback for PrintSize {
//!     fn message_content(&mut self, chunk: &[u8]) -> bool {
//!         self.0 += chunk.len();
//!         true
//!     }
//!     fn end_message(&mut self, result: io::Result<()>) {
//!         println!("{result:?}: {} bytes", self.0);
//!     }
//! }
//!
//! let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
//! FtpClient::new("ftp.example.com")
//!     .credentials("user", "pass")
//!     .connect(&rt, Box::new(FtpGet::new("/file.txt", Box::new(PrintSize::default()))))
//!     .unwrap();
//! ```

mod data;
mod handler;
mod pipeline;

pub mod error;
pub mod reply;

pub use error::{FtpError, FtpResult};
pub use pipeline::{FtpGet, FtpPut};

use std::collections::VecDeque;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use hopf_core::{
    subsystem_log, ConnHandle, LogLevel, ProtocolHandler, Runtime, SharedTlsAcceptor,
    SharedTlsConnector, StorageExecutor, TcpConnectorConfig, UnixConnectorConfig,
};
use hopf_dns::{parse_literal_ip, DnsResolver};

use handler::FtpControlHandler;

// ---------------------------------------------------------------------------
// Abort handle
// ---------------------------------------------------------------------------

/// Handle for aborting an in-flight transfer (RFC 959 §4.1.1 `ABOR`).
///
/// Handed to [`FtpPipeline::start`]; cloneable and safe to call from any
/// thread (e.g. stash it for a UI cancel button or a watchdog timer) — it
/// sends `ABOR` on the control connection regardless of which reactor owns
/// it. The transfer in flight when `ABOR` arrives gets its callback fired
/// with an `Interrupted` error; the pipeline then continues with any
/// remaining queued operations rather than failing outright.
#[derive(Clone)]
pub struct FtpAbortHandle {
    control: ConnHandle,
}

impl FtpAbortHandle {
    pub(crate) fn new(control: ConnHandle) -> Self {
        Self { control }
    }

    /// Send `ABOR` on the control connection.
    pub fn abort(&self) {
        self.control.send(b"ABOR\r\n".to_vec());
    }
}

// ---------------------------------------------------------------------------
// Public callback types
// ---------------------------------------------------------------------------

/// Receiver for a streamed RETR / LIST / NLST transfer.
///
/// Registered once per transfer; driven directly off the data connection as
/// bytes arrive — the transfer's content is never buffered whole to deliver
/// it. Mirrors the same start/content/end shape used by the POP3 and IMAP
/// client `MessageReceiveCallback` traits.
pub trait MessageReceiveCallback: Send {
    /// Called once, before any content.
    fn start_message(&mut self) {}

    /// Called with each chunk of data, in order. Returning `false` closes
    /// the data connection immediately, ending the transfer early.
    fn message_content(&mut self, chunk: &[u8]) -> bool;

    /// Called once the transfer finishes: `Ok(())` on a clean `226`, `Err`
    /// on an I/O error or an `ABOR`.
    fn end_message(&mut self, result: io::Result<()>);
}

/// Writes the content of a STOR / APPE / STOU upload, at the pace the server
/// takes it. It is given to the `ready` callback passed to
/// [`FtpSessionWrite::stor`] and friends, and to the callbacks registered
/// through it, all of which run on the data connection's thread.
///
/// Content that is a [`Read`](std::io::Read), such as a file, is handed to
/// [`Self::send_from`]. Content made some other way is written with
/// [`Self::body_content`], waiting with [`Self::on_writable`] when there is no
/// more room, and ended with [`Self::end_message`].
pub trait FtpStorWriter {
    /// Takes from the front of `data` as much as there is room for, without
    /// copying it. What is left in `data` has not been taken.
    fn body_content(&mut self, data: &mut Bytes);

    /// Runs `callback` once, when there is room for more. It is dropped unrun
    /// if the connection closes first, which the completion callback reports.
    fn on_writable(&mut self, callback: FtpWritable);

    /// The content is complete: the data connection closes once what was
    /// taken has been sent.
    fn end_message(&mut self);

    /// Sends everything `source` has and ends the upload, reading a block on a
    /// storage thread only once the one before it has been queued. If it cannot
    /// be read to the end, the completion callback is given the error. Nothing
    /// else should be written meanwhile.
    fn send_from(&mut self, source: Box<dyn Read + Send>);

    /// A handle to write from elsewhere, for content produced later or on
    /// another thread.
    fn handle(&self) -> FtpStorHandle;
}

/// Callback registered with [`FtpStorWriter::on_writable`].
pub type FtpWritable = Box<dyn FnOnce(&mut dyn FtpStorWriter) + Send>;

/// Reaches the [`FtpStorWriter`] of an upload from any thread.
#[derive(Clone)]
pub struct FtpStorHandle {
    pub(crate) conn: ConnHandle,
    pub(crate) transfer: Arc<Mutex<data::TransferState>>,
    pub(crate) storage: Arc<StorageExecutor>,
}

impl FtpStorHandle {
    /// Runs `write` with the upload's writer on the data connection's thread.
    /// It is dropped unrun if the connection has closed.
    pub fn with_writer(&self, write: impl FnOnce(&mut dyn FtpStorWriter) + Send + 'static) {
        data::with_writer(self.clone(), Box::new(write));
    }
}

/// Callback for STOR / APPE completion.
pub type StorCallback = Box<dyn FnOnce(io::Result<()>) + Send>;
/// Callback for STOU results: the server-assigned filename on success (RFC
/// 959 §4.1.3 — parsed from the `125`/`150` reply text).
pub type StouCallback = Box<dyn FnOnce(io::Result<String>) + Send>;
/// Callback invoked once the data connection is armed and ready to accept
/// upload content, for STOR / APPE / STOU.
pub type StorReady = Box<dyn FnOnce(&mut dyn FtpStorWriter) + Send>;
/// Callback for an arbitrary command's outcome: `Ok(text)` with the
/// success reply's text (e.g. `PWD`'s quoted path), or `Err` on a
/// mismatched/rejected reply code. Registering a callback via
/// [`FtpSessionWrite::command_reply`] makes the mismatch non-fatal — the
/// pipeline decides what to do, instead of the connection failing
/// unconditionally (which is still what plain [`FtpSessionWrite::command`]
/// does, for callers that want that).
pub type CmdCallback = Box<dyn FnOnce(Result<String, FtpError>) + Send>;

// ---------------------------------------------------------------------------
// Op queue (internal)
// ---------------------------------------------------------------------------

/// A queued FTP operation.
pub(crate) enum QueuedOp {
    /// Raw command: send `verb [arg]\r\n`, expect reply code `expect`.
    Command {
        verb: String,
        arg: Option<String>,
        expect: u16,
        /// `None` for [`FtpSessionWrite::command`] (mismatch is fatal);
        /// `Some` for [`FtpSessionWrite::command_reply`] (mismatch is
        /// reported to the callback instead).
        callback: Option<CmdCallback>,
    },
    /// Passive RETR.
    Retr {
        path: String,
        /// RFC 959 §4.1.3 resume offset; sends `REST offset` first.
        offset: Option<u64>,
        receiver: Box<dyn MessageReceiveCallback>,
    },
    /// Passive STOR.
    Stor {
        path: String,
        /// RFC 959 §4.1.3 resume offset; sends `REST offset` first.
        offset: Option<u64>,
        ready: StorReady,
        callback: StorCallback,
    },
    /// Passive LIST.
    List {
        path: Option<String>,
        receiver: Box<dyn MessageReceiveCallback>,
    },
    /// Passive APPE (append to an existing file, or create it).
    Appe {
        path: String,
        ready: StorReady,
        callback: StorCallback,
    },
    /// Passive NLST (name-only listing).
    Nlst {
        path: Option<String>,
        receiver: Box<dyn MessageReceiveCallback>,
    },
    /// Passive STOU (store with a server-assigned unique filename).
    Stou { ready: StorReady, callback: StouCallback },
    /// Send `QUIT` and close.
    Quit,
}

/// Accumulates [`QueuedOp`]s during [`FtpPipeline::start`].
pub(crate) struct OpQueue {
    ops: VecDeque<QueuedOp>,
}

impl OpQueue {
    pub fn new() -> Self {
        Self {
            ops: VecDeque::new(),
        }
    }

    pub fn drain(&mut self) -> VecDeque<QueuedOp> {
        std::mem::take(&mut self.ops)
    }
}

// ---------------------------------------------------------------------------
// Public session-write trait
// ---------------------------------------------------------------------------

/// Interface for queuing FTP operations from a [`FtpPipeline`].
///
/// Passed to [`FtpPipeline::start`]; enqueues ops that are dispatched
/// asynchronously after `start` returns.
pub trait FtpSessionWrite: Send {
    /// Queue `TYPE I` (binary image transfer mode).
    fn type_image(&mut self);
    /// Queue `TYPE A` (ASCII transfer mode).
    fn type_ascii(&mut self);
    /// Queue an arbitrary command expecting reply code `expect` (use `0` for
    /// any `2xx` code). A mismatched/rejected reply fails the whole
    /// pipeline; use [`Self::command_reply`] if the caller wants to handle
    /// that itself, or wants the success reply's text.
    fn command(&mut self, verb: &str, arg: Option<&str>, expect: u16);
    /// Queue an arbitrary command expecting reply code `expect`, with a
    /// callback receiving `Ok(text)` (the success reply's text — e.g.
    /// `PWD`'s quoted path, `SIZE`'s byte count, `SYST`'s system string)
    /// or `Err` on a mismatched/rejected reply. Unlike [`Self::command`],
    /// a mismatch here does *not* fail the pipeline — the callback decides.
    fn command_reply(&mut self, verb: &str, arg: Option<&str>, expect: u16, callback: CmdCallback);
    /// Queue a RETR; `receiver` is driven with the file content as it arrives
    /// on the data connection (passive or active per [`FtpClient`]).
    fn retr(&mut self, path: &str, receiver: Box<dyn MessageReceiveCallback>);
    /// Queue a RETR resuming from `offset` (RFC 959 §4.1.3 — sends
    /// `REST offset`, expecting `350`, before `RETR`).
    fn retr_from(&mut self, path: &str, offset: u64, receiver: Box<dyn MessageReceiveCallback>);
    /// Queue a STOR; `ready` is called once the data connection is
    /// armed with a [`FtpStorWriter`] to push content through, `callback`
    /// receives `Ok(())` on success.
    fn stor(&mut self, path: &str, ready: StorReady, callback: StorCallback);
    /// Queue a STOR resuming from `offset` (RFC 959 §4.1.3 — sends
    /// `REST offset`, expecting `350`, before `STOR`); the content pushed
    /// through the resulting [`FtpStorWriter`] must start at `offset`, not
    /// the whole file.
    fn stor_from(&mut self, path: &str, offset: u64, ready: StorReady, callback: StorCallback);
    /// Queue a LIST; `receiver` is driven with the directory listing
    /// as it arrives.
    fn list(&mut self, path: Option<&str>, receiver: Box<dyn MessageReceiveCallback>);
    /// Queue an APPE (append to `path`, creating it if it doesn't
    /// exist); `ready` is called once the data connection is armed,
    /// `callback` receives `Ok(())` on success.
    fn appe(&mut self, path: &str, ready: StorReady, callback: StorCallback);
    /// Queue an NLST (name-only listing); `receiver` is driven with
    /// the listing as it arrives.
    fn nlst(&mut self, path: Option<&str>, receiver: Box<dyn MessageReceiveCallback>);
    /// Queue a STOU (store with a server-assigned unique filename);
    /// `ready` is called once the data connection is armed, `callback`
    /// receives the assigned filename on success.
    fn stou(&mut self, ready: StorReady, callback: StouCallback);
    /// Queue `QUIT`.
    fn quit(&mut self);
}

impl FtpSessionWrite for OpQueue {
    fn type_image(&mut self) {
        self.ops.push_back(QueuedOp::Command {
            verb: "TYPE".into(),
            arg: Some("I".into()),
            expect: 200,
            callback: None,
        });
    }

    fn type_ascii(&mut self) {
        self.ops.push_back(QueuedOp::Command {
            verb: "TYPE".into(),
            arg: Some("A".into()),
            expect: 200,
            callback: None,
        });
    }

    fn command(&mut self, verb: &str, arg: Option<&str>, expect: u16) {
        self.ops.push_back(QueuedOp::Command {
            verb: verb.to_string(),
            arg: arg.map(|s| s.to_string()),
            expect,
            callback: None,
        });
    }

    fn command_reply(&mut self, verb: &str, arg: Option<&str>, expect: u16, callback: CmdCallback) {
        self.ops.push_back(QueuedOp::Command {
            verb: verb.to_string(),
            arg: arg.map(|s| s.to_string()),
            expect,
            callback: Some(callback),
        });
    }

    fn retr(&mut self, path: &str, receiver: Box<dyn MessageReceiveCallback>) {
        self.ops.push_back(QueuedOp::Retr {
            path: path.to_string(),
            offset: None,
            receiver,
        });
    }

    fn retr_from(&mut self, path: &str, offset: u64, receiver: Box<dyn MessageReceiveCallback>) {
        self.ops.push_back(QueuedOp::Retr {
            path: path.to_string(),
            offset: Some(offset),
            receiver,
        });
    }

    fn stor(&mut self, path: &str, ready: StorReady, callback: StorCallback) {
        self.ops.push_back(QueuedOp::Stor {
            path: path.to_string(),
            offset: None,
            ready,
            callback,
        });
    }

    fn stor_from(&mut self, path: &str, offset: u64, ready: StorReady, callback: StorCallback) {
        self.ops.push_back(QueuedOp::Stor {
            path: path.to_string(),
            offset: Some(offset),
            ready,
            callback,
        });
    }

    fn list(&mut self, path: Option<&str>, receiver: Box<dyn MessageReceiveCallback>) {
        self.ops.push_back(QueuedOp::List {
            path: path.map(|s| s.to_string()),
            receiver,
        });
    }

    fn appe(&mut self, path: &str, ready: StorReady, callback: StorCallback) {
        self.ops.push_back(QueuedOp::Appe {
            path: path.to_string(),
            ready,
            callback,
        });
    }

    fn nlst(&mut self, path: Option<&str>, receiver: Box<dyn MessageReceiveCallback>) {
        self.ops.push_back(QueuedOp::Nlst {
            path: path.map(|s| s.to_string()),
            receiver,
        });
    }

    fn stou(&mut self, ready: StorReady, callback: StouCallback) {
        self.ops.push_back(QueuedOp::Stou { ready, callback });
    }

    fn quit(&mut self) {
        self.ops.push_back(QueuedOp::Quit);
    }
}

// ---------------------------------------------------------------------------
// Public pipeline trait
// ---------------------------------------------------------------------------

/// Drives a complete FTP session from authentication to disconnect.
///
/// Implement this to create custom FTP workflows. The built-in
/// [`FtpGet`] and [`FtpPut`] cover the most common cases.
pub trait FtpPipeline: Send {
    /// Session is authenticated; issue operations via `session`.
    ///
    /// All ops are queued and dispatched asynchronously after this call
    /// returns.  Call `session.quit()` to terminate the session cleanly.
    ///
    /// `abort` can be stashed (it's `Clone` and thread-safe) to cancel an
    /// in-flight transfer later — e.g. from a UI cancel button or a
    /// watchdog timer — via [`FtpAbortHandle::abort`].
    fn start(&mut self, session: &mut dyn FtpSessionWrite, abort: FtpAbortHandle);

    /// All queued operations completed successfully and QUIT was acknowledged.
    fn done(&mut self);

    /// A fatal error occurred during the session.
    fn failed(&mut self, err: FtpError);
}

/// How the client opens the FTP data channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FtpClientDataMode {
    /// Client dials the server (`PASV` / `EPSV`). Default.
    #[default]
    Passive,
    /// Client listens; server dials (`PORT` / `EPRT`).
    Active,
}

// ---------------------------------------------------------------------------
// Timeouts
// ---------------------------------------------------------------------------

/// Per-phase timeouts for an FTP connection.
#[derive(Clone, Debug)]
pub struct FtpClientTimeouts {
    /// DNS resolution budget (ignored for literal IPs).
    pub dns: Duration,
    /// TCP connect handshake budget.
    pub connect: Duration,
    /// Control-channel reply budget per command.
    pub stage: Duration,
    /// Data-transfer budget (RETR / STOR / LIST).
    pub data: Duration,
}

impl Default for FtpClientTimeouts {
    fn default() -> Self {
        Self {
            dns: Duration::from_secs(5),
            connect: Duration::from_secs(30),
            stage: Duration::from_secs(60),
            data: Duration::from_secs(600),
        }
    }
}

// ---------------------------------------------------------------------------
// FtpClient
// ---------------------------------------------------------------------------

/// Async FTP client configuration and dial factory.
///
/// Resolves the host (DNS or literal IP), connects the control channel, and
/// runs the supplied [`FtpPipeline`] asynchronously on a worker reactor.
pub struct FtpClient {
    host: String,
    port: u16,
    unix_path: Option<PathBuf>,
    timeouts: FtpClientTimeouts,
    credentials: Option<(String, String)>,
    data_mode: FtpClientDataMode,
    prefer_epsv: bool,
    prefer_eprt: bool,
    resolver: Option<Arc<DnsResolver>>,
    tls_connector: Option<SharedTlsConnector>,
    tls_server_name: Option<String>,
    /// TLS acceptor for active-mode data connections under `PROT P` (the
    /// client is the TLS server when the peer dials in).
    data_tls_acceptor: Option<SharedTlsAcceptor>,
    implicit_tls: bool,
}

impl FtpClient {
    /// Create a new client targeting `host` (hostname or IP string) on the
    /// default FTP port (21).
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: 21,
            unix_path: None,
            timeouts: FtpClientTimeouts::default(),
            credentials: None,
            data_mode: FtpClientDataMode::Passive,
            prefer_epsv: true,
            prefer_eprt: true,
            resolver: None,
            tls_connector: None,
            tls_server_name: None,
            data_tls_acceptor: None,
            implicit_tls: false,
        }
    }

    /// Create a client that dials the control connection over a UNIX
    /// domain socket instead of TCP/IP — skips DNS entirely. Active-mode
    /// (`PORT`/`EPRT`) data transfers still require a real TCP/IP address
    /// and will fail on a UNIX-domain control connection; passive mode
    /// (`PASV`/`EPSV`) works as long as the server's response gives a
    /// reachable TCP/IP address for the data channel.
    pub fn from_unix_path(path: impl Into<PathBuf>) -> Self {
        Self {
            host: String::new(),
            port: 0,
            unix_path: Some(path.into()),
            timeouts: FtpClientTimeouts::default(),
            credentials: None,
            data_mode: FtpClientDataMode::Passive,
            prefer_epsv: true,
            prefer_eprt: true,
            resolver: None,
            tls_connector: None,
            tls_server_name: None,
            data_tls_acceptor: None,
            implicit_tls: false,
        }
    }

    /// Override the control port (default: 21).
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Set per-phase timeouts.
    pub fn timeouts(mut self, t: FtpClientTimeouts) -> Self {
        self.timeouts = t;
        self
    }

    /// Provide USER / PASS credentials.
    pub fn credentials(mut self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        self.credentials = Some((user.into(), pass.into()));
        self
    }

    /// Use active mode (`PORT`/`EPRT`) instead of passive (`PASV`/`EPSV`).
    ///
    /// Default is passive. Active mode binds an ephemeral local listener and
    /// tells the server to dial it; pair with [`Self::prefer_eprt`] and, for
    /// FTPS `PROT P`, [`Self::data_tls_acceptor`].
    pub fn active_mode(mut self, yes: bool) -> Self {
        self.data_mode = if yes {
            FtpClientDataMode::Active
        } else {
            FtpClientDataMode::Passive
        };
        self
    }

    /// Prefer `EPSV` over `PASV` for passive data connections (default: `true`).
    ///
    /// Ignored when [`Self::active_mode`] is enabled.
    pub fn prefer_epsv(mut self, yes: bool) -> Self {
        self.prefer_epsv = yes;
        self
    }

    /// Prefer `EPRT` over `PORT` for active data connections (default: `true`).
    ///
    /// `PORT` is IPv4-only; set `false` only when talking to servers that lack
    /// `EPRT`. Ignored in passive mode.
    pub fn prefer_eprt(mut self, yes: bool) -> Self {
        self.prefer_eprt = yes;
        self
    }

    /// Use an existing [`DnsResolver`] instead of creating one per connect.
    pub fn resolver(mut self, r: Arc<DnsResolver>) -> Self {
        self.resolver = Some(r);
        self
    }

    /// Configure explicit FTPS (RFC 4217 `AUTH TLS`): connect in plaintext
    /// on the usual port, negotiate TLS on the control channel right after
    /// the welcome banner (before `USER`), then send `PBSZ 0` / `PROT P` so
    /// data connections (`RETR`/`STOR`/`LIST`/…) are protected too.
    pub fn auth_tls(mut self, connector: SharedTlsConnector, server_name: impl Into<String>) -> Self {
        self.tls_connector = Some(connector);
        self.tls_server_name = Some(server_name.into());
        self.implicit_tls = false;
        self
    }

    /// Configure implicit FTPS: TLS from the first byte (typically port
    /// 990 — call [`Self::port`] separately). `PBSZ 0` / `PROT P` are still
    /// sent after the welcome banner to protect data connections.
    pub fn implicit_tls(mut self, connector: SharedTlsConnector, server_name: impl Into<String>) -> Self {
        self.tls_connector = Some(connector);
        self.tls_server_name = Some(server_name.into());
        self.implicit_tls = true;
        self
    }

    /// TLS acceptor for active-mode data channels when `PROT P` is in effect
    /// (the client presents as the TLS server to the dialing peer).
    ///
    /// Required for active-mode FTPS transfers; unused in passive mode
    /// (passive `PROT P` uses the control-channel [`SharedTlsConnector`]).
    pub fn data_tls_acceptor(mut self, acceptor: SharedTlsAcceptor) -> Self {
        self.data_tls_acceptor = Some(acceptor);
        self
    }

    /// Resolve the host, dial the control connection, and run `pipeline`.
    ///
    /// Returns immediately; the connection and pipeline execute asynchronously.
    pub fn connect(self, rt: &Arc<Runtime>, pipeline: Box<dyn FtpPipeline>) -> io::Result<()> {
        let host = self.host.clone();
        let port = self.port;
        let connect_timeout = Some(self.timeouts.connect);

        // Wrap the pipeline in Arc<Mutex<Option<_>>> so the Fn factory closure
        // can hand it off exactly once.
        let pipeline_cell: Arc<Mutex<Option<Box<dyn FtpPipeline>>>> =
            Arc::new(Mutex::new(Some(pipeline)));

        let creds = self.credentials.clone();
        let data_mode = self.data_mode;
        let prefer_epsv = self.prefer_epsv;
        let prefer_eprt = self.prefer_eprt;
        let timeouts = self.timeouts.clone();
        let rt2 = Arc::clone(rt);
        let tls_connector = self.tls_connector.clone();
        let tls_server_name = self.tls_server_name.clone();
        let data_tls_acceptor = self.data_tls_acceptor.clone();
        let implicit_tls = self.implicit_tls;

        let make_handler: Arc<dyn Fn() -> Box<dyn ProtocolHandler> + Send + Sync> = {
            let rt3 = Arc::clone(&rt2);
            let tls_connector = tls_connector.clone();
            let tls_server_name = tls_server_name.clone();
            let data_tls_acceptor = data_tls_acceptor.clone();
            Arc::new(move || {
                let pl = pipeline_cell
                    .lock()
                    .unwrap()
                    .take()
                    .expect("FtpClient handler factory called more than once");
                Box::new(FtpControlHandler::new(
                    creds.clone(),
                    data_mode,
                    prefer_epsv,
                    prefer_eprt,
                    timeouts.clone(),
                    Arc::clone(&rt3),
                    pl,
                    tls_connector.clone(),
                    tls_server_name.clone(),
                    data_tls_acceptor.clone(),
                    implicit_tls,
                )) as Box<dyn ProtocolHandler>
            })
        };

        if let Some(path) = self.unix_path.clone() {
            let mh2 = Arc::clone(&make_handler);
            let mut cfg = UnixConnectorConfig::new(path, move || mh2()).connect_timeout(connect_timeout);
            if implicit_tls {
                if let (Some(c), Some(n)) = (tls_connector.clone(), tls_server_name.clone()) {
                    cfg = cfg.with_tls(c, n);
                }
            }
            return rt2.connect_unix(cfg);
        }

        let dial = {
            let rt3 = Arc::clone(&rt2);
            let mh = Arc::clone(&make_handler);
            let tls_connector = tls_connector.clone();
            let tls_server_name = tls_server_name.clone();
            move |addr: SocketAddr| -> io::Result<()> {
                let mh2 = Arc::clone(&mh);
                let mut cfg = TcpConnectorConfig::new(addr, move || mh2())
                    .connect_timeout(connect_timeout);
                if implicit_tls {
                    if let (Some(c), Some(n)) = (tls_connector.clone(), tls_server_name.clone()) {
                        cfg = cfg.with_tls(c, n);
                    }
                }
                rt3.connect(cfg)
            }
        };

        // Literal IP skips DNS.
        if let Some(addr) = resolve_literal(&host, port) {
            return dial(addr);
        }

        // Hostname → async DNS.
        let res = match self.resolver {
            Some(r) => r,
            None => Arc::new(DnsResolver::for_runtime(rt)?),
        };

        let host_for_err = host.clone();
        res.resolve(
            &host,
            port,
            Box::new(move |result| {
                let addrs = match result {
                    Ok(a) => a,
                    Err(e) => {
                        subsystem_log(
                            LogLevel::Warn,
                            "hopf-ftp",
                            "ftp.dns.error",
                            format!("DNS error for {host_for_err}: {e}"),
                        );
                        return;
                    }
                };
                if let Some(addr) = addrs.into_iter().next() {
                    if let Err(e) = dial(addr) {
                        subsystem_log(
                            LogLevel::Warn,
                            "hopf-ftp",
                            "ftp.connect.error",
                            format!("connect error: {e}"),
                        );
                    }
                }
            }),
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

fn resolve_literal(host: &str, port: u16) -> Option<SocketAddr> {
    if let Ok(addr) = host.parse::<SocketAddr>() {
        return Some(addr);
    }
    parse_literal_ip(host).map(|ip| SocketAddr::new(ip, port))
}

// ---------------------------------------------------------------------------
// Unit tests (kept from the blocking client)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod session_tests;

#[cfg(test)]
mod tests {
    use super::reply::{format_eprt_arg, format_port_arg, parse_epsv_port, parse_pasv_addr, parse_pwd_path};

    #[test]
    fn parse_pasv() {
        let a = parse_pasv_addr("Entering Passive Mode (192,168,1,2,4,5)").unwrap();
        assert_eq!(a, "192.168.1.2:1029".parse().unwrap());
    }

    #[test]
    fn parse_epsv() {
        assert_eq!(
            parse_epsv_port("Entering Extended Passive Mode (|||2121|)").unwrap(),
            2121
        );
    }

    #[test]
    fn parse_pwd() {
        assert_eq!(
            parse_pwd_path("\"/tmp\" is current directory").as_deref(),
            Some("/tmp")
        );
    }

    #[test]
    fn format_port_round_trips_through_pasv_parser_shape() {
        let addr = "192.168.1.2:1029".parse().unwrap();
        let arg = format_port_arg(addr).unwrap();
        assert_eq!(arg, "192,168,1,2,4,5");
        assert!(format_port_arg("[::1]:2121".parse().unwrap()).is_none());
    }

    #[test]
    fn format_eprt_v4_and_v6() {
        assert_eq!(
            format_eprt_arg("127.0.0.1:65000".parse().unwrap()),
            "|1|127.0.0.1|65000|"
        );
        assert_eq!(
            format_eprt_arg("[::1]:2121".parse().unwrap()),
            "|2|::1|2121|"
        );
    }
}

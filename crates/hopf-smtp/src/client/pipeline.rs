// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! `SmtpSend` — auto-pilot delivery pipeline.
//!
//! Drives: greeting → EHLO → (STARTTLS) → (AUTH) → MAIL FROM → RCPT TO(s) →
//! DATA or BDAT → message body → QUIT.
//!
//! Users supply the envelope and message at construction; optional hook
//! closures allow overriding any step.

use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use hopf_auth::{create_client, SaslClient, SaslClientStep, SaslMechanism};
use hopf_core::{Endpoint, Feed, FeedReader, Runtime, StorageError};

use crate::{BodyType, DsnRecipientParams};

use super::handlers::{SmtpClientDriver, SmtpClientHandlerFactory};
use super::state::{
    MailFromParams, SmtpCapabilities, SmtpClientAuthExchange, SmtpClientEnvelope,
    SmtpClientHello, SmtpClientMessageData, SmtpClientPostTls, SmtpClientSession,
};
use super::DotStuffer;

/// Where [`SmtpSend`] reads the message body from.
#[derive(Default)]
enum MessageSource {
    /// No content at all (a genuinely empty message).
    #[default]
    Empty,
    /// Streamed off disk in bounded chunks at DATA/BDAT time — the message is
    /// never held whole in memory by the client (see [`SmtpSend::message_file`]).
    File(PathBuf),
    /// Open file handle while streaming BDAT / DATA chunks.
    Reading(File),
    /// Pulled from a caller-supplied source one chunk at a time —
    /// `None` signals end of message. Never buffers more than one chunk
    /// at a time (see [`SmtpSend::message_with`]).
    Chunks(Box<dyn FnMut() -> Option<Vec<u8>> + Send>),
}


/// Why an [`SmtpSend`] attempt ended (issue #344) — set via
/// [`SmtpSend::on_result`] for callers that need to decide whether the
/// failure is worth retrying. [`SmtpSend::on_complete`]'s plain `bool`
/// collapses all of this to success/failure and stays unaffected by
/// whether `on_result` is also set.
#[derive(Debug, Clone)]
pub enum SmtpSendOutcome {
    /// The message was accepted for delivery.
    Delivered,
    /// The remote server rejected the message with an explicit SMTP reply
    /// code.
    Rejected {
        /// The SMTP reply code (e.g. 550, 452).
        code: u16,
        /// The reply's text.
        message: String,
    },
    /// The attempt ended with no explicit reply code to classify: a
    /// connection failure, a protocol-level desync, TLS/AUTH failure
    /// before any MAIL/RCPT/DATA reply, or similar.
    Failed(String),
}

/// What became of one envelope recipient (see [`SmtpSend::on_recipients`]).
#[derive(Debug, Clone)]
pub struct RecipientOutcome {
    /// The recipient address as given to [`SmtpSend::rcpt_to`].
    pub recipient: String,
    /// [`SmtpSendOutcome::Delivered`] when the server took the message for
    /// this recipient; [`SmtpSendOutcome::Rejected`] with the reply that
    /// refused it (at `RCPT TO`, or, for a recipient the server had
    /// accepted, at the end of the transaction); [`SmtpSendOutcome::Failed`]
    /// when the attempt ended with no reply to classify.
    pub outcome: SmtpSendOutcome,
}

/// Result of an offloaded DATA/BDAT chunk read (issue #184), stashed by
/// the storage callback for [`SmtpSendDriver::resume_pending_data`] to
/// apply once back on the reactor thread (see
/// [`super::handlers::SmtpClientDriver::resume_pending_data`]).
enum PendingDataOutcome {
    /// Plain-DATA file source exhausted — call `end_message()`.
    EndMessage,
    /// Next BDAT chunk (or the empty-message `BDAT 0 LAST` case).
    BdatChunk { content: Vec<u8>, last: bool },
    /// The source could not be read in full. Ending the message, in either
    /// form, would have the server accept what it has; closing the
    /// connection makes it discard it.
    Abandon(String),
}

/// The prefix (issue #212) and then the file, opened on the first read, which
/// is on a storage thread.
struct PrefixedFile {
    prefix: Vec<u8>,
    at: usize,
    path: PathBuf,
    file: Option<File>,
}

impl Read for PrefixedFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at < self.prefix.len() {
            let n = buf.len().min(self.prefix.len() - self.at);
            buf[..n].copy_from_slice(&self.prefix[self.at..self.at + n]);
            self.at += n;
            return Ok(n);
        }
        if self.file.is_none() {
            self.file = Some(File::open(&self.path)?);
        }
        match self.file.as_mut() {
            Some(file) => read_some(file, buf),
            None => Ok(0),
        }
    }
}

/// [`DotStuffer`] as a [`Feed`].
struct DotStuffFeed(DotStuffer);

impl Feed for DotStuffFeed {
    fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) {
        self.0.feed(input, out);
    }

    fn finish(&mut self, out: &mut Vec<u8>) {
        self.0.finish(out);
    }
}

/// A caller's chunks on their way to the connection, dot-stuffed.
struct ChunkSend {
    next_chunk: Box<dyn FnMut() -> Option<Vec<u8>> + Send>,
    stuffer: DotStuffer,
}

impl ChunkSend {
    /// Send chunks while the connection has room. `true` if the message has
    /// all been sent; otherwise it goes on from the write-ready callback and
    /// ends the message through `pending_data` when it is done.
    fn run(mut self, ep: &mut dyn Endpoint, state: Arc<Mutex<SmtpSendState>>) -> bool {
        let mut out = Vec::with_capacity(8192);
        loop {
            if ep.write_room() == 0 {
                ep.on_write_ready(Some(Box::new(move |ep| {
                    if self.run(ep, Arc::clone(&state)) {
                        state.lock().unwrap().pending_data = Some(PendingDataOutcome::EndMessage);
                        ep.poke_handler();
                    }
                })));
                return false;
            }
            out.clear();
            match (self.next_chunk)() {
                Some(chunk) => {
                    self.stuffer.feed(&chunk, &mut out);
                    ep.send(&out);
                }
                None => {
                    self.stuffer.finish(&mut out);
                    if !out.is_empty() {
                        ep.send(&out);
                    }
                    return true;
                }
            }
        }
    }
}

/// One read, retried if interrupted; 0 is the end of the file.
fn read_some(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match f.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

// ── SmtpSendState ─────────────────────────────────────────────────────────────

struct SmtpSendState {
    /// EHLO hostname presented to the server.
    hostname: String,
    /// Envelope sender (None = null sender `<>`).
    sender: Option<String>,
    /// MAIL FROM extension parameters (DSN / REQUIRETLS / …).
    mail_params: MailFromParams,
    /// Envelope recipients with optional per-RCPT DSN params.
    recipients: Vec<(String, DsnRecipientParams)>,
    /// Message source (RFC 5322; will be dot-stuffed for DATA, raw for BDAT).
    message: MessageSource,
    /// Small, already-in-memory bytes to send immediately ahead of `message`
    /// when it's a [`MessageSource::File`] (issue #212 — e.g. a relay
    /// prepending extra header lines ahead of a spooled body). Set via
    /// [`SmtpSend::message_file_with_prefix`]; consumed by the same
    /// offloaded read/send as the file itself, so it costs nothing extra
    /// to include. Meaningless (never consulted) for any other source.
    message_prefix: Option<Vec<u8>>,
    /// Lookahead chunk for BDAT LAST detection.
    bdat_lookahead: Option<Vec<u8>>,
    /// Require STARTTLS before sending (skip delivery if unavailable).
    require_starttls: bool,
    /// Upgrade via STARTTLS if the server advertises it, but proceed in
    /// plaintext rather than failing if it doesn't (issue #353) — RFC
    /// 3207/7672's "opportunistic" mode. Ignored when
    /// [`require_starttls`](Self::require_starttls) is also set; that
    /// takes precedence.
    opportunistic_starttls: bool,
    /// AUTH credentials (username/password, driven via the strongest
    /// mechanism the server advertises — see [`SmtpSendDriver::choose_mechanism`]).
    auth: Option<(String, String)>,
    /// The `auth` secret is a bearer token (XOAUTH2 / OAUTHBEARER), not a password.
    auth_bearer: bool,
    /// In-progress SASL exchange, between the `334` challenge and our reply.
    sasl_client: Option<Box<dyn SaslClient>>,
    /// Index of the next recipient to send.
    rcpt_idx: usize,
    /// Count of accepted recipients.
    accepted_rcpts: usize,
    /// PIPELINING group failed (e.g. MAIL rejected); drain replies then quit.
    pipeline_abort: bool,
    /// The MAIL FROM rejection that set `pipeline_abort`, reported once the
    /// pipelined replies have drained.
    pipeline_abort_why: Option<(u16, String)>,
    /// Completion callback.
    on_complete: Option<Box<dyn FnOnce(bool) + Send>>,
    /// Richer completion callback (issue #344) — see [`SmtpSend::on_result`].
    on_result: Option<Box<dyn FnOnce(SmtpSendOutcome) + Send>>,
    /// Set by an offloaded DATA/BDAT chunk read's storage callback (issue
    /// #184); applied by `SmtpSendDriver::resume_pending_data`.
    pending_data: Option<PendingDataOutcome>,
    /// The most recent RCPT TO refusal (recipient, code, text), reported if every
    /// recipient ends up refused so the caller sees the server's reason.
    last_rcpt_rejection: Option<(String, u16, String)>,
    /// Every RCPT TO refusal (recipient, code, text), in the order the
    /// replies arrived, for [`SmtpSend::on_recipients`].
    rcpt_refusals: Vec<(String, u16, String)>,
    /// Per-recipient completion callback — see [`SmtpSend::on_recipients`].
    on_recipients: Option<Box<dyn FnOnce(Vec<RecipientOutcome>) + Send>>,
}

/// The `EHLO` / `HELO` argument: `hostname` as given, or, when it is empty,
/// this connection's own address in RFC 5321 §4.1.3 address-literal form
/// (`[192.0.2.1]`, `[IPv6:2001:db8::1]`) — what a client with no name of
/// its own (a desktop mail client behind NAT) is supposed to send.
pub(crate) fn ehlo_argument(hostname: &str, ep: &dyn Endpoint) -> String {
    let h = hostname.trim();
    if !h.is_empty() {
        return h.to_string();
    }
    match ep.local_addr() {
        Ok(hopf_core::PeerAddr::Inet(std::net::SocketAddr::V4(a))) => format!("[{}]", a.ip()),
        Ok(hopf_core::PeerAddr::Inet(std::net::SocketAddr::V6(a))) => format!("[IPv6:{}]", a.ip()),
        _ => "[127.0.0.1]".to_string(),
    }
}

/// The strongest mechanism an auto-pilot can drive with what it holds —
/// a bare username/password, or (`bearer`) an OAuth 2.0 token — that the
/// server actually advertises. Password auth excludes EXTERNAL
/// (needs a client certificate); a custom driver can still use any of
/// those directly via [`SmtpClientSession::auth`].
pub(crate) fn choose_sasl_mechanism(auth_methods: &[String], bearer: bool) -> Option<SaslMechanism> {
    const PASSWORD: &[SaslMechanism] = &[
        SaslMechanism::ScramSha256,
            SaslMechanism::Plain,
        SaslMechanism::Login,
    ];
    const BEARER: &[SaslMechanism] = &[SaslMechanism::XOauth2, SaslMechanism::OauthBearer];
    let preference = if bearer { BEARER } else { PASSWORD };
    preference
        .iter()
        .copied()
        .find(|m| auth_methods.iter().any(|s| s.eq_ignore_ascii_case(m.name())))
}

/// The failure text when credentials were given but nothing usable was offered.
pub(crate) fn no_mechanism_message(auth_methods: &[String], bearer: bool) -> String {
    let wanted = if bearer { "XOAUTH2 or OAUTHBEARER" } else { "SCRAM-SHA-256, PLAIN or LOGIN" };
    if auth_methods.is_empty() {
        format!("server advertises no AUTH mechanisms ({wanted} needed)")
    } else {
        format!("server advertises no usable AUTH mechanism ({wanted} needed; offered: {})", auth_methods.join(" "))
    }
}

// ── SmtpSend ─────────────────────────────────────────────────────────────────

/// Auto-pilot SMTP delivery pipeline.
///
/// Implements [`SmtpClientHandlerFactory`]; pass to
/// [`crate::client::SmtpClient::connect`].
///
/// # Example
///
/// ```no_run
/// use std::sync::Arc;
/// use hopf_core::{Runtime, RuntimeConfig};
/// use hopf_smtp::SmtpClient;
/// use hopf_smtp::client::SmtpSend;
///
/// let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
/// let mut body = Some(&b"Subject: test\r\n\r\nhello\r\n"[..]);
/// let send = SmtpSend::new("smtp-send.local")
///     .mail_from("from@example.com")
///     .rcpt_to("to@example.com")
///     .message_with(move || body.take().map(|b| b.to_vec()))
///     .on_complete(Box::new(|ok| hopf_core::log_warn("smtp.delivery", format!("delivery: {ok}"))));
/// SmtpClient::new("127.0.0.1", 25)
///     .connect(&rt, Arc::new(send))
///     .unwrap();
/// ```
pub struct SmtpSend(Arc<Mutex<SmtpSendState>>);

impl SmtpSendState {
    /// Each recipient's outcome given how the transaction as a whole ended:
    /// a recipient refused at `RCPT TO` keeps that refusal, any other takes
    /// the transaction's outcome.
    ///
    /// When the sender was refused in a pipelined group, the server answers
    /// the `RCPT TO` commands already in flight with 503; that says nothing
    /// about the recipients, so those refusals are ignored.
    fn recipient_outcomes(&mut self, transaction: &SmtpSendOutcome) -> Vec<RecipientOutcome> {
        let mut refusals = if self.pipeline_abort {
            Vec::new()
        } else {
            std::mem::take(&mut self.rcpt_refusals)
        };
        self.recipients
            .iter()
            .map(|(recipient, _)| {
                let outcome = match refusals.iter().position(|(r, _, _)| r == recipient) {
                    Some(i) => {
                        let (_, code, message) = refusals.remove(i);
                        SmtpSendOutcome::Rejected { code, message }
                    }
                    None => transaction.clone(),
                };
                RecipientOutcome { recipient: recipient.clone(), outcome }
            })
            .collect()
    }
}

impl SmtpSend {
    /// Create a new pipeline. `hostname` is the EHLO identity.
    pub fn new(hostname: impl Into<String>) -> Self {
        SmtpSend(Arc::new(Mutex::new(SmtpSendState {
            hostname: hostname.into(),
            sender: None,
            mail_params: MailFromParams::default(),
            recipients: Vec::new(),
            message: MessageSource::default(),
            message_prefix: None,
            bdat_lookahead: None,
            require_starttls: false,
            opportunistic_starttls: false,
            auth: None,
            auth_bearer: false,
            sasl_client: None,
            rcpt_idx: 0,
            accepted_rcpts: 0,
            pipeline_abort: false,
            pipeline_abort_why: None,
            on_complete: None,
            on_result: None,
            pending_data: None,
            last_rcpt_rejection: None,
            rcpt_refusals: Vec::new(),
            on_recipients: None,
        })))
    }

    /// Set the envelope sender (`MAIL FROM`). Pass empty string for null sender.
    pub fn mail_from(self, sender: impl Into<String>) -> Self {
        let s = sender.into();
        self.0.lock().unwrap().sender = if s.is_empty() { None } else { Some(s) };
        self
    }

    /// Set MAIL FROM extension parameters (SIZE, BODY, REQUIRETLS, RET, ENVID, …).
    pub fn mail_from_params(self, params: MailFromParams) -> Self {
        let require_tls = params.require_tls;
        let mut st = self.0.lock().unwrap();
        st.mail_params = params;
        if require_tls {
            st.require_starttls = true;
        }
        drop(st);
        self
    }

    /// Add an envelope recipient (`RCPT TO`) with default DSN parameters.
    pub fn rcpt_to(self, recipient: impl Into<String>) -> Self {
        self.0
            .lock()
            .unwrap()
            .recipients
            .push((recipient.into(), DsnRecipientParams::default()));
        self
    }

    /// Add an envelope recipient with DSN NOTIFY/ORCPT parameters (RFC 3461).
    pub fn rcpt_to_with(
        self,
        recipient: impl Into<String>,
        params: DsnRecipientParams,
    ) -> Self {
        self.0
            .lock()
            .unwrap()
            .recipients
            .push((recipient.into(), params));
        self
    }

    /// Set envelope recipients, replacing any previously added (default DSN params).
    pub fn recipients(self, recipients: Vec<String>) -> Self {
        self.0.lock().unwrap().recipients = recipients
            .into_iter()
            .map(|r| (r, DsnRecipientParams::default()))
            .collect();
        self
    }

    /// Set envelope recipients with per-recipient DSN parameters.
    pub fn recipients_with(self, recipients: Vec<(String, DsnRecipientParams)>) -> Self {
        self.0.lock().unwrap().recipients = recipients;
        self
    }

    /// Set the message body to genuinely empty content (no `Vec<u8>`
    /// buffering needed — there's nothing to buffer).
    pub fn message_empty(self) -> Self {
        self.0.lock().unwrap().message = MessageSource::Empty;
        self
    }

    /// Set the message body to be pulled from `next_chunk`, called
    /// repeatedly at DATA time until it returns `None` — never more than
    /// one chunk held in memory at a time. Use this for an in-memory or
    /// otherwise caller-controlled source; prefer [`Self::message_file`]
    /// when the content is already staged on disk.
    pub fn message_with(
        self,
        next_chunk: impl FnMut() -> Option<Vec<u8>> + Send + 'static,
    ) -> Self {
        self.0.lock().unwrap().message = MessageSource::Chunks(Box::new(next_chunk));
        self
    }

    /// Set the message body to be streamed from a file at DATA time, in
    /// bounded chunks, rather than held in memory as a `Vec<u8>` — for
    /// senders (like a relay fanning the same message out to several MX
    /// hosts) that already have the message staged on disk and want to
    /// avoid buffering it again per outbound connection.
    pub fn message_file(self, path: impl Into<PathBuf>) -> Self {
        self.0.lock().unwrap().message = MessageSource::File(path.into());
        self
    }

    /// Like [`Self::message_file`], but with `prefix` — small,
    /// already-in-memory bytes (e.g. a relay's extra header lines,
    /// issue #212) — sent immediately ahead of the file's content. The
    /// file itself is still streamed off the reactor thread exactly as
    /// [`Self::message_file`] does (issue #184); `prefix` rides along in
    /// that same offloaded unit of work rather than being read/sent
    /// synchronously on the reactor thread the way a
    /// [`Self::message_with`] closure would be.
    pub fn message_file_with_prefix(self, path: impl Into<PathBuf>, prefix: Vec<u8>) -> Self {
        let mut st = self.0.lock().unwrap();
        st.message = MessageSource::File(path.into());
        st.message_prefix = Some(prefix);
        drop(st);
        self
    }

    /// Require STARTTLS; abort delivery if the server does not support it.
    pub fn require_starttls(self, require: bool) -> Self {
        self.0.lock().unwrap().require_starttls = require;
        self
    }

    /// Upgrade via STARTTLS if the server advertises it, but proceed in
    /// plaintext (rather than aborting) if it doesn't — RFC 3207/7672's
    /// "opportunistic" TLS. Meaningless combined with
    /// [`Self::require_starttls(true)`](Self::require_starttls), which
    /// already upgrades unconditionally when offered and aborts otherwise.
    pub fn opportunistic_starttls(self, enable: bool) -> Self {
        self.0.lock().unwrap().opportunistic_starttls = enable;
        self
    }

    /// Set AUTH PLAIN credentials.
    pub fn auth_plain(self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        let mut st = self.0.lock().unwrap();
        st.auth = Some((user.into(), pass.into()));
        st.auth_bearer = false;
        drop(st);
        self
    }

    /// Authenticate with an OAuth 2.0 bearer token (Gmail, Microsoft 365):
    /// `XOAUTH2` when the server advertises it, else `OAUTHBEARER`. When
    /// credentials are set and the server advertises no mechanism this
    /// pipeline can drive, the send fails with [`SmtpSendOutcome::Failed`]
    /// rather than going ahead unauthenticated.
    pub fn auth_bearer(self, user: impl Into<String>, token: impl Into<String>) -> Self {
        let mut st = self.0.lock().unwrap();
        st.auth = Some((user.into(), token.into()));
        st.auth_bearer = true;
        drop(st);
        self
    }

    /// Register a completion callback: `ok = true` on success, `false` on error.
    pub fn on_complete(self, cb: Box<dyn FnOnce(bool) + Send>) -> Self {
        self.0.lock().unwrap().on_complete = Some(cb);
        self
    }

    /// Register a per-recipient completion callback. It fires once, just
    /// before the [`Self::on_result`] callback, with one entry per
    /// recipient in the order they were added.
    ///
    /// The single [`SmtpSendOutcome`] says how the transaction ended; this
    /// says what that meant for each recipient. The two differ when the
    /// server refuses some recipients at `RCPT TO` and takes the message for
    /// the others: the transaction is [`SmtpSendOutcome::Delivered`], and
    /// the refused recipients are only visible here. A relay needs that to
    /// tell a recipient to retry later (4xx) from one to bounce (5xx).
    pub fn on_recipients(self, cb: Box<dyn FnOnce(Vec<RecipientOutcome>) + Send>) -> Self {
        self.0.lock().unwrap().on_recipients = Some(cb);
        self
    }

    /// Register a richer completion callback (issue #344) carrying the
    /// SMTP reply code when one is available — use this instead of (or
    /// alongside) [`Self::on_complete`] when the caller needs to decide
    /// whether a failure is worth retrying (e.g. [`super::RetryingSend`]).
    /// Both callbacks fire independently if both are set.
    pub fn on_result(self, cb: Box<dyn FnOnce(SmtpSendOutcome) + Send>) -> Self {
        self.0.lock().unwrap().on_result = Some(cb);
        self
    }
}

impl SmtpClientHandlerFactory for SmtpSend {
    fn create(&self, runtime: &Arc<Runtime>) -> Box<dyn SmtpClientDriver> {
        Box::new(SmtpSendDriver {
            state: Arc::clone(&self.0),
            runtime: Arc::clone(runtime),
        })
    }

    /// No connection, no driver: report it the same way a connection-level
    /// failure is reported (retryable, no reply code) so callers waiting
    /// on `on_result` / `on_complete` are not left hanging.
    fn connect_failed(&self, host: &str, error: &std::io::Error) {
        let (on_result, on_complete) = {
            let mut st = self.0.lock().unwrap();
            (st.on_result.take(), st.on_complete.take())
        };
        if let Some(cb) = on_result {
            cb(SmtpSendOutcome::Failed(format!("connect to {host} failed: {error}")));
        }
        if let Some(cb) = on_complete {
            cb(false);
        }
    }
}

// ── SmtpSendDriver ────────────────────────────────────────────────────────────

struct SmtpSendDriver {
    state: Arc<Mutex<SmtpSendState>>,
    runtime: Arc<Runtime>,
}

impl SmtpSendDriver {
    /// Coarse completion — used everywhere a caller only ever distinguished
    /// success from failure. Reported as [`SmtpSendOutcome::Delivered`] /
    /// [`SmtpSendOutcome::Failed`] to any [`SmtpSend::on_result`] callback
    /// too, so a generic failure with no reply code is treated as
    /// retryable there (matching connection-level failures being worth
    /// retrying) rather than silently never reaching that callback at all.
    fn complete(&self, ok: bool) {
        self.finish(if ok {
            SmtpSendOutcome::Delivered
        } else {
            SmtpSendOutcome::Failed(String::new())
        });
    }

    /// Failure with no reply code to classify, but with a reason the caller
    /// can show or log.
    fn fail(&self, reason: impl Into<String>) {
        self.finish(SmtpSendOutcome::Failed(reason.into()));
    }

    /// The pipelined MAIL FROM was rejected: report it with its code now
    /// that the group's replies have drained.
    fn fail_pipelined_mail(&self) {
        let why = self.state.lock().unwrap().pipeline_abort_why.take();
        match why {
            Some((code, message)) => self.complete_rejected(code, &message),
            None => self.fail("MAIL FROM rejected"),
        }
    }

    /// Completion with an explicit SMTP reply code — used at the sites
    /// that actually have one (message-level accept/reject).
    fn complete_rejected(&self, code: u16, message: &str) {
        self.finish(SmtpSendOutcome::Rejected {
            code,
            message: message.to_string(),
        });
    }

    fn finish(&self, outcome: SmtpSendOutcome) {
        let ok = matches!(outcome, SmtpSendOutcome::Delivered);
        let per_recipient = {
            let mut st = self.state.lock().unwrap();
            st.on_recipients.take().map(|cb| (cb, st.recipient_outcomes(&outcome)))
        };
        if let Some((cb, each)) = per_recipient {
            cb(each);
        }
        let on_result = self.state.lock().unwrap().on_result.take();
        if let Some(cb) = on_result {
            cb(outcome);
        }
        let on_complete = self.state.lock().unwrap().on_complete.take();
        if let Some(cb) = on_complete {
            cb(ok);
        }
    }

    /// The strongest mechanism this auto-pilot can drive with a bare
    /// username/password that the server actually advertises. Excludes
    /// OAUTHBEARER (needs a bearer token, not a password) and
    /// EXTERNAL (needs a client certificate) — a custom driver can still
    /// use any of those directly via [`SmtpClientSession::auth`].
    fn choose_mechanism(auth_methods: &[String], bearer: bool) -> Option<SaslMechanism> {
        choose_sasl_mechanism(auth_methods, bearer)
    }

    /// Pull the next body chunk for BDAT, with one-chunk lookahead so the
    /// LAST flag can be set correctly. A file-backed source (issue #184)
    /// offloads its read(s) to the storage pool and resumes asynchronously
    /// via [`Self::resume_pending_data`]; an in-memory source
    /// (`Chunks`/`Empty`) resolves inline as before.
    fn send_next_bdat_chunk(&self, data: &mut dyn SmtpClientMessageData, ep: &mut dyn Endpoint) {
        let mut st = self.state.lock().unwrap();
        if matches!(st.message, MessageSource::File(_) | MessageSource::Reading(_)) {
            // `message_prefix` (issue #212), if still set, is treated as an
            // already-known first chunk exactly like a real BDAT lookahead
            // would be — `offload_bdat_read` sends it as-is (BDAT chunks
            // aren't dot-stuffed) ahead of reading the file.
            let known_current = st.bdat_lookahead.take().or_else(|| st.message_prefix.take());
            drop(st);
            self.offload_bdat_read(ep, known_current);
            return;
        }
        // Only an in-memory source is left, and reading one cannot fail.
        let current = st
            .bdat_lookahead
            .take()
            .or_else(|| Self::read_one_chunk(&mut st.message).unwrap_or_default());
        let Some(cur) = current else {
            // Empty message → BDAT 0 LAST.
            drop(st);
            data.write_bdat_chunk(&[], true);
            return;
        };
        let following = Self::read_one_chunk(&mut st.message).unwrap_or_default();
        match following {
            None => {
                drop(st);
                data.write_bdat_chunk(&cur, true);
            }
            Some(next) => {
                st.bdat_lookahead = Some(next);
                drop(st);
                data.write_bdat_chunk(&cur, false);
            }
        }
    }

    /// Off-reactor counterpart of the tail of [`Self::send_next_bdat_chunk`]
    /// for a file-backed `message` — reads `known_current` (if not already
    /// known from a previous lookahead) plus the one-chunk lookahead, all
    /// on the storage pool, then stashes a [`PendingDataOutcome::BdatChunk`]
    /// and pokes the endpoint so `resume_pending_data` can apply it.
    fn offload_bdat_read(&self, ep: &mut dyn Endpoint, known_current: Option<Vec<u8>>) {
        let handle = ep.handle();
        let handle_for_cb = handle.clone();
        let state = Arc::clone(&self.state);
        let message = std::mem::replace(&mut state.lock().unwrap().message, MessageSource::Empty);
        // (new `message` state, current chunk, following/lookahead chunk).
        type BdatReadResult = (MessageSource, Option<Vec<u8>>, Option<Vec<u8>>);
        self.runtime.storage().submit_on(
            handle,
            move || -> Result<BdatReadResult, Box<dyn std::error::Error + Send + Sync>> {
                let mut message = message;
                let current = match known_current {
                    Some(c) => Some(c),
                    None => Self::read_one_chunk(&mut message)?,
                };
                let Some(cur) = current else {
                    return Ok((message, None, None));
                };
                let following = Self::read_one_chunk(&mut message)?;
                Ok((message, Some(cur), following))
            },
            move |result: Result<BdatReadResult, StorageError>| {
                let mut st = state.lock().unwrap();
                st.pending_data = Some(match result {
                    Ok((message, current, following)) => {
                        st.message = message;
                        st.bdat_lookahead = following.clone();
                        match current {
                            Some(content) => PendingDataOutcome::BdatChunk {
                                content,
                                last: following.is_none(),
                            },
                            // Empty message → BDAT 0 LAST.
                            None => PendingDataOutcome::BdatChunk {
                                content: Vec::new(),
                                last: true,
                            },
                        }
                    }
                    Err(e) => PendingDataOutcome::Abandon(format!("could not read the message: {e}")),
                });
                drop(st);
                handle_for_cb.with_endpoint(|ep| ep.poke_handler());
            },
        );
    }

    /// The next chunk of `message`, or `None` at its end. After an error
    /// the source is spent.
    fn read_one_chunk(message: &mut MessageSource) -> io::Result<Option<Vec<u8>>> {
        match message {
            MessageSource::Empty => Ok(None),
            MessageSource::Chunks(next) => Ok(next()),
            MessageSource::File(_) => {
                let path = match std::mem::replace(message, MessageSource::Empty) {
                    MessageSource::File(p) => p,
                    other => {
                        *message = other;
                        return Ok(None);
                    }
                };
                *message = MessageSource::Reading(File::open(&path)?);
                Self::read_one_chunk(message)
            }
            MessageSource::Reading(f) => {
                let mut buf = [0u8; 8192];
                match read_some(f, &mut buf) {
                    Ok(n) if n > 0 => Ok(Some(buf[..n].to_vec())),
                    end => {
                        *message = MessageSource::Empty;
                        end.map(|_| None)
                    }
                }
            }
        }
    }

    /// Start MAIL FROM, optionally pipelining RCPT(+DATA) when advertised.
    fn begin_mail(&self, session: &mut dyn SmtpClientSession) {
        let mut st = self.state.lock().unwrap();
        let sender = st.sender.clone();
        let params = st.mail_params.clone();
        let mut recipients = st.recipients.clone();
        let pipelining = session.capabilities().pipelining;
        let chunking = session.capabilities().chunking;
        if !session.capabilities().dsn {
            // RFC 3461 §4: NOTIFY / ORCPT may only be sent to a server that
            // advertised DSN; a caller asking for them on another server
            // gets plain RCPT TO rather than a 555 (or a 501) in return.
            for (_, params) in &mut recipients {
                *params = DsnRecipientParams::default();
            }
        }
        if pipelining {
            st.rcpt_idx = recipients.len();
        }
        drop(st);
        // With CHUNKING, defer DATA/BDAT until all RCPT replies arrive.
        let defer_data = chunking;
        session.start_mail(sender.as_deref(), &params, &recipients, defer_data);
    }
}

impl SmtpClientDriver for SmtpSendDriver {
    fn on_greeting(&mut self, hello: &mut dyn SmtpClientHello, ep: &mut dyn Endpoint, esmtp: bool) {
        // RFC 5321 section 4.1.1.1: EHLO first, whatever the banner says (a
        // server may not announce ESMTP in it, yet still offer STARTTLS and
        // AUTH); a server that does not know EHLO is then spoken to with HELO.
        let _ = esmtp;
        let hostname = ehlo_argument(&self.state.lock().unwrap().hostname, ep);
        hello.ehlo(&hostname);
    }

    fn on_service_unavailable(&mut self, ep: &mut dyn Endpoint, message: &str) {
        self.fail(format!("service unavailable: {message}"));
        ep.close();
    }

    fn on_ehlo(
        &mut self,
        session: &mut dyn SmtpClientSession,
        ep: &mut dyn Endpoint,
        caps: &SmtpCapabilities,
    ) {
        let mut st = self.state.lock().unwrap();

        // STARTTLS path (skip if the session is already secure — post-TLS EHLO).
        if !ep.is_secure() {
            if st.require_starttls {
                if caps.starttls {
                    drop(st);
                    session.starttls();
                    return;
                } else {
                    drop(st);
                    // STARTTLS required but not advertised.
                    self.fail("STARTTLS required but the server does not offer it");
                    session.quit();
                    return;
                }
            } else if st.opportunistic_starttls && caps.starttls {
                // Upgrade because it's offered, but this isn't a hard
                // requirement — a server that didn't advertise it falls
                // through to the plaintext path below unremarked.
                drop(st);
                session.starttls();
                return;
            }
        }

        // AUTH path.
        if let Some((user, pass)) = st.auth.clone() {
            let bearer = st.auth_bearer;
            if let Some(mech) = Self::choose_mechanism(&caps.auth_methods, bearer) {
                let mut client = create_client(mech, &user, &pass, None);
                if client.has_initial_response() {
                    if let SaslClientStep::Response(initial) | SaslClientStep::Complete(initial) = client.evaluate(None) {
                        st.sasl_client = Some(client);
                        drop(st);
                        session.auth(mech.name(), Some(&initial));
                        return;
                    }
                } else {
                    st.sasl_client = Some(client);
                    drop(st);
                    session.auth(mech.name(), None);
                    return;
                }
            }
            // Credentials were given, so the caller expects an authenticated
            // submission: going ahead without would at best be refused with
            // a 530 and at worst relay through an open server unnoticed.
            drop(st);
            self.finish(SmtpSendOutcome::Failed(no_mechanism_message(&caps.auth_methods, bearer)));
            session.quit();
            return;
        }

        // Proceed to envelope.
        let params = st.mail_params.clone();
        if params.require_tls && !caps.require_tls {
            drop(st);
            // RFC 8689 §4.2.1: next hop must advertise REQUIRETLS after TLS.
            self.fail("REQUIRETLS requested but the server does not advertise it");
            session.quit();
            return;
        }
        if params.body == Some(BodyType::BinaryMime)
            && (!caps.binary_mime || !caps.chunking)
        {
            drop(st);
            // RFC 3030: BINARYMIME requires CHUNKING.
            self.fail("BINARYMIME requested but the server does not support CHUNKING");
            session.quit();
            return;
        }
        if let (Some(size), max) = (params.size, caps.max_size) {
            if max > 0 && size > max {
                drop(st);
                self.fail(format!("message size {size} exceeds the server limit of {max} octets"));
                session.quit();
                return;
            }
        }
        drop(st);
        self.begin_mail(session);
    }

    fn on_ehlo_not_supported(
        &mut self,
        session: &mut dyn SmtpClientSession,
        _ep: &mut dyn Endpoint,
    ) {
        let hostname = self.state.lock().unwrap().hostname.clone();
        session.helo(&hostname);
    }

    fn on_ehlo_error(&mut self, ep: &mut dyn Endpoint, message: &str) {
        self.fail(format!("EHLO rejected: {message}"));
        ep.close();
    }

    fn on_helo(&mut self, session: &mut dyn SmtpClientSession, _ep: &mut dyn Endpoint) {
        self.begin_mail(session);
    }

    fn on_helo_error(&mut self, ep: &mut dyn Endpoint, message: &str) {
        self.fail(format!("HELO rejected: {message}"));
        ep.close();
    }

    fn on_tls_established(
        &mut self,
        post_tls: &mut dyn SmtpClientPostTls,
        ep: &mut dyn Endpoint,
    ) {
        let hostname = ehlo_argument(&self.state.lock().unwrap().hostname, ep);
        post_tls.ehlo(&hostname);
    }

    fn on_tls_unavailable(
        &mut self,
        session: &mut dyn SmtpClientSession,
        _ep: &mut dyn Endpoint,
    ) {
        // STARTTLS was required — abort.
        self.fail("STARTTLS refused by the server");
        session.quit();
    }

    fn on_tls_error(&mut self, ep: &mut dyn Endpoint, message: &str) {
        self.fail(format!("TLS handshake failed: {message}"));
        ep.close();
    }

    fn on_auth_ok(&mut self, session: &mut dyn SmtpClientSession, _ep: &mut dyn Endpoint) {
        self.begin_mail(session);
    }

    fn on_auth_challenge(
        &mut self,
        exchange: &mut dyn SmtpClientAuthExchange,
        _ep: &mut dyn Endpoint,
        challenge: &[u8],
    ) {
        let mut st = self.state.lock().unwrap();
        let Some(mut client) = st.sasl_client.take() else {
            // No in-progress exchange (e.g. AUTH PLAIN never has a
            // challenge to answer): an unexpected challenge can't be
            // driven — abort.
            drop(st);
            exchange.abort();
            return;
        };
        match client.evaluate(Some(challenge)) {
            SaslClientStep::Response(r) => {
                st.sasl_client = Some(client);
                drop(st);
                exchange.respond(&r);
            }
            SaslClientStep::Complete(r) => {
                // Our last message (SCRAM-SHA-256's client-final), or the
                // empty answer to the server's last data (its `v=`
                // verifier, sent as one more challenge before the 235;
                // RFC 4954 section 4). Keep the client so that challenge
                // finds it.
                st.sasl_client = Some(client);
                drop(st);
                exchange.respond(&r);
            }
            SaslClientStep::Failure => {
                drop(st);
                exchange.abort();
            }
        }
    }

    fn on_auth_failed(
        &mut self,
        session: &mut dyn SmtpClientSession,
        _ep: &mut dyn Endpoint,
        code: u16,
    ) {
        self.complete_rejected(code, "authentication failed");
        session.quit();
    }

    fn on_auth_aborted(&mut self, session: &mut dyn SmtpClientSession, _ep: &mut dyn Endpoint) {
        // PLAIN never issues its own abort — this only fires if the server
        // sent an unexpected challenge, which `on_auth_challenge` answers
        // with `exchange.abort()`. Treat the same as a failed AUTH.
        self.fail("AUTH exchange aborted");
        session.quit();
    }

    fn on_mail_ok(&mut self, envelope: &mut dyn SmtpClientEnvelope, _ep: &mut dyn Endpoint) {
        if envelope.awaiting_more_replies() {
            // PIPELINING: RCPT(+DATA) already queued.
            return;
        }
        // Send first recipient.
        let rcpt = {
            let st = self.state.lock().unwrap();
            st.recipients.first().cloned()
        };
        if let Some((r, params)) = rcpt {
            self.state.lock().unwrap().rcpt_idx = 1;
            envelope.rcpt_to(&r, &params);
        } else {
            // No recipients — abort.
            self.fail("no recipients");
            envelope.rset();
        }
    }

    fn on_mail_rejected(
        &mut self,
        session: &mut dyn SmtpClientSession,
        _ep: &mut dyn Endpoint,
        code: u16,
        message: &str,
    ) {
        if session.awaiting_more_replies() {
            let mut st = self.state.lock().unwrap();
            st.pipeline_abort = true;
            st.pipeline_abort_why = Some((code, message.to_string()));
            return;
        }
        self.complete_rejected(code, message);
        session.quit();
    }

    fn on_rcpt_ok(
        &mut self,
        envelope: &mut dyn SmtpClientEnvelope,
        _ep: &mut dyn Endpoint,
        _recipient: &str,
    ) {
        self.state.lock().unwrap().accepted_rcpts += 1;
        if envelope.awaiting_more_replies() {
            return;
        }
        if self.state.lock().unwrap().pipeline_abort {
            self.fail_pipelined_mail();
            envelope.quit();
            return;
        }
        // Try next recipient or start DATA/BDAT.
        let next = {
            let mut st = self.state.lock().unwrap();
            let idx = st.rcpt_idx;
            st.rcpt_idx += 1;
            st.recipients.get(idx).cloned()
        };
        if let Some((r, params)) = next {
            envelope.rcpt_to(&r, &params);
        } else {
            envelope.start_data();
        }
    }

    fn on_rcpt_rejected(
        &mut self,
        envelope: &mut dyn SmtpClientEnvelope,
        _ep: &mut dyn Endpoint,
        recipient: &str,
        code: u16,
        message: &str,
    ) {
        {
            let mut st = self.state.lock().unwrap();
            st.last_rcpt_rejection = Some((recipient.to_string(), code, message.to_string()));
            st.rcpt_refusals.push((recipient.to_string(), code, message.to_string()));
        }
        if envelope.awaiting_more_replies() {
            return;
        }
        if self.state.lock().unwrap().pipeline_abort {
            self.fail_pipelined_mail();
            envelope.quit();
            return;
        }
        // Try next recipient even if this one was rejected.
        let next = {
            let mut st = self.state.lock().unwrap();
            let idx = st.rcpt_idx;
            st.rcpt_idx += 1;
            st.recipients.get(idx).cloned()
        };
        if let Some((r, params)) = next {
            envelope.rcpt_to(&r, &params);
        } else if envelope.has_accepted_recipients() {
            envelope.start_data();
        } else {
            // All rejected: report the server's own refusal.
            let last = self.state.lock().unwrap().last_rcpt_rejection.take();
            match last {
                Some((rcpt, code, message)) => self.complete_rejected(code, &format!("{rcpt}: {message}")),
                None => self.fail("every recipient was rejected"),
            }
            envelope.rset();
        }
    }

    fn on_ready_for_data(&mut self, data: &mut dyn SmtpClientMessageData, ep: &mut dyn Endpoint) {
        if self.state.lock().unwrap().pipeline_abort {
            // MAIL failed earlier in a pipelined group — close DATA without a body.
            if !data.is_bdat_mode() {
                data.end_message();
            }
            return;
        }
        if data.is_bdat_mode() {
            self.send_next_bdat_chunk(data, ep);
            return;
        }
        let source = std::mem::take(&mut self.state.lock().unwrap().message);
        match source {
            MessageSource::Empty | MessageSource::Reading(_) => {}
            MessageSource::Chunks(next_chunk) => {
                // A caller's chunks go out as the connection has room for
                // them, not all at once: what is not sent yet waits for the
                // write-ready callback, and the message is ended from there.
                let send = ChunkSend { next_chunk, stuffer: DotStuffer::new() };
                let state = Arc::clone(&self.state);
                if send.run(ep, state) {
                    data.end_message();
                }
                return;
            }
            MessageSource::File(path) => {
                // The file is read and dot-stuffed off the reactor thread
                // (issue #184), a block at a time and only once the one
                // before it has been queued (`send_from`), so a slow server
                // is read for slowly, no storage thread waits for it, and a
                // relay fanning one spooled message out to several MX hosts
                // never holds the whole message in memory again per host.
                // `end_message()` needs `data`, which is only reachable via
                // `resume_pending_data`, so it runs there.
                //
                // `message_prefix` (issue #212), if set, is fed through the
                // same stuffer first - its dot-stuffing state must be
                // continuous across the prefix-to-file boundary.
                let prefix = self.state.lock().unwrap().message_prefix.take().unwrap_or_default();
                let source = FeedReader::new(
                    PrefixedFile { prefix, at: 0, path, file: None },
                    DotStuffFeed(DotStuffer::new()),
                );
                let state = Arc::clone(&self.state);
                self.runtime.storage().send_from(ep, source, move |ep, result| {
                    state.lock().unwrap().pending_data = Some(match result {
                        Ok(_) => PendingDataOutcome::EndMessage,
                        Err(e) => PendingDataOutcome::Abandon(format!("could not read the message: {e}")),
                    });
                    ep.poke_handler();
                });
                return;
            }
        }
        data.end_message();
    }

    fn on_bdat_chunk_ok(&mut self, data: &mut dyn SmtpClientMessageData, ep: &mut dyn Endpoint) {
        self.send_next_bdat_chunk(data, ep);
    }

    fn on_data_rejected(
        &mut self,
        envelope: &mut dyn SmtpClientEnvelope,
        _ep: &mut dyn Endpoint,
        code: u16,
        message: &str,
    ) {
        // In a pipelined group the DATA reply is the last to arrive, and when
        // the sender or every recipient was refused it is a 503/554 that only
        // says there is nothing to send. The refusal that caused it is the
        // outcome: a 4xx there must stay a 4xx (RFC 5321 section 4.5.4.1).
        let (abort, refusal) = {
            let mut st = self.state.lock().unwrap();
            let refusal = if st.pipeline_abort || envelope.has_accepted_recipients() {
                None
            } else {
                st.last_rcpt_rejection.take()
            };
            (st.pipeline_abort, refusal)
        };
        if abort {
            self.fail_pipelined_mail();
        } else if let Some((rcpt, code, message)) = refusal {
            self.complete_rejected(code, &format!("{rcpt}: {message}"));
        } else {
            // This one-shot pipeline doesn't retry itself — a caller that
            // wants retry behavior wraps it (see `SmtpSend::on_result` /
            // `super::RetryingSend`, issue #344).
            self.complete_rejected(code, message);
        }
        envelope.quit();
    }

    fn on_message_accepted(
        &mut self,
        session: &mut dyn SmtpClientSession,
        _ep: &mut dyn Endpoint,
        _queue_id: Option<&str>,
    ) {
        self.complete(true);
        session.quit();
    }

    fn on_message_rejected(
        &mut self,
        session: &mut dyn SmtpClientSession,
        _ep: &mut dyn Endpoint,
        code: u16,
        message: &str,
    ) {
        self.complete_rejected(code, message);
        session.quit();
    }

    fn on_rset_ok(&mut self, session: &mut dyn SmtpClientSession, _ep: &mut dyn Endpoint) {
        session.quit();
    }

    // SmtpSend's auto-pilot flow never issues VRFY/EXPN itself, so these
    // callbacks are unreachable in practice — implemented only to satisfy
    // the trait.
    fn on_vrfy_ok(
        &mut self,
        _session: &mut dyn SmtpClientSession,
        _ep: &mut dyn Endpoint,
        _code: u16,
        _text: &str,
    ) {
    }

    fn on_vrfy_failed(
        &mut self,
        _session: &mut dyn SmtpClientSession,
        _ep: &mut dyn Endpoint,
        _code: u16,
        _message: &str,
    ) {
    }

    fn on_expn_ok(
        &mut self,
        _session: &mut dyn SmtpClientSession,
        _ep: &mut dyn Endpoint,
        _members: &[String],
    ) {
    }

    fn on_expn_failed(
        &mut self,
        _session: &mut dyn SmtpClientSession,
        _ep: &mut dyn Endpoint,
        _code: u16,
        _message: &str,
    ) {
    }

    fn on_error(&mut self, ep: &mut dyn Endpoint, err: &io::Error) {
        self.fail(format!("connection error: {err}"));
        ep.close();
    }

    fn on_timeout(&mut self, ep: &mut dyn Endpoint) {
        self.fail("timed out waiting for the server");
        ep.close();
    }

    fn on_disconnected(&mut self, _ep: &mut dyn Endpoint) {
        // Reaching here means the server went away before the dialogue ended
        // (a finished one has already reported, and a result is only ever
        // reported once), so whoever is waiting must hear that it failed.
        self.fail("the server closed the connection before the message was accepted");
    }

    fn resume_pending_data(&mut self, data: &mut dyn SmtpClientMessageData, ep: &mut dyn Endpoint) {
        let outcome = self.state.lock().unwrap().pending_data.take();
        match outcome {
            None => {}
            Some(PendingDataOutcome::EndMessage) => data.end_message(),
            Some(PendingDataOutcome::BdatChunk { content, last }) => {
                data.write_bdat_chunk(&content, last)
            }
            Some(PendingDataOutcome::Abandon(why)) => {
                self.fail(why);
                ep.close();
            }
        }
    }
}

/// Issue #184: plain-DATA and BDAT file-source reads are offloaded to
/// [`hopf_core::StorageExecutor`] rather than read inline on the reactor
/// thread. Drives [`SmtpClientEndpoint`] directly (no real TCP) against a
/// mock [`Endpoint`] whose `handle()` is backed by
/// [`hopf_core::ConnHandleBackend`] — unlike a task-only `ConnHandle`
/// (`from_execute`), this makes the storage callback's `with_endpoint`
/// (and the offloaded op's own `ConnHandle::send`) actually reach the mock,
/// which is what these tests need to observe.
#[cfg(all(test, feature = "integration"))]
mod tests {
    use super::*;
    use crate::client::endpoint::SmtpClientEndpoint;
    use hopf_core::{ConnHandle, ConnHandleBackend, ProtocolHandler, RuntimeConfig, SecurityInfo, StartTlsError, TimerHandle, WriteReadyCallback};
    use std::time::Duration;

    #[derive(Default)]
    struct SharedMockEp {
        sent: Vec<u8>,
        open: bool,
        /// What the client is waiting to write, run by the test as the peer
        /// takes what was sent.
        write_ready: Option<WriteReadyCallback>,
    }

    struct MockEndpoint {
        shared: Arc<Mutex<SharedMockEp>>,
    }

    struct TestBackend {
        shared: Arc<Mutex<SharedMockEp>>,
    }

    impl ConnHandleBackend for TestBackend {
        fn with_endpoint(&self, task: Box<dyn FnOnce(&mut dyn Endpoint) + Send>) {
            let mut ep = MockEndpoint {
                shared: Arc::clone(&self.shared),
            };
            task(&mut ep);
        }
        fn execute(&self, task: Box<dyn FnOnce() + Send>) {
            task();
        }
        fn is_probably_open(&self) -> bool {
            self.shared.lock().unwrap().open
        }
        fn schedule_timer(&self, _delay: Duration, _callback: Box<dyn FnOnce() + Send>) -> TimerHandle {
            TimerHandle::from_cancel(|| {})
        }
    }

    impl Endpoint for MockEndpoint {
        fn write_room(&self) -> usize {
            hopf_core::WRITE_HIGH_WATER
        }
        fn send(&mut self, data: &[u8]) {
            self.shared.lock().unwrap().sent.extend_from_slice(data);
        }
        fn is_open(&self) -> bool {
            self.shared.lock().unwrap().open
        }
        fn is_closing(&self) -> bool {
            false
        }
        fn close(&mut self) {
            self.shared.lock().unwrap().open = false;
        }
        fn local_addr(&self) -> io::Result<hopf_core::PeerAddr> {
            Ok(hopf_core::PeerAddr::Inet("127.0.0.1:25".parse().unwrap()))
        }
        fn remote_addr(&self) -> io::Result<hopf_core::PeerAddr> {
            Ok(hopf_core::PeerAddr::Inet("127.0.0.1:9999".parse().unwrap()))
        }
        fn security_info(&self) -> &SecurityInfo {
            static PLAINTEXT: std::sync::OnceLock<SecurityInfo> = std::sync::OnceLock::new();
            PLAINTEXT.get_or_init(SecurityInfo::plaintext)
        }
        fn start_tls(&mut self) -> Result<(), StartTlsError> {
            Err(StartTlsError::Unsupported)
        }
        fn pause_read(&mut self) {}
        fn resume_read(&mut self) {}
        fn on_write_ready(&mut self, callback: Option<WriteReadyCallback>) {
            self.shared.lock().unwrap().write_ready = callback;
        }
        fn execute(&self, task: Box<dyn FnOnce() + Send>) {
            task();
        }
        fn schedule_timer(
            &self,
            _delay: std::time::Duration,
            _callback: Box<dyn FnOnce() + Send>,
        ) -> TimerHandle {
            TimerHandle::from_cancel(|| {})
        }
        fn handle(&self) -> ConnHandle {
            ConnHandle::from_backend(Arc::new(TestBackend {
                shared: Arc::clone(&self.shared),
            }))
        }
    }

    impl MockEndpoint {
        fn new() -> Self {
            Self {
                shared: Arc::new(Mutex::new(SharedMockEp {
                    sent: Vec::new(),
                    open: true,
                    write_ready: None,
                })),
            }
        }
        fn sent(&self) -> Vec<u8> {
            self.shared.lock().unwrap().sent.clone()
        }
    }

    fn feed(client: &mut SmtpClientEndpoint, ep: &mut MockEndpoint, line: &[u8]) {
        let mut data = line;
        hopf_core::forward_slice(&mut *client, ep, &mut data);
    }

    /// Feed `line`, retrying (to let a poked-but-not-really-poked async
    /// offload — `poke_handler`'s default is a no-op on this mock — apply
    /// once ready) until `sent()` satisfies `ready`.
    fn feed_and_wait_until(
        client: &mut SmtpClientEndpoint,
        ep: &mut MockEndpoint,
        line: &[u8],
        ready: impl Fn(&[u8]) -> bool,
        max_ms: u64,
    ) {
        let mut data = line;
        hopf_core::forward_slice(&mut *client, ep, &mut data);
        for _ in 0..(max_ms / 5).max(1) {
            // The peer takes what was sent, so what waited for room goes on.
            let waiting = ep.shared.lock().unwrap().write_ready.take();
            if let Some(callback) = waiting {
                callback(&mut *ep);
            }
            if ready(&ep.sent()) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            let mut empty: &[u8] = &[];
            hopf_core::forward_slice(&mut *client, ep, &mut empty);
        }
        assert!(ready(&ep.sent()), "condition never satisfied: {:?}", String::from_utf8_lossy(&ep.sent()));
    }

    #[test]
    fn plain_data_file_source_is_offloaded_and_dot_stuffed() {
        let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("msg.eml");
        std::fs::write(&path, b"Subject: hi\r\n\r\n.leading dot\r\nbody\r\n").unwrap();

        let done: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
        let done2 = Arc::clone(&done);
        let send = SmtpSend::new("client.example")
            .mail_from("a@example.com")
            .rcpt_to("b@example.com")
            .message_file(&path)
            .on_complete(Box::new(move |ok| *done2.lock().unwrap() = Some(ok)));

        let mut client = SmtpClientEndpoint::new(
            &send,
            &rt,
            Duration::from_secs(5),
            Duration::from_secs(60),
            None,
            None,
        );
        let mut ep = MockEndpoint::new();

        client.connected(&mut ep);
        feed(&mut client, &mut ep, b"220 test.example ESMTP\r\n");
        feed(&mut client, &mut ep, b"250-test.example\r\n250 OK\r\n"); // EHLO — no PIPELINING/CHUNKING
        feed(&mut client, &mut ep, b"250 OK\r\n"); // MAIL FROM
        feed(&mut client, &mut ep, b"250 OK\r\n"); // RCPT TO
        ep.shared.lock().unwrap().sent.clear();

        // Triggers `on_ready_for_data`, which offloads the file read.
        feed_and_wait_until(
            &mut client,
            &mut ep,
            b"354 Start mail input\r\n",
            |sent| sent.ends_with(b".\r\n"),
            2000,
        );
        let sent = ep.sent();
        // Dot-stuffing must still apply even though the read moved off the
        // reactor thread: the leading dot on its own line is doubled.
        assert!(
            sent.windows(6).any(|w| w == b"..lead"),
            "leading dot must be stuffed: {:?}",
            String::from_utf8_lossy(&sent)
        );
        assert!(sent.ends_with(b".\r\n"), "must end with the DATA terminator");

        feed(&mut client, &mut ep, b"250 2.0.0 Message accepted\r\n");
        assert_eq!(*done.lock().unwrap(), Some(true));
    }

    #[test]
    fn bdat_file_source_is_offloaded_across_multiple_chunks() {
        let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("msg.eml");
        // Larger than the 8192-byte read buffer, so the lookahead logic
        // must offload (at least) two reads across two BDAT chunks.
        let body = vec![b'x'; 9000];
        std::fs::write(&path, &body).unwrap();

        let done: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
        let done2 = Arc::clone(&done);
        let send = SmtpSend::new("client.example")
            .mail_from("a@example.com")
            .rcpt_to("b@example.com")
            .message_file(&path)
            .on_complete(Box::new(move |ok| *done2.lock().unwrap() = Some(ok)));

        let mut client = SmtpClientEndpoint::new(
            &send,
            &rt,
            Duration::from_secs(5),
            Duration::from_secs(60),
            None,
            None,
        );
        let mut ep = MockEndpoint::new();

        client.connected(&mut ep);
        feed(&mut client, &mut ep, b"220 test.example ESMTP\r\n");
        feed(&mut client, &mut ep, b"250-test.example\r\n250 CHUNKING\r\n"); // EHLO — advertise CHUNKING
        feed(&mut client, &mut ep, b"250 OK\r\n"); // MAIL FROM
        ep.shared.lock().unwrap().sent.clear();

        // RCPT TO accepted → `start_data()` enters BDAT mode immediately
        // (no DATA/354 exchange) → `on_ready_for_data` → offloaded read.
        feed_and_wait_until(
            &mut client,
            &mut ep,
            b"250 OK\r\n",
            |sent| sent.starts_with(b"BDAT 8192\r\n") && sent.len() >= b"BDAT 8192\r\n".len() + 8192,
            2000,
        );
        let first = ep.sent();
        assert!(
            first.starts_with(b"BDAT 8192\r\n"),
            "first chunk must be the full 8192-byte read, not LAST: {:?}",
            &first[..first.len().min(40)]
        );
        ep.shared.lock().unwrap().sent.clear();

        // Ack the first chunk → the driver already knows the next 808
        // bytes (from round 1's lookahead read); it offloads one more read
        // to discover EOF and mark this chunk LAST.
        feed_and_wait_until(
            &mut client,
            &mut ep,
            b"250 OK\r\n",
            |sent| sent.starts_with(b"BDAT 808 LAST\r\n"),
            2000,
        );
        let second = ep.sent();
        assert!(
            second.starts_with(b"BDAT 808 LAST\r\n"),
            "second chunk must be the remaining 808 bytes, marked LAST: {:?}",
            &second[..second.len().min(40)]
        );

        feed(&mut client, &mut ep, b"250 2.0.0 Message accepted\r\n");
        assert_eq!(*done.lock().unwrap(), Some(true));
    }

    /// Issue #212: a relay's extra header lines, prepended via
    /// `message_file_with_prefix`, must appear before the (offloaded, dot-
    /// stuffed) file content — and dot-stuffing state must carry
    /// continuously across the prefix→file boundary, proven here by a file
    /// that itself starts with a leading dot.
    #[test]
    fn message_file_with_prefix_prepends_prefix_ahead_of_dot_stuffed_file_content() {
        let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("msg.eml");
        std::fs::write(&path, b".leading dot\r\nbody\r\n").unwrap();
        let prefix = b"X-Relay-Added: yes\r\n".to_vec();

        let done: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
        let done2 = Arc::clone(&done);
        let send = SmtpSend::new("client.example")
            .mail_from("a@example.com")
            .rcpt_to("b@example.com")
            .message_file_with_prefix(&path, prefix.clone())
            .on_complete(Box::new(move |ok| *done2.lock().unwrap() = Some(ok)));

        let mut client = SmtpClientEndpoint::new(
            &send,
            &rt,
            Duration::from_secs(5),
            Duration::from_secs(60),
            None,
            None,
        );
        let mut ep = MockEndpoint::new();

        client.connected(&mut ep);
        feed(&mut client, &mut ep, b"220 test.example ESMTP\r\n");
        feed(&mut client, &mut ep, b"250-test.example\r\n250 OK\r\n"); // EHLO — no PIPELINING/CHUNKING
        feed(&mut client, &mut ep, b"250 OK\r\n"); // MAIL FROM
        feed(&mut client, &mut ep, b"250 OK\r\n"); // RCPT TO
        ep.shared.lock().unwrap().sent.clear();

        feed_and_wait_until(
            &mut client,
            &mut ep,
            b"354 Start mail input\r\n",
            |sent| sent.ends_with(b".\r\n"),
            2000,
        );
        let sent = ep.sent();
        assert!(
            sent.starts_with(&prefix),
            "prefix must be sent first, ahead of the file content: {:?}",
            String::from_utf8_lossy(&sent[..sent.len().min(64)])
        );
        assert!(
            sent.windows(14).any(|w| w == b"\r\n..leading do"),
            "leading dot in the file content (after the prefix) must still be stuffed: {:?}",
            String::from_utf8_lossy(&sent)
        );

        feed(&mut client, &mut ep, b"250 2.0.0 Message accepted\r\n");
        assert_eq!(*done.lock().unwrap(), Some(true));
    }

    /// Issue #212: for BDAT (no dot-stuffing), the prefix must arrive as
    /// its own first chunk, verbatim, ahead of the file's content chunk(s).
    #[test]
    fn message_file_with_prefix_sent_as_first_bdat_chunk() {
        let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("msg.eml");
        std::fs::write(&path, b"body content\r\n").unwrap();
        let prefix = b"X-Relay-Added: yes\r\n".to_vec();

        let done: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
        let done2 = Arc::clone(&done);
        let send = SmtpSend::new("client.example")
            .mail_from("a@example.com")
            .rcpt_to("b@example.com")
            .message_file_with_prefix(&path, prefix.clone())
            .on_complete(Box::new(move |ok| *done2.lock().unwrap() = Some(ok)));

        let mut client = SmtpClientEndpoint::new(
            &send,
            &rt,
            Duration::from_secs(5),
            Duration::from_secs(60),
            None,
            None,
        );
        let mut ep = MockEndpoint::new();

        client.connected(&mut ep);
        feed(&mut client, &mut ep, b"220 test.example ESMTP\r\n");
        feed(&mut client, &mut ep, b"250-test.example\r\n250 CHUNKING\r\n"); // EHLO — advertise CHUNKING
        feed(&mut client, &mut ep, b"250 OK\r\n"); // MAIL FROM
        ep.shared.lock().unwrap().sent.clear();

        let expected_first = format!("BDAT {}\r\n", prefix.len());
        feed_and_wait_until(
            &mut client,
            &mut ep,
            b"250 OK\r\n",
            |sent| sent.starts_with(expected_first.as_bytes()),
            2000,
        );
        let first = ep.sent();
        assert!(
            first.ends_with(&prefix),
            "first BDAT chunk must be exactly the prefix, unstuffed: {:?}",
            String::from_utf8_lossy(&first)
        );
        ep.shared.lock().unwrap().sent.clear();

        feed_and_wait_until(
            &mut client,
            &mut ep,
            b"250 OK\r\n",
            |sent| sent.starts_with(b"BDAT 14 LAST\r\n"),
            2000,
        );
        let second = ep.sent();
        assert!(
            second.ends_with(b"body content\r\n"),
            "second BDAT chunk must be the file content, marked LAST: {:?}",
            String::from_utf8_lossy(&second)
        );

        feed(&mut client, &mut ep, b"250 2.0.0 Message accepted\r\n");
        assert_eq!(*done.lock().unwrap(), Some(true));
    }

    /// Sends a file source that cannot be read in full and returns what went
    /// on the wire, with the outcome.
    fn send_unreadable(path: &std::path::Path, chunking: bool) -> (Vec<u8>, bool, Option<SmtpSendOutcome>) {
        let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
        let outcome: Arc<Mutex<Option<SmtpSendOutcome>>> = Arc::new(Mutex::new(None));
        let outcome2 = Arc::clone(&outcome);
        let send = SmtpSend::new("client.example")
            .mail_from("a@example.com")
            .rcpt_to("b@example.com")
            .message_file(path)
            .on_result(Box::new(move |o| *outcome2.lock().unwrap() = Some(o)));
        let mut client = SmtpClientEndpoint::new(
            &send,
            &rt,
            Duration::from_secs(5),
            Duration::from_secs(60),
            None,
            None,
        );
        let mut ep = MockEndpoint::new();
        client.connected(&mut ep);
        feed(&mut client, &mut ep, b"220 test.example ESMTP\r\n");
        let ehlo: &[u8] = if chunking {
            b"250-test.example\r\n250 CHUNKING\r\n"
        } else {
            b"250 test.example\r\n"
        };
        feed(&mut client, &mut ep, ehlo);
        feed(&mut client, &mut ep, b"250 OK\r\n"); // MAIL FROM
        if !chunking {
            feed(&mut client, &mut ep, b"250 OK\r\n"); // RCPT TO
        }
        ep.shared.lock().unwrap().sent.clear();
        feed(&mut client, &mut ep, if chunking { b"250 OK\r\n" } else { b"354 go\r\n" });
        for _ in 0..400 {
            let sent = ep.sent();
            let ended = sent.ends_with(b".\r\n") || sent.starts_with(b"BDAT");
            if ended || outcome.lock().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
            let waiting = ep.shared.lock().unwrap().write_ready.take();
            if let Some(callback) = waiting {
                callback(&mut ep);
            }
            let mut empty: &[u8] = &[];
            hopf_core::forward_slice(&mut client, &mut ep, &mut empty);
        }
        let open = ep.is_open();
        let got = outcome.lock().unwrap().take();
        (ep.sent(), open, got)
    }

    fn assert_abandoned(path: &std::path::Path, chunking: bool) {
        let (sent, open, outcome) = send_unreadable(path, chunking);
        let sent = String::from_utf8_lossy(&sent).into_owned();
        assert!(!sent.ends_with(".\r\n") && !sent.contains("LAST"), "message was ended: {sent:?}");
        assert!(!open, "only closing the connection keeps the server from taking the message");
        assert!(matches!(outcome, Some(SmtpSendOutcome::Failed(_))), "{outcome:?}");
    }

    #[test]
    fn a_missing_message_file_fails_the_send() {
        let dir = tempfile::tempdir().unwrap();
        assert_abandoned(&dir.path().join("gone.eml"), false);
    }

    #[test]
    fn a_message_file_read_error_fails_the_send() {
        // A directory opens, and then every read of it fails.
        let dir = tempfile::tempdir().unwrap();
        assert_abandoned(dir.path(), false);
    }

    #[test]
    fn a_missing_message_file_fails_a_chunked_send() {
        let dir = tempfile::tempdir().unwrap();
        assert_abandoned(&dir.path().join("gone.eml"), true);
    }

    #[test]
    fn a_message_file_read_error_fails_a_chunked_send() {
        let dir = tempfile::tempdir().unwrap();
        assert_abandoned(dir.path(), true);
    }
}

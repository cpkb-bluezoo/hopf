// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! The commands that read the news (RFC 3977 sections 6 to 8), run on a
//! storage thread against the connection's [`ReaderHandler`].
//!
//! Each puts its answer in an [`Output`]: a status line, and for an article or
//! a listing a source that the rest is read from, a block at a time as the
//! client takes it, so that nothing is ever held whole and no thread waits for
//! a client. A command either fails at once, with a status line, or it has
//! begun a multi-line answer that cannot be taken back, and a failure after
//! that ends the connection.

use std::io::{self, Read};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use base64::Engine;
use hopf_auth::{create_server, CredentialStore, SaslMechanism, SaslServer, SaslServerOptions, SaslServerStep};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hopf_core::{Feed, FeedReader};

use crate::server::codec::{ListKind, NewGroupsSince, NntpCommand, Target, MAX_ARTICLE_NUMBER};
use crate::server::egress::{ArticlePart, NntpDotStuffer};
use crate::server::handler::{HandlerError, Located, NewsgroupInfo, OverviewRecord, PostSink, ReaderHandler};
use crate::server::metrics::NntpServerMetrics;
use crate::server::reply::{self, END};
use crate::server::wildmat::Wildmat;

/// How many article numbers are asked of the handler at a time.
const PAGE: usize = 256;

/// How many groups are asked of the handler at a time.
const GROUP_PAGE: usize = 64;

/// How much of a listing is made before it is given to the connection.
const LINES: usize = 16 * 1024;

/// The connection's [`ReaderHandler`], which a source takes a turn at while it
/// makes a block and at no other time.
pub(crate) type ReaderSlot = Arc<Mutex<Option<Box<dyn ReaderHandler>>>>;

/// A command's answer.
#[derive(Default)]
pub(crate) struct Output {
    /// What is ready now.
    pub head: Vec<u8>,
    /// What follows it, made as it is read.
    pub body: Option<Box<dyn Read + Send>>,
}

impl Output {
    fn write(&mut self, bytes: &[u8]) {
        self.head.extend_from_slice(bytes);
    }
}

fn failed_part_way(error: &dyn std::fmt::Display, what: &str) -> io::Error {
    hopf_core::subsystem_log(
        hopf_core::LogLevel::Error,
        "hopf-nntp",
        "nntp.handler.failed",
        format!("{what} failed part-way: {error}"),
    );
    io::Error::other(format!("{what} failed: {error}"))
}

/// A listing: `step` appends some more lines and says whether there are others
/// to come.
struct Listing<F> {
    reader: ReaderSlot,
    step: F,
    what: &'static str,
    made: Vec<u8>,
    taken: usize,
    ended: bool,
}

impl<F> Listing<F>
where
    F: FnMut(&mut dyn ReaderHandler, &mut Vec<u8>) -> Result<bool, HandlerError> + Send + 'static,
{
    fn source(reader: &ReaderSlot, what: &'static str, step: F) -> Option<Box<dyn Read + Send>> {
        Some(Box::new(Self { reader: Arc::clone(reader), step, what, made: Vec::new(), taken: 0, ended: false }))
    }
}

impl<F> Read for Listing<F>
where
    F: FnMut(&mut dyn ReaderHandler, &mut Vec<u8>) -> Result<bool, HandlerError> + Send,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.taken == self.made.len() && !self.ended {
            self.made.clear();
            self.taken = 0;
            let mut reader = self.reader.lock().unwrap_or_else(|e| e.into_inner());
            let Some(handler) = reader.as_mut() else {
                return Err(io::Error::other("the connection has ended"));
            };
            let more = (self.step)(handler.as_mut(), &mut self.made).map_err(|e| failed_part_way(&e, self.what))?;
            if !more {
                self.made.extend_from_slice(END);
                self.ended = true;
            }
        }
        let n = buf.len().min(self.made.len() - self.taken);
        buf[..n].copy_from_slice(&self.made[self.taken..self.taken + n]);
        self.taken += n;
        Ok(n)
    }
}

/// An article as it is sent.
struct Stuffing {
    stuffer: NntpDotStuffer,
    metrics: Arc<NntpServerMetrics>,
}

impl Feed for Stuffing {
    fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) {
        self.stuffer.feed(input, out);
    }

    fn finish(&mut self, out: &mut Vec<u8>) {
        self.stuffer.finish(out);
        self.metrics.articles_retrieved.fetch_add(1, Ordering::Relaxed);
    }

    fn done(&self) -> bool {
        self.stuffer.is_complete()
    }
}

/// An article whose reading is logged if it fails.
struct ArticleSource(Box<dyn Read + Send>);

impl Read for ArticleSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(|e| match e.kind() {
            io::ErrorKind::Interrupted => e,
            _ => failed_part_way(&e, "article read"),
        })
    }
}

/// What the connection has selected.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SessionState {
    /// The selected newsgroup.
    pub group: Option<String>,
    /// The current article number.
    pub current: Option<u32>,
}

/// How a command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JobEnd {
    /// The connection carries on.
    Continue,
    /// The answer could not be finished, or could not be delivered: the
    /// connection must be closed.
    Fatal,
    /// `340` was sent: the client's article follows.
    PostData,
    /// The client is authenticated.
    AuthOk,
    /// The credentials were refused.
    AuthFailed,
    /// A `383` was sent: the client's next line is its response.
    SaslContinue,
}

/// Does `command` run against the handler (and so on the storage pool)?
pub(crate) fn needs_handler(command: &NntpCommand) -> bool {
    matches!(
        command,
        NntpCommand::Group(_)
            | NntpCommand::ListGroup(..)
            | NntpCommand::Last
            | NntpCommand::Next
            | NntpCommand::Article(_)
            | NntpCommand::Head(_)
            | NntpCommand::Body(_)
            | NntpCommand::Stat(_)
            | NntpCommand::List(_)
            | NntpCommand::NewGroups(_)
            | NntpCommand::Over(_)
            | NntpCommand::Hdr(..)
            | NntpCommand::Post
    )
}

fn say(out: &mut Output, code: u16, text: &str) {
    out.write(&reply::status(code, text))
}

/// Says one line, and the connection carries on.
fn answer(out: &mut Output, code: u16, text: &str) -> JobEnd {
    say(out, code, text);
    JobEnd::Continue
}

fn fault(out: &mut Output, error: &HandlerError, what: &str) -> JobEnd {
    hopf_core::subsystem_log(
        hopf_core::LogLevel::Error,
        "hopf-nntp",
        "nntp.handler.failed",
        format!("{what} failed: {error}"),
    );
    answer(out, 403, "Internal fault or problem preventing action being taken")
}

/// Runs `command`.
pub(crate) fn run(
    command: &NntpCommand,
    slot: &ReaderSlot,
    session: &mut SessionState,
    out: &mut Output,
    metrics: &Arc<NntpServerMetrics>,
) -> JobEnd {
    let mut reader = slot.lock().unwrap_or_else(|e| e.into_inner());
    let Some(handler) = reader.as_mut() else { return JobEnd::Fatal };
    let handler = handler.as_mut();
    match command {
        NntpCommand::Group(name) => group(handler, session, out, name),
        NntpCommand::ListGroup(name, range) => list_group(slot, handler, session, out, name.as_deref(), range.as_ref()),
        NntpCommand::Last => step(handler, session, out, false),
        NntpCommand::Next => step(handler, session, out, true),
        NntpCommand::Article(t) => article(handler, session, out, metrics, t, ArticlePart::Full),
        NntpCommand::Head(t) => article(handler, session, out, metrics, t, ArticlePart::Head),
        NntpCommand::Body(t) => article(handler, session, out, metrics, t, ArticlePart::Body),
        NntpCommand::Stat(t) => stat(handler, session, out, t),
        NntpCommand::List(kind) => list(slot, out, kind),
        NntpCommand::NewGroups(since) => new_groups(slot, out, since),
        NntpCommand::Over(t) => over(slot, handler, session, out, t),
        NntpCommand::Hdr(field, t) => hdr(slot, handler, session, out, field, t),
        // Not commands for the handler; the connection answers these itself.
        _ => answer(out, 500, "Unknown command"),
    }
}

// ---- AUTHINFO ----

/// What authentication has established on a connection.
#[derive(Default)]
pub(crate) struct AuthState {
    /// Who the client is, once it has proved it.
    pub user: Option<String>,
    /// An exchange in progress, between a `383` and the response to it.
    pub sasl: Option<Box<dyn SaslServer>>,
}

/// How a SASL exchange begins or goes on.
pub(crate) enum SaslStep {
    /// `AUTHINFO SASL mechanism [initial-response]`.
    Begin {
        mechanism: SaslMechanism,
        initial_response: Option<Vec<u8>>,
        peer_certificate: Option<String>,
    },
    /// The client's response to a challenge.
    Respond(Vec<u8>),
}

fn encode(data: &[u8]) -> String {
    if data.is_empty() {
        "=".to_string()
    } else {
        base64::engine::general_purpose::STANDARD.encode(data)
    }
}

/// The client is who it says: asks the handler whether it will serve it, and
/// answers.
fn authenticated(
    handler: &mut dyn ReaderHandler,
    auth: &Mutex<AuthState>,
    username: &str,
    final_message: Option<&[u8]>,
    out: &mut Output,
) -> JobEnd {
    match handler.authorize(username) {
        Ok(()) => {
            auth.lock().unwrap_or_else(|e| e.into_inner()).user = Some(username.to_string());
            match final_message.filter(|m| !m.is_empty()) {
                Some(data) => say(out, 283, &encode(data)),
                None => say(out, 281, "Authentication accepted"),
            }
            JobEnd::AuthOk
        }
        Err(HandlerError::Refused(text)) => {
            say(out, 481, &text);
            JobEnd::AuthFailed
        }
        Err(e) => fault(out, &e, "authorization"),
    }
}

fn refused(out: &mut Output) -> JobEnd {
    say(out, 481, "Authentication failed/rejected");
    JobEnd::AuthFailed
}

/// `AUTHINFO PASS`: checks the password.
pub(crate) fn auth_password(
    handler: &mut dyn ReaderHandler,
    store: &Arc<dyn CredentialStore>,
    auth: &Mutex<AuthState>,
    user: &str,
    password: &str,
    out: &mut Output,
) -> JobEnd {
    if store.password_match(user, password) {
        authenticated(handler, auth, user, None, out)
    } else {
        refused(out)
    }
}

/// Runs one step of a SASL mechanism and waits for its answer: a mechanism may
/// complete inline, or hand off to something that does not.
fn run_step(server: &mut dyn SaslServer, response: Option<&[u8]>) -> Option<SaslServerStep> {
    let (tx, rx) = std::sync::mpsc::channel();
    server.step(response, Box::new(move |step| {
        let _ = tx.send(step);
    }));
    rx.recv().ok()
}

/// `AUTHINFO SASL`, and the lines that follow it.
pub(crate) fn auth_sasl(
    handler: &mut dyn ReaderHandler,
    store: &Arc<dyn CredentialStore>,
    auth: &Mutex<AuthState>,
    step: SaslStep,
    out: &mut Output,
) -> JobEnd {
    let (mut server, response, first) = match step {
        SaslStep::Begin { mechanism, initial_response, peer_certificate } => {
            let server = create_server(
                mechanism,
                Arc::clone(store),
                SaslServerOptions { peer_certificate, channel_binding: None },
            );
            if server.server_first() && initial_response.is_some() {
                // A mechanism that speaks first has no use for an initial response.
                say(out, 482, "SASL protocol error");
                return JobEnd::AuthFailed;
            }
            if !server.server_first() && initial_response.is_none() {
                // The client speaks first, and has not: ask it to (RFC 4422).
                auth.lock().unwrap_or_else(|e| e.into_inner()).sasl = Some(server);
                say(out, 383, "=");
                return JobEnd::SaslContinue;
            }
            let first = server.server_first();
            (server, initial_response, first)
        }
        SaslStep::Respond(response) => {
            let server = auth.lock().unwrap_or_else(|e| e.into_inner()).sasl.take();
            let Some(server) = server else {
                return answer(out, 482, "SASL protocol error");
            };
            (server, Some(response), false)
        }
    };
    let result = run_step(server.as_mut(), response.as_deref());
    match result {
        Some(SaslServerStep::Challenge(c)) => {
            auth.lock().unwrap_or_else(|e| e.into_inner()).sasl = Some(server);
            say(out, 383, &encode(&c));
            JobEnd::SaslContinue
        }
        // A mechanism that completes before the client has said anything has
        // authenticated nobody.
        Some(SaslServerStep::Complete { username, final_message }) if !first => {
            authenticated(handler, auth, &username, final_message.as_deref(), out)
        }
        Some(SaslServerStep::Complete { .. }) | Some(SaslServerStep::Failure) | None => refused(out),
    }
}

// ---- POST ----

/// Where a post in progress is kept between the pieces of it.
pub(crate) struct PostSlot {
    pub sink: Mutex<Option<Box<dyn PostSink>>>,
    /// Why the article is being refused, for the `441`, once it has been.
    pub error: Mutex<Option<String>>,
}

impl PostSlot {
    pub(crate) fn new() -> Self {
        Self { sink: Mutex::new(None), error: Mutex::new(None) }
    }

    /// Lets go of a post that was abandoned.
    pub(crate) fn abandon(&self) {
        let sink = self.sink.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(sink) = sink {
            sink.abort();
        }
    }

    fn refuse(&self, error: &HandlerError) {
        let text = match error {
            HandlerError::Refused(text) => text.clone(),
            other => {
                hopf_core::subsystem_log(
                    hopf_core::LogLevel::Error,
                    "hopf-nntp",
                    "nntp.post.failed",
                    format!("a post failed: {other}"),
                );
                "Posting failed".to_string()
            }
        };
        *self.error.lock().unwrap_or_else(|e| e.into_inner()) = Some(text);
    }
}

/// `POST`: asks the handler for somewhere to put the article.
pub(crate) fn post_begin(handler: &mut dyn ReaderHandler, post: &PostSlot, out: &mut Output) -> JobEnd {
    *post.error.lock().unwrap_or_else(|e| e.into_inner()) = None;
    match handler.begin_post() {
        Ok(sink) => {
            *post.sink.lock().unwrap_or_else(|e| e.into_inner()) = Some(sink);
            say(out, 340, "Input article; end with <CR-LF>.<CR-LF>");
            JobEnd::PostData
        }
        Err(HandlerError::Refused(text)) => answer(out, 440, &text),
        Err(e) => fault(out, &e, "POST"),
    }
}

/// Gives the sink the next piece of the article.
pub(crate) fn post_write(post: &PostSlot, piece: &[u8]) -> JobEnd {
    let mut slot = post.sink.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(sink) = slot.as_mut() {
        if let Err(e) = sink.write(piece) {
            *slot = None;
            post.refuse(&e);
        }
    }
    JobEnd::Continue
}

/// The article was too large: the sink is let go of and the post refused.
pub(crate) fn post_too_large(post: &PostSlot) -> JobEnd {
    post.abandon();
    *post.error.lock().unwrap_or_else(|e| e.into_inner()) = Some("Article too large".to_string());
    JobEnd::Continue
}

/// The article has arrived: accepts it, or says why not.
pub(crate) fn post_commit(post: &PostSlot, out: &mut Output, metrics: &NntpServerMetrics) -> JobEnd {
    let refusal = post.error.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(text) = refusal {
        return answer(out, 441, &text);
    }
    let sink = post.sink.lock().unwrap_or_else(|e| e.into_inner()).take();
    let Some(sink) = sink else {
        return answer(out, 441, "Posting failed");
    };
    match sink.commit() {
        Ok(()) => {
            metrics.articles_posted.fetch_add(1, Ordering::Relaxed);
            answer(out, 240, "Article received OK")
        }
        Err(e) => {
            post.refuse(&e);
            let text = post.error.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_default();
            answer(out, 441, &text)
        }
    }
}

// ---- GROUP, LISTGROUP, LAST, NEXT ----

fn select(
    handler: &mut dyn ReaderHandler,
    session: &mut SessionState,
    out: &mut Output,
    name: &str,
) -> Result<crate::server::handler::GroupStatus, JobEnd> {
    match handler.select_group(name) {
        Ok(status) => {
            session.group = Some(name.to_string());
            session.current = (status.count > 0 && status.low > 0).then_some(status.low);
            Ok(status)
        }
        Err(HandlerError::NoSuchGroup) => Err(answer(out, 411, "No such newsgroup")),
        Err(e) => Err(fault(out, &e, "GROUP")),
    }
}

fn group(handler: &mut dyn ReaderHandler, session: &mut SessionState, out: &mut Output, name: &str) -> JobEnd {
    match select(handler, session, out, name) {
        Ok(s) => answer(out, 211, &format!("{} {} {} {}", s.count, s.low, s.high, name)),
        Err(end) => end,
    }
}

fn list_group(
    slot: &ReaderSlot,
    handler: &mut dyn ReaderHandler,
    session: &mut SessionState,
    out: &mut Output,
    name: Option<&str>,
    range: Option<&Target>,
) -> JobEnd {
    let name = match name {
        Some(n) => n.to_string(),
        None => match &session.group {
            Some(g) => g.clone(),
            None => return answer(out, 412, "No newsgroup selected"),
        },
    };
    // LISTGROUP selects its group, as GROUP does, and sets the current
    // article the same way.
    let status = match select(handler, session, out, &name) {
        Ok(s) => s,
        Err(end) => return end,
    };
    let (from, to) = match range {
        None => (0, MAX_ARTICLE_NUMBER),
        Some(Target::Number(n)) => (*n, *n),
        Some(Target::Range(lo, None)) => (*lo, MAX_ARTICLE_NUMBER),
        Some(Target::Range(lo, Some(hi))) => (*lo, *hi),
        Some(_) => (0, MAX_ARTICLE_NUMBER),
    };
    say(out, 211, &format!("{} {} {} {} list follows", status.count, status.low, status.high, name));
    let mut next = Some(from.max(1)).filter(|n| *n <= to);
    out.body = Listing::source(slot, "LISTGROUP", move |handler, lines| {
        let Some(from) = next.take() else { return Ok(false) };
        let page = handler.article_numbers(from, to, PAGE)?;
        let Some(&last) = page.last() else { return Ok(false) };
        for n in &page {
            lines.extend_from_slice(n.to_string().as_bytes());
            lines.extend_from_slice(b"\r\n");
        }
        next = (last < to && last != u32::MAX).then(|| last + 1);
        Ok(next.is_some())
    });
    JobEnd::Continue
}

fn step(handler: &mut dyn ReaderHandler, session: &mut SessionState, out: &mut Output, forward: bool) -> JobEnd {
    if session.group.is_none() {
        return answer(out, 412, "No newsgroup selected");
    }
    let Some(current) = session.current else {
        return answer(out, 420, "Current article number is invalid");
    };
    let found = if forward {
        handler.next_article(current)
    } else {
        handler.previous_article(current)
    };
    let number = match found {
        Ok(Some(n)) => n,
        Ok(None) => {
            return if forward {
                answer(out, 421, "No next article in this group")
            } else {
                answer(out, 422, "No previous article in this group")
            }
        }
        Err(e) => return fault(out, &e, if forward { "NEXT" } else { "LAST" }),
    };
    match handler.locate_number(number) {
        Ok(Some(l)) => {
            session.current = Some(number);
            answer(out, 223, &format!("{} {} Article found", l.number, l.message_id))
        }
        // The article went away between the two calls.
        Ok(None) => answer(out, 420, "Current article number is invalid"),
        Err(e) => fault(out, &e, "NEXT"),
    }
}

// ---- ARTICLE, HEAD, BODY, STAT ----

/// The article a command names, or the end of the command.
fn find(
    handler: &mut dyn ReaderHandler,
    session: &mut SessionState,
    out: &mut Output,
    target: &Target,
) -> Result<Located, JobEnd> {
    let (number, by_number) = match target {
        Target::MessageId(id) => {
            return match handler.locate_message_id(id) {
                Ok(Some(l)) => Ok(l),
                Ok(None) => Err(answer(out, 430, "No article with that message-id")),
                Err(e) => Err(fault(out, &e, "article lookup")),
            };
        }
        Target::Current => {
            if session.group.is_none() {
                return Err(answer(out, 412, "No newsgroup selected"));
            }
            match session.current {
                Some(n) => (n, false),
                None => return Err(answer(out, 420, "Current article number is invalid")),
            }
        }
        Target::Number(n) => {
            if session.group.is_none() {
                return Err(answer(out, 412, "No newsgroup selected"));
            }
            (*n, true)
        }
        // The lexer does not make these for an article command.
        Target::Range(..) => return Err(answer(out, 501, "Syntax error in command")),
    };
    match handler.locate_number(number) {
        Ok(Some(l)) => {
            if by_number {
                session.current = Some(number);
            }
            Ok(l)
        }
        Ok(None) if by_number => Err(answer(out, 423, "No article with that number")),
        Ok(None) => Err(answer(out, 420, "Current article number is invalid")),
        Err(e) => Err(fault(out, &e, "article lookup")),
    }
}

fn article(
    handler: &mut dyn ReaderHandler,
    session: &mut SessionState,
    out: &mut Output,
    metrics: &Arc<NntpServerMetrics>,
    target: &Target,
    part: ArticlePart,
) -> JobEnd {
    let located = match find(handler, session, out, target) {
        Ok(l) => l,
        Err(end) => return end,
    };
    let (code, what) = match part {
        ArticlePart::Full => (220, "Article follows"),
        ArticlePart::Head => (221, "Headers follow"),
        ArticlePart::Body => (222, "Body follows"),
    };
    let text = match handler.open_article(&located) {
        Ok(text) => text,
        Err(e) => return fault(out, &e, "article read"),
    };
    say(out, code, &format!("{} {} {}", located.number, located.message_id, what));
    let stuffing = Stuffing { stuffer: NntpDotStuffer::new(part), metrics: Arc::clone(metrics) };
    out.body = Some(Box::new(FeedReader::new(ArticleSource(text), stuffing)));
    JobEnd::Continue
}

fn stat(handler: &mut dyn ReaderHandler, session: &mut SessionState, out: &mut Output, target: &Target) -> JobEnd {
    match find(handler, session, out, target) {
        Ok(l) => answer(out, 223, &format!("{} {} Article exists", l.number, l.message_id)),
        Err(end) => end,
    }
}

// ---- LIST, NEWGROUPS ----

fn group_line(g: &NewsgroupInfo, out: &mut Vec<u8>) {
    reply::data_line(&format!("{} {} {} {}", g.name, g.high, g.low, g.posting.letter()), out);
}

fn list(slot: &ReaderSlot, out: &mut Output, kind: &ListKind) -> JobEnd {
    match kind {
        ListKind::OverviewFmt => {
            say(out, 215, "Order of fields in overview database");
            for field in ["Subject:", "From:", "Date:", "Message-ID:", "References:", ":bytes", ":lines"] {
                reply::data_line(field, &mut out.head);
            }
            out.write(END);
        }
        ListKind::Active(w) | ListKind::Newsgroups(w) => {
            let wildmat = match w {
                None => Wildmat::all(),
                Some(text) => match Wildmat::parse(text) {
                    Some(w) => w,
                    None => return answer(out, 501, "Syntax error in wildmat"),
                },
            };
            let descriptions = matches!(kind, ListKind::Newsgroups(_));
            say(out, 215, "List of newsgroups follows");
            let mut cursor = 0;
            out.body = Listing::source(slot, "LIST", move |handler, lines| {
                let page = handler.groups(&wildmat, !descriptions, &mut cursor, GROUP_PAGE)?;
                for g in &page {
                    if descriptions {
                        reply::data_line(&format!("{}\t{}", g.name, g.description), lines);
                    } else {
                        group_line(g, lines);
                    }
                }
                Ok(!page.is_empty())
            });
        }
    }
    JobEnd::Continue
}

fn new_groups(slot: &ReaderSlot, out: &mut Output, since: &NewGroupsSince) -> JobEnd {
    let when = to_system_time(since, SystemTime::now());
    say(out, 231, "List of new newsgroups follows");
    let mut cursor = 0;
    out.body = Listing::source(slot, "NEWGROUPS", move |handler, lines| {
        let page = handler.new_groups(when, &mut cursor, GROUP_PAGE)?;
        for g in &page {
            group_line(g, lines);
        }
        Ok(!page.is_empty())
    });
    JobEnd::Continue
}

/// The moment `since` names, taking its time to be UTC whether or not `GMT`
/// was given (the server keeps no local time zone).
pub(crate) fn to_system_time(since: &NewGroupsSince, now: SystemTime) -> SystemTime {
    let now_year = civil_from_days(
        now.duration_since(UNIX_EPOCH).map(|d| (d.as_secs() / 86_400) as i64).unwrap_or(0),
    )
    .0;
    let year = full_year(since, now_year);
    let days = days_from_civil(year, i64::from(since.month), i64::from(since.day));
    let secs = days * 86_400
        + i64::from(since.hour) * 3600
        + i64::from(since.minute) * 60
        + i64::from(since.second);
    if secs >= 0 {
        UNIX_EPOCH + Duration::from_secs(secs as u64)
    } else {
        UNIX_EPOCH
    }
}

/// The year `since` names, given the current year.
fn full_year(since: &NewGroupsSince, now_year: i64) -> i64 {
    if since.four_digit_year {
        return i64::from(since.year);
    }
    // Two digits: this century if they are no later than this year's, the
    // last otherwise (RFC 3977 section 7.3.1).
    let century = now_year / 100 * 100;
    if i64::from(since.year) <= now_year % 100 {
        century + i64::from(since.year)
    } else {
        century - 100 + i64::from(since.year)
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date (year, month, day) of a number of days since 1970-01-01.
pub(crate) fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---- OVER, HDR ----

/// The articles an overview command covers.
enum Span {
    One(Located),
    Numbers { to: u32, first: Vec<u32> },
}

/// Resolves the target of OVER or HDR, answering the command itself when
/// there is nothing to cover.
fn span(
    handler: &mut dyn ReaderHandler,
    session: &mut SessionState,
    out: &mut Output,
    target: &Target,
) -> Result<Span, JobEnd> {
    let (from, to) = match target {
        Target::MessageId(id) => {
            return match handler.locate_message_id(id) {
                Ok(Some(l)) => Ok(Span::One(l)),
                Ok(None) => Err(answer(out, 430, "No article with that message-id")),
                Err(e) => Err(fault(out, &e, "article lookup")),
            };
        }
        Target::Current => {
            if session.group.is_none() {
                return Err(answer(out, 412, "No newsgroup selected"));
            }
            let Some(n) = session.current else {
                return Err(answer(out, 420, "Current article number is invalid"));
            };
            return match handler.locate_number(n) {
                Ok(Some(l)) => Ok(Span::One(l)),
                Ok(None) => Err(answer(out, 420, "Current article number is invalid")),
                Err(e) => Err(fault(out, &e, "article lookup")),
            };
        }
        Target::Number(n) => (*n, *n),
        Target::Range(lo, None) => (*lo, MAX_ARTICLE_NUMBER),
        Target::Range(lo, Some(hi)) => (*lo, *hi),
    };
    if session.group.is_none() {
        return Err(answer(out, 412, "No newsgroup selected"));
    }
    if to < from {
        return Err(answer(out, 423, "No articles in that range"));
    }
    match handler.article_numbers(from, to, PAGE) {
        Ok(first) if first.is_empty() => Err(answer(out, 423, "No articles in that range")),
        Ok(first) => Ok(Span::Numbers { to, first }),
        Err(e) => Err(fault(out, &e, "article numbers")),
    }
}

/// The articles of a [`Span`] still to be listed.
struct Articles {
    one: Option<Located>,
    page: Vec<u32>,
    at: usize,
    to: u32,
}

impl Articles {
    fn new(span: Span) -> Self {
        match span {
            Span::One(l) => Self { one: Some(l), page: Vec::new(), at: 0, to: 0 },
            Span::Numbers { to, first } => Self { one: None, page: first, at: 0, to },
        }
    }

    /// Adds the line `each` makes for every article to `lines` until there is
    /// enough of them, and says whether there are more articles.
    fn lines(
        &mut self,
        handler: &mut dyn ReaderHandler,
        lines: &mut Vec<u8>,
        mut each: impl FnMut(&mut dyn ReaderHandler, &Located, &mut Vec<u8>) -> Result<(), HandlerError>,
    ) -> Result<bool, HandlerError> {
        if let Some(l) = self.one.take() {
            each(handler, &l, lines)?;
            return Ok(false);
        }
        while lines.len() < LINES {
            let Some(&n) = self.page.get(self.at) else {
                let Some(&last) = self.page.last() else { return Ok(false) };
                if last >= self.to || last == u32::MAX {
                    return Ok(false);
                }
                self.page = handler.article_numbers(last + 1, self.to, PAGE)?;
                self.at = 0;
                if self.page.is_empty() {
                    return Ok(false);
                }
                continue;
            };
            self.at += 1;
            // An article that has gone since the numbers were listed is left
            // out.
            if let Some(l) = handler.locate_number(n)? {
                each(handler, &l, lines)?;
            }
        }
        Ok(true)
    }
}

fn over(slot: &ReaderSlot, handler: &mut dyn ReaderHandler, session: &mut SessionState, out: &mut Output, target: &Target) -> JobEnd {
    let span = match span(handler, session, out, target) {
        Ok(s) => s,
        Err(end) => return end,
    };
    say(out, 224, "Overview information follows");
    let mut articles = Articles::new(span);
    out.body = Listing::source(slot, "OVER", move |handler, lines| {
        articles.lines(handler, lines, |h, article, lines| {
            let record = h.overview(article)?;
            reply::data_line(&overview_line(&record), lines);
            Ok(())
        })
    });
    JobEnd::Continue
}

/// The fields of one `OVER` line, tab separated. Tabs and line ends in a
/// value have become spaces already; this makes sure of it.
fn overview_line(r: &OverviewRecord) -> String {
    fn clean(s: &str) -> String {
        s.chars().map(|c| if matches!(c, '\t' | '\r' | '\n') { ' ' } else { c }).collect()
    }
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        r.number,
        clean(&r.subject),
        clean(&r.from),
        clean(&r.date),
        clean(&r.message_id),
        clean(&r.references),
        r.bytes,
        r.lines
    )
}

fn hdr(
    slot: &ReaderSlot,
    handler: &mut dyn ReaderHandler,
    session: &mut SessionState,
    out: &mut Output,
    field: &str,
    target: &Target,
) -> JobEnd {
    #[derive(PartialEq)]
    enum Which {
        Header,
        Bytes,
        Lines,
    }
    let lower = field.to_ascii_lowercase();
    let which = match lower.as_str() {
        ":bytes" => Which::Bytes,
        ":lines" => Which::Lines,
        s if s.starts_with(':') => return answer(out, 503, "Feature not supported"),
        // A header name has no colon (RFC 3977 section 8.5.2).
        s if s.contains(':') => return answer(out, 501, "Syntax error in command"),
        _ => Which::Header,
    };
    let span = match span(handler, session, out, target) {
        Ok(s) => s,
        Err(end) => return end,
    };
    say(out, 225, "Headers follow");
    let mut articles = Articles::new(span);
    out.body = Listing::source(slot, "HDR", move |handler, lines| {
        articles.lines(handler, lines, |h, article, lines| {
            let names: &[&str] = if which == Which::Header { &[lower.as_str()] } else { &[] };
            let summary = h.summarise(article, names)?;
            let value = match which {
                Which::Header => summary.fields.into_iter().next().flatten().unwrap_or_default(),
                Which::Bytes => summary.bytes.to_string(),
                Which::Lines => summary.lines.to_string(),
            };
            let value: String = value.chars().map(|c| if matches!(c, '\t' | '\r' | '\n') { ' ' } else { c }).collect();
            reply::data_line(&format!("{} {}", article.number, value), lines);
            Ok(())
        })
    });
    JobEnd::Continue
}

#[cfg(test)]
mod tests {
    use super::*;

    fn since(y: u32, four: bool, m: u32, d: u32) -> NewGroupsSince {
        NewGroupsSince { year: y, four_digit_year: four, month: m, day: d, hour: 0, minute: 0, second: 0, gmt: true }
    }

    #[test]
    fn civil_dates_round_trip_through_days() {
        for (y, m, d) in [(1970, 1, 1), (2000, 2, 29), (2026, 11, 22), (1999, 12, 31), (2100, 3, 1)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 1, 1), 10_957);
    }

    #[test]
    fn a_four_digit_year_is_taken_as_given() {
        let t = to_system_time(&since(2026, true, 1, 2), SystemTime::now());
        assert_eq!(t.duration_since(UNIX_EPOCH).unwrap().as_secs(), (days_from_civil(2026, 1, 2) * 86_400) as u64);
    }

    #[test]
    fn two_digit_years_are_this_century_up_to_this_year_and_the_last_after() {
        let year = |yy: u32| full_year(&since(yy, false, 1, 1), 2026);
        assert_eq!(year(0), 2000);
        assert_eq!(year(26), 2026);
        assert_eq!(year(27), 1927);
        assert_eq!(year(70), 1970);
        assert_eq!(year(99), 1999);
    }

    #[test]
    fn overview_values_lose_their_tabs_and_line_ends() {
        let r = OverviewRecord {
            number: 3,
            subject: "a\tb".into(),
            from: "f".into(),
            date: "d".into(),
            message_id: "<m>".into(),
            references: String::new(),
            bytes: 10,
            lines: 2,
        };
        assert_eq!(overview_line(&r), "3\ta b\tf\td\t<m>\t\t10\t2");
    }
}

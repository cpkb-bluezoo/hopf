// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! HTTP/3 [`HttpRequest`] session adapter — the QUIC-backed counterpart to
//! `h2_session.rs`'s [`super::h2_session::H2HttpClientSession`], letting one
//! `HttpClient` connection issue many sequential Gumdrop-style requests over
//! HTTP/3, not just the one eager stream [`crate::h3::connect_h3`] opens.
//!
//! A request that has a body opens its stream as soon as it starts, and the
//! body goes through the stream's request handle as the stream takes it:
//! [`SessionRequestOps::body_content`] holds a little (a bounded staging
//! buffer) and short-writes beyond that, and
//! [`SessionRequestOps::on_body_writable`] runs once the stream has taken
//! enough to make room again.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use hopf_core::Bytes;
use hopf_quic::QuicClientConfig;

use crate::client::api::{
    HttpClientError, HttpClientSessionHandle, HttpConnectionHandler, HttpResponseHandler,
    SessionRequestOps,
};
use crate::h3::client::PendingOpens;
use crate::headers::Headers;
use crate::limits::HttpLimits;
use crate::stream::{ClientHandler, ClientHandlerFactory, ClientRequestHandle, ClientWriter};
use crate::version::HttpVersion;

/// The most body held for a stream that has not taken it yet.
const MAX_STAGED: usize = 64 * 1024;

/// The body of the request in flight: what has been accepted and not yet
/// handed to the stream, and the way to hand it over once there is one.
#[derive(Default)]
struct SessionBody {
    /// The request has a body that is still being written.
    active: bool,
    staged: Vec<u8>,
    ended: bool,
    /// The stream's request handle, once the stream has started.
    handle: Option<ClientRequestHandle>,
    /// Run once there is room in `staged` again.
    writable: Option<Box<dyn FnOnce() + Send>>,
    /// A task to hand `staged` over is already on its way.
    drain_scheduled: bool,
    cancelled: bool,
}

struct H3SessionShared {
    driver: Arc<hopf_quic::QuicDriverHandle>,
    pending_opens: PendingOpens,
    authority: String,
    body: SessionBody,
    in_flight: bool,
}

/// Hand what the session has staged to the stream, as far as it takes it,
/// and end the request once all of it has gone. Runs on the connection's
/// thread, as a task of the request's handle or as the stream's own
/// write-ready callback.
fn drain(shared: &Arc<Mutex<H3SessionShared>>, writer: &mut dyn ClientWriter) {
    let mut bytes = {
        let mut g = shared.lock().unwrap();
        g.body.drain_scheduled = false;
        if g.body.cancelled {
            return;
        }
        Bytes::from(std::mem::take(&mut g.body.staged))
    };
    if !bytes.is_empty() {
        writer.body_content(&mut bytes);
    }
    let mut g = shared.lock().unwrap();
    let left = !bytes.is_empty();
    if left {
        // The stream is full: what it did not take goes first next time.
        let mut rest = bytes.to_vec();
        rest.extend_from_slice(&g.body.staged);
        g.body.staged = rest;
    }
    let ended = g.body.ended && g.body.staged.is_empty();
    let callback = if g.body.staged.len() < MAX_STAGED { g.body.writable.take() } else { None };
    drop(g);
    if left {
        let again = Arc::clone(shared);
        writer.on_writable(Box::new(move |writer| drain(&again, writer)));
    } else if ended {
        writer.end_message();
    }
    if let Some(callback) = callback {
        callback();
    }
}

/// Have the stream's thread hand over what is staged, if the stream has
/// started and no task is on its way already.
fn schedule_drain(shared: &Arc<Mutex<H3SessionShared>>) {
    let handle = {
        let mut g = shared.lock().unwrap();
        if g.body.drain_scheduled || g.body.cancelled {
            return;
        }
        let Some(handle) = g.body.handle.clone() else {
            return;
        };
        g.body.drain_scheduled = true;
        handle
    };
    let shared = Arc::clone(shared);
    handle.execute(move |writer| drain(&shared, writer));
}

/// Everything one queued stream needs, handed from [`OpsBridge`] to the
/// [`ClientHandlerFactory`] pushed onto [`H3SessionShared::pending_opens`].
/// Wrapped in a `Mutex<Option<_>>` so [`ClientHandlerFactory::create_handler`]
/// (`&self`, possibly-multi-call by signature) can move it out the one time
/// it's actually invoked.
struct H3JobData {
    method: String,
    path: String,
    authority: String,
    headers: Headers,
    has_body: bool,
    handler: Box<dyn HttpResponseHandler>,
    shared: Arc<Mutex<H3SessionShared>>,
}

struct H3JobFactory {
    data: Mutex<Option<H3JobData>>,
}

impl ClientHandlerFactory for H3JobFactory {
    fn create_handler(&self) -> Box<dyn ClientHandler> {
        let data = self
            .data
            .lock()
            .unwrap()
            .take()
            .expect("H3JobFactory::create_handler called more than once");
        Box::new(H3StreamHandler {
            method: data.method,
            path: data.path,
            authority: data.authority,
            headers: Some(data.headers),
            has_body: data.has_body,
            response: Some(data.handler),
            shared: data.shared,
        })
    }
}

struct H3StreamHandler {
    method: String,
    path: String,
    authority: String,
    headers: Option<Headers>,
    has_body: bool,
    response: Option<Box<dyn HttpResponseHandler>>,
    shared: Arc<Mutex<H3SessionShared>>,
}

impl H3StreamHandler {
    fn with_response<R>(&mut self, f: impl FnOnce(&mut dyn HttpResponseHandler) -> R) -> R {
        let mut h = self.response.take().expect("response handler");
        let r = f(&mut *h);
        self.response = Some(h);
        r
    }
}

impl ClientHandler for H3StreamHandler {
    fn start(&mut self, request: &mut dyn ClientWriter) {
        let mut h = Headers::new();
        h.set(":method", &self.method);
        h.set(":path", &self.path);
        h.set(":scheme", "https");
        h.set(":authority", &self.authority);
        for field in self.headers.take().unwrap_or_default().iter() {
            if field.name.starts_with(':') {
                continue;
            }
            h.add(field.name.clone(), field.value.clone());
        }
        request.headers(h);
        if !self.has_body {
            request.end_message();
            return;
        }
        request.start_request_body();
        let cancelled = {
            let mut g = self.shared.lock().unwrap();
            g.body.handle = Some(request.request_handle());
            g.body.cancelled
        };
        if cancelled {
            request.cancel();
            return;
        }
        // Whatever was written before the stream started goes now.
        schedule_drain(&self.shared);
    }

    fn response_headers(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
        let status = headers.status_code();
        self.with_response(|h| {
            if (200..300).contains(&status) {
                h.ok(status);
            } else {
                h.error(status);
            }
            for field in headers.iter() {
                if field.name.starts_with(':') {
                    continue;
                }
                h.header(&field.name, &field.value);
            }
        });
    }

    fn start_response_body(&mut self, _request: &mut dyn ClientWriter) {
        self.with_response(|h| h.start_response_body());
    }

    fn response_body_content(&mut self, _request: &mut dyn ClientWriter, data: &[u8]) {
        self.with_response(|h| h.response_body_content(data));
    }

    fn end_response_body(&mut self, _request: &mut dyn ClientWriter) {
        self.with_response(|h| h.end_response_body());
    }

    fn response_trailers(&mut self, _request: &mut dyn ClientWriter, headers: &Headers) {
        self.with_response(|h| h.response_trailers(headers));
    }

    fn response_complete(&mut self, _request: &mut dyn ClientWriter) {
        // Clear `in_flight` *before* calling out to the app's `close()` --
        // a Gumdrop-style caller chaining a follow-up request from inside
        // `close()` (a completely ordinary pattern for sequential session
        // use) must see the session as already idle by then, not still
        // "in flight" against the very request that just finished.
        {
            let mut g = self.shared.lock().unwrap();
            g.in_flight = false;
            g.body = SessionBody::default();
        }
        self.with_response(|h| h.close());
    }

    fn request_failed(&mut self, _request: &mut dyn ClientWriter, err: &io::Error) {
        {
            // What was waiting for room is dropped with the request.
            let mut g = self.shared.lock().unwrap();
            g.in_flight = false;
            g.body = SessionBody::default();
        }
        if let Some(mut h) = self.response.take() {
            h.failed(io::Error::new(err.kind(), err.to_string()));
        }
    }
}

struct OpsBridge(Arc<Mutex<H3SessionShared>>);

impl SessionRequestOps for OpsBridge {
    fn is_open(&self) -> bool {
        self.0.lock().unwrap().driver.is_active()
    }

    fn send_no_body(
        &mut self,
        method: &str,
        path: &str,
        headers: Headers,
        handler: Box<dyn HttpResponseHandler>,
    ) -> Result<(), HttpClientError> {
        self.enqueue(method, path, headers, handler, true)
    }

    fn start_body(
        &mut self,
        method: &str,
        path: &str,
        headers: Headers,
        handler: Box<dyn HttpResponseHandler>,
    ) -> Result<(), HttpClientError> {
        self.enqueue(method, path, headers, handler, false)
    }

    fn body_content(&mut self, data: &[u8]) -> Result<usize, HttpClientError> {
        let accepted = {
            let mut g = self.0.lock().unwrap();
            if !g.body.active {
                return Err(HttpClientError::new("must call start_request_body first"));
            }
            if g.body.ended {
                return Err(HttpClientError::new("request body already ended"));
            }
            let n = data.len().min(MAX_STAGED.saturating_sub(g.body.staged.len()));
            g.body.staged.extend_from_slice(&data[..n]);
            n
        };
        if accepted > 0 {
            schedule_drain(&self.0);
        }
        Ok(accepted)
    }

    fn end_body(&mut self) -> Result<(), HttpClientError> {
        {
            let mut g = self.0.lock().unwrap();
            if !g.body.active {
                return Err(HttpClientError::new("must call start_request_body first"));
            }
            g.body.ended = true;
        }
        schedule_drain(&self.0);
        Ok(())
    }

    fn cancel_request(&mut self) -> Result<(), HttpClientError> {
        let handle = {
            let mut g = self.0.lock().unwrap();
            g.body.cancelled = true;
            g.body.writable = None;
            g.in_flight = false;
            g.body.handle.take()
        };
        // A stream already started is reset; one still to start is reset as
        // it starts.
        if let Some(handle) = handle {
            handle.execute(|writer| writer.cancel());
        }
        Ok(())
    }

    fn on_body_writable(&mut self, cb: Box<dyn FnOnce() + Send>) {
        self.0.lock().unwrap().body.writable = Some(cb);
        // There may be room already: a pass of the stream's thread says so.
        schedule_drain(&self.0);
    }
}

impl OpsBridge {
    fn enqueue(
        &mut self,
        method: &str,
        path: &str,
        headers: Headers,
        handler: Box<dyn HttpResponseHandler>,
        body_complete: bool,
    ) -> Result<(), HttpClientError> {
        let mut g = self.0.lock().unwrap();
        if g.in_flight {
            return Err(HttpClientError::new("request already in flight"));
        }
        g.in_flight = true;
        g.body = SessionBody { active: !body_complete, ..SessionBody::default() };
        let factory: Arc<dyn ClientHandlerFactory> = Arc::new(H3JobFactory {
            data: Mutex::new(Some(H3JobData {
                method: method.to_string(),
                path: path.to_string(),
                authority: g.authority.clone(),
                headers,
                has_body: !body_complete,
                handler,
                shared: Arc::clone(&self.0),
            })),
        });
        g.pending_opens.lock().unwrap().push_back(factory);
        let _ = g.driver.poke_hooks();
        Ok(())
    }
}

/// Dial an HTTP/3 origin for Gumdrop-session use: `handler.on_connected` is
/// called once the QUIC/TLS handshake completes, with a
/// [`HttpClientSessionHandle`] that can issue any number of sequential
/// requests (one in flight at a time — matching
/// [`super::h2_session::H2HttpClientSession`]'s current scope, not full
/// concurrent multiplexing).
///
/// `host`/`port` are the HTTP origin (used for the `:authority`
/// pseudo-header) — usually the same as `server_name`/`addr`, but distinct
/// for e.g. an Alt-Svc-advertised alternate host.
pub(crate) fn connect_h3_session(
    addr: SocketAddr,
    client_config: Arc<QuicClientConfig>,
    server_name: impl Into<String>,
    host: &str,
    port: u16,
    limits: HttpLimits,
    handler: Box<dyn HttpConnectionHandler>,
) -> io::Result<()> {
    let authority = if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let handler = Arc::new(Mutex::new(Some(handler)));
    let handler_for_ready = Arc::clone(&handler);

    // `on_ready` needs `H3SessionShared`, which needs the `(driver,
    // pending_opens)` that `crate::h3::connect_h3_session` itself returns
    // -- filled in via this cell right after that call, strictly before
    // `on_ready` can possibly fire (it only runs once real network I/O
    // completes the handshake, on the driver thread, never synchronously
    // within the call below).
    let cell: Arc<Mutex<Option<Arc<Mutex<H3SessionShared>>>>> = Arc::new(Mutex::new(None));
    let cell_for_ready = Arc::clone(&cell);
    let authority_for_ready = authority.clone();

    let on_ready: Box<dyn FnOnce(io::Result<()>) + Send> = Box::new(move |ready| {
        let Some(mut h) = handler_for_ready.lock().unwrap().take() else {
            return;
        };
        if let Err(e) = ready {
            h.on_error(&e);
            return;
        }
        let Some(shared) = cell_for_ready.lock().unwrap().clone() else {
            return;
        };
        let _ = &authority_for_ready;
        let ops: Arc<Mutex<dyn SessionRequestOps + Send>> = Arc::new(Mutex::new(OpsBridge(shared)));
        let mut session = HttpClientSessionHandle::new(ops, HttpVersion::Http3, None);
        h.on_connected(&mut session);
    });

    let dial = crate::h3::client::connect_h3_session(addr, client_config, server_name, limits, on_ready);
    let (driver, pending_opens) = match dial {
        Ok(v) => v,
        Err(e) => {
            if let Some(mut h) = handler.lock().unwrap().take() {
                h.on_error(&e);
            }
            return Err(e);
        }
    };

    let shared = Arc::new(Mutex::new(H3SessionShared {
        driver: Arc::new(driver),
        pending_opens,
        authority,
        body: SessionBody::default(),
        in_flight: false,
    }));
    *cell.lock().unwrap() = Some(shared);

    Ok(())
}

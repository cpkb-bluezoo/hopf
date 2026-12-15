// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! WebDAV HTTP request handler (RFC 4918 + RFC 9110 file serving).

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use hopf_auth::RolePolicy;
use hopf_core::storage::{StorageError, StorageExecutor};
use hopf_core::Bytes;
use hopf_http::auth::AUTHENTICATED_USER;
use hopf_http::{write_body, write_from, Headers, ReadSource};
use hopf_http::{
    evaluate_preconditions, EntityTag, Precondition, ServerHandler,
    ServerResponseHandle, ServerWriter, Validators,
};

use crate::acl::{acl_live_property_names, parent_href, write_acl_live_properties, AclContext, AclDenied};
use crate::constants::{
    self, CONTENT_TYPE_XML, DEPTH_0, DEPTH_1, DEPTH_INFINITY, HEADER_DAV, HEADER_DEPTH,
    HEADER_DESTINATION, HEADER_IF, HEADER_LOCK_TOKEN, HEADER_OVERWRITE,
    MAX_WEBDAV_REQUEST_BODY, NAMESPACE, PRIV_BIND, PRIV_READ, PRIV_UNBIND, PRIV_UNLOCK,
    PRIV_WRITE_CONTENT, PRIV_WRITE_PROPERTIES,
};
use crate::dead_props::{DeadPropertyStore, is_sidecar_file, is_sidecar_name};
use crate::factory::WebDavConfig;
use crate::if_header::{evaluate_if_header, parse_if_header};
use crate::lock::{WebDavLock, WebDavLockManager};
use crate::parser::{
    ParseWebDavError, PropfindType, ProppatchOp, WebDavParsed, WebDavRequestParser,
};
use crate::path::{canonicalize_path, resolve_path_lexical};
use crate::multistatus::MultistatusWriter;
use crate::xml_out::{
    ensure_trailing_slash_for_collection, href_for_path, write_active_lock,
    write_collection_resourcetype, write_dead_property, write_empty_resourcetype,
    write_live_property, write_lock_discovery, write_supported_lock, PropXmlWriter,
};

/// Per-connection WebDAV handler.
pub struct WebDavHandler {
    config: Arc<WebDavConfig>,
    storage: Arc<StorageExecutor>,
    lock_manager: Arc<WebDavLockManager>,
    dead_store: DeadPropertyStore,
    acl_enabled: bool,
    role_policy: Option<Arc<dyn RolePolicy>>,
    allowed_options: String,
    welcome_files: Vec<String>,
    content_types: HashMap<String, String>,
    root_path: PathBuf,
    canonical_root: PathBuf,

    method: String,
    request_path: String,
    path: Option<PathBuf>,
    /// The request's `If-Match` / `If-Unmodified-Since` / `If-None-Match` /
    /// `If-Modified-Since` fields, evaluated by [`evaluate_preconditions`].
    preconditions: Headers,
    depth: i32,
    destination: Option<String>,
    overwrite: bool,
    lock_token: Option<String>,
    if_header: Option<String>,
    timeout_header: Option<String>,
    host: Option<String>,

    webdav_parser: Option<WebDavRequestParser>,
    /// Shared state for an in-progress PUT — open (canonicalize + create)
    /// and each inbound chunk's write are offloaded to
    /// `hopf_core::StorageExecutor` (issue #186) rather than done inline
    /// on the reactor thread; shared (not a plain field) so the
    /// storage-pool callback, which only ever gets a cloned `Arc`, can
    /// safely reach it.
    put_state: Option<Arc<Mutex<PutState>>>,
    put_bytes_written: u64,
    /// Set once a PUT has already been answered (size cap exceeded, or a
    /// write error) — further body chunks are discarded without a second
    /// response.
    put_rejected: bool,
    /// MKCOL deferred until the request body ends so a non-empty body can
    /// be rejected with 415 (RFC 4918 §9.3).
    mkcol_pending: bool,
    mkcol_had_body: bool,
    request_username: Option<String>,
}

impl WebDavHandler {
    // WebDAV handler constructor; each parameter is an independently-configurable policy.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: Arc<WebDavConfig>,
        storage: Arc<StorageExecutor>,
        lock_manager: Arc<WebDavLockManager>,
        dead_store: DeadPropertyStore,
        acl_enabled: bool,
        role_policy: Option<Arc<dyn RolePolicy>>,
        allowed_options: String,
        welcome_files: Vec<String>,
        content_types: HashMap<String, String>,
        canonical_root: PathBuf,
    ) -> Self {
        let root_path = config.root_path.clone();
        Self {
            config,
            storage,
            lock_manager,
            dead_store,
            acl_enabled,
            role_policy,
            allowed_options,
            welcome_files,
            content_types,
            root_path,
            canonical_root,
            method: String::new(),
            request_path: String::new(),
            path: None,
            preconditions: Headers::new(),
            depth: DEPTH_INFINITY,
            destination: None,
            overwrite: true,
            lock_token: None,
            if_header: None,
            timeout_header: None,
            host: None,
            webdav_parser: None,
            put_state: None,
            put_bytes_written: 0,
            put_rejected: false,
            mkcol_pending: false,
            mkcol_had_body: false,
            request_username: None,
        }
    }

    fn acl_context(&self) -> AclContext {
        AclContext {
            enabled: self.acl_enabled,
            username: self.request_username.clone(),
            roles: self.role_policy.clone(),
        }
    }

    fn href(&self) -> String {
        href_for_path(&self.request_path)
    }

    fn send_error(w: &mut dyn ServerWriter, code: u16) {
        let mut h = Headers::new();
        h.status(code);
        h.set("Content-Length", "0");
        w.headers(h);
        w.end_message();
    }

    /// `403` with the `DAV:need-privileges` precondition (RFC 3744 section 7.1.1).
    fn send_denied(w: &mut dyn ServerWriter, denied: &AclDenied) {
        Self::send_bytes(w, 403, CONTENT_TYPE_XML, &denied.body());
    }

    /// Does the user hold the privileges `needs`? If not the request has
    /// been refused. Privileges are checked before a method does anything.
    fn permitted(&self, w: &mut dyn ServerWriter, needs: &[(&str, &'static str)]) -> bool {
        match self.acl_context().require(needs) {
            Ok(()) => true,
            Err(denied) => {
                Self::send_denied(w, &denied);
                false
            }
        }
    }

    fn send_bytes(w: &mut dyn ServerWriter, code: u16, content_type: &str, body: &[u8]) {
        let mut h = Headers::new();
        h.status(code);
        h.set("Content-Type", content_type);
        h.set("Content-Length", body.len().to_string());
        w.headers(h);
        write_body(w, Bytes::copy_from_slice(body));
    }

    fn offload<F, T>(&self, w: &mut dyn ServerWriter, op: F, on_ok: impl FnOnce(T, &mut dyn ServerWriter) + Send + 'static)
    where
        F: FnOnce() -> Result<T, Box<dyn std::error::Error + Send + Sync>> + Send + 'static,
        T: Send + 'static,
    {
        let rh = w.response_handle();
        let conn = rh.conn_handle().clone();
        self.storage.submit_on(
            conn,
            op,
            move |result| {
                rh.execute(move |writer| match result {
                    Ok(v) => on_ok(v, writer),
                    Err(StorageError::Rejected) => Self::send_error(writer, 503),
                    Err(StorageError::Task(e)) => match e.downcast::<AclDenied>() {
                        Ok(denied) => Self::send_denied(writer, &denied),
                        Err(_) => Self::send_error(writer, 500),
                    },
                });
            },
        );
    }
}

impl ServerHandler for WebDavHandler {
    fn headers(&mut self, response: &mut dyn ServerWriter, headers: &Headers) {
        self.method = headers.method().unwrap_or("GET").to_string();
        self.request_path = headers.path().unwrap_or("/").to_string();
        self.host = headers.get("host").map(|s| s.to_string());
        self.request_username = if self.acl_enabled {
            headers.get(AUTHENTICATED_USER).map(|s| s.to_string())
        } else {
            None
        };

        if self.request_path == "*" {
            self.path = None;
        } else {
            self.path = resolve_path_lexical(&self.root_path, &self.request_path);
        }

        for f in headers.iter() {
            if ["if-match", "if-unmodified-since", "if-none-match", "if-modified-since"]
                .iter()
                .any(|n| f.name.eq_ignore_ascii_case(n))
            {
                self.preconditions.add(f.name.to_ascii_lowercase(), f.value.clone());
            }
        }

        if self.config.webdav_enabled {
            if let Some(d) = headers.get(HEADER_DEPTH) {
                self.depth = match d {
                    "0" => DEPTH_0,
                    "1" => DEPTH_1,
                    _ => DEPTH_INFINITY,
                };
            }
            self.destination = headers.get(HEADER_DESTINATION).map(|s| s.to_string());
            self.overwrite = headers
                .get(HEADER_OVERWRITE)
                .map(|v| !v.eq_ignore_ascii_case("f"))
                .unwrap_or(true);
            self.lock_token = headers.get(HEADER_LOCK_TOKEN).map(|s| s.to_string());
            self.if_header = headers.get(HEADER_IF).map(|s| s.to_string());
            self.timeout_header = headers.get(constants::HEADER_TIMEOUT).map(|s| s.to_string());
        }

        match self.method.as_str() {
            "OPTIONS" => self.handle_options(response),
            "GET" | "HEAD" => self.handle_get_head(response),
            "DELETE" if self.config.allow_write => self.handle_delete(response),
            "PUT" if self.config.allow_write => self.handle_put_headers(response),
            "PROPFIND" if self.config.webdav_enabled => self.start_webdav_body(response),
            "PROPPATCH" if self.config.webdav_enabled && self.config.allow_write => {
                self.start_webdav_body(response)
            }
            "LOCK" if self.config.webdav_enabled && self.config.allow_write => {
                self.start_webdav_body(response)
            }
            "MKCOL" if self.config.webdav_enabled && self.config.allow_write => {
                let parent = parent_href(&self.href());
                if self.permitted(response, &[(&parent, PRIV_BIND)]) {
                    self.mkcol_pending = true;
                    self.mkcol_had_body = false;
                }
            }
            "COPY" if self.config.webdav_enabled && self.config.allow_write => {
                self.handle_copy(response)
            }
            "MOVE" if self.config.webdav_enabled && self.config.allow_write => {
                self.handle_move(response)
            }
            "UNLOCK" if self.config.webdav_enabled && self.config.allow_write => {
                self.handle_unlock(response)
            }
            "ACL" if self.acl_enabled => Self::send_error(response, 403),
            _ => Self::send_error(response, 405),
        }
    }

    fn request_body_content(&mut self, response: &mut dyn ServerWriter, data: &[u8]) {
        if self.mkcol_pending {
            if !data.is_empty() {
                self.mkcol_had_body = true;
            }
            return;
        }
        if let Some(p) = self.webdav_parser.as_mut() {
            // Errors surface once, from `finish()` in `end_request_body` —
            // `feed()`'s own `Result` here would just be the same error
            // discovered one chunk earlier.
            let _ = p.feed(data);
            return;
        }
        if self.put_rejected || self.put_state.is_none() {
            return;
        }
        self.put_bytes_written += data.len() as u64;
        if self.put_bytes_written > self.config.max_put_body {
            self.put_rejected = true;
            // Claim the response under the lock so an in-flight offloaded
            // open/write (issue #186) that completes after this point sees
            // `done` already set and doesn't also try to respond.
            let already_responded = self.put_state.take().is_some_and(|state| {
                let mut g = state.lock().unwrap();
                if g.done {
                    true
                } else {
                    g.done = true;
                    g.queue.clear();
                    false
                }
            });
            if !already_responded {
                Self::send_error(response, 413);
            }
            return;
        }
        let state = self.put_state.clone().unwrap();
        let mut g = state.lock().unwrap();
        if g.done {
            return;
        }
        g.queue.push_back(data.to_vec());
        g.queued += data.len();
        // The disk is slower than the peer: hold the peer back while a
        // backlog waits, rather than queueing the whole upload.
        let hold = g.queued >= PUT_HIGH_WATER && !g.held;
        if hold {
            g.held = true;
        }
        let should_start = g.open_done && !g.draining;
        if should_start {
            g.draining = true;
        }
        drop(g);
        if hold {
            response.pause_body();
        }
        if should_start {
            drain_put_writes(state, Arc::clone(&self.storage), response.response_handle());
        }
    }

    fn end_request_body(&mut self, response: &mut dyn ServerWriter) {
        if self.mkcol_pending {
            self.finish_mkcol(response);
            return;
        }
        if let Some(parser) = self.webdav_parser.take() {
            match parser.finish() {
                Ok(parsed) => self.finish_webdav(response, parsed),
                Err(ParseWebDavError::TooLarge) => Self::send_error(response, 413),
                Err(ParseWebDavError::Parse(_)) => Self::send_error(response, 400),
            }
            return;
        }
        if self.put_rejected {
            return;
        }
        let Some(state) = self.put_state.take() else {
            return;
        };
        let mut g = state.lock().unwrap();
        if g.done {
            return;
        }
        g.finished = true;
        // Offloaded writes may still be draining (issue #186) — only
        // respond now if every queued chunk has actually landed;
        // `drain_put_writes`'s callback responds once it has, once the
        // queue truly empties.
        let ready = g.open_done && !g.draining && g.queue.is_empty();
        if ready {
            g.done = true;
            drop(g);
            Self::send_error(response, 201);
        }
    }

    fn request_complete(&mut self, response: &mut dyn ServerWriter) {
        // MKCOL / PUT with no body still need a response.
        if self.mkcol_pending {
            self.finish_mkcol(response);
        } else if self.put_state.is_some() {
            self.end_request_body(response);
        }
        self.put_bytes_written = 0;
        self.put_rejected = false;
    }
}

impl WebDavHandler {
    fn handle_options(&self, w: &mut dyn ServerWriter) {
        let mut h = Headers::new();
        h.status(200);
        h.set("Allow", &self.allowed_options);
        if self.config.webdav_enabled {
            let dav = if self.acl_enabled {
                "1,2,access-control"
            } else {
                "1,2"
            };
            h.set(HEADER_DAV, dav);
        }
        h.set("Content-Length", "0");
        w.headers(h);
        w.end_message();
    }

    fn start_webdav_body(&mut self, w: &mut dyn ServerWriter) {
        // LOCK is checked once it is known whether the resource exists.
        let privilege = match self.method.as_str() {
            "PROPFIND" => Some(PRIV_READ),
            "PROPPATCH" => Some(PRIV_WRITE_PROPERTIES),
            _ => None,
        };
        if let Some(privilege) = privilege {
            if !self.permitted(w, &[(&self.href(), privilege)]) {
                return;
            }
        }
        self.webdav_parser = Some(WebDavRequestParser::new(MAX_WEBDAV_REQUEST_BODY));
    }

    fn finish_webdav(&mut self, w: &mut dyn ServerWriter, parsed: WebDavParsed) {
        match self.method.as_str() {
            "PROPFIND" => self.handle_propfind(w, parsed),
            "PROPPATCH" => self.handle_proppatch(w, parsed),
            "LOCK" => self.handle_lock(w, parsed),
            _ => Self::send_error(w, 400),
        }
    }

    fn handle_get_head(&mut self, w: &mut dyn ServerWriter) {
        if !self.permitted(w, &[(&self.href(), PRIV_READ)]) {
            return;
        }
        let preconditions = self.preconditions.clone();
        let method = self.method.clone();
        let cache_control = self.config.cache_control.as_ref().filter(|c| !c.is_empty()).map(|c| c.to_string());
        let path = self.path.clone();
        let request_path = self.request_path.clone();
        let welcome = self.welcome_files.clone();
        let types = self.content_types.clone();
        let root = self.root_path.clone();
        let canonical = self.canonical_root.clone();
        let is_get = self.method == "GET";
        let sidecar_active = self.dead_store.has_sidecar_root();

        let rh = w.response_handle();
        let conn = rh.conn_handle().clone();
        let rh_fallback = rh.clone();
        let storage = Arc::clone(&self.storage);
        self.storage.submit_on(
            conn,
            move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
                let Some(lexical) = path else {
                    rh.execute(|w| Self::send_error(w, 404));
                    return Ok(());
                };
                let Some(resolved) = canonicalize_path(&root, &canonical, &lexical) else {
                    rh.execute(|w| Self::send_error(w, 404));
                    return Ok(());
                };
                if !resolved.exists() || (!sidecar_active && is_sidecar_file(&resolved)) {
                    rh.execute(|w| Self::send_error(w, 404));
                    return Ok(());
                }
                let mut target = resolved.clone();
                if resolved.is_dir() {
                    if let Some(index) = find_welcome(&resolved, &welcome) {
                        target = index;
                    } else {
                        let listing = ListingSource::open(&request_path, &resolved, sidecar_active)?;
                        let end_rh = rh.clone();
                        let storage = Arc::clone(&storage);
                        rh.execute(move |w| {
                            let mut h = Headers::new();
                            h.status(200);
                            h.set("Content-Type", "text/html; charset=utf-8");
                            w.headers(h);
                            if is_get {
                                w.start_response_body();
                                write_from(&storage, w, listing, move |w, result| match result {
                                    Ok(()) => w.end_message(),
                                    Err(_) => end_rh.conn_handle().close(),
                                });
                            } else {
                                w.end_message();
                            }
                        });
                        return Ok(());
                    }
                }
                let meta = fs::metadata(&target)?;
                let modified = meta.modified()?;
                let etag = weak_etag(&target, &meta);
                let last_modified = http_date(modified);
                match evaluate_preconditions(
                    &method,
                    &preconditions,
                    Some(&validators_of(&target, &meta)),
                ) {
                    Precondition::NotModified => {
                        // RFC 9110 §15.4.5: a 304 repeats the validators (and any
                        // freshness fields) the 200 would have carried.
                        let (etag, last_modified) = (etag.clone(), last_modified.clone());
                        let cache_control = cache_control.clone();
                        rh.execute(move |w| {
                            let mut h = Headers::new();
                            h.status(304);
                            h.set("Last-Modified", last_modified);
                            h.set("ETag", etag);
                            if let Some(cc) = cache_control {
                                h.set("Cache-Control", cc);
                            }
                            w.headers(h);
                            w.end_message();
                        });
                        return Ok(());
                    }
                    Precondition::PreconditionFailed => {
                        rh.execute(|w| Self::send_error(w, 412));
                        return Ok(());
                    }
                    Precondition::Proceed => {}
                }
                let content_type = content_type_for(&target, &types);
                let size = meta.len();
                let stream_body = is_get && size > 0;

                // Open (and fail fast on) the file *before* sending headers,
                // so a "can't open" error still becomes a clean status code
                // instead of a response that already started.
                let file = if stream_body {
                    match fs::File::open(&target) {
                        Ok(f) => Some(f),
                        Err(_) => {
                            rh.execute(|w| Self::send_error(w, 404));
                            return Ok(());
                        }
                    }
                } else {
                    None
                };

                let end_rh = rh.clone();
                rh.execute(move |w| {
                    let mut h = Headers::new();
                    h.status(200);
                    h.set("Last-Modified", last_modified);
                    h.set("ETag", &etag);
                    if let Some(cc) = cache_control {
                        h.set("Cache-Control", cc);
                    }
                    h.set("Content-Type", &content_type);
                    h.set("Content-Length", size.to_string());
                    w.headers(h);
                    match file {
                        Some(f) => {
                            w.start_response_body();
                            // The file is read a block at a time, and a block
                            // only once the one before it has been taken.
                            write_from(
                                &storage,
                                w,
                                ReadSource::new(f, FILE_BLOCK),
                                move |w, result| match result {
                                    Ok(()) => w.end_message(),
                                    // Headers (with a Content-Length) already
                                    // went out - finishing normally would send
                                    // a truncated body that still claims the
                                    // original length. Drop the connection
                                    // instead of corrupting the framing.
                                    Err(_) => end_rh.conn_handle().close(),
                                },
                            );
                        }
                        None => w.end_message(),
                    }
                });
                Ok(())
            },
            move |result| {
                if result.is_err() {
                    // `op` only reaches here via early `?` before any
                    // response was sent (metadata/listing failures) — safe
                    // to answer with a generic error.
                    rh_fallback.execute(|w| Self::send_error(w, 500));
                }
            },
        );
    }

    fn handle_put_headers(&mut self, w: &mut dyn ServerWriter) {
        if !self.check_mutating_preconditions(w) {
            return;
        }
        let Some(lexical) = self.path.clone() else {
            Self::send_error(w, 404);
            return;
        };

        // Validate (canonicalize/is_dir), create the parent directory, and
        // open the destination file off the reactor thread (issue #186) —
        // headers() runs on the connection's reactor thread, and all three
        // are blocking syscalls. Inbound chunks are never buffered whole:
        // `request_body_content` queues them and `drain_put_writes` writes
        // each one, in order, once this open completes (which may be
        // after chunks have already started arriving).
        let state = Arc::new(Mutex::new(PutState::default()));
        self.put_state = Some(Arc::clone(&state));
        self.put_bytes_written = 0;
        self.put_rejected = false;

        let rh = w.response_handle();
        let conn = rh.conn_handle().clone();
        let root = self.root_path.clone();
        let canonical = self.canonical_root.clone();
        let storage = Arc::clone(&self.storage);
        let preconditions = self.preconditions.clone();
        let acl = self.acl_context();
        let href = self.href();

        let op_state = Arc::clone(&state);
        let cb_state = Arc::clone(&state);
        let cb_storage = Arc::clone(&storage);
        let cb_rh = rh.clone();
        storage.submit_on(
            conn,
            move || -> Result<Option<u16>, Box<dyn std::error::Error + Send + Sync>> {
                let Some(resolved) = canonicalize_path(&root, &canonical, &lexical) else {
                    return Ok(Some(403));
                };
                // Replacing a resource writes its content; creating one binds
                // it into its collection (RFC 3744 appendix B).
                if resolved.exists() {
                    acl.require(&[(&href, PRIV_WRITE_CONTENT)])?;
                } else {
                    acl.require(&[(&parent_href(&href), PRIV_BIND)])?;
                }
                if resolved.is_dir() {
                    return Ok(Some(409));
                }
                // RFC 9110 §13.1: evaluate before `File::create` truncates,
                // so a lost-update guard (`If-Match`) or create-only
                // (`If-None-Match: *`) request never destroys what it meant
                // to protect.
                let current = fs::metadata(&resolved).ok().map(|m| validators_of(&resolved, &m));
                if evaluate_preconditions("PUT", &preconditions, current.as_ref())
                    != Precondition::Proceed
                {
                    return Ok(Some(412));
                }
                if let Some(parent) = resolved.parent() {
                    if fs::create_dir_all(parent).is_err() {
                        return Ok(Some(500));
                    }
                }
                match fs::File::create(&resolved) {
                    Ok(f) => {
                        op_state.lock().unwrap().file = Some(f);
                        Ok(None)
                    }
                    Err(_) => Ok(Some(500)),
                }
            },
            move |result: Result<Option<u16>, StorageError>| {
                let mut denied = None;
                let status = match result {
                    Ok(Some(status)) => Some(status),
                    Ok(None) => None,
                    Err(StorageError::Task(e)) => match e.downcast::<AclDenied>() {
                        Ok(d) => {
                            denied = Some(d);
                            Some(403)
                        }
                        Err(_) => Some(500),
                    },
                    Err(_) => Some(500),
                };
                let mut g = cb_state.lock().unwrap();
                if g.done {
                    // The size cap (or something else) already claimed the
                    // response while this was in flight.
                    return;
                }
                if let Some(status) = status {
                    g.done = true;
                    g.queue.clear();
                    drop(g);
                    cb_rh.execute(move |w| match denied {
                        Some(d) => Self::send_denied(w, &d),
                        None => Self::send_error(w, status),
                    });
                    return;
                }
                g.open_done = true;
                let has_queued = !g.queue.is_empty();
                if !has_queued && g.finished {
                    // Zero-byte body: nothing to write, but the (empty)
                    // file still needed to be created.
                    g.done = true;
                    drop(g);
                    cb_rh.execute(|w| Self::send_error(w, 201));
                } else {
                    drop(g);
                    if has_queued {
                        drain_put_writes(cb_state, cb_storage, cb_rh);
                    }
                }
            },
        );
    }

    fn handle_delete(&mut self, w: &mut dyn ServerWriter) {
        if !self.permitted(w, &[(&parent_href(&self.href()), PRIV_UNBIND)]) {
            return;
        }
        if !self.check_mutating_preconditions(w) {
            return;
        }
        let path = self.path.clone();
        let root = self.root_path.clone();
        let canonical = self.canonical_root.clone();
        let href = self.href();
        let mut store = self.dead_store.clone();
        let preconditions = self.preconditions.clone();
        self.offload(w, move || {
            let Some(lexical) = path else {
                return Ok(DeleteOutcome::Status(404));
            };
            let Some(resolved) = canonicalize_path(&root, &canonical, &lexical) else {
                return Ok(DeleteOutcome::Status(404));
            };
            if !resolved.exists() || store.is_sidecar(&resolved) {
                return Ok(DeleteOutcome::Status(404));
            }
            let current = fs::metadata(&resolved).ok().map(|m| validators_of(&resolved, &m));
            if evaluate_preconditions("DELETE", &preconditions, current.as_ref())
                != Precondition::Proceed
            {
                return Ok(DeleteOutcome::Status(412));
            }
            let mut errors: Vec<(String, u16)> = Vec::new();
            delete_recursive(&resolved, &href, &mut store, &mut errors);
            if errors.is_empty() {
                Ok(DeleteOutcome::Status(204))
            } else {
                let mut ms = MultistatusWriter::new();
                for (h, code) in &errors {
                    ms.response(h, |r| {
                        r.status(&format!("HTTP/1.1 {code} {}", hopf_http::reason_phrase(*code)))
                    })
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
                }
                Ok(DeleteOutcome::MultiStatus(ms.finish()))
            }
        }, |out, writer| match out {
            DeleteOutcome::Status(code) => {
                if code == 204 {
                    Self::send_error(writer, 204);
                } else {
                    Self::send_error(writer, code);
                }
            }
            DeleteOutcome::MultiStatus(body) => {
                Self::send_bytes(writer, 207, CONTENT_TYPE_XML, &body)
            }
        });
    }

    fn finish_mkcol(&mut self, w: &mut dyn ServerWriter) {
        self.mkcol_pending = false;
        if self.mkcol_had_body {
            self.mkcol_had_body = false;
            Self::send_error(w, 415);
            return;
        }
        self.mkcol_had_body = false;
        if !self.check_mutating_preconditions(w) {
            return;
        }
        let path = self.path.clone();
        let root = self.root_path.clone();
        let canonical = self.canonical_root.clone();
        self.offload(w, move || {
            let Some(lexical) = path else {
                return Ok(404u16);
            };
            let Some(resolved) = canonicalize_path(&root, &canonical, &lexical) else {
                return Ok(403);
            };
            if resolved.exists() {
                return Ok(405);
            }
            // RFC 4918 §9.3: intermediate collections must already exist.
            let Some(parent) = resolved.parent() else {
                return Ok(403);
            };
            if !parent.exists() {
                return Ok(409);
            }
            fs::create_dir(&resolved)?;
            Ok(201)
        }, |code, writer| Self::send_error(writer, code));
    }

    fn handle_copy(&mut self, w: &mut dyn ServerWriter) {
        self.handle_copy_move(w, false);
    }

    fn handle_move(&mut self, w: &mut dyn ServerWriter) {
        self.handle_copy_move(w, true);
    }

    fn handle_copy_move(&mut self, w: &mut dyn ServerWriter, is_move: bool) {
        if !self.check_mutating_preconditions(w) {
            return;
        }
        let Some(dest_hdr) = self.destination.clone() else {
            Self::send_error(w, 400);
            return;
        };
        let src = self.path.clone();
        let root = self.root_path.clone();
        let canonical = self.canonical_root.clone();
        let overwrite = self.overwrite;
        let depth = self.depth;
        let mut store = self.dead_store.clone();
        let max_tree_entries = self.config.max_tree_entries;
        let acl = self.acl_context();
        let src_href = self.href();
        let dest_href = href_for_path(destination_path_part(&dest_hdr));
        self.offload(w, move || {
            // MOVE unbinds the source from its collection; COPY reads it
            // (RFC 3744 appendix B).
            if is_move {
                acl.require(&[(&parent_href(&src_href), PRIV_UNBIND)])?;
            } else {
                acl.require(&[(&src_href, PRIV_READ)])?;
            }
            let Some(src_lex) = src else {
                return Ok(404u16);
            };
            let Some(src_path) = canonicalize_path(&root, &canonical, &src_lex) else {
                return Ok(404);
            };
            let dest_path = resolve_destination(&root, &canonical, &dest_hdr)?;
            if !src_path.exists() {
                return Ok(404);
            }
            let src_is_dir = src_path.is_dir();
            // MOVE requires Depth: infinity when Depth is present (RFC 4918 §9.9).
            if is_move && depth == DEPTH_0 {
                return Ok(403);
            }
            let dest_exists = dest_path.exists();
            let dest_parent = parent_href(&dest_href);
            if is_move {
                acl.require(&[(&dest_parent, PRIV_BIND)])?;
                if dest_exists {
                    acl.require(&[(&dest_parent, PRIV_UNBIND)])?;
                }
            } else if dest_exists {
                acl.require(&[(&dest_href, PRIV_WRITE_CONTENT), (&dest_href, PRIV_WRITE_PROPERTIES)])?;
            } else {
                acl.require(&[(&dest_parent, PRIV_BIND)])?;
            }
            if dest_exists {
                if !overwrite {
                    return Ok(412);
                }
                if dest_path.is_dir() {
                    fs::remove_dir_all(&dest_path)?;
                } else {
                    fs::remove_file(&dest_path)?;
                }
            }
            if is_move {
                fs::rename(&src_path, &dest_path)?;
                if store.has_sidecar_root() {
                    store.move_properties(&src_path, &dest_path)?;
                } else {
                    store.delete_properties(&src_path, src_is_dir)?;
                }
            } else if src_is_dir {
                if depth == DEPTH_0 {
                    // Copy the collection only — no members (RFC 4918 §9.8.3).
                    fs::create_dir(&dest_path)?;
                } else if let Err(code) =
                    copy_dir_all(&src_path, &dest_path, max_tree_entries, &mut 0)
                {
                    return Ok(code);
                }
            } else {
                if let Some(p) = dest_path.parent() {
                    fs::create_dir_all(p)?;
                }
                fs::copy(&src_path, &dest_path)?;
            }
            store.copy_properties(&src_path, &dest_path)?;
            Ok(201)
        }, |code, writer| Self::send_error(writer, code));
    }

    fn handle_unlock(&mut self, w: &mut dyn ServerWriter) {
        if !self.permitted(w, &[(&self.href(), PRIV_UNLOCK)]) {
            return;
        }
        let token = self
            .lock_token
            .clone()
            .or_else(|| self.if_header.clone());
        let Some(token) = token else {
            Self::send_error(w, 400);
            return;
        };
        let token = token.trim().trim_matches(|c| c == '<' || c == '>').to_string();
        let Some(lex) = self.path.clone() else {
            Self::send_error(w, 404);
            return;
        };
        let root = self.root_path.clone();
        let canonical = self.canonical_root.clone();
        let lock_mgr = Arc::clone(&self.lock_manager);
        self.offload(w, move || {
            let resource = canonicalize_path(&root, &canonical, &lex).unwrap_or(lex);
            Ok(lock_mgr.unlock(&resource, &token))
        }, |unlocked: bool, writer| {
            Self::send_error(writer, if unlocked { 204 } else { 409 });
        });
    }

    fn handle_lock(&mut self, w: &mut dyn ServerWriter, parsed: WebDavParsed) {
        let path = self.path.clone();
        let root = self.root_path.clone();
        let canonical = self.canonical_root.clone();
        let href = self.href();
        let depth = self.depth;
        let timeout = parse_timeout_header(self.timeout_header.as_deref());
        let lock_mgr = Arc::clone(&self.lock_manager);
        let lock_req = parsed.lock.unwrap_or_default();
        let refresh_token = self.lock_token.clone();
        let acl = self.acl_context();

        if let Some(token) = refresh_token {
            let token = token.trim().trim_matches(|c| c == '<' || c == '>').to_string();
            let refresh_path = path.clone();
            let refresh_root = root.clone();
            let refresh_canonical = canonical.clone();
            let refresh_lock_mgr = Arc::clone(&lock_mgr);
            let refresh_href = href.clone();
            self.offload(w, move || {
                let Some(lex) = refresh_path else {
                    return Ok(None);
                };
                let resource = canonicalize_path(&refresh_root, &refresh_canonical, &lex).unwrap_or(lex);
                Ok(refresh_lock_mgr.refresh(&resource, &token, timeout))
            }, move |lock: Option<WebDavLock>, writer| match lock {
                Some(lock) => {
                    let body = write_active_lock(&lock, &refresh_href);
                    Self::send_bytes(writer, 200, CONTENT_TYPE_XML, &body);
                }
                None => Self::send_error(writer, 412),
            });
            return;
        }

        let acl_href = href.clone();
        self.offload(w, move || {
            let Some(lex) = path else {
                return Ok(LockOutcome::Status(404));
            };
            let Some(resolved) = canonicalize_path(&root, &canonical, &lex) else {
                return Ok(LockOutcome::Status(404));
            };
            // Locking a resource needs write-content on it; locking an
            // unmapped URL creates it, which binds it into its collection
            // (RFC 3744 appendix B).
            if resolved.exists() {
                acl.require(&[(&acl_href, PRIV_WRITE_CONTENT)])?;
            } else {
                acl.require(&[(&parent_href(&acl_href), PRIV_BIND)])?;
            }
            // RFC 4918 §7.3: LOCK on an unmapped URL creates a locked empty
            // non-collection resource (recommended model). Parent collections
            // must already exist — we do not mkdir -p here.
            let created = if !resolved.exists() {
                let Some(parent) = resolved.parent() else {
                    return Ok(LockOutcome::Status(403));
                };
                if !parent.exists() {
                    return Ok(LockOutcome::Status(409));
                }
                if parent.is_file() {
                    return Ok(LockOutcome::Status(409));
                }
                fs::File::create(&resolved)?;
                true
            } else if resolved.is_dir() {
                // Collection locks are fine; no empty-file creation.
                false
            } else {
                false
            };
            let owner = lock_req.owner.unwrap_or_default();
            let lock = match lock_mgr.lock(
                resolved.clone(),
                lock_req.scope,
                lock_req.ty,
                depth,
                owner,
                timeout,
            ) {
                Some(lock) => lock,
                None => {
                    // Conflict after we created the empty placeholder — remove
                    // it so a failed LOCK does not leave an orphan file.
                    if created {
                        let _ = fs::remove_file(&resolved);
                    }
                    return Ok(LockOutcome::Status(423));
                }
            };
            Ok(LockOutcome::Locked { lock, created })
        }, move |out, writer| match out {
            LockOutcome::Status(c) => Self::send_error(writer, c),
            LockOutcome::Locked { lock, created } => {
                let mut h = Headers::new();
                // §7.3: 201 Created when the LOCK mapped a new resource;
                // 200 OK when locking an already-mapped URL.
                h.status(if created { 201 } else { 200 });
                h.set("Content-Type", CONTENT_TYPE_XML);
                h.set("Lock-Token", format!("<{}>", lock.token()));
                let body = write_active_lock(&lock, &href);
                h.set("Content-Length", body.len().to_string());
                writer.headers(h);
                write_body(writer, Bytes::from(body));
            }
        });
    }

    fn handle_proppatch(&mut self, w: &mut dyn ServerWriter, parsed: WebDavParsed) {
        if !self.check_mutating_preconditions(w) {
            return;
        }
        let Some(patch) = parsed.proppatch else {
            Self::send_error(w, 400);
            return;
        };
        let path = self.path.clone();
        let root = self.root_path.clone();
        let canonical = self.canonical_root.clone();
        let href = self.href();
        let mut store = self.dead_store.clone();
        self.offload(w, move || {
            let Some(lex) = path else {
                return Ok(ProppatchOutcome::Status(404));
            };
            let Some(resolved) = canonicalize_path(&root, &canonical, &lex) else {
                return Ok(ProppatchOutcome::Status(404));
            };
            if !resolved.exists() {
                return Ok(ProppatchOutcome::Status(404));
            }
            for upd in &patch.updates {
                match upd.operation {
                    ProppatchOp::Set => store.set_property(
                        &resolved,
                        &upd.namespace_uri,
                        &upd.local_name,
                        &upd.value,
                        upd.is_xml,
                    )?,
                    ProppatchOp::Remove => {
                        store.remove_property(&resolved, &upd.namespace_uri, &upd.local_name)?
                    }
                }
            }
            let mut ms = MultistatusWriter::new();
            ms.response(&href, |r| {
                r.propstat("HTTP/1.1 200 OK", |w| {
                    for upd in &patch.updates {
                        write_live_property(w, &upd.namespace_uri, &upd.local_name, "")?;
                    }
                    Ok(())
                })
            })
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            Ok(ProppatchOutcome::Body(ms.finish()))
        }, |out, writer| match out {
            ProppatchOutcome::Status(c) => Self::send_error(writer, c),
            ProppatchOutcome::Body(body) => Self::send_bytes(writer, 207, CONTENT_TYPE_XML, &body),
        });
    }

    /// Streams the multistatus document out as each resource's `<response>`
    /// is generated (issue #193), rather than buffering the whole thing
    /// into one `Vec<u8>` before sending anything — the response is
    /// chunked (no upfront `Content-Length`, since the total size isn't
    /// known ahead of time), one `response_body_content` call per resource.
    /// Runs entirely off the reactor thread, same as every other handler
    /// here (`self.storage.submit_on`), but delivers incrementally via
    /// repeated `ServerResponseHandle::execute` calls rather than
    /// `offload`'s single result-then-done shape — `execute` calls made in
    /// order from the same (storage) thread land on the reactor in that
    /// same order, which is what keeps the chunks correctly sequenced.
    fn handle_propfind(&mut self, w: &mut dyn ServerWriter, parsed: WebDavParsed) {
        let pf = parsed.propfind.unwrap_or_default();
        let path = self.path.clone();
        let root = self.root_path.clone();
        let canonical = self.canonical_root.clone();
        let depth = self.depth;
        let request_path = self.request_path.clone();
        let store = self.dead_store.clone();
        let sidecar_active = store.has_sidecar_root();
        let lock_mgr = Arc::clone(&self.lock_manager);
        let types = self.content_types.clone();
        let content_language = self.config.content_language.clone();
        let max_tree_entries = self.config.max_tree_entries;
        let acl_ctx = self.acl_context();

        let rh = w.response_handle();
        let rh_for_reject = rh.clone();
        let conn = rh.conn_handle().clone();
        let storage = Arc::clone(&self.storage);
        self.storage.submit_on(
            conn,
            move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
                let Some(lex) = path else {
                    rh.execute(|writer| Self::send_error(writer, 404));
                    return Ok(());
                };
                let Some(resolved) = canonicalize_path(&root, &canonical, &lex) else {
                    rh.execute(|writer| Self::send_error(writer, 404));
                    return Ok(());
                };
                if !resolved.exists() || store.is_sidecar(&resolved) {
                    rh.execute(|writer| Self::send_error(writer, 404));
                    return Ok(());
                }
                let resources = match collect_propfind_resources(
                    &resolved,
                    &request_path,
                    depth,
                    max_tree_entries,
                    sidecar_active,
                ) {
                        Ok(r) => r,
                        Err(code) => {
                            rh.execute(move |writer| Self::send_error(writer, code));
                            return Ok(());
                        }
                    };

                let source = PropfindSource {
                    resources: resources.into_iter(),
                    ms: Some(MultistatusWriter::new()),
                    pf,
                    types,
                    lock_mgr,
                    store,
                    content_language,
                    acl_ctx,
                };
                let end_rh = rh.clone();
                let storage = Arc::clone(&storage);
                rh.execute(move |writer| {
                    let mut h = Headers::new();
                    h.status(207);
                    h.set("Content-Type", CONTENT_TYPE_XML);
                    writer.headers(h);
                    writer.start_response_body();
                    // Each `<response>` is written as the peer takes the last
                    // one, on a storage thread that is free while it waits.
                    write_from(&storage, writer, source, move |w, result| match result {
                        Ok(()) => w.end_message(),
                        // The status is out and the document is cut short:
                        // ending the message would pass it off as whole.
                        Err(_) => end_rh.conn_handle().close(),
                    });
                });
                Ok(())
            },
            move |result: Result<(), StorageError>| {
                // Every success/error response was already delivered via
                // `rh.execute` above, during `op`'s own execution — except
                // `Rejected` (storage queue full), which fires *before*
                // `op` ever runs, so nothing has been sent yet and it's
                // still safe to reply here. A `Task` error (the closure
                // itself panicked) could happen after streaming has
                // already started, with no safe way to downgrade an
                // in-progress chunked response to an error status — same
                // as any other framework streaming a body in pieces.
                if let Err(StorageError::Rejected) = result {
                    rh_for_reject.execute(|writer| Self::send_error(writer, 503));
                }
            },
        );
    }

    fn check_mutating_preconditions(&self, w: &mut dyn ServerWriter) -> bool {
        let Some(ref path) = self.path else {
            Self::send_error(w, 404);
            return false;
        };
        if self.lock_manager.is_locked(path) {
            if let Some(ref token) = self.lock_token {
                if self.lock_manager.validate_token(path, token) {
                    return true;
                }
            }
            if let Some(ref hdr) = self.if_header {
                let groups = parse_if_header(hdr);
                if evaluate_if_header(&groups, path, &self.href(), &self.lock_manager, None) {
                    return true;
                }
            }
            Self::send_error(w, 423);
            return false;
        }
        true
    }
}

enum DeleteOutcome {
    Status(u16),
    MultiStatus(Vec<u8>),
}

enum ProppatchOutcome {
    Status(u16),
    Body(Vec<u8>),
}

enum LockOutcome {
    Status(u16),
    /// Successful LOCK; `created` is true when this LOCK mapped a new empty
    /// resource (RFC 4918 §7.3).
    Locked { lock: WebDavLock, created: bool },
}

fn io_err(msg: &str) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(std::io::Error::other(msg))
}

/// Shared, mutex-guarded PUT state (issue #186) — see
/// [`WebDavHandler::put_state`].
#[derive(Default)]
struct PutState {
    file: Option<fs::File>,
    /// True once `handle_put_headers`'s offloaded open (canonicalize +
    /// create-dir + `File::create`) has succeeded.
    open_done: bool,
    queue: VecDeque<Vec<u8>>,
    /// Bytes in `queue`.
    queued: usize,
    /// The request body is paused until `queue` has drained.
    held: bool,
    /// One write in flight at a time — set while a chunk is submitted to
    /// the storage pool, cleared once its callback lands and the queue is
    /// empty.
    draining: bool,
    /// `end_request_body` has fired — no more chunks are coming.
    finished: bool,
    /// A final response (success or error) has been claimed — every site
    /// that's about to respond checks-and-sets this under the lock first,
    /// so exactly one response is ever sent even though the size cap (on
    /// the reactor thread) and open/write failures (on the storage thread)
    /// can both discover a reason to respond.
    done: bool,
}

/// Drain the next queued PUT chunk (if any) by submitting its write to the
/// storage pool; on completion, either drains the next one or — once the
/// queue is empty and `end_request_body` has already fired — sends the
/// `201` response. Free function (not a `WebDavHandler` method) since it
/// needs to re-invoke itself from inside a `'static` storage callback,
/// which only has cloned `Arc`s/a `ServerResponseHandle`, not `&mut
/// WebDavHandler`. Mirrors `hopf_smtp::server::spool::drain_next` (#184) /
/// `hopf_imap`'s `drain_next_append_chunk` (#185).
fn drain_put_writes(
    state: Arc<Mutex<PutState>>,
    storage: Arc<StorageExecutor>,
    rh: ServerResponseHandle,
) {
    let (chunk, resume) = {
        let mut g = state.lock().unwrap();
        match g.queue.pop_front() {
            Some(c) => {
                g.queued -= c.len();
                let resume = g.held && g.queued <= PUT_LOW_WATER;
                if resume {
                    g.held = false;
                }
                (c, resume)
            }
            None => {
                g.draining = false;
                if g.finished && !g.done {
                    g.done = true;
                    drop(g);
                    rh.execute(|w| WebDavHandler::send_error(w, 201));
                }
                return;
            }
        }
    };
    if resume {
        rh.resume_body();
    }
    let op_state = Arc::clone(&state);
    let cb_state = Arc::clone(&state);
    let cb_storage = Arc::clone(&storage);
    let cb_rh = rh.clone();
    storage.submit_on(
        rh.conn_handle().clone(),
        move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let mut g = op_state.lock().unwrap();
            let f = g
                .file
                .as_mut()
                .expect("PUT file is open before any chunk is queued for writing");
            f.write_all(&chunk)?;
            Ok(())
        },
        move |result: Result<(), StorageError>| {
            if result.is_err() {
                let mut g = cb_state.lock().unwrap();
                if !g.done {
                    g.done = true;
                    g.queue.clear();
                    drop(g);
                    cb_rh.execute(|w| WebDavHandler::send_error(w, 500));
                }
                return;
            }
            drain_put_writes(cb_state, cb_storage, cb_rh);
        },
    );
}

/// A 207 body, produced a few `<response>` elements at a time as it is asked
/// for.
struct PropfindSource {
    resources: std::vec::IntoIter<(PathBuf, String)>,
    /// `None` once the closing tag has been given.
    ms: Option<MultistatusWriter>,
    pf: crate::parser::PropfindRequest,
    types: HashMap<String, String>,
    lock_mgr: Arc<WebDavLockManager>,
    store: DeadPropertyStore,
    content_language: Option<String>,
    acl_ctx: AclContext,
}

impl hopf_http::BodySource for PropfindSource {
    fn next_block(&mut self) -> io::Result<Option<Bytes>> {
        let Some(ms) = self.ms.as_mut() else {
            return Ok(None);
        };
        let mut block = Vec::new();
        while block.len() < FILE_BLOCK {
            let Some((rpath, rhref)) = self.resources.next() else {
                let tail = self.ms.take().expect("checked above").finish();
                block.extend_from_slice(&tail);
                return Ok(Some(Bytes::from(block)));
            };
            let (pf, types, lock_mgr, store) =
                (&self.pf, &self.types, &self.lock_mgr, &mut self.store);
            let (language, acl) = (self.content_language.as_deref(), &self.acl_ctx);
            ms.response(&rhref, |r| {
                r.propstat("HTTP/1.1 200 OK", |w| {
                    append_propfind_props(w, pf, &rpath, &rhref, types, lock_mgr, store, language, acl)
                        .map_err(|c| io::Error::other(format!("propfind {c}")))
                })
            })?;
            block.extend_from_slice(&ms.take_written());
        }
        Ok(Some(Bytes::from(block)))
    }
}

/// An upload is held back once this much of it waits to be written, and let
/// go again once the backlog is down to `PUT_LOW_WATER`.
const PUT_HIGH_WATER: usize = 256 * 1024;
const PUT_LOW_WATER: usize = 64 * 1024;

/// How much of a file is read at a time to serve it.
const FILE_BLOCK: usize = 64 * 1024;

fn find_welcome(dir: &Path, names: &[String]) -> Option<PathBuf> {
    for name in names {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// An HTML index of a directory, produced a block of entries at a time as it
/// is asked for, so a directory of any size is listed in constant memory.
struct ListingSource {
    request_path: String,
    entries: Option<fs::ReadDir>,
    sidecar_active: bool,
    started: bool,
}

impl ListingSource {
    fn open(request_path: &str, dir: &Path, sidecar_active: bool) -> io::Result<Self> {
        Ok(Self {
            request_path: request_path.to_string(),
            entries: Some(fs::read_dir(dir)?),
            sidecar_active,
            started: false,
        })
    }
}

impl hopf_http::BodySource for ListingSource {
    fn next_block(&mut self) -> io::Result<Option<Bytes>> {
        let Some(entries) = self.entries.as_mut() else {
            return Ok(None);
        };
        let mut html = String::new();
        if !self.started {
            self.started = true;
            let escaped = html_escape(&self.request_path);
            html.push_str(&format!(
                "<!DOCTYPE html><html><head><title>Index of {escaped}</title></head><body><h1>Index of {escaped}</h1><ul>"
            ));
        }
        while html.len() < FILE_BLOCK {
            let Some(entry) = entries.next() else {
                html.push_str("</ul></body></html>");
                self.entries = None;
                break;
            };
            let name = entry?.file_name().to_string_lossy().into_owned();
            if !self.sidecar_active && is_sidecar_name(&name) {
                continue;
            }
            let href = if self.request_path.ends_with('/') {
                format!("{}{}", self.request_path, name)
            } else {
                format!("{}/{}", self.request_path, name)
            };
            html.push_str("<li><a href=\"");
            html.push_str(&html_escape(&href));
            html.push_str("\">");
            html.push_str(&html_escape(&name));
            html.push_str("</a></li>");
        }
        Ok(Some(Bytes::from(html.into_bytes())))
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn content_type_for(path: &Path, map: &HashMap<String, String>) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .and_then(|e| map.get(&e.to_ascii_lowercase()))
        .cloned()
        .unwrap_or_else(|| "application/octet-stream".to_string())
}

fn weak_etag(path: &Path, meta: &fs::Metadata) -> String {
    let mut h = Sha256::new();
    h.update(path.to_string_lossy().as_bytes());
    h.update(meta.len().to_string().as_bytes());
    if let Ok(t) = meta.modified() {
        h.update(
            t.duration_since(UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
                .as_millis()
                .to_string()
                .as_bytes(),
        );
    }
    let digest = h.finalize();
    format!("W/\"{:02x}{:02x}{:02x}{:02x}\"", digest[0], digest[1], digest[2], digest[3])
}

/// The current validators of a file or collection: its weak entity-tag and
/// modification time.
fn validators_of(path: &Path, meta: &fs::Metadata) -> Validators {
    let mut v = Validators::new();
    if let Some(tag) = EntityTag::parse(&weak_etag(path, meta)) {
        v = v.etag(tag);
    }
    if let Ok(t) = meta.modified() {
        v = v.last_modified(t);
    }
    v
}

fn http_date(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64;
    format_http_date(secs)
}

fn format_http_date(secs: i64) -> String {
    const DAYS: &[&str] = &["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: &[&str] = &[
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = secs / 86400;
    let time = secs % 86400;
    let hour = (time / 3600) as u32;
    let min = ((time % 3600) / 60) as u32;
    let sec = (time % 60) as u32;
    // 1970-01-01 was Thursday
    let wday = ((days + 3) % 7) as usize;
    let mut y = 1970i64;
    let mut day = days;
    loop {
        let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
        let year_days = if leap { 366 } else { 365 };
        if day < year_days {
            break;
        }
        day -= year_days;
        y += 1;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31, 30, 31, 30, 31, 31, 30, 31, 30, 31,
    ];
    let mut m = 0usize;
    while m < 12 && day >= mdays[m] as i64 {
        day -= mdays[m] as i64;
        m += 1;
    }
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        DAYS[wday],
        day + 1,
        MONTHS[m],
        y,
        hour,
        min,
        sec
    )
}

/// The path of a `Destination` header, which may be an absolute URI.
fn destination_path_part(dest: &str) -> &str {
    if let Some(idx) = dest.find("://") {
        let rest = &dest[idx + 3..];
        rest.find('/').map(|i| &rest[i..]).unwrap_or("/")
    } else {
        dest
    }
}

fn resolve_destination(
    root: &Path,
    canonical: &Path,
    dest: &str,
) -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    let req = destination_path_part(dest).trim_start_matches('/');
    let lexical = resolve_path_lexical(root, req).ok_or_else(|| io_err("bad destination"))?;
    canonicalize_path(root, canonical, &lexical).ok_or_else(|| io_err("bad destination"))
}

fn copy_dir_all(
    src: &Path,
    dst: &Path,
    max_entries: usize,
    count: &mut usize,
) -> Result<(), u16> {
    *count = count.saturating_add(1);
    if *count > max_entries {
        return Err(507);
    }
    fs::create_dir_all(dst).map_err(|_| 500u16)?;
    for entry in fs::read_dir(src).map_err(|_| 500u16)? {
        let entry = entry.map_err(|_| 500u16)?;
        let ty = entry.file_type().map_err(|_| 500u16)?;
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &target, max_entries, count)?;
        } else {
            *count = count.saturating_add(1);
            if *count > max_entries {
                return Err(507);
            }
            fs::copy(entry.path(), target).map_err(|_| 500u16)?;
        }
    }
    Ok(())
}

/// Recursively delete `path`, recording per-member failures for a 207
/// Multi-Status (RFC 4918 §9.6.1) instead of aborting on the first error.
fn delete_recursive(
    path: &Path,
    href: &str,
    store: &mut DeadPropertyStore,
    errors: &mut Vec<(String, u16)>,
) {
    let sidecar_active = store.has_sidecar_root();
    if path.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !sidecar_active && is_sidecar_name(&name) {
                    continue;
                }
                let child_path = entry.path();
                let child_href = if href.ends_with('/') {
                    format!("{href}{name}")
                } else {
                    format!("{href}/{name}")
                };
                let child_href =
                    ensure_trailing_slash_for_collection(&child_href, child_path.is_dir());
                delete_recursive(&child_path, &child_href, store, errors);
            }
        }
        match fs::remove_dir(path) {
            Ok(()) => {
                let _ = store.delete_properties(path, true);
            }
            Err(_) => {
                // Children that failed leave the directory non-empty → 424.
                let code = if errors.is_empty() { 403 } else { 424 };
                errors.push((href.to_string(), code));
            }
        }
    } else {
        match fs::remove_file(path) {
            Ok(()) => {
                let _ = store.delete_properties(path, false);
            }
            Err(_) => errors.push((href.to_string(), 403)),
        }
    }
}

fn collect_propfind_resources(
    root: &Path,
    request_path: &str,
    depth: i32,
    max_entries: usize,
    sidecar_active: bool,
) -> Result<Vec<(PathBuf, String)>, u16> {
    let mut out = Vec::new();
    let base_href = href_for_path(request_path);
    out.push((root.to_path_buf(), base_href.clone()));
    if depth == DEPTH_0 {
        return Ok(out);
    }
    if root.is_dir() {
        collect_propfind_children(
            &mut out,
            root,
            &base_href,
            depth == DEPTH_INFINITY,
            max_entries,
            sidecar_active,
        )?;
    }
    Ok(out)
}

/// Depth 1: immediate children only. Depth infinity: recursive tree.
fn collect_propfind_children(
    out: &mut Vec<(PathBuf, String)>,
    dir: &Path,
    base_href: &str,
    recursive: bool,
    max_entries: usize,
    sidecar_active: bool,
) -> Result<(), u16> {
    for entry in fs::read_dir(dir).map_err(|_| 500u16)? {
        let entry = entry.map_err(|_| 500u16)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !sidecar_active && is_sidecar_name(&name) {
            continue;
        }
        if out.len() >= max_entries {
            return Err(507);
        }
        let child_href = if base_href.ends_with('/') {
            format!("{base_href}{name}")
        } else {
            format!("{base_href}/{name}")
        };
        let path = entry.path();
        let is_dir = path.is_dir();
        let href = ensure_trailing_slash_for_collection(&child_href, is_dir);
        out.push((path.clone(), href.clone()));
        if recursive && is_dir {
            collect_propfind_children(out, &path, &href, true, max_entries, sidecar_active)?;
        }
    }
    Ok(())
}

// Each PROPFIND property needs its own independent XML-writer input.
#[allow(clippy::too_many_arguments)]
fn append_propfind_props(
    w: &mut PropXmlWriter,
    pf: &crate::parser::PropfindRequest,
    path: &Path,
    href: &str,
    types: &HashMap<String, String>,
    lock_mgr: &WebDavLockManager,
    store: &mut DeadPropertyStore,
    content_language: Option<&str>,
    acl_ctx: &AclContext,
) -> Result<(), u16> {
    let meta = fs::metadata(path).map_err(|_| 500u16)?;
    let is_dir = meta.is_dir();
    let _href = ensure_trailing_slash_for_collection(href, is_dir);

    match pf.kind {
        PropfindType::Propname => {
            for name in live_prop_names(acl_ctx.enabled) {
                // Only advertise getcontentlanguage when configured.
                if *name == *constants::PROP_GETCONTENTLANGUAGE && content_language.is_none() {
                    continue;
                }
                write_live_property(w, NAMESPACE, name, "").map_err(|_| 500u16)?;
            }
        }
        PropfindType::Allprop | PropfindType::Prop => {
            append_live_props(
                w,
                path,
                href,
                &meta,
                is_dir,
                types,
                lock_mgr,
                store,
                content_language,
                acl_ctx,
            )?;
            if pf.kind == PropfindType::Prop {
                for req in &pf.properties {
                    if !is_live_prop(&req.local_name, acl_ctx.enabled) {
                        let props = store.get_properties(path, Some(is_dir)).map_err(|_| 500u16)?;
                        let key = crate::dead_props::make_key(&req.namespace_uri, &req.local_name);
                        if let Some(dp) = props.get(&key) {
                            write_dead_property(w, dp).map_err(|_| 500u16)?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn live_prop_names(acl_enabled: bool) -> Vec<&'static str> {
    let mut names: Vec<&'static str> = vec![
        constants::PROP_CREATIONDATE,
        constants::PROP_DISPLAYNAME,
        constants::PROP_GETCONTENTLANGUAGE,
        constants::PROP_GETCONTENTLENGTH,
        constants::PROP_GETCONTENTTYPE,
        constants::PROP_GETETAG,
        constants::PROP_GETLASTMODIFIED,
        constants::PROP_RESOURCETYPE,
        constants::PROP_SOURCE,
        constants::PROP_SUPPORTEDLOCK,
        constants::PROP_LOCKDISCOVERY,
    ];
    if acl_enabled {
        names.extend(acl_live_property_names());
    }
    names
}

fn is_live_prop(name: &str, acl_enabled: bool) -> bool {
    live_prop_names(acl_enabled).contains(&name)
}

// Each live RFC 4918 property needs its own independent XML-writer input.
#[allow(clippy::too_many_arguments)]
fn append_live_props(
    w: &mut PropXmlWriter,
    path: &Path,
    href: &str,
    meta: &fs::Metadata,
    is_dir: bool,
    types: &HashMap<String, String>,
    lock_mgr: &WebDavLockManager,
    store: &mut DeadPropertyStore,
    content_language: Option<&str>,
    acl_ctx: &AclContext,
) -> Result<(), u16> {
    let created = meta.created().or_else(|_| meta.modified()).ok();
    if let Some(t) = created {
        write_live_property(
            w,
            NAMESPACE,
            constants::PROP_CREATIONDATE,
            &iso8601_date(t),
        )
        .map_err(|_| 500u16)?;
    }
    let display = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    write_live_property(w, NAMESPACE, constants::PROP_DISPLAYNAME, display).map_err(|_| 500u16)?;
    if let Some(lang) = content_language {
        write_live_property(w, NAMESPACE, constants::PROP_GETCONTENTLANGUAGE, lang)
            .map_err(|_| 500u16)?;
    }
    if !is_dir {
        write_live_property(
            w,
            NAMESPACE,
            constants::PROP_GETCONTENTLENGTH,
            &meta.len().to_string(),
        )
        .map_err(|_| 500u16)?;
        write_live_property(
            w,
            NAMESPACE,
            constants::PROP_GETCONTENTTYPE,
            &content_type_for(path, types),
        )
        .map_err(|_| 500u16)?;
        write_live_property(w, NAMESPACE, constants::PROP_GETETAG, &weak_etag(path, meta))
            .map_err(|_| 500u16)?;
    }
    if let Ok(modified) = meta.modified() {
        write_live_property(
            w,
            NAMESPACE,
            constants::PROP_GETLASTMODIFIED,
            &http_date(modified),
        )
        .map_err(|_| 500u16)?;
    }
    if is_dir {
        write_collection_resourcetype(w).map_err(|_| 500u16)?;
    } else {
        write_empty_resourcetype(w).map_err(|_| 500u16)?;
    }
    // RFC 4918 §15.10 — typically empty; still advertised as a live property.
    write_live_property(w, NAMESPACE, constants::PROP_SOURCE, "").map_err(|_| 500u16)?;
    write_supported_lock(w).map_err(|_| 500u16)?;
    let locks = lock_mgr.get_covering_locks(path);
    write_lock_discovery(w, &locks, href).map_err(|_| 500u16)?;
    let dead = store.get_properties(path, Some(is_dir)).map_err(|_| 500u16)?;
    for dp in dead.values() {
        write_dead_property(w, dp).map_err(|_| 500u16)?;
    }
    write_acl_live_properties(w, acl_ctx)?;
    Ok(())
}

fn iso8601_date(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64;
    // Reuse civil breakdown from IMF-fixdate formatting.
    let imf = format_http_date(secs);
    // "Mon, 01 Jan 2024 00:00:00 GMT" → "2024-01-01T00:00:00Z"
    let rest = imf.split_once(", ").map(|(_, r)| r).unwrap_or(&imf);
    let mut parts = rest.split_whitespace();
    let day = parts.next().unwrap_or("01");
    let month = match parts.next().unwrap_or("Jan") {
        "Jan" => "01",
        "Feb" => "02",
        "Mar" => "03",
        "Apr" => "04",
        "May" => "05",
        "Jun" => "06",
        "Jul" => "07",
        "Aug" => "08",
        "Sep" => "09",
        "Oct" => "10",
        "Nov" => "11",
        "Dec" => "12",
        _ => "01",
    };
    let year = parts.next().unwrap_or("1970");
    let time = parts.next().unwrap_or("00:00:00");
    format!("{year}-{month}-{day}T{time}Z")
}

fn parse_timeout_header(raw: Option<&str>) -> i64 {
    let Some(raw) = raw else {
        return constants::DEFAULT_LOCK_TIMEOUT_SECONDS;
    };
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case(constants::TIMEOUT_INFINITE) {
        return -1;
    }
    if let Some(rest) = raw.strip_prefix(constants::TIMEOUT_SECOND_PREFIX) {
        if let Ok(n) = rest.parse::<i64>() {
            return n.clamp(0, constants::MAX_LOCK_TIMEOUT_SECONDS);
        }
    }
    // Also accept bare "Second-N" case variants and comma-separated first token.
    let first = raw.split(',').next().unwrap_or(raw).trim();
    if let Some(rest) = first
        .strip_prefix("Second-")
        .or_else(|| first.strip_prefix("second-"))
    {
        if let Ok(n) = rest.parse::<i64>() {
            return n.clamp(0, constants::MAX_LOCK_TIMEOUT_SECONDS);
        }
    }
    constants::DEFAULT_LOCK_TIMEOUT_SECONDS
}

#[cfg(test)]
mod tests {
    use super::*;
    use hopf_http::parse_http_date;
    #[cfg_attr(not(feature = "integration"), allow(unused_imports))]
    use crate::dead_props::DeadPropMode;
    use std::time::Duration;

    #[test]
    fn iso8601_matches_known_instant() {
        let t = UNIX_EPOCH + Duration::from_secs(1704067200);
        assert_eq!(iso8601_date(t), "2024-01-01T00:00:00Z");
    }

    #[cfg(feature = "integration")]
    #[test]
    fn delete_recursive_removes_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("col");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("a.txt"), b"a").unwrap();
        let nested = root.join("sub");
        fs::create_dir(&nested).unwrap();
        fs::write(nested.join("b.txt"), b"b").unwrap();

        let mut store = DeadPropertyStore::new(DeadPropMode::None);
        let mut errors = Vec::new();
        delete_recursive(&root, "/col/", &mut store, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        assert!(!root.exists());
    }

    #[test]
    fn parse_http_date_from_hopf_http_enables_304_path() {
        let t = parse_http_date("Mon, 01 Jan 2024 00:00:00 GMT").unwrap();
        assert_eq!(
            t.duration_since(UNIX_EPOCH).unwrap().as_secs(),
            1704067200
        );
    }

    #[test]
    fn html_escape_covers_full_text_and_attribute_context() {
        assert_eq!(
            html_escape(r#"a&b<c>d"e'f"#),
            "a&amp;b&lt;c&gt;d&quot;e&#39;f"
        );
        let mut source = ListingSource::open("/dir<script>", Path::new("."), false).unwrap();
        let mut listing = Vec::new();
        while let Some(block) = hopf_http::BodySource::next_block(&mut source).unwrap() {
            listing.extend_from_slice(&block);
        }
        let s = String::from_utf8(listing).unwrap();
        assert!(s.contains("Index of /dir&lt;script&gt;"));
        assert!(!s.contains("Index of /dir<script"));
        assert!(s.ends_with("</ul></body></html>"));
    }
}

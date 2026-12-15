// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Shared H3 request-stream response state for in-callback and deferred writes.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};

use hopf_core::{
    subsystem_log, Bytes, ConnHandle, Endpoint, LogLevel, WriteReadyCallback, WRITE_HIGH_WATER,
};

use crate::headers::Headers;
use crate::stream::{
    ProtocolUpgradeHandler, ResponseControl, ServerResponseHandle, ServerWriter, WritableCallback,
};
use crate::tunnel::TunnelSink;

/// Outbound response fields for one HTTP/3 request stream.
pub(crate) struct H3WriterShared {
    pub headers: Option<Headers>,
    pub trailers: Option<Headers>,
    /// Body taken from the handler and not yet sent, in order, as it came.
    pub body: VecDeque<Bytes>,
    /// Bytes in `body`.
    pub body_len: usize,
    /// How much more the handler may write now: what the stream could take
    /// at the last flush, less what has been queued since.
    pub room: usize,
    /// Run once there is room to write more body.
    pub writable: Option<WritableCallback>,
    /// A tunnel's callback for room, with the handle it runs through.
    pub tunnel_ready: Option<(WriteReadyCallback, ConnHandle)>,
    /// An upgraded handler has output waiting for room.
    pub upgrade_waiting: bool,
    pub complete: bool,
    pub body_paused: bool,
    pub needs_flush: bool,
    pub upgrade_handler: Option<Box<dyn ProtocolUpgradeHandler>>,
    pub upgraded: bool,
    pub headers_sent: bool,
    /// When true with [`Self::complete`], an upgraded stream should FIN
    /// (WebSocket Close / protocol error). Normal upgraded streams stay open.
    pub upgrade_fin: bool,
}

impl H3WriterShared {
    fn new() -> Self {
        Self {
            headers: None,
            trailers: None,
            body: VecDeque::new(),
            body_len: 0,
            room: WRITE_HIGH_WATER,
            writable: None,
            tunnel_ready: None,
            upgrade_waiting: false,
            complete: false,
            body_paused: false,
            needs_flush: false,
            upgrade_handler: None,
            upgraded: false,
            headers_sent: false,
            upgrade_fin: false,
        }
    }
}

pub(crate) struct H3ResponseControl {
    conn: Mutex<ConnHandle>,
    flush: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub shared: Arc<Mutex<H3WriterShared>>,
}

impl H3ResponseControl {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            conn: Mutex::new(ConnHandle::from_execute(Arc::new(|task| task()))),
            flush: Mutex::new(None),
            shared: Arc::new(Mutex::new(H3WriterShared::new())),
        })
    }

    pub(crate) fn bind_conn(&self, conn: ConnHandle) {
        *self.conn.lock().unwrap() = conn;
    }

    pub(crate) fn set_flush(&self, flush: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.flush.lock().unwrap() = flush;
    }

    pub(crate) fn conn_handle(&self) -> ConnHandle {
        self.conn.lock().unwrap().clone()
    }

    pub(crate) fn body_paused(&self) -> bool {
        self.shared.lock().unwrap().body_paused
    }

    #[allow(dead_code)]
    pub(crate) fn needs_flush(&self) -> bool {
        self.shared.lock().unwrap().needs_flush
    }

    #[allow(dead_code)]
    pub(crate) fn clear_needs_flush(&self) {
        self.shared.lock().unwrap().needs_flush = false;
    }

    pub(crate) fn take_upgrade(&self) -> Option<Box<dyn ProtocolUpgradeHandler>> {
        self.shared.lock().unwrap().upgrade_handler.take()
    }

    /// Whether a response (headers) has started going out.
    pub(crate) fn headers_sent(&self) -> bool {
        self.shared.lock().unwrap().headers_sent
    }

    pub(crate) fn writer(self: &Arc<Self>) -> H3SessionWriter {
        H3SessionWriter {
            control: Arc::clone(self),
        }
    }

    /// Have the stream look at itself again: a callback was registered from
    /// somewhere its flush will not be looking.
    fn wake(&self) {
        self.shared.lock().unwrap().needs_flush = true;
        if let Some(cb) = self.flush.lock().unwrap().clone() {
            cb();
        }
    }

    fn try_flush_after_execute(self: &Arc<Self>) {
        self.shared.lock().unwrap().needs_flush = true;
        if let Some(cb) = self.flush.lock().unwrap().clone() {
            cb();
        }
    }

    fn pause_body(&self) {
        self.shared.lock().unwrap().body_paused = true;
    }

    fn resume_body(&self) {
        self.shared.lock().unwrap().body_paused = false;
        if let Some(cb) = self.flush.lock().unwrap().clone() {
            cb();
        }
    }
}

/// The tunnel side of the [`ConnHandle`] a request's handler holds.
#[derive(Clone)]
pub(crate) struct H3ServerSink {
    pub(crate) shared: Weak<Mutex<H3WriterShared>>,
    pub(crate) stream: ConnHandle,
}

impl H3ServerSink {
    /// Change the stream's outbound state and have the stream send it.
    fn update(&self, change: impl FnOnce(&mut H3WriterShared)) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        {
            let mut shared = shared.lock().unwrap();
            if shared.upgrade_fin {
                return;
            }
            change(&mut shared);
            shared.needs_flush = true;
        }
        self.stream.poke();
    }
}

impl TunnelSink for H3ServerSink {
    fn is_tunnel(&self) -> bool {
        self.shared.upgrade().is_some_and(|s| s.lock().unwrap().upgraded)
    }

    fn write(&self, data: &[u8]) {
        self.update(|shared| {
            shared.room = shared.room.saturating_sub(data.len());
            shared.body_len += data.len();
            shared.body.push_back(Bytes::copy_from_slice(data));
        });
    }

    fn write_room(&self, connection_room: usize) -> usize {
        self.shared
            .upgrade()
            .map_or(0, |s| s.lock().unwrap().room.min(connection_room))
    }

    fn on_write_ready(
        &self,
        handle: &ConnHandle,
        callback: Option<WriteReadyCallback>,
        _connection: &mut dyn Endpoint,
    ) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        {
            let mut shared = shared.lock().unwrap();
            shared.tunnel_ready = callback.map(|cb| (cb, handle.clone()));
            shared.needs_flush = true;
        }
        self.stream.poke();
    }

    fn finish(&self) {
        self.update(|shared| {
            shared.complete = true;
            shared.upgrade_fin = true;
        });
    }

    fn close_request(&self, _endpoint: &mut dyn Endpoint) {
        // A FIN here would make a cut-off response look complete.
        subsystem_log(
            LogLevel::Warn,
            "hopf-http",
            "h3.response_handle.close",
            "close on an HTTP/3 request's ConnHandle was dropped; use ServerResponseHandle::execute",
        );
    }
}

pub(crate) struct ArcH3ResponseControl {
    inner: Arc<H3ResponseControl>,
}

impl ArcH3ResponseControl {
    pub(crate) fn new(inner: Arc<H3ResponseControl>) -> Arc<Self> {
        Arc::new(Self { inner })
    }
}

impl ResponseControl for ArcH3ResponseControl {
    fn conn_handle(&self) -> ConnHandle {
        self.inner.conn_handle()
    }

    fn execute(&self, f: Box<dyn FnOnce(&mut dyn ServerWriter) + Send>) {
        let control = Arc::clone(&self.inner);
        let conn = control.conn_handle();
        conn.execute(Box::new(move || {
            let mut writer = control.writer();
            f(&mut writer);
            control.try_flush_after_execute();
        }));
    }

    fn pause_body(&self) {
        self.inner.pause_body();
    }

    fn resume_body(&self) {
        self.inner.resume_body();
    }
}

pub(crate) struct H3SessionWriter {
    control: Arc<H3ResponseControl>,
}

impl H3SessionWriter {
    fn with_shared<R>(&mut self, f: impl FnOnce(&mut H3WriterShared) -> R) -> R {
        let mut s = self.control.shared.lock().unwrap();
        f(&mut s)
    }
}

impl ServerWriter for H3SessionWriter {
    fn headers(&mut self, headers: Headers) {
        self.with_shared(|s| {
            s.headers = Some(headers);
        });
    }

    fn start_response_body(&mut self) {}

    fn body_content(&mut self, data: &mut Bytes) {
        self.with_shared(|s| {
            if s.complete && !s.upgraded {
                // The response has ended; nothing more goes out on it.
                data.clear();
                return;
            }
            let n = data.len().min(s.room);
            if n == 0 {
                return;
            }
            s.room -= n;
            s.body_len += n;
            s.body.push_back(data.split_to(n));
        });
    }

    fn on_writable(&mut self, callback: WritableCallback) {
        // The stream runs it when it has room, after its own flush and not
        // from here.
        self.with_shared(|s| s.writable = Some(callback));
        self.control.wake();
    }

    fn end_message(&mut self) {
        self.with_shared(|s| {
            s.complete = true;
        });
    }

    fn trailers(&mut self, headers: Headers) {
        self.with_shared(|s| {
            s.trailers = Some(headers);
            s.complete = true;
        });
    }

    fn upgrade(
        &mut self,
        headers: Headers,
        handler: Box<dyn ProtocolUpgradeHandler>,
    ) -> bool {
        self.with_shared(|s| {
            if s.headers_sent || s.upgrade_handler.is_some() || s.upgraded {
                return false;
            }
            s.headers = Some(headers);
            s.complete = false;
            s.upgraded = true;
            s.upgrade_handler = Some(handler);
            true
        })
    }

    fn conn_handle(&self) -> ConnHandle {
        self.control.conn_handle()
    }

    fn response_handle(&self) -> ServerResponseHandle {
        ServerResponseHandle::new(ArcH3ResponseControl::new(Arc::clone(&self.control)))
    }

    fn pause_body(&mut self) {
        self.control.pause_body();
    }

    fn resume_body(&mut self) {
        self.control.resume_body();
    }
}

// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! The [`ConnHandle`] of one request on a multiplexed connection (HTTP/2,
//! HTTP/3).
//!
//! Such a request shares its connection, or its stream, with the framing
//! around it, so bytes written through its handle must not go straight out.
//! Once the stream is an upgraded tunnel (WebSocket, MASQUE) they are queued
//! as the tunnel's data; before that there is nowhere for them to go. The
//! rest of the handle works as the connection's own.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use hopf_core::{
    subsystem_log, ConnHandle, ConnHandleBackend, Endpoint, EndpointTask, LogLevel, PeerAddr,
    ProxyTlv, SecurityInfo, StartTlsError, Task, TimerHandle, WriteReadyCallback,
};

/// The stream a handle belongs to, as its writes see it.
pub(crate) trait TunnelSink: Clone + Send + Sync + 'static {
    /// Whether the stream is an upgraded tunnel.
    fn is_tunnel(&self) -> bool;

    /// Queue `data` for the tunnel and have it sent.
    fn write(&self, data: &[u8]);

    /// End the tunnel once what is queued has gone.
    fn finish(&self);

    /// `close` on a stream that is not a tunnel.
    fn close_request(&self, endpoint: &mut dyn Endpoint);

    /// How much the tunnel can take now. `connection_room` is what the
    /// connection itself could: a stream that has windows of its own, or has
    /// bytes queued already, has less.
    fn write_room(&self, connection_room: usize) -> usize {
        connection_room
    }

    /// Run `callback` once the tunnel has room, as
    /// [`Endpoint::on_write_ready`] does for a connection. `handle` is the
    /// stream's own, which the callback is to run through. A stream with no
    /// room of its own passes it to the connection.
    fn on_write_ready(
        &self,
        _handle: &ConnHandle,
        callback: Option<WriteReadyCallback>,
        connection: &mut dyn Endpoint,
    ) {
        connection.on_write_ready(callback);
    }
}

/// The handle for `sink`'s stream, whose work runs where `conn`'s does.
pub(crate) fn stream_handle<S: TunnelSink>(conn: ConnHandle, sink: S) -> ConnHandle {
    ConnHandle::from_backend(Arc::new(StreamBackend { conn, sink }))
}

struct StreamBackend<S> {
    conn: ConnHandle,
    sink: S,
}

impl<S: TunnelSink> ConnHandleBackend for StreamBackend<S> {
    fn with_endpoint(&self, task: EndpointTask) {
        let sink = self.sink.clone();
        let handle = stream_handle(self.conn.clone(), sink.clone());
        self.conn.with_endpoint(move |inner| {
            task(&mut StreamEndpoint { inner, sink, handle })
        });
    }

    fn execute(&self, task: Task) {
        self.conn.execute(task);
    }

    fn is_probably_open(&self) -> bool {
        self.conn.is_probably_open()
    }

    fn schedule_timer(&self, delay: Duration, callback: Task) -> TimerHandle {
        self.conn.schedule_timer(delay, callback)
    }

    fn poke(&self) {
        self.conn.poke();
    }
}

struct StreamEndpoint<'a, S> {
    inner: &'a mut dyn Endpoint,
    sink: S,
    handle: ConnHandle,
}

impl<S: TunnelSink> Endpoint for StreamEndpoint<'_, S> {
    fn send(&mut self, data: &[u8]) {
        if self.sink.is_tunnel() {
            self.sink.write(data);
        } else {
            subsystem_log(
                LogLevel::Warn,
                "hopf-http",
                "stream_handle.no_tunnel",
                "send through the ConnHandle of an HTTP/2 or HTTP/3 request that is not an \
                 upgraded tunnel was dropped; write through the request or response instead",
            );
        }
    }

    fn close(&mut self) {
        if self.sink.is_tunnel() {
            self.sink.finish();
        } else {
            self.sink.close_request(self.inner);
        }
    }

    fn handle(&self) -> ConnHandle {
        self.handle.clone()
    }

    fn is_open(&self) -> bool {
        self.inner.is_open()
    }

    fn is_closing(&self) -> bool {
        self.inner.is_closing()
    }

    fn local_addr(&self) -> io::Result<PeerAddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> io::Result<PeerAddr> {
        self.inner.remote_addr()
    }

    fn proxy_tlvs(&self) -> &[ProxyTlv] {
        self.inner.proxy_tlvs()
    }

    fn is_secure(&self) -> bool {
        self.inner.is_secure()
    }

    fn security_info(&self) -> &SecurityInfo {
        self.inner.security_info()
    }

    fn start_tls(&mut self) -> Result<(), StartTlsError> {
        self.inner.start_tls()
    }

    fn pause_read(&mut self) {
        self.inner.pause_read();
    }

    fn resume_read(&mut self) {
        self.inner.resume_read();
    }

    fn write_room(&self) -> usize {
        let room = self.inner.write_room();
        if self.sink.is_tunnel() {
            self.sink.write_room(room)
        } else {
            room
        }
    }

    fn on_write_ready(&mut self, callback: Option<WriteReadyCallback>) {
        if self.sink.is_tunnel() {
            self.sink.on_write_ready(&self.handle, callback, self.inner);
        } else {
            self.inner.on_write_ready(callback);
        }
    }

    fn execute(&self, task: Task) {
        self.inner.execute(task);
    }

    fn schedule_timer(&self, delay: Duration, callback: Task) -> TimerHandle {
        self.inner.schedule_timer(delay, callback)
    }

    fn fail(&mut self, err: io::Error) {
        self.inner.fail(err);
    }

    fn poke_handler(&mut self) {
        self.inner.poke_handler();
    }

    fn abort(&mut self, error_code: u32) {
        self.inner.abort(error_code);
    }

    fn close_connection(&mut self, error_code: u32) {
        self.inner.close_connection(error_code);
    }

    fn send_datagram(&mut self, payload: &[u8]) -> io::Result<()> {
        self.inner.send_datagram(payload)
    }

    fn set_stream_priority(&mut self, priority: i32) {
        self.inner.set_stream_priority(priority);
    }
}

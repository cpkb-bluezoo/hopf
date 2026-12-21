// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Mio UDP driver around the in-tree QUIC endpoint + connections.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hopf_core::LoopBuf;
use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Token};
use hopf_core::{
    subsystem_log, Endpoint, EndpointTask, ExecuteFn, HandlerFactory, LogLevel, ProtocolHandler,
    SecurityInfo, Task, WRITE_HIGH_WATER,
};

use crate::idmap::IdMap;
use crate::transport::cid::CidRouter;
use crate::transport::endpoint::ServerConfig as TransportServerConfig;
use crate::waker::DriverWaker;
use crate::config::{
    apply_listen_hardening, QuicClientConfig, QuicConnectConfig, QuicListenConfig, QuicPreferredAddress,
    QuicListenHooksConfig,
};
use crate::error::{connection_lost_io_error, datagram_send_io_error, stream_stopped_io_error};
use crate::hooks::{ConnectionFactory, DatagramDecode, QuicConnApi, QuicConnection, StreamKey};
use crate::qlog::{QlogSink, QlogSinkFactory, TelemetryQlogSink};
use crate::stream::{QuicStreamEndpoint, StreamQueues};
use crate::transport::connection::{Connection, MigrationRefused, WriteError};
use crate::transport::endpoint::Endpoint as QuicEndpoint;
use crate::transport::types::{
    ConnectionError, ConnectionHandle, DatagramEvent, Dir, EndpointConfig, Event, Incoming,
    SendDatagramError, StreamEvent, StreamId, Transmit, VarInt,
};


const UDP_TOKEN: Token = Token(0);
/// The preferred-address sockets are numbered from here.
const PREFERRED_TOKEN_BASE: usize = 16;
const WAKE_TOKEN: Token = Token(1);

/// Build a [`SecurityInfo`] from `conn`'s negotiated handshake data
/// (RFC 7301 ALPN, SNI) when available. Protocol version is always TLS 1.3
/// by construction for hopf-quic. Cipher suite stays `None`.
fn security_info_from_conn(conn: &Connection) -> SecurityInfo {
    if let Some(info) = conn.security_info() {
        return info.clone();
    }
    SecurityInfo::secure(None, Some("TLSv1.3".into()), None)
}

/// The security info every stream of a connection shares, kept once the
/// handshake has produced it: building and copying one for each stream cost
/// several allocations a request. Before the handshake is done the guess
/// from [`security_info_from_conn`] is given and not kept.
fn security_for(kept: &mut Option<Arc<SecurityInfo>>, negotiated: Option<&SecurityInfo>) -> Arc<SecurityInfo> {
    if let Some(info) = kept {
        return Arc::clone(info);
    }
    match negotiated {
        Some(info) => {
            let info = Arc::new(info.clone());
            *kept = Some(Arc::clone(&info));
            info
        }
        None => Arc::new(SecurityInfo::secure(None, Some("TLSv1.3".into()), None)),
    }
}

pub(crate) enum DriverCmd {
    /// Look into the driver, from a test.
    #[cfg(all(test, feature = "integration"))]
    #[allow(private_interfaces)] // only this module's tests send it
    Inspect(Box<dyn FnOnce(&mut Driver) + Send>),
    StreamWritable { stream_id: StreamId },
    StreamReadable { stream_id: StreamId },
    StreamClose { stream_id: StreamId },
    /// Abruptly close the whole connection with an application error code
    /// (RFC 9000 §10.2 CONNECTION_CLOSE), e.g. an HTTP/3 connection-level
    /// protocol error.
    ConnectionClose { conn: ConnectionHandle, error_code: u64 },
    /// Client mode: there is something in the [`OpenQueue`].
    OpenBi,
    ScheduleTimer {
        delay: Duration,
        callback: Task,
        cancelled: Arc<AtomicBool>,
    },
    Task(Task),
    /// Run `task` against a specific stream's endpoint — the QUIC side of
    /// [`hopf_core::ConnHandle::with_endpoint`] (see `stream.rs`'s
    /// `QuicStreamBackend`), mirroring how `hopf_core::Reactor` handles
    /// `ReactorCmd::WithConn` for TCP. Dropped silently if the connection
    /// or stream is already gone, matching `with_endpoint`'s documented
    /// "already gone → dropped" contract.
    WithStream {
        conn: ConnectionHandle,
        stream_id: StreamId,
        task: EndpointTask,
    },
    /// Queue a QUIC DATAGRAM (RFC 9221) on `conn`.
    SendDatagram {
        conn: ConnectionHandle,
        payload: Vec<u8>,
        stream_id: Option<StreamId>,
    },
    /// Set send priority for a stream (RFC 9218 via quinn-proto).
    SetStreamPriority {
        conn: ConnectionHandle,
        stream_id: StreamId,
        priority: i32,
    },
    /// Move the client's connection to another socket.
    Migrate(Migration),
    /// A datagram arrived on a [`crate::path::QuicDatagramPath`] with no
    /// file descriptor to register with `mio::Poll` — the push-based
    /// counterpart to the default socket's poll-driven
    /// [`Driver::on_udp_readable`]. See
    /// A datagram another of the listener's threads received for a
    /// connection of this one.
    Forwarded {
        data: bytes::BytesMut,
        remote: SocketAddr,
        ecn: Option<u8>,
    },
    /// [`QuicDriverHandle::receive_path_datagram`].
    PathDatagram {
        data: Vec<u8>,
        source: SocketAddr,
        ecn: Option<u8>,
    },
    Shutdown,
}

type MigrationDone = Box<dyn FnOnce(io::Result<SocketAddr>) + Send>;

/// A socket the application asked to move to.
pub(crate) struct Migration {
    socket: UdpSocket,
    local: SocketAddr,
    done: MigrationDone,
}

/// Where a [`Migration`] has got to: asked for, or being validated.
enum Migrating {
    Asked(Migration),
    Validating { conn: ConnectionHandle, done: MigrationDone },
}

/// Handle to a running QUIC driver thread (listen or dial).
pub struct QuicDriverHandle {
    /// Plain clients: where [`Self::open_bi`] leaves its factories.
    opens: Option<OpenQueue>,
    cmd_tx: Sender<DriverCmd>,
    waker: Arc<DriverWaker>,
    active: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    /// The driver thread's own id, captured at spawn — lets `shutdown`/
    /// `Drop` detect the (real, reachable) case of being dropped *from*
    /// the driver thread itself (e.g. a `QuicConnection` impl's own state
    /// ends up holding the last strong reference to this handle, dropped
    /// while running on the very thread it represents — see
    /// `hopf-http`'s H3 session code for a concrete case). `JoinHandle::join`
    /// panics (not just errors) when a thread tries to join itself
    /// (`EDEADLK`), so that case must skip the join entirely, not attempt
    /// and recover from it.
    driver_thread_id: std::thread::ThreadId,
    /// Local UDP address after bind.
    pub local_addr: SocketAddr,
    /// A listener's other serving threads.
    others: Vec<QuicDriverHandle>,
}

/// Streams asked for through [`QuicDriverHandle::open_bi`] and not yet taken
/// up by the driver; `None` once the connection is over.
type OpenQueue = Arc<Mutex<Option<Vec<HandlerFactory>>>>;

impl QuicDriverHandle {
    fn join_driver_thread(&mut self) {
        if std::thread::current().id() == self.driver_thread_id {
            // Joining ourselves would panic (EDEADLK) rather than error --
            // and is unnecessary anyway: we're already running on the
            // driver thread, past the point of executing this code, so it
            // needs no one to wait for it. The Shutdown command already
            // sent will make it stop on its own once this call stack
            // unwinds back to the driver's own loop.
            self.join = None;
            return;
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }

    /// Request shutdown and join the driver thread — unless called from
    /// the driver thread itself, in which case the join is skipped (see
    /// `Self::join_driver_thread`).
    ///
    /// The driver will flush any queued application writes (e.g. H3 GOAWAY),
    /// then send CONNECTION_CLOSE on every open connection, transmit those
    /// datagrams, tell each stream's handler it is `disconnected`, and only
    /// then stop. So do not call this holding a lock those handlers take.
    /// Dropping the handle does the same.
    pub fn shutdown(mut self) {
        // All asked before any is waited for.
        for driver in std::iter::once(&self).chain(&self.others) {
            driver.stop();
        }
        self.join_driver_thread();
        for other in &mut self.others {
            other.join_driver_thread();
        }
    }

    fn stop(&self) {
        let _ = self.cmd_tx.send(DriverCmd::Shutdown);
        let _ = self.waker.wake();
    }

    /// From now on neither [`Self::shutdown`] nor dropping the handle waits
    /// for the driver thread: it closes its connections and stops in its own
    /// time. For an owner that may let go while holding a lock that a stream
    /// handler takes.
    pub fn detach(&mut self) {
        self.join = None;
        self.others.iter_mut().for_each(Self::detach);
    }

    /// Whether the driver thread is still running (not shut down). A live
    /// driver may still have lost its QUIC connection — use [`Self::open_bi`]
    /// to probe that.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire) && self.others.iter().all(Self::is_active)
    }

    /// Ask for another bi-directional stream on a client's connection.
    ///
    /// This does not wait, and may be called from a handler's callback. The
    /// stream is opened as soon as it can be: once the handshake completes
    /// (at once where 0-RTT is available), and once the peer allows another
    /// stream (RFC 9000 section 4.6). If the connection ends first, the
    /// factory's handler is made all the same and told by
    /// [`ProtocolHandler::error`], without `connected` having been called.
    ///
    /// Fails if the connection is already known to be over, in which case
    /// the factory is not used and a new connection is needed.
    pub fn open_bi(&self, factory: HandlerFactory) -> io::Result<()> {
        let Some(opens) = &self.opens else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "open_bi is only supported on client (non-hooks) drivers",
            ));
        };
        match opens.lock().unwrap().as_mut() {
            Some(queue) => queue.push(factory),
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "no QUIC connection to open a stream on",
                ))
            }
        }
        // A driver that has stopped has closed the queue, so this is only
        // ever a nudge.
        let _ = self.cmd_tx.send(DriverCmd::OpenBi);
        let _ = self.waker.wake();
        Ok(())
    }

    /// Move a client's connection to a new local address (RFC 9000 section
    /// 9): a socket is bound to `bind`, the connection sends from it, and the
    /// old one is closed once the server has answered from the new path. If
    /// it never does, the connection returns to the old socket.
    ///
    /// `done` is called once, on the driver thread, with the new local
    /// address or the reason for staying. Streams carry on either way, and on
    /// success their handlers are told by [`ProtocolHandler::migrated`].
    /// [`Self::local_addr`] keeps the address first bound. Call it once the
    /// handshake is confirmed, as it is by the time `connected` is called
    /// (other than for 0-RTT). Refusals, given to `done`:
    ///
    /// - [`io::ErrorKind::Unsupported`]: a server, a datagram path in place
    ///   of a socket, or a server that sent `disable_active_migration` (which
    ///   does not cover its preferred address)
    /// - [`io::ErrorKind::InvalidInput`]: `bind` is not of the server
    ///   address's family
    /// - [`io::ErrorKind::NotConnected`]: no connection, or its handshake is
    ///   not confirmed
    /// - [`io::ErrorKind::ResourceBusy`]: a path is already being validated
    /// - [`io::ErrorKind::Other`]: the server has given no spare connection ID
    ///
    /// and [`io::ErrorKind::TimedOut`] if the new path does not answer.
    ///
    /// Fails itself, without calling `done`, if `bind` cannot be bound or the
    /// driver has stopped.
    pub fn migrate(
        &self,
        bind: SocketAddr,
        done: impl FnOnce(io::Result<SocketAddr>) + Send + 'static,
    ) -> io::Result<()> {
        let stopped = || io::Error::new(io::ErrorKind::NotConnected, "QUIC driver shut down");
        if !self.active.load(Ordering::Acquire) {
            return Err(stopped());
        }
        let (socket, local) = crate::udp::bind_udp(bind)?;
        self.cmd_tx
            .send(DriverCmd::Migrate(Migration { socket, local, done: Box::new(done) }))
            .map_err(|_| stopped())?;
        let _ = self.waker.wake();
        Ok(())
    }

    /// Wake a hooks-mode (H3) connection's [`crate::QuicConnection::drive`]
    /// on demand, from any thread.
    ///
    /// The driver loop already calls `drive_apps()` (which calls every
    /// live hooks connection's `drive`) unconditionally on every
    /// iteration, and `RecorderAction::Open` — the mechanism that turns a
    /// `drive`-time [`crate::QuicConnApi::open_bi`] call into a real,
    /// handler-attached stream — already works identically whether it's
    /// recorded during `connected` or a later `drive` tick. The only piece
    /// missing for "open another client-initiated stream on a live H3
    /// connection whenever the app has new work" is prompting the loop to
    /// run again *promptly* instead of waiting for the next incoming
    /// packet or timer — this does that, reusing the same `DriverCmd`
    /// channel and [`mio::Waker`] every other cross-thread operation here
    /// already goes through (see [`Self::open_bi`]). Unlike `open_bi`,
    /// this carries no payload: the app-level queue of pending work (e.g.
    /// hopf-http's `H3ClientConnection`'s own pending-opens queue) lives
    /// entirely on the `QuicConnection` implementor's side, checked by its
    /// own `drive`.
    pub fn poke_hooks(&self) -> io::Result<()> {
        if !self.active.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "QUIC driver shut down",
            ));
        }
        for driver in std::iter::once(self).chain(&self.others) {
            let _ = driver.cmd_tx.send(DriverCmd::Task(Box::new(|| {})));
            let _ = driver.waker.wake();
        }
        Ok(())
    }

    /// Deliver a datagram received on a [`crate::path::QuicDatagramPath`]
    /// to this connection — the push-based counterpart to the default
    /// socket transport's poll-driven receive, for a path with no file
    /// descriptor to register with a `Selector`/`mio::Poll`.
    ///
    /// Safe to call from any thread: the datagram is handed to the
    /// driver's own worker thread via the same command channel every other
    /// externally-triggered entry point into a connection already goes
    /// through (e.g. [`Self::open_bi`]), never processed inline on the
    /// calling thread.
    pub fn receive_path_datagram(&self, data: Vec<u8>, source: SocketAddr) -> io::Result<()> {
        self.receive_path_datagram_with_ecn(data, source, None)
    }

    /// [`Self::receive_path_datagram`], additionally reporting the ECN
    /// codepoint the path itself observed for this datagram, if it can
    /// recover one (most non-socket paths won't have one to report — `None`
    /// is the normal case).
    pub fn receive_path_datagram_with_ecn(
        &self,
        data: Vec<u8>,
        source: SocketAddr,
        ecn: Option<u8>,
    ) -> io::Result<()> {
        if !self.active.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "QUIC driver shut down",
            ));
        }
        self.cmd_tx
            .send(DriverCmd::PathDatagram { data, source, ecn })
            .map_err(|_| io::Error::new(io::ErrorKind::NotConnected, "QUIC driver shut down"))?;
        let _ = self.waker.wake();
        Ok(())
    }
}

impl Drop for QuicDriverHandle {
    fn drop(&mut self) {
        for driver in std::iter::once(&*self).chain(&self.others) {
            driver.active.store(false, Ordering::Release);
            driver.stop();
        }
        self.join_driver_thread();
    }
}

type PreferredSockets = (Vec<(UdpSocket, SocketAddr)>, Option<(Option<SocketAddrV4>, Option<SocketAddrV6>)>);

/// Bind the preferred-address sockets and work out what to offer clients.
fn bind_preferred(addresses: &[QuicPreferredAddress]) -> io::Result<PreferredSockets> {
    let invalid = |why: &str| io::Error::new(io::ErrorKind::InvalidInput, why.to_string());
    let mut sockets = Vec::new();
    let (mut v4, mut v6) = (None, None);
    for address in addresses {
        let (socket, bound) = crate::udp::bind_udp(address.bind)?;
        let mut offered = address.advertised.unwrap_or(bound);
        if offered.port() == 0 {
            offered.set_port(bound.port());
        }
        if offered.ip().is_unspecified() {
            return Err(invalid("a preferred address must name the IP address clients are to use"));
        }
        let taken = match offered {
            SocketAddr::V4(a) => v4.replace(a).is_some(),
            SocketAddr::V6(a) => v6.replace(a).is_some(),
        };
        if taken {
            return Err(invalid("one preferred address for each of IPv4 and IPv6 at most"));
        }
        sockets.push((socket, bound));
    }
    let offered = (!sockets.is_empty()).then_some((v4, v6));
    Ok((sockets, offered))
}

fn refuse_preferred(addresses: &[QuicPreferredAddress]) -> io::Result<()> {
    if addresses.is_empty() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "a preferred address needs UDP sockets, not a datagram path",
    ))
}

/// Bind UDP and accept QUIC connections; each bi-stream gets a handler from `config.factory`.
///
/// Several threads may serve the listener; see
/// [`QuicTransportOptions::server_threads`](crate::QuicTransportOptions::server_threads).
pub fn listen_quic(config: QuicListenConfig) -> io::Result<QuicDriverHandle> {
    let mut server = config.server;
    apply_listen_hardening(&mut server, &config.hardening);
    let require_address_validation = config.hardening.require_address_validation;

    let (preferred, offered) = bind_preferred(&config.preferred_addresses)?;
    let mut transport_config = server.as_ref().transport();
    transport_config.preferred_address = offered;

    serve(config.addr, transport_config, require_address_validation, server.inner.write_stall_timeout, preferred, config.qlog_sink_factory, || {
        DriverMode::Server {
            factory: Arc::clone(&config.factory),
        }
    })
}

/// How many threads are to serve a listener configured so.
fn serving_threads(server: &TransportServerConfig) -> usize {
    // Only Linux spreads a shared port's datagrams; a preferred address has
    // sockets of its own, which one thread holds.
    if !cfg!(any(target_os = "linux", target_os = "android")) || server.preferred_address.is_some() {
        return 1;
    }
    server.threads.unwrap_or_else(|| thread::available_parallelism().map_or(1, |n| n.get()).min(16))
}

/// Start a listener's serving threads: a socket, an endpoint and a driver
/// each, sharing what a connection may need wherever its datagrams arrive.
fn serve(
    addr: SocketAddr,
    server: TransportServerConfig,
    require_address_validation: bool,
    write_stall_timeout: Option<Duration>,
    preferred: Vec<(UdpSocket, SocketAddr)>,
    qlog_sink_factory: Option<QlogSinkFactory>,
    mode: impl Fn() -> DriverMode,
) -> io::Result<QuicDriverHandle> {
    let endpoint = || QuicEndpoint::new(EndpointConfig::default(), Some(server.clone()), true, None);
    // Without connection IDs a stray datagram could not be passed on.
    let count = if endpoint().has_connection_ids() { serving_threads(&server) } else { 1 };
    let router = Arc::new(CidRouter::default());
    let peers = Peers::default();
    let mut preferred = Some(preferred);
    let mut drivers = Vec::with_capacity(count);
    let queues: Vec<Arc<AtomicUsize>> = (0..count).map(|_| Arc::default()).collect();
    for (i, (socket, local_addr)) in crate::udp::bind_udp_shared(addr, count)?.into_iter().enumerate() {
        let mut endpoint = endpoint();
        if count > 1 {
            endpoint.share_cids(Arc::clone(&router), i);
        }
        drivers.push(spawn_driver(
            mode(),
            endpoint,
            DatagramTransport::Socket(socket),
            local_addr,
            None,
            require_address_validation,
            qlog_sink_factory.clone(),
            write_stall_timeout,
            preferred.take().unwrap_or_default(),
            Arc::clone(&peers),
            Arc::clone(&queues[i]),
        )?);
    }
    let _ = peers.set(
        drivers
            .iter()
            .zip(queues)
            .map(|(d, queued)| Peer { cmd_tx: d.cmd_tx.clone(), waker: Arc::clone(&d.waker), queued })
            .collect(),
    );
    let mut drivers = drivers.into_iter();
    let mut first = drivers.next().ok_or_else(|| io::Error::other("no thread to serve with"))?;
    first.others = drivers.collect();
    Ok(first)
}

/// [`listen_quic`], but accepting connections over `path` instead of a
/// real UDP socket — see [`crate::QuicDatagramPath`].
pub fn listen_quic_with_path(
    config: QuicListenConfig,
    path: Box<dyn crate::path::QuicDatagramPath>,
    local_addr: SocketAddr,
) -> io::Result<QuicDriverHandle> {
    refuse_preferred(&config.preferred_addresses)?;
    let mut server = config.server;
    apply_listen_hardening(&mut server, &config.hardening);
    let require_address_validation = config.hardening.require_address_validation;

    let endpoint = QuicEndpoint::new(
        EndpointConfig::default(),
        Some(server.as_ref().transport()),
        true,
        None,
    );

    let write_stall_timeout = server.inner.write_stall_timeout;

    spawn_driver(
        DriverMode::Server {
            factory: config.factory,
        },
        endpoint,
        DatagramTransport::Path(path),
        local_addr,
        None,
        require_address_validation,
        config.qlog_sink_factory.clone(),
        write_stall_timeout,
        Vec::new(),
        Peers::default(),
        Arc::default(),
    )
}

/// Bind UDP and accept QUIC connections using connection-level hooks (H3).
pub fn listen_quic_hooks(config: QuicListenHooksConfig) -> io::Result<QuicDriverHandle> {
    let mut server = config.server;
    apply_listen_hardening(&mut server, &config.hardening);
    let require_address_validation = config.hardening.require_address_validation;

    let (preferred, offered) = bind_preferred(&config.preferred_addresses)?;
    let mut transport_config = server.as_ref().transport();
    transport_config.preferred_address = offered;

    serve(config.addr, transport_config, require_address_validation, server.inner.write_stall_timeout, preferred, config.qlog_sink_factory, || {
        DriverMode::ServerHooks {
            connection_factory: Arc::clone(&config.connection_factory),
        }
    })
}

/// [`listen_quic_hooks`], but accepting connections over `path` instead of
/// a real UDP socket — see [`crate::QuicDatagramPath`].
pub fn listen_quic_hooks_with_path(
    config: QuicListenHooksConfig,
    path: Box<dyn crate::path::QuicDatagramPath>,
    local_addr: SocketAddr,
) -> io::Result<QuicDriverHandle> {
    refuse_preferred(&config.preferred_addresses)?;
    let mut server = config.server;
    apply_listen_hardening(&mut server, &config.hardening);
    let require_address_validation = config.hardening.require_address_validation;

    let endpoint = QuicEndpoint::new(
        EndpointConfig::default(),
        Some(server.as_ref().transport()),
        true,
        None,
    );

    let write_stall_timeout = server.inner.write_stall_timeout;

    spawn_driver(
        DriverMode::ServerHooks {
            connection_factory: config.connection_factory,
        },
        endpoint,
        DatagramTransport::Path(path),
        local_addr,
        None,
        require_address_validation,
        config.qlog_sink_factory.clone(),
        write_stall_timeout,
        Vec::new(),
        Peers::default(),
        Arc::default(),
    )
}

/// Dial a peer, open one bidirectional stream, and attach `config.factory` handler.
pub fn connect_quic(config: QuicConnectConfig) -> io::Result<QuicDriverHandle> {
    let (socket, local_addr) =
        crate::udp::bind_udp(crate::udp::unspecified_bind_addr(config.addr))?;

    let endpoint = QuicEndpoint::new(EndpointConfig::default(), None, true, None);

    let write_stall_timeout = config.client.inner.write_stall_timeout;

    spawn_driver(
        DriverMode::Client {
            factory: config.factory,
            peer: config.addr,
            client_config: Arc::clone(&config.client),
            server_name: config.server_name,
        },
        endpoint,
        DatagramTransport::Socket(socket),
        local_addr,
        Some(config.addr),
        false,
        config.qlog_sink_factory.clone(),
        write_stall_timeout,
        Vec::new(),
        Peers::default(),
        Arc::default(),
    )
}

/// [`connect_quic`], but over `path` instead of a real UDP socket — see
/// [`crate::QuicDatagramPath`]. `local_addr` is reported back to the
/// application (e.g. via [`QuicDriverHandle::local_addr`]) exactly as
/// given; it does not have to be routable, since `path` (not the OS
/// network stack) is what actually carries the datagrams.
pub fn connect_quic_with_path(
    config: QuicConnectConfig,
    path: Box<dyn crate::path::QuicDatagramPath>,
    local_addr: SocketAddr,
) -> io::Result<QuicDriverHandle> {
    let endpoint = QuicEndpoint::new(EndpointConfig::default(), None, true, None);

    let write_stall_timeout = config.client.inner.write_stall_timeout;

    spawn_driver(
        DriverMode::Client {
            factory: config.factory,
            peer: config.addr,
            client_config: Arc::clone(&config.client),
            server_name: config.server_name,
        },
        endpoint,
        DatagramTransport::Path(path),
        local_addr,
        Some(config.addr),
        false,
        config.qlog_sink_factory.clone(),
        write_stall_timeout,
        Vec::new(),
        Peers::default(),
        Arc::default(),
    )
}

/// Dial with connection-level hooks (HTTP/3 client).
pub fn connect_quic_hooks(
    addr: SocketAddr,
    client: Arc<QuicClientConfig>,
    server_name: impl Into<String>,
    connection_factory: ConnectionFactory,
) -> io::Result<QuicDriverHandle> {
    let (socket, local_addr) =
        crate::udp::bind_udp(crate::udp::unspecified_bind_addr(addr))?;

    let endpoint = QuicEndpoint::new(EndpointConfig::default(), None, true, None);

    let write_stall_timeout = client.inner.write_stall_timeout;

    spawn_driver(
        DriverMode::ClientHooks {
            connection_factory,
            peer: addr,
            client_config: client,
            server_name: server_name.into(),
        },
        endpoint,
        DatagramTransport::Socket(socket),
        local_addr,
        Some(addr),
        false,
        None,
        write_stall_timeout,
        Vec::new(),
        Peers::default(),
        Arc::default(),
    )
}

/// [`connect_quic_hooks`], but over `path` instead of a real UDP socket —
/// see [`crate::QuicDatagramPath`]. `local_addr` is reported back to the
/// application exactly as given; it does not have to be routable, since
/// `path` (not the OS network stack) is what actually carries the
/// datagrams — the intended use is a QUIC (HTTP/3) connection tunnelled
/// inside another protocol's payload, e.g. an RFC 9298 CONNECT-UDP client.
pub fn connect_quic_hooks_with_path(
    addr: SocketAddr,
    client: Arc<QuicClientConfig>,
    server_name: impl Into<String>,
    connection_factory: ConnectionFactory,
    path: Box<dyn crate::path::QuicDatagramPath>,
    local_addr: SocketAddr,
) -> io::Result<QuicDriverHandle> {
    let endpoint = QuicEndpoint::new(EndpointConfig::default(), None, true, None);

    let write_stall_timeout = client.inner.write_stall_timeout;

    spawn_driver(
        DriverMode::ClientHooks {
            connection_factory,
            peer: addr,
            client_config: client,
            server_name: server_name.into(),
        },
        endpoint,
        DatagramTransport::Path(path),
        local_addr,
        Some(addr),
        false,
        None,
        write_stall_timeout,
        Vec::new(),
        Peers::default(),
        Arc::default(),
    )
}

enum DriverMode {
    Server {
        factory: HandlerFactory,
    },
    ServerHooks {
        connection_factory: ConnectionFactory,
    },
    Client {
        factory: HandlerFactory,
        peer: SocketAddr,
        client_config: Arc<QuicClientConfig>,
        server_name: String,
    },
    ClientHooks {
        connection_factory: ConnectionFactory,
        peer: SocketAddr,
        client_config: Arc<QuicClientConfig>,
        server_name: String,
    },
}

struct StreamSlot {
    queues: Arc<Mutex<StreamQueues>>,
    endpoint: QuicStreamEndpoint,
    handler: Box<dyn ProtocolHandler>,
    /// Locally-opened unidirectional stream (send-only; never recv_stream).
    send_only: bool,
    /// Peer has FINed (or reset) the receive half.
    recv_finished: bool,
    /// Local send half is fully acknowledged ([`StreamEvent::Finished`]).
    send_finished: bool,
    /// [`ProtocolHandler::disconnected`] / `error` already delivered.
    app_notified: bool,
    /// Inbound ring, fixed in size, made when the first bytes arrive: what
    /// the handler's last `receive()` left unconsumed stays in it (a handler
    /// waiting on a token split across two QUIC STREAM frames sees both
    /// halves), and nothing is read from the transport beyond what it has
    /// room for.
    ring: Option<LoopBuf>,
    /// While the stream waits on the peer: since when it has taken nothing,
    /// and how far things had got then.
    stall: Option<(Instant, (u64, u64))>,
}

struct ConnSlot {
    conn: Connection,
    remote: SocketAddr,
    /// Which of our sockets the application was last told it is on.
    local_socket: usize,
    streams: IdMap<StreamId, StreamSlot>,
    /// Client: still waiting to open the first bi stream (and drain any
    /// queued [`DriverCmd::OpenBi`]s). Cleared once that stream is queued -
    /// either immediately after `connect()` when [`Connection::has_0rtt`]
    /// is true, or later in [`Driver::on_connected`].
    client_pending_open: bool,
    /// Client: additional [`DriverCmd::OpenBi`] requests waiting for either
    /// handshake completion / 0-RTT, or for peer `MAX_STREAMS` credit
    /// ([`StreamEvent::Available`]). Drained by
    /// [`Driver::drain_pending_open_bi`].
    pending_open_bi: std::collections::VecDeque<HandlerFactory>,
    /// Hooks-mode application connection (H3).
    app: Option<Box<dyn QuicConnection>>,
    /// Keys from ConnRecorder → StreamId for locally opened streams.
    local_keys: HashMap<StreamKey, StreamId>,
    /// RFC 9221 DATAGRAMs that hit `SendDatagramError::Blocked`.
    pending_app_datagrams: std::collections::VecDeque<Bytes>,
    /// The connection is over and its streams have been told. The slot stays
    /// while the transport is still closing.
    ended: bool,
    /// What the handshake negotiated, once known; see [`security_for`].
    security: Option<Arc<SecurityInfo>>,
}

impl ConnSlot {
    fn security(&mut self) -> Arc<SecurityInfo> {
        security_for(&mut self.security, self.conn.security_info())
    }
}

fn spawn_driver(
    mode: DriverMode,
    endpoint: QuicEndpoint,
    mut transport: DatagramTransport,
    local_addr: SocketAddr,
    _peer_hint: Option<SocketAddr>,
    require_address_validation: bool,
    qlog_sink_factory: Option<QlogSinkFactory>,
    write_stall_timeout: Option<Duration>,
    mut preferred: Vec<(UdpSocket, SocketAddr)>,
    peers: Peers,
    forwarded_queued: Arc<AtomicUsize>,
) -> io::Result<QuicDriverHandle> {
    let mut poll = Poll::new()?;
    let waker = Arc::new(DriverWaker::new(poll.registry(), WAKE_TOKEN)?);
    // A `Path` transport has no file descriptor at all — its inbound
    // datagrams arrive via `QuicDriverHandle::receive_path_datagram`
    // instead, so there's nothing to register with `poll` here.
    if let DatagramTransport::Socket(socket) = &mut transport {
        poll.registry()
            .register(socket, UDP_TOKEN, Interest::READABLE)?;
    }
    for (i, (socket, _)) in preferred.iter_mut().enumerate() {
        poll.registry()
            .register(socket, Token(PREFERRED_TOKEN_BASE + i), Interest::READABLE)?;
    }

    let (cmd_tx, cmd_rx) = mpsc::channel::<DriverCmd>();
    let opens: Option<OpenQueue> =
        matches!(mode, DriverMode::Client { .. }).then(|| Arc::new(Mutex::new(Some(Vec::new()))));
    let opens2 = opens.clone();
    let active = Arc::new(AtomicBool::new(true));
    let active2 = Arc::clone(&active);
    let waker2 = Arc::clone(&waker);
    let cmd_tx2 = cmd_tx.clone();

    let execute: ExecuteFn = {
        let tx = cmd_tx.clone();
        let w = Arc::clone(&waker);
        Arc::new(move |task| {
            let _ = tx.send(DriverCmd::Task(task));
            let _ = w.wake();
        })
    };

    let join = thread::Builder::new()
        .name("hopf-quic".into())
        .spawn(move || {
            waker2.drive_from_current_thread();
            let mut driver = Driver {
                mode,
                opens: opens2,
                endpoint,
                transport,
                local_addr,
                preferred,
                connections: IdMap::default(),
                migrating: None,
                cmd_rx,
                cmd_tx: cmd_tx2,
                waker: waker2,
                execute,
                active: active2,
                timers: Vec::new(),
                recv_buf: vec![0u8; 65536],
                send_buf: Vec::with_capacity(2048),
                pending_sends: crate::udp::PendingUdpSends::default(),
                udp_interest: Interest::READABLE,
                require_address_validation,
                qlog_sink_factory,
                write_stall_timeout,
                peers,
                forwarded_queued,
                shutting_down: false,
            };
            if let Err(e) = driver.run(&mut poll) {
                subsystem_log(
                    LogLevel::Error,
                    "hopf-quic",
                    "quic.driver.error",
                    format!("driver error: {e}"),
                );
                driver.abandon(&e);
            }
        })?;

    Ok(QuicDriverHandle {
        opens,
        cmd_tx,
        waker,
        active,
        driver_thread_id: join.thread().id(),
        join: Some(join),
        local_addr,
        others: Vec::new(),
    })
}

/// Datagrams that may wait for one serving thread after others received
/// them; more are dropped, as they would be from a full socket buffer.
const FORWARD_QUEUE_LIMIT: usize = 1024;

/// How another of a listener's serving threads is reached.
struct Peer {
    cmd_tx: Sender<DriverCmd>,
    waker: Arc<DriverWaker>,
    /// Datagrams passed to it that it has yet to take.
    queued: Arc<AtomicUsize>,
}

impl Peer {
    /// Pass on a datagram received for a connection this peer holds.
    fn forward(&self, data: bytes::BytesMut, remote: SocketAddr, ecn: Option<u8>) {
        if self.queued.fetch_add(1, Ordering::Relaxed) >= FORWARD_QUEUE_LIMIT {
            self.queued.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        if self.cmd_tx.send(DriverCmd::Forwarded { data, remote, ecn }).is_ok() {
            let _ = self.waker.wake();
        }
    }
}

/// How to reach each of a listener's serving threads, in their order; set
/// once all are running.
type Peers = Arc<OnceLock<Vec<Peer>>>;

struct PendingTimer {
    when: Instant,
    callback: Task,
    cancelled: Arc<AtomicBool>,
}

/// What a stream's inbound ring holds at most. A token the handler needs
/// whole (an HTTP/3 field section, say) must fit.
const STREAM_RING_BYTES: usize = 64 * 1024;

/// One step of reading a stream.
enum ReadStep {
    /// Bytes read (at most the room asked for).
    Data(Bytes),
    /// The peer finished the stream.
    Fin,
    /// Nothing more to read now, or the stream failed.
    Nothing,
}

/// How [`pump_stream`] stopped.
#[derive(Debug, PartialEq, Eq)]
enum Pumped {
    /// All the stream had was read and delivered.
    Drained,
    /// The peer has finished the stream, and all of it was delivered.
    Finished,
    /// The ring is full and the handler consumed none of it: what it waits
    /// for cannot fit.
    Stalled,
    /// The handler asked for no more for now.
    Paused,
}

/// Reads the stream into `ring` as far as the ring has room, handing what
/// is in it to `deliver` after each read, until `deliver` returns `false`.
/// `read` is asked for no more than the room and must give no more, so the
/// rest stays in the transport (flow control pushes back on the peer) until
/// the handler has consumed some.
fn pump_stream(
    ring: &mut LoopBuf,
    mut read: impl FnMut(usize) -> ReadStep,
    mut deliver: impl FnMut(&mut LoopBuf) -> bool,
) -> Pumped {
    loop {
        let room = ring.spare_len();
        if room == 0 {
            return Pumped::Stalled;
        }
        match read(room) {
            ReadStep::Data(bytes) => {
                ring.extend_from_slice(&bytes);
                let before = ring.len();
                let more = deliver(ring);
                if ring.is_full() && ring.len() == before {
                    return Pumped::Stalled;
                }
                if ring.is_empty() {
                    // Back to the start, so the same few pages are used.
                    ring.clear();
                }
                if !more {
                    return Pumped::Paused;
                }
            }
            ReadStep::Fin => return Pumped::Finished,
            ReadStep::Nothing => return Pumped::Drained,
        }
    }
}

/// The queues of a new stream, with the room it starts with.
fn stream_queues(conn: &Connection, id: StreamId) -> Arc<Mutex<StreamQueues>> {
    let mut queues = StreamQueues::new();
    queues.room = conn.send_room(id, WRITE_HIGH_WATER);
    Arc::new(Mutex::new(queues))
}

/// Translate the soonest absolute deadline into a mio poll wait.
///
/// `None` means block indefinitely (no timer / no quinn deadline); a past
/// or equal deadline becomes a zero wait so the loop services it immediately.
fn poll_wait(now: Instant, soonest: Option<Instant>) -> Option<Duration> {
    match soonest {
        Some(when) if when > now => Some(when - now),
        Some(_) => Some(Duration::ZERO),
        None => None,
    }
}

#[cfg(test)]
mod residual_tests {
    use super::{poll_wait, pump_stream, Bytes, LoopBuf, Pumped, ReadStep};
    use std::collections::VecDeque;
    use std::time::{Duration, Instant};

    /// A transport that has `chunks` to give, honouring the room asked for.
    struct Source {
        chunks: VecDeque<Vec<u8>>,
        fin: bool,
        asked: Vec<usize>,
    }

    impl Source {
        fn new(chunks: &[&[u8]], fin: bool) -> Self {
            Self {
                chunks: chunks.iter().map(|c| c.to_vec()).collect(),
                fin,
                asked: Vec::new(),
            }
        }

        fn read(&mut self, room: usize) -> ReadStep {
            self.asked.push(room);
            match self.chunks.pop_front() {
                Some(mut chunk) => {
                    if chunk.len() > room {
                        let rest = chunk.split_off(room);
                        self.chunks.push_front(rest);
                    }
                    ReadStep::Data(Bytes::from(chunk))
                }
                None if self.fin => ReadStep::Fin,
                None => ReadStep::Nothing,
            }
        }
    }

    /// Regression test for a bug where `read_stream` dropped whatever
    /// bytes the handler left unconsumed instead of preserving them for
    /// the next call. A handler that refuses to consume anything until it
    /// has seen a full 9-byte token, fed 3 bytes then 6 bytes across two
    /// separate reads, must still see the complete, correctly-reassembled
    /// token on the second.
    #[test]
    fn preserves_unconsumed_bytes_across_reads() {
        let mut ring = LoopBuf::with_capacity(64);
        let mut src = Source::new(&[b"PIN", b"G-1234"], false);
        let mut seen: Option<Vec<u8>> = None;
        let pumped = pump_stream(&mut ring, |r| src.read(r), |ring| {
            let (a, b) = ring.readable_spans();
            if a.len() + b.len() < 9 {
                return true; // not enough yet - consume nothing
            }
            seen = Some([a, b].concat());
            ring.advance(ring.len());
            true
        });
        assert_eq!(pumped, Pumped::Drained);
        assert_eq!(seen.as_deref(), Some(&b"PING-1234"[..]));
        assert!(ring.is_empty(), "fully-consumed bytes must not linger");
    }

    #[test]
    fn partial_consumption_retains_only_the_unconsumed_suffix() {
        let mut ring = LoopBuf::with_capacity(64);
        let mut src = Source::new(&[b"ABCDEFG", b"HI"], false);
        let mut got = Vec::new();
        // Handler consumes one 3-byte record at a time, leaving any
        // trailing partial record for next time.
        pump_stream(&mut ring, |r| src.read(r), |ring| {
            while ring.len() >= 3 {
                let (a, b) = ring.readable_spans();
                got.push([a, b].concat()[..3].to_vec());
                ring.advance(3);
            }
            true
        });
        assert_eq!(got, vec![b"ABC".to_vec(), b"DEF".to_vec(), b"GHI".to_vec()]);
        assert!(ring.is_empty());
    }

    #[test]
    fn reads_no_more_than_the_ring_has_room_for() {
        // A handler that takes nothing until it has 8 bytes: the transport
        // is asked for at most the 8 the ring holds, and keeps the rest.
        let mut ring = LoopBuf::with_capacity(8);
        let mut src = Source::new(&[b"0123456789abcdef"], false);
        let pumped = pump_stream(&mut ring, |r| src.read(r), |_| true);
        assert_eq!(pumped, Pumped::Stalled);
        assert_eq!(src.asked, vec![8]);
        assert_eq!(src.chunks.front().map(Vec::len), Some(8), "the rest stays in the transport");
    }

    #[test]
    fn a_token_longer_than_the_ring_stalls_instead_of_hanging_or_dropping() {
        let mut ring = LoopBuf::with_capacity(4);
        let mut src = Source::new(&[b"ab", b"cd", b"ef"], false);
        let pumped = pump_stream(&mut ring, |r| src.read(r), |_| true);
        assert_eq!(pumped, Pumped::Stalled);
        assert_eq!(ring.readable_spans().0, b"abcd");
    }

    #[test]
    fn a_handler_that_pauses_is_given_no_more() {
        let mut ring = LoopBuf::with_capacity(16);
        let mut src = Source::new(&[b"one", b"two"], true);
        let mut got = Vec::new();
        let pumped = pump_stream(&mut ring, |r| src.read(r), |ring| {
            got.extend_from_slice(ring.readable_spans().0);
            ring.advance(ring.len());
            false
        });
        assert_eq!(pumped, Pumped::Paused);
        assert_eq!(got, b"one");
        assert_eq!(src.chunks.len(), 1, "the rest stays in the transport");
    }

    #[test]
    fn peer_fin_is_reported_once_everything_is_delivered() {
        let mut ring = LoopBuf::with_capacity(16);
        let mut src = Source::new(&[b"bye"], true);
        let mut total = Vec::new();
        let pumped = pump_stream(&mut ring, |r| src.read(r), |ring| {
            total.extend_from_slice(ring.readable_spans().0);
            ring.advance(ring.len());
            true
        });
        assert_eq!(pumped, Pumped::Finished);
        assert_eq!(total, b"bye");
    }

    /// Issue #249: without a deadline the driver must not invent a 10ms
    /// cap — `None` lets mio block until UDP or a wake command.
    #[test]
    fn poll_wait_with_no_deadline_blocks_indefinitely() {
        assert_eq!(poll_wait(Instant::now(), None), None);
    }

    #[test]
    fn poll_wait_honours_a_future_deadline_exactly() {
        let now = Instant::now();
        let when = now + Duration::from_millis(250);
        assert_eq!(poll_wait(now, Some(when)), Some(Duration::from_millis(250)));
    }

    #[test]
    fn poll_wait_past_deadline_is_immediate() {
        let now = Instant::now();
        let when = now - Duration::from_millis(1);
        assert_eq!(poll_wait(now, Some(when)), Some(Duration::ZERO));
    }
}

/// What a [`Driver`] actually sends and receives datagrams on.
///
/// `Socket` is the default, used by every existing `connect_quic`/
/// `listen_quic` entry point and their `_hooks` counterparts — it keeps
/// the exact ECN/GSO-aware fast path [`crate::udp`] already has, and is
/// the only variant registered with the driver's `mio::Poll` (a
/// [`crate::path::QuicDatagramPath`] has no file descriptor to register;
/// its inbound datagrams arrive via [`QuicDriverHandle::receive_path_datagram`]
/// instead — see [`Driver::handle_datagram`]).
enum DatagramTransport {
    Socket(UdpSocket),
    Path(Box<dyn crate::path::QuicDatagramPath>),
}

struct Driver {
    mode: DriverMode,
    opens: Option<OpenQueue>,
    endpoint: QuicEndpoint,
    transport: DatagramTransport,
    local_addr: SocketAddr,
    /// `Transmit::local` 1 onwards: the sockets serving a server's preferred
    /// addresses, or the one a client is migrating to.
    preferred: Vec<(UdpSocket, SocketAddr)>,
    connections: IdMap<ConnectionHandle, ConnSlot>,
    migrating: Option<Migrating>,
    cmd_rx: Receiver<DriverCmd>,
    cmd_tx: Sender<DriverCmd>,
    waker: Arc<DriverWaker>,
    execute: ExecuteFn,
    active: Arc<AtomicBool>,
    timers: Vec<PendingTimer>,
    recv_buf: Vec<u8>,
    send_buf: Vec<u8>,
    /// Datagrams that hit `WouldBlock` on `send_to`, retried when writable.
    pending_sends: crate::udp::PendingUdpSends,
    udp_interest: Interest,
    /// When true, unvalidated Incoming get Retry before handshake (RFC 9000 §8.1.2).
    require_address_validation: bool,
    /// Per-connection qlog sink factory from listen/connect config.
    qlog_sink_factory: Option<QlogSinkFactory>,
    /// How long a stream waits on a peer that takes nothing.
    write_stall_timeout: Option<Duration>,
    /// The other serving threads of a listener, for what arrives here but
    /// is theirs; unset for a driver on its own.
    peers: Peers,
    /// Datagrams the others have queued for this one.
    forwarded_queued: Arc<AtomicUsize>,
    /// Set when a `Shutdown` command has been processed.  The run loop
    /// performs a final flush + CONNECTION_CLOSE pass before exiting.
    shutting_down: bool,
}

fn refusal(why: MigrationRefused) -> io::Error {
    let (kind, what) = match why {
        MigrationRefused::Server => (io::ErrorKind::Unsupported, "only a client may migrate"),
        MigrationRefused::DisabledByPeer => (io::ErrorKind::Unsupported, "the server disabled active migration"),
        MigrationRefused::Closed => (io::ErrorKind::NotConnected, "no open connection"),
        MigrationRefused::NotConfirmed => (io::ErrorKind::NotConnected, "the handshake is not confirmed"),
        MigrationRefused::Busy => (io::ErrorKind::ResourceBusy, "a path is already being validated"),
        MigrationRefused::NoSpareConnectionId => (io::ErrorKind::Other, "no spare connection ID from the server"),
    };
    io::Error::new(kind, what)
}

/// The address of socket number `socket` (see `Transmit::local`).
fn socket_address(preferred: &[(UdpSocket, SocketAddr)], primary: SocketAddr, socket: usize) -> SocketAddr {
    socket.checked_sub(1).and_then(|i| preferred.get(i)).map_or(primary, |p| p.1)
}

fn attach_connection_qlog(
    conn: &mut Connection,
    server: bool,
    factory: &Option<QlogSinkFactory>,
) {
    let sink: Arc<dyn QlogSink + Send + Sync> = if let Some(f) = factory {
        f(server, conn.initial_destination_cid())
    } else if let Some(s) = TelemetryQlogSink::maybe_new(server, conn.initial_destination_cid()) {
        Arc::new(s)
    } else {
        return;
    };
    conn.attach_qlog(sink);
}

impl Driver {
    fn run(&mut self, poll: &mut Poll) -> io::Result<()> {
        // Client: start connect immediately.
        let client_connect = match &self.mode {
            DriverMode::Client {
                peer,
                client_config,
                server_name,
                ..
            }
            | DriverMode::ClientHooks {
                peer,
                client_config,
                server_name,
                ..
            } => Some((*peer, Arc::clone(client_config), server_name.clone())),
            _ => None,
        };
        if let Some((peer, client_config, server_name)) = client_connect {
            let pending_open = matches!(self.mode, DriverMode::Client { .. });
            let now = Instant::now();
            match self.endpoint.connect(
                now,
                client_config.transport(),
                peer,
                &server_name,
            ) {
                Ok((ch, mut conn)) => {
                    attach_connection_qlog(&mut conn, false, &self.qlog_sink_factory);
                    self.endpoint.register_cid(conn.local_cid().clone(), ch);
                    let early = pending_open && conn.has_0rtt();
                    self.connections.insert(
                        ch,
                        ConnSlot {
                            conn,
                            local_socket: 0,
                            remote: peer,
                            streams: IdMap::default(),
                            client_pending_open: pending_open,
                            pending_open_bi: std::collections::VecDeque::new(),
                            app: None,
                            local_keys: HashMap::new(),
                            pending_app_datagrams: std::collections::VecDeque::new(),
                            ended: false,
                            security: None,
                        },
                    );
                    // 0-RTT: open the first bi stream (and any queued
                    // open_bi) right away so application writes can leave
                    // with the ClientHello. Drive the new stream before the
                    // main loop's first flush so early data is not left
                    // sitting only in handler out-queues.
                    if early {
                        #[cfg(all(test, feature = "integration"))]
                        early_open_probe::note();
                        self.open_pending_client_streams(ch);
                        self.drive_streams(ch, now);
                    }
                }
                Err(e) => {
                    subsystem_log(
                        LogLevel::Warn,
                        "hopf-quic",
                        "quic.connect.error",
                        format!("connect: {e:?}"),
                    );
                    let mut unopened = self.close_opens();
                    if let DriverMode::Client { factory, .. } = &self.mode {
                        unopened.insert(0, Arc::clone(factory));
                    }
                    let err = io::Error::other(format!("QUIC connect failed: {e:?}"));
                    self.fail_unopened(ConnectionHandle(0), peer, SecurityInfo::default(), unopened, &err);
                    if let DriverMode::ClientHooks { connection_factory, .. } = &self.mode {
                        connection_factory().lost(&err);
                    }
                    self.active.store(false, Ordering::Release);
                    return Ok(());
                }
            }
        }

        let mut events = Events::with_capacity(256);
        while self.active.load(Ordering::Acquire) {
            self.flush_pending_sends()?;
            self.sync_udp_interest(poll)?;
            self.flush_all_transmits()?;
            self.sync_udp_interest(poll)?;

            if self.shutting_down {
                break;
            }

            let mut timeout = self.next_timeout();
            // Still polled, for what has arrived meanwhile.
            if self.waker.take_again() {
                timeout = Some(Duration::ZERO);
            }
            poll.poll(&mut events, timeout)?;

            let now = Instant::now();
            for ev in events.iter() {
                match ev.token() {
                    UDP_TOKEN => {
                        if !self.pending_sends.is_empty() {
                            self.flush_pending_sends()?;
                            self.sync_udp_interest(poll)?;
                        }
                        self.on_udp_readable(now, 0)?;
                    }
                    Token(token) if token >= PREFERRED_TOKEN_BASE => {
                        if !self.pending_sends.is_empty() {
                            self.flush_pending_sends()?;
                            self.sync_udp_interest(poll)?;
                        }
                        self.on_udp_readable(now, token - PREFERRED_TOKEN_BASE + 1)?;
                    }
                    WAKE_TOKEN => {}
                    _ => {}
                }
            }

            // Commands (a datagram delivered through a path, a stream
            // write or close, a shutdown) are drained here, after the
            // poll their wake returned from, so that the packets and
            // stream events they produce are flushed and serviced below
            // in this same pass. Draining them before the poll left that
            // work waiting for the next wake or timer, which for a path
            // transport with nothing else in flight was a probe timeout.
            self.drain_cmds();
            self.service_migration(poll, now)?;
            self.fire_timers();

            self.handle_timeouts(now);
            self.poll_connections(now)?;
            self.detect_migrations();
            self.drive_apps();
            self.flush_all_transmits()?;
            self.discard_drained();
            self.sync_udp_interest(poll)?;
        }

        if let Some(migrating) = self.migrating.take() {
            let done = match migrating {
                Migrating::Asked(migration) => migration.done,
                Migrating::Validating { done, .. } => done,
            };
            done(Err(refusal(MigrationRefused::Closed)));
        }

        // The loop ends only once the driver is shut down or its handle
        // dropped, and in the latter case the command may still be unread.
        if !self.shutting_down {
            self.notify_disconnecting();
        }
        {
            // Final pass: flush any application bytes written during
            // `notify_disconnecting` (e.g. H3 GOAWAY on the control stream),
            // then send QUIC CONNECTION_CLOSE on every open connection and
            // transmit the resulting datagrams before the thread exits.
            let now = Instant::now();
            let chs: Vec<ConnectionHandle> = self.connections.keys().copied().collect();
            for ch in &chs {
                self.drive_streams(*ch, now);
            }
            let _ = self.flush_all_transmits();
            for ch in &chs {
                if let Some(slot) = self.connections.get_mut(ch) {
                    slot.conn.close(now, VarInt::from_u32(0), Bytes::new());
                }
                self.end_connection(*ch, None);
            }
            let _ = self.flush_all_transmits();
            self.active.store(false, Ordering::Release);
        }
        Ok(())
    }

    fn sync_udp_interest(&mut self, poll: &mut Poll) -> io::Result<()> {
        // A `Path` transport has no file descriptor registered with `poll`
        // at all — nothing to keep in sync.
        let DatagramTransport::Socket(socket) = &mut self.transport else {
            return Ok(());
        };
        let desired = if self.pending_sends.is_empty() {
            Interest::READABLE
        } else {
            Interest::READABLE | Interest::WRITABLE
        };
        if desired != self.udp_interest {
            self.udp_interest = desired;
            poll.registry().reregister(socket, UDP_TOKEN, desired)?;
            for (i, (socket, _)) in self.preferred.iter_mut().enumerate() {
                poll.registry()
                    .reregister(socket, Token(PREFERRED_TOKEN_BASE + i), desired)?;
            }
        }
        Ok(())
    }

    fn flush_pending_sends(&mut self) -> io::Result<()> {
        let transport = &mut self.transport;
        let preferred = &self.preferred;
        self.pending_sends.flush(|pending| match transport {
            DatagramTransport::Socket(socket) => {
                let socket = pending.local.checked_sub(1).and_then(|i| preferred.get(i)).map_or(&*socket, |p| &p.0);
                crate::udp::send_pending(socket, pending)
            }
            DatagramTransport::Path(path) => {
                for payload in crate::udp::udp_payloads(&pending.data, pending.segment_size) {
                    path.send(pending.destination, payload, pending.ecn, None)?;
                }
                Ok(())
            }
        })
    }

    /// How long the mio poll should sleep before the next wake — the
    /// soonest of any app-level [`PendingTimer`] and every live connection's
    /// [`Connection::poll_timeout`] (idle / PTO / loss detection, …).
    ///
    /// Returns `None` when there is no deadline (block until UDP or a wake
    /// command). Previously this hard-capped at 10ms so idle connections
    /// spun the driver ~100×/s for their whole lifetime.
    fn next_timeout(&mut self) -> Option<Duration> {
        let now = Instant::now();
        let mut soon: Option<Instant> = None;
        for t in &self.timers {
            if !t.cancelled.load(Ordering::Acquire) {
                soon = Some(soon.map_or(t.when, |s| s.min(t.when)));
            }
        }
        for slot in self.connections.values_mut() {
            if let Some(t) = slot.conn.poll_timeout() {
                soon = Some(soon.map_or(t, |s| s.min(t)));
            }
            for (id, stream) in &mut slot.streams {
                // What has just been sent makes room, which no event
                // announces.
                stream.queues.lock().unwrap().room = slot.conn.send_room(*id, WRITE_HIGH_WATER);
                if stream.endpoint.has_write_ready() && stream.endpoint.write_room() > 0 {
                    soon = Some(now);
                }
                if let (Some((since, _)), Some(timeout)) = (stream.stall, self.write_stall_timeout) {
                    let due = since + timeout;
                    soon = Some(soon.map_or(due, |s| s.min(due)));
                }
            }
        }
        poll_wait(now, soon)
    }

    fn fire_timers(&mut self) {
        let now = Instant::now();
        let mut i = 0;
        while i < self.timers.len() {
            if self.timers[i].cancelled.load(Ordering::Acquire) {
                self.timers.swap_remove(i);
                continue;
            }
            if self.timers[i].when <= now {
                let t = self.timers.swap_remove(i);
                if !t.cancelled.load(Ordering::Acquire) {
                    (t.callback)();
                }
            } else {
                i += 1;
            }
        }
    }

    fn drain_cmds(&mut self) {
        while let Ok(cmd) = self.cmd_rx.try_recv() {
            match cmd {
                DriverCmd::Shutdown => {
                    self.notify_disconnecting();
                    self.shutting_down = true;
                }
                DriverCmd::Task(task) => task(),
                #[cfg(all(test, feature = "integration"))]
                DriverCmd::Inspect(look) => look(self),
                DriverCmd::ScheduleTimer {
                    delay,
                    callback,
                    cancelled,
                } => {
                    self.timers.push(PendingTimer {
                        when: Instant::now() + delay,
                        callback,
                        cancelled,
                    });
                }
                DriverCmd::StreamWritable { stream_id }
                | DriverCmd::StreamReadable { stream_id }
                | DriverCmd::StreamClose { stream_id } => {
                    let _ = stream_id;
                    // Handled in poll_connections via queue state.
                }
                DriverCmd::ConnectionClose { conn, error_code } => {
                    self.close_connection(conn, error_code);
                }
                DriverCmd::OpenBi => self.take_opens(),
                DriverCmd::WithStream { conn, stream_id, task } => {
                    if let Some(slot) = self.connections.get_mut(&conn) {
                        if let Some(stream) = slot.streams.get_mut(&stream_id) {
                            task(&mut stream.endpoint);
                            // `Endpoint::poke_handler` (e.g. from
                            // `ConnHandle::poke`) can only reach the bare
                            // `&mut dyn Endpoint` this task closure was
                            // given, not `stream.handler` — so it just
                            // flags the request here; re-invoke the
                            // protocol handler's `receive` with no data now
                            // that we have both halves in scope, same as
                            // the TCP reactor's `poke_handler` does inline.
                            if stream.endpoint.take_wants_poke() {
                                let mut empty = hopf_core::LoopBuf::with_capacity(1);
                                stream.handler.receive(&mut stream.endpoint, &mut empty);
                            }
                        }
                    }
                }
                DriverCmd::SendDatagram {
                    conn,
                    payload,
                    stream_id,
                } => {
                    if let Some(err) = self.try_queue_datagram(conn, payload) {
                        self.notify_datagram_send_error(conn, stream_id, err);
                    }
                }
                DriverCmd::SetStreamPriority {
                    conn,
                    stream_id,
                    priority,
                } => {
                    if let Some(slot) = self.connections.get_mut(&conn) {
                        let _ = slot.conn.send_stream(stream_id).set_priority(priority);
                    }
                }
                DriverCmd::Migrate(migration) => match self.migrating {
                    None => self.migrating = Some(Migrating::Asked(migration)),
                    Some(_) => (migration.done)(Err(refusal(MigrationRefused::Busy))),
                },
                DriverCmd::Forwarded { data, remote, ecn } => {
                    self.forwarded_queued.fetch_sub(1, Ordering::Relaxed);
                    let _ = self.handle_datagram(Instant::now(), 0, remote, ecn, data);
                }
                DriverCmd::PathDatagram { data, source, ecn } => {
                    let now = Instant::now();
                    let data = bytes::BytesMut::from(&data[..]);
                    let _ = self.handle_datagram(now, 0, source, ecn, data);
                }
            }
        }
    }

    fn take_opens(&mut self) {
        let Some(opens) = &self.opens else {
            return;
        };
        let queued = opens.lock().unwrap().as_mut().map(std::mem::take).unwrap_or_default();
        for factory in queued {
            self.open_bi_stream(factory);
        }
    }

    /// Refuse any further [`QuicDriverHandle::open_bi`], and hand back what
    /// had been asked for and not taken up.
    fn close_opens(&self) -> Vec<HandlerFactory> {
        self.opens
            .as_ref()
            .and_then(|opens| opens.lock().unwrap().take())
            .unwrap_or_default()
    }

    /// Tell the handlers of streams that will now never be opened.
    fn fail_unopened(
        &mut self,
        ch: ConnectionHandle,
        remote: SocketAddr,
        security: SecurityInfo,
        factories: impl IntoIterator<Item = HandlerFactory>,
        err: &io::Error,
    ) {
        for factory in factories {
            // Closed from the start: there is no stream behind it.
            let mut endpoint = QuicStreamEndpoint::new(
                StreamId::CLIENT_BI_0,
                ch,
                self.local_addr,
                remote,
                Arc::new(security.clone()),
                Arc::new(Mutex::new(StreamQueues::new())),
                self.cmd_tx.clone(),
                Arc::clone(&self.waker),
                Arc::clone(&self.execute),
            );
            endpoint.mark_closed();
            factory().error(&mut endpoint, &io::Error::new(err.kind(), err.to_string()));
        }
    }

    /// The driver cannot go on: tell whoever is waiting on it.
    fn abandon(&mut self, cause: &io::Error) {
        let handles: Vec<ConnectionHandle> = self.connections.keys().copied().collect();
        for ch in handles {
            let err = io::Error::new(cause.kind(), format!("QUIC driver failed: {cause}"));
            self.end_connection(ch, Some(err));
        }
        self.active.store(false, Ordering::Release);
    }

    /// Open a client-initiated bi stream with an explicit factory, or keep
    /// it until one can be.
    fn open_bi_stream(&mut self, factory: HandlerFactory) {
        // The queue is closed as soon as the connection ends, so there is
        // one that has not.
        let Some((ch, pending, early, closed)) = self
            .connections
            .iter()
            .find(|(_, s)| !s.ended)
            .map(|(ch, s)| (*ch, s.client_pending_open, s.conn.has_0rtt(), s.conn.is_closed()))
        else {
            return;
        };
        // Without 0-RTT, wait for Event::Connected. With 0-RTT available,
        // open immediately (and clear the first-stream pending latch if it
        // is still set, as for a raced open_bi before run() finished the
        // early-open path). A closed connection is about to be ended.
        if closed || (pending && !early) {
            if let Some(slot) = self.connections.get_mut(&ch) {
                slot.pending_open_bi.push_back(factory);
            }
            return;
        }
        if pending {
            // Promote the dial's factory stream first, then this open_bi.
            self.open_pending_client_streams(ch);
        }
        let Some(id) = self
            .connections
            .get_mut(&ch)
            .and_then(|s| s.conn.streams().open(Dir::Bi))
        else {
            // Peer concurrency limit (RFC 9000 §4.6) — queue until
            // StreamEvent::Available grants more credit.
            if let Some(slot) = self.connections.get_mut(&ch) {
                slot.pending_open_bi.push_back(factory);
            }
            return;
        };
        self.attach_stream_with_factory(ch, id, factory);
    }

    fn on_udp_readable(&mut self, now: Instant, local: usize) -> io::Result<()> {
        loop {
            let DatagramTransport::Socket(socket) = &self.transport else {
                // Never actually reached — a `Path` transport has no fd
                // registered with `poll`, so no `UDP_TOKEN` event fires for
                // it in the first place (see `sync_udp_interest`).
                // Defensive only.
                return Ok(());
            };
            let socket = local.checked_sub(1).and_then(|i| self.preferred.get(i)).map_or(socket, |p| &p.0);
            let (n, remote, ecn) = match crate::udp::recv_one(socket, &mut self.recv_buf) {
                Ok(x) => x,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            };
            let data = bytes::BytesMut::from(&self.recv_buf[..n]);
            // The kernel picks the socket by the sender's address, so a
            // client that changes it can reach another thread.
            if let Some(peer) = self.endpoint.owner_elsewhere(&data).and_then(|i| self.peers.get()?.get(i)) {
                peer.forward(data, remote, ecn);
                continue;
            }
            self.handle_datagram(now, local, remote, ecn, data)?;
        }
        Ok(())
    }

    /// Process one received datagram through the `quinn-proto` endpoint,
    /// regardless of which [`DatagramTransport`] it arrived on — shared by
    /// [`Self::on_udp_readable`] (the default socket's poll-driven receive)
    /// and [`DriverCmd::PathDatagram`] (a custom
    /// [`crate::path::QuicDatagramPath`]'s push-based receive).
    fn handle_datagram(
        &mut self,
        now: Instant,
        local: usize,
        remote: SocketAddr,
        ecn: Option<u8>,
        data: bytes::BytesMut,
    ) -> io::Result<()> {
        self.send_buf.clear();
        if let Some(event) =
            self.endpoint
                .handle(now, remote, None, ecn, data.freeze(), &mut self.send_buf)
        {
            match event {
                DatagramEvent::NewConnection(mut incoming) => {
                    incoming.local = local;
                    self.handle_incoming(incoming, remote, now)?;
                }
                DatagramEvent::ConnectionEvent(ch, event) => {
                    if let Some(slot) = self.connections.get_mut(&ch) {
                        slot.conn.handle_event_on(local, now, event);
                    }
                }
                DatagramEvent::Response(mut tx) => {
                    tx.local = local;
                    self.send_transmit(tx)?;
                }
            }
        }
        if !self.send_buf.is_empty() {
            // Response already sent via Transmit.
            self.send_buf.clear();
        }
        Ok(())
    }

    /// Accept, Retry, or refuse a new Incoming per listen hardening.
    ///
    /// With [`crate::QuicListenHardening::require_address_validation`], an
    /// unvalidated address gets a Retry packet (RFC 9000 §8.1.2) so spoofed
    /// Initials never start a TLS handshake. Validated peers (Retry token or
    /// NEW_TOKEN) are accepted immediately.
    fn handle_incoming(
        &mut self,
        incoming: Incoming,
        remote: SocketAddr,
        now: Instant,
    ) -> io::Result<()> {
        // With high_security hardening, unvalidated Initials get a Retry.
        if self.require_address_validation && !incoming.remote_address_validated() {
            let local = incoming.local;
            if let Ok(mut tx) = self.endpoint.retry(incoming, &mut self.send_buf) {
                tx.local = local;
                self.send_transmit(tx)?;
            }
            return Ok(());
        }

        match self.endpoint.accept(incoming, now, &mut self.send_buf, None) {
            Ok((ch, mut conn)) => {
                attach_connection_qlog(&mut conn, true, &self.qlog_sink_factory);
                self.endpoint.register_cid(conn.local_cid().clone(), ch);
                self.connections.insert(
                    ch,
                    ConnSlot {
                        local_socket: conn.local_socket(),
                        conn,
                        remote,
                        streams: IdMap::default(),
                        client_pending_open: false,
                        pending_open_bi: std::collections::VecDeque::new(),
                        app: None,
                        local_keys: HashMap::new(),
                        pending_app_datagrams: std::collections::VecDeque::new(),
                        ended: false,
                            security: None,
                    },
                );
            }
            Err(_e) => {
                // AcceptError has no response datagram in the in-tree transport.
            }
        }
        Ok(())
    }

    fn handle_timeouts(&mut self, now: Instant) {
        let handles: Vec<_> = self.connections.keys().copied().collect();
        for ch in handles {
            if let Some(slot) = self.connections.get_mut(&ch) {
                if let Some(t) = slot.conn.poll_timeout() {
                    if t <= now {
                        slot.conn.handle_timeout(now);
                    }
                }
            }
        }
    }

    fn poll_connections(&mut self, now: Instant) -> io::Result<()> {
        let handles: Vec<_> = self.connections.keys().copied().collect();
        for ch in handles {
            self.poll_one_connection(ch, now)?;
        }
        Ok(())
    }

    fn poll_one_connection(&mut self, ch: ConnectionHandle, now: Instant) -> io::Result<()> {
        // Endpoint events first.
        let mut endpoint_events = Vec::new();
        if let Some(slot) = self.connections.get_mut(&ch) {
            while let Some(ev) = slot.conn.poll_endpoint_events() {
                endpoint_events.push(ev);
            }
        }
        for ev in endpoint_events {
            if let Some(reply) = self.endpoint.handle_event(ch, ev) {
                if let Some(slot) = self.connections.get_mut(&ch) {
                    slot.conn.handle_event(now, reply);
                }
            }
        }

        // App events.
        while let Some(slot) = self.connections.get_mut(&ch) {
            if slot.ended {
                break;
            }
            let event = slot.conn.poll();
            let Some(event) = event else { break };
            match event {
                Event::HandshakeDataReady => {}
                Event::Connected => {
                    self.on_connected(ch);
                }
                Event::ConnectionLost { reason } => {
                    self.on_connection_lost(ch, reason);
                    return Ok(());
                }
                Event::Stream(se) => self.on_stream_event(ch, se),
                Event::DatagramReceived => {
                    self.drain_datagrams(ch);
                }
                Event::DatagramsUnblocked => {
                    self.flush_pending_app_datagrams(ch);
                }
            }
        }

        // Drive stream I/O.
        self.drive_streams(ch, now);

        // Transmits.
        loop {
            self.send_buf.clear();
            let tx = match self.connections.get_mut(&ch) {
                Some(slot) => {
                    slot.conn.poll_transmit_gso(
                        now,
                        crate::udp::max_gso_segments(),
                        &mut self.send_buf,
                    )
                }
                None => break,
            };
            match tx {
                Some(t) => self.send_transmit(t)?,
                None => break,
            }
        }
        Ok(())
    }

    fn on_connected(&mut self, ch: ConnectionHandle) {
        if matches!(
            self.mode,
            DriverMode::ServerHooks { .. } | DriverMode::ClientHooks { .. }
        ) {
            let factory = match &self.mode {
                DriverMode::ServerHooks {
                    connection_factory,
                }
                | DriverMode::ClientHooks {
                    connection_factory,
                    ..
                } => Arc::clone(connection_factory),
                _ => unreachable!(),
            };
            let mut app = factory();
            let mut recorder = ConnRecorder::default();
            app.connected(&mut recorder);
            self.apply_recorder(ch, &mut *app, recorder);
            if let Some(slot) = self.connections.get_mut(&ch) {
                slot.app = Some(app);
            }
            // Streams that came ahead of the handshake, with their data.
            for dir in [Dir::Bi, Dir::Uni] {
                while let Some(id) = self
                    .connections
                    .get_mut(&ch)
                    .and_then(|s| s.conn.streams().accept(dir))
                {
                    self.attach_stream_dir(ch, id, dir);
                    self.read_stream(ch, id);
                }
            }
            return;
        }

        // Plain client: open the first bi stream once Connected (unless
        // 0-RTT already did so right after connect()).
        self.open_pending_client_streams(ch);
        if matches!(self.mode, DriverMode::Server { .. }) {
            while let Some(id) = self
                .connections
                .get_mut(&ch)
                .and_then(|s| s.conn.streams().accept(Dir::Bi))
            {
                self.attach_stream_dir(ch, id, Dir::Bi);
            }
        }
    }

    /// Open the dial's first bi stream and drain any queued `open_bi`
    /// factories. No-op unless this is a plain client. Called from the
    /// 0-RTT path right after `connect()`, from [`Self::on_connected`], and
    /// from [`Self::open_bi_stream`] when a late `open_bi` races with an
    /// available 0-RTT window.
    fn open_pending_client_streams(&mut self, ch: ConnectionHandle) {
        let DriverMode::Client { factory, .. } = &self.mode else {
            return;
        };
        if let Some(slot) = self.connections.get_mut(&ch) {
            // The dial's own stream joins the queue ahead of the rest, so it
            // is kept when there is no stream credit for it yet.
            if std::mem::take(&mut slot.client_pending_open) {
                slot.pending_open_bi.push_front(Arc::clone(factory));
            }
        }
        // Also with nothing newly pending: the handshake may have granted
        // more streams than were remembered for 0-RTT.
        self.drain_pending_open_bi(ch);
    }

    /// Apply as many queued [`DriverCmd::OpenBi`] factories as the peer's
    /// current bi-stream credit allows. Stops (leaving the rest queued)
    /// when `streams().open(Dir::Bi)` returns `None`;
    /// [`StreamEvent::Available`] will call this again.
    fn drain_pending_open_bi(&mut self, ch: ConnectionHandle) {
        loop {
            let Some(factory) = self
                .connections
                .get_mut(&ch)
                .and_then(|s| s.pending_open_bi.pop_front())
            else {
                return;
            };
            let Some(id) = self
                .connections
                .get_mut(&ch)
                .and_then(|s| s.conn.streams().open(Dir::Bi))
            else {
                if let Some(slot) = self.connections.get_mut(&ch) {
                    slot.pending_open_bi.push_front(factory);
                }
                return;
            };
            self.attach_stream_with_factory(ch, id, factory);
        }
    }

    fn apply_recorder(
        &mut self,
        ch: ConnectionHandle,
        app: &mut dyn QuicConnection,
        recorder: ConnRecorder,
    ) {
        for action in recorder.actions {
            match action {
                RecorderAction::Open { dir, key } => {
                    let Some(slot) = self.connections.get_mut(&ch) else {
                        continue;
                    };
                    let Some(id) = slot.conn.streams().open(dir) else {
                        continue;
                    };
                    let remote = slot.remote;
                    let local = socket_address(&self.preferred, self.local_addr, slot.local_socket);
                    let security = slot.security();
                    let queues = stream_queues(&slot.conn, id);
                    let mut endpoint = QuicStreamEndpoint::new(
                        id,
                        ch,
                        local,
                        remote,
                        security,
                        Arc::clone(&queues),
                        self.cmd_tx.clone(),
                        Arc::clone(&self.waker),
                        Arc::clone(&self.execute),
                    );
                    let mut handler = match dir {
                        Dir::Bi => app.accept_bi(id),
                        Dir::Uni => Box::new(hopf_core::NopHandler),
                    };
                    handler.connected(&mut endpoint);
                    let sec = endpoint.security_arc();
                    handler.security_established(&mut endpoint, &sec);
                    slot.streams.insert(
                        id,
                        StreamSlot {
                            queues,
                            endpoint,
                            handler,
                            send_only: matches!(dir, Dir::Uni),
                            recv_finished: false,
                            send_finished: false,
                            app_notified: false,
                            ring: None,
                    stall: None,
                        },
                    );
                    slot.local_keys.insert(key, id);
                }
                RecorderAction::Write { key, data } => {
                    if let Some(slot) = self.connections.get_mut(&ch) {
                        if let Some(&id) = slot.local_keys.get(&key) {
                            if let Some(stream) = slot.streams.get_mut(&id) {
                                stream.queues.lock().unwrap().out.push_slice(&data);
                            }
                        }
                    }
                }
                RecorderAction::Finish { key } => {
                    if let Some(slot) = self.connections.get_mut(&ch) {
                        if let Some(&id) = slot.local_keys.get(&key) {
                            if let Some(stream) = slot.streams.get_mut(&id) {
                                stream.queues.lock().unwrap().finish_write = true;
                            }
                        }
                    }
                }
                RecorderAction::SendDatagram { data } => {
                    if let Some(err) = self.try_queue_datagram(ch, data) {
                        self.notify_datagram_send_error(ch, None, err);
                    }
                }
                RecorderAction::SetStreamPriority {
                    stream_id,
                    priority,
                } => {
                    if let Some(slot) = self.connections.get_mut(&ch) {
                        let _ = slot.conn.send_stream(stream_id).set_priority(priority);
                    }
                }
            }
        }
    }

    /// Give every still-live connection's app a last chance to write a
    /// final message (e.g. GOAWAY) before an explicit driver shutdown.
    /// Bytes queued here are flushed normally by the same loop iteration's
    /// subsequent `poll_connections` + `flush_all_transmits` before the
    /// driver thread actually stops (see [`Self::run`]).
    fn notify_disconnecting(&mut self) {
        let handles: Vec<ConnectionHandle> = self
            .connections
            .iter()
            .filter(|(_, s)| s.app.is_some())
            .map(|(ch, _)| *ch)
            .collect();
        for ch in handles {
            let Some(mut app) = self.connections.get_mut(&ch).and_then(|s| s.app.take()) else {
                continue;
            };
            let mut recorder = ConnRecorder::default();
            app.disconnecting(&mut recorder);
            self.apply_recorder(ch, &mut *app, recorder);
            if let Some(slot) = self.connections.get_mut(&ch) {
                slot.app = Some(app);
            }
        }
    }

    /// Give every still-live connection's app a chance to write additional
    /// bytes onto already-open local streams (see
    /// [`QuicConnection::drive`]), once per loop tick.
    fn drive_apps(&mut self) {
        let handles: Vec<ConnectionHandle> = self
            .connections
            .iter()
            .filter(|(_, s)| s.app.is_some())
            .map(|(ch, _)| *ch)
            .collect();
        for ch in handles {
            let Some(mut app) = self.connections.get_mut(&ch).and_then(|s| s.app.take()) else {
                continue;
            };
            let mut recorder = ConnRecorder::default();
            app.drive(&mut recorder);
            self.apply_recorder(ch, &mut *app, recorder);
            if let Some(slot) = self.connections.get_mut(&ch) {
                slot.app = Some(app);
            }
        }
    }

    /// Refresh `ConnSlot.remote` (and every already-open stream's cached
    /// remote address) once quinn-proto's active path actually changes
    /// (RFC 9000 §9) — `remote_address()` is the only way to observe this,
    /// there's no dedicated migration event to react to instead.
    fn detect_migrations(&mut self) {
        for slot in self.connections.values_mut() {
            // A move of our own is told once it has succeeded.
            if slot.conn.migration_pending() {
                continue;
            }
            let current = slot.conn.remote_address();
            let socket = slot.conn.local_socket();
            if current == slot.remote && socket == slot.local_socket {
                continue;
            }
            slot.remote = current;
            slot.local_socket = socket;
            let local = socket_address(&self.preferred, self.local_addr, socket);
            for stream in slot.streams.values_mut() {
                stream.endpoint.set_local(local);
                stream.endpoint.set_remote(current);
                stream.handler.migrated(&mut stream.endpoint);
            }
        }
    }

    /// Start a migration the application asked for, and finish one whose
    /// path has answered or been given up on.
    fn service_migration(&mut self, poll: &Poll, now: Instant) -> io::Result<()> {
        match self.migrating.take() {
            None => {}
            Some(Migrating::Asked(migration)) => self.start_migration(poll, migration, now)?,
            Some(Migrating::Validating { conn, done }) => {
                let outcome = match self.connections.get_mut(&conn) {
                    Some(slot) if !slot.ended => slot.conn.take_migration_outcome(),
                    _ => {
                        self.drop_extra_socket(poll)?;
                        done(Err(refusal(MigrationRefused::Closed)));
                        return Ok(());
                    }
                };
                match outcome {
                    None => self.migrating = Some(Migrating::Validating { conn, done }),
                    Some(false) => {
                        self.drop_extra_socket(poll)?;
                        done(Err(io::Error::new(io::ErrorKind::TimedOut, "the new path did not answer")));
                    }
                    Some(true) => done(Ok(self.adopt_extra_socket(poll, conn)?)),
                }
            }
        }
        Ok(())
    }

    fn start_migration(&mut self, poll: &Poll, migration: Migration, now: Instant) -> io::Result<()> {
        let Migration { mut socket, local, done } = migration;
        let unsupported = |why: &str| io::Error::new(io::ErrorKind::Unsupported, why.to_string());
        if matches!(self.mode, DriverMode::Server { .. } | DriverMode::ServerHooks { .. }) {
            done(Err(refusal(MigrationRefused::Server)));
            return Ok(());
        }
        if matches!(self.transport, DatagramTransport::Path(_)) {
            done(Err(unsupported("a datagram path has no socket to change")));
            return Ok(());
        }
        let Some((&ch, slot)) = self.connections.iter_mut().find(|(_, s)| !s.ended) else {
            done(Err(refusal(MigrationRefused::Closed)));
            return Ok(());
        };
        if local.is_ipv4() != slot.conn.remote_address().is_ipv4() {
            done(Err(io::Error::new(io::ErrorKind::InvalidInput, "not the server address's family")));
            return Ok(());
        }
        if let Err(why) = slot.conn.migrate_to_local(self.preferred.len() + 1, now) {
            done(Err(refusal(why)));
            return Ok(());
        }
        let token = Token(PREFERRED_TOKEN_BASE + self.preferred.len());
        poll.registry().register(&mut socket, token, self.udp_interest)?;
        self.preferred.push((socket, local));
        self.migrating = Some(Migrating::Validating { conn: ch, done });
        Ok(())
    }

    fn drop_extra_socket(&mut self, poll: &Poll) -> io::Result<()> {
        if let Some((mut socket, _)) = self.preferred.pop() {
            poll.registry().deregister(&mut socket)?;
        }
        Ok(())
    }

    /// The new path answered: its socket takes the place of the old one, and
    /// the application is told where its streams are now.
    fn adopt_extra_socket(&mut self, poll: &Poll, ch: ConnectionHandle) -> io::Result<SocketAddr> {
        if let Some((mut socket, local)) = self.preferred.pop() {
            poll.registry().reregister(&mut socket, UDP_TOKEN, self.udp_interest)?;
            if let DatagramTransport::Socket(mut old) =
                std::mem::replace(&mut self.transport, DatagramTransport::Socket(socket))
            {
                poll.registry().deregister(&mut old)?;
            }
            self.local_addr = local;
        }
        if let Some(slot) = self.connections.get_mut(&ch) {
            slot.conn.use_local(0);
            slot.local_socket = 0;
            slot.remote = slot.conn.remote_address();
            for stream in slot.streams.values_mut() {
                stream.endpoint.set_local(self.local_addr);
                stream.endpoint.set_remote(slot.remote);
                stream.handler.migrated(&mut stream.endpoint);
            }
        }
        Ok(self.local_addr)
    }

    /// Drain inbound QUIC DATAGRAMs (RFC 9221), ask the connection app how
    /// to route each payload, and deliver / abort / close accordingly.
    fn drain_datagrams(&mut self, ch: ConnectionHandle) {
        loop {
            let raw = {
                let Some(slot) = self.connections.get_mut(&ch) else {
                    return;
                };
                match slot.conn.datagrams().recv() {
                    Some(b) => b,
                    None => return,
                }
            };
            let decode = {
                let Some(slot) = self.connections.get_mut(&ch) else {
                    return;
                };
                match slot.app.as_mut() {
                    Some(app) => app.decode_datagram(&raw),
                    None => DatagramDecode::Drop,
                }
            };
            match decode {
                DatagramDecode::Drop => {}
                DatagramDecode::Deliver { stream_id, payload } => {
                    if let Some(slot) = self.connections.get_mut(&ch) {
                        if let Some(stream) = slot.streams.get_mut(&stream_id) {
                            stream
                                .handler
                                .datagram_received(&mut stream.endpoint, &payload);
                        }
                    }
                }
                DatagramDecode::AbortStream {
                    stream_id,
                    error_code,
                } => {
                    if let Some(slot) = self.connections.get_mut(&ch) {
                        if let Some(stream) = slot.streams.get_mut(&stream_id) {
                            stream.endpoint.abort(error_code);
                        }
                    }
                }
                DatagramDecode::CloseConnection { error_code } => {
                    self.close_connection(ch, u64::from(error_code));
                    return;
                }
            }
        }
    }

    fn on_stream_event(&mut self, ch: ConnectionHandle, ev: StreamEvent) {
        match ev {
            StreamEvent::Opened { dir } => {
                // A hooks connection has no one to hand a stream to until
                // it is connected, which 0-RTT streams arrive ahead of:
                // they stay unaccepted for `on_connected`.
                let hooks = matches!(
                    self.mode,
                    DriverMode::ServerHooks { .. } | DriverMode::ClientHooks { .. }
                );
                if hooks && self.connections.get(&ch).is_some_and(|s| s.app.is_none()) {
                    return;
                }
                while let Some(id) = self
                    .connections
                    .get_mut(&ch)
                    .and_then(|s| s.conn.streams().accept(dir))
                {
                    self.attach_stream_dir(ch, id, dir);
                }
            }
            StreamEvent::Readable { id } => {
                self.read_stream(ch, id);
            }
            StreamEvent::Finished { id } => {
                // Local send half is fully acknowledged. This is *not* the
                // end of a bidirectional stream — the peer may still be
                // sending (e.g. an HTTP/3 response after we FINed the
                // request). Only retire send-only streams, or bi streams
                // whose receive half is already done.
                self.read_stream(ch, id);
                if let Some(slot) = self.connections.get_mut(&ch) {
                    if let Some(stream) = slot.streams.get_mut(&id) {
                        stream.send_finished = true;
                    }
                }
                self.maybe_retire_stream(ch, id);
            }
            StreamEvent::Stopped { id, error_code } => {
                // Peer STOP_SENDING (RFC 9000 §19.5) — surface the app error
                // code via ProtocolHandler::error, not the argument-free
                // disconnected() path used for a clean FIN.
                self.read_stream(ch, id);
                self.finish_stream(ch, id, Some(stream_stopped_io_error(error_code)));
            }
            StreamEvent::Available { dir: Dir::Bi } => {
                // Peer raised MAX_STREAMS (or freed credit after a finished
                // stream) — retry any open_bi that hit the concurrency cap.
                self.drain_pending_open_bi(ch);
            }
            _ => {}
        }
    }

    fn attach_stream_dir(&mut self, ch: ConnectionHandle, id: StreamId, dir: Dir) {
        let (remote, local, security) = match self.connections.get_mut(&ch) {
            Some(s) => (s.remote, socket_address(&self.preferred, self.local_addr, s.local_socket), s.security()),
            None => return,
        };
        let Some(queues) = self.connections.get(&ch).map(|s| stream_queues(&s.conn, id)) else {
            return;
        };
        let mut endpoint = QuicStreamEndpoint::new(
            id,
            ch,
            local,
            remote,
            security,
            Arc::clone(&queues),
            self.cmd_tx.clone(),
            Arc::clone(&self.waker),
            Arc::clone(&self.execute),
        );

        let mut handler: Box<dyn ProtocolHandler> =
            if self.connections.get(&ch).and_then(|s| s.app.as_ref()).is_some() {
                let mut app = self
                    .connections
                    .get_mut(&ch)
                    .and_then(|s| s.app.take())
                    .unwrap();
                let h = match dir {
                    Dir::Bi => app.accept_bi(id),
                    Dir::Uni => app.accept_uni(id),
                };
                if let Some(slot) = self.connections.get_mut(&ch) {
                    slot.app = Some(app);
                }
                h
            } else {
                let factory = match &self.mode {
                    DriverMode::Server { factory } | DriverMode::Client { factory, .. } => {
                        Arc::clone(factory)
                    }
                    DriverMode::ServerHooks { .. } | DriverMode::ClientHooks { .. } => return,
                };
                factory()
            };

        handler.connected(&mut endpoint);
        let sec = endpoint.security_arc();
        handler.security_established(&mut endpoint, &sec);

        if let Some(slot) = self.connections.get_mut(&ch) {
            slot.streams.insert(
                id,
                StreamSlot {
                    queues,
                    endpoint,
                    handler,
                    // This is a stream the *peer* opened (accepted via
                    // `StreamEvent::Opened`/`conn.streams().accept(dir)`),
                    // never one we opened ourselves — for a uni stream that
                    // means we're the only side that can read it, so unlike
                    // `apply_recorder`'s `send_only: matches!(dir, Dir::Uni)`
                    // (correct there: that path is for our *own* outbound
                    // `open_uni()` streams), it must always be `false` here,
                    // matching `attach_stream_with_factory`'s same reasoning.
                    send_only: false,
                    recv_finished: false,
                    send_finished: false,
                    app_notified: false,
                    ring: None,
                    stall: None,
                },
            );
        }
    }

    /// Like [`Self::attach_stream_dir`] for a client-opened bi stream whose
    /// handler comes from an explicit factory (connection-reuse path).
    fn attach_stream_with_factory(
        &mut self,
        ch: ConnectionHandle,
        id: StreamId,
        factory: HandlerFactory,
    ) {
        let (remote, local, security) = match self.connections.get_mut(&ch) {
            Some(s) => (s.remote, socket_address(&self.preferred, self.local_addr, s.local_socket), s.security()),
            None => return,
        };
        let Some(queues) = self.connections.get(&ch).map(|s| stream_queues(&s.conn, id)) else {
            return;
        };
        let mut endpoint = QuicStreamEndpoint::new(
            id,
            ch,
            local,
            remote,
            security,
            Arc::clone(&queues),
            self.cmd_tx.clone(),
            Arc::clone(&self.waker),
            Arc::clone(&self.execute),
        );
        let mut handler = factory();
        handler.connected(&mut endpoint);
        let sec = endpoint.security_arc();
        handler.security_established(&mut endpoint, &sec);
        if let Some(slot) = self.connections.get_mut(&ch) {
            slot.streams.insert(
                id,
                StreamSlot {
                    queues,
                    endpoint,
                    handler,
                    send_only: false,
                    recv_finished: false,
                    send_finished: false,
                    app_notified: false,
                    ring: None,
                    stall: None,
                },
            );
        }
    }

    fn read_stream(&mut self, ch: ConnectionHandle, id: StreamId) {
        let peer_finished = {
            let Some(slot) = self.connections.get_mut(&ch) else {
                return;
            };
            if slot
                .streams
                .get(&id)
                .map(|s| s.send_only || s.endpoint.is_read_paused())
                .unwrap_or(true)
            {
                return;
            }

            let mut recv = slot.conn.recv_stream(id);
            let mut chunks = match recv.read(true) {
                Ok(c) => c,
                Err(_) => return,
            };
            let Some(stream) = slot.streams.get_mut(&id) else {
                return;
            };
            let ring = stream
                .ring
                .get_or_insert_with(|| LoopBuf::with_capacity(STREAM_RING_BYTES));
            let handler = &mut stream.handler;
            let endpoint = &mut stream.endpoint;
            let pumped = pump_stream(
                ring,
                |room| match chunks.next(room) {
                    Ok(Some(chunk)) => ReadStep::Data(chunk.bytes),
                    // Peer FIN (or reset path already freed recv).
                    Ok(None) => ReadStep::Fin,
                    Err(_) => ReadStep::Nothing,
                },
                |ring| {
                    handler.receive(endpoint, ring);
                    !endpoint.is_read_paused()
                },
            );
            let _ = chunks.finalize();
            if pumped == Pumped::Stalled && !endpoint.is_read_paused() && !stream.app_notified {
                // Full, and the handler cannot use any of it: whatever it is
                // waiting for does not fit a stream's ring.
                stream.app_notified = true;
                let err = io::Error::new(io::ErrorKind::OutOfMemory, "stream receive buffer full");
                handler.error(endpoint, &err);
            }
            pumped == Pumped::Finished
        };

        if peer_finished {
            // Peer FIN: deliver half-close to the app (so H3 can flush a
            // response / complete the request) but keep the stream slot
            // alive until our send half is also Finished — otherwise we
            // would drop queued response bytes and tear down before the
            // client could read them.
            if let Some(stream) = self
                .connections
                .get_mut(&ch)
                .and_then(|s| s.streams.get_mut(&id))
            {
                stream.recv_finished = true;
                if !stream.app_notified {
                    stream.app_notified = true;
                    // Keep the endpoint open so `disconnected` can still
                    // `send()` or defer work via timers / execute. Peer FIN
                    // only closes the receive half; the local send half must
                    // stay application-controlled (true QUIC half-close).
                    stream.handler.disconnected(&mut stream.endpoint);
                }
            }
            self.maybe_retire_stream(ch, id);
        }
    }

    /// Retire a stream slot once both halves are done (or for send-only
    /// streams, once the local send is acknowledged). Does not re-notify
    /// the application — that already happened on peer FIN / error.
    fn maybe_retire_stream(&mut self, ch: ConnectionHandle, id: StreamId) {
        let retire = self
            .connections
            .get(&ch)
            .and_then(|s| s.streams.get(&id))
            .map(|st| {
                if st.send_only {
                    st.send_finished
                } else {
                    st.recv_finished && st.send_finished
                }
            })
            .unwrap_or(false);
        if !retire {
            return;
        }
        if let Some(slot) = self.connections.get_mut(&ch) {
            if slot.streams.remove(&id).is_some() {
                slot.conn.retire_stream(id);
            }
        }
    }

    fn drive_streams(&mut self, ch: ConnectionHandle, now: Instant) {
        let ids: Vec<StreamId> = self
            .connections
            .get(&ch)
            .map(|s| s.streams.keys().copied().collect())
            .unwrap_or_default();

        for id in ids {
            // Abrupt abort requested (RESET_STREAM + STOP_SENDING) takes
            // priority over any pending graceful write/finish for this
            // stream — the peer should see the reset, not more data.
            let reset_code = self
                .connections
                .get(&ch)
                .and_then(|s| s.streams.get(&id))
                .and_then(|st| st.queues.lock().unwrap().reset_error_code.take());
            if let Some(code) = reset_code {
                if let Ok(vc) = VarInt::from_u64(code) {
                    if let Some(slot) = self.connections.get_mut(&ch) {
                        let _ = slot.conn.send_stream(id).reset(vc);
                        let _ = slot.conn.recv_stream(id).stop(vc);
                    }
                }
                // Both halves are done from the application's side; the
                // connection sends the reset and releases the stream once
                // the peer has acknowledged it.
                if let Some(st) = self.connections.get_mut(&ch).and_then(|s| s.streams.get_mut(&id)) {
                    st.send_finished = true;
                    st.recv_finished = true;
                }
                self.maybe_retire_stream(ch, id);
                continue;
            }

            self.fill_stream(ch, id);
            self.run_write_ready(ch, id);

            // Opportunistic read.
            self.read_stream(ch, id);
            self.check_stall(ch, id, now);
        }
    }

    /// Move what the endpoint has queued into the transport, as far as the
    /// peer's limits allow, finish the stream if that was asked for, and tell
    /// the endpoint how much room is left.
    fn fill_stream(&mut self, ch: ConnectionHandle, id: StreamId) {
        let Some(slot) = self.connections.get_mut(&ch) else {
            return;
        };
        let Some(stream) = slot.streams.get_mut(&id) else {
            return;
        };
        let mut q = stream.queues.lock().unwrap();
        while let Some(chunk) = q.out.front_chunk() {
            let len = chunk.len();
            match slot.conn.write_stream_bytes(id, chunk) {
                Ok(n) => {
                    q.out.advance(n);
                    if n < len {
                        break;
                    }
                }
                Err(WriteError::Blocked) => break,
                Err(_) => q.out.clear(),
            }
        }
        if q.finish_write && q.out.is_empty() {
            let _ = slot.conn.send_stream(id).finish();
            q.finish_write = false;
        }
        q.room = slot.conn.send_room(id, WRITE_HIGH_WATER);
    }

    /// Call the write-ready callback of a stream that has room. One
    /// registered from inside it waits for the next turn of the loop.
    fn run_write_ready(&mut self, ch: ConnectionHandle, id: StreamId) {
        let Some(slot) = self.connections.get_mut(&ch) else {
            return;
        };
        let Some(stream) = slot.streams.get_mut(&id) else {
            return;
        };
        if !stream.endpoint.has_write_ready() {
            return;
        }
        if stream.endpoint.write_room() == 0 {
            slot.conn.note_blocked(id);
            return;
        }
        let Some(callback) = stream.endpoint.take_write_ready() else {
            return;
        };
        callback(&mut stream.endpoint);
        if stream.endpoint.take_wants_poke() {
            let mut empty = hopf_core::LoopBuf::with_capacity(1);
            stream.handler.receive(&mut stream.endpoint, &mut empty);
        }
        self.fill_stream(ch, id);
    }

    /// Reset a stream that has waited too long on a peer that takes nothing:
    /// for room to write more, or to deliver what a finished stream still
    /// holds.
    fn check_stall(&mut self, ch: ConnectionHandle, id: StreamId, now: Instant) {
        let Some(timeout) = self.write_stall_timeout else {
            return;
        };
        let Some(slot) = self.connections.get_mut(&ch) else {
            return;
        };
        let Some(stream) = slot.streams.get_mut(&id) else {
            return;
        };
        let Some(progress) = slot.conn.send_progress(id) else {
            stream.stall = None;
            return;
        };
        let (unsent, finishing) = {
            let q = stream.queues.lock().unwrap();
            let finishing = stream.endpoint.is_closing() || q.finish_write || progress.fin;
            (q.out.len() as u64 + progress.queued, finishing)
        };
        let wants_room = !stream.endpoint.is_closing()
            && stream.endpoint.has_write_ready()
            && stream.endpoint.write_room() == 0;
        if !(wants_room || finishing && unsent > 0) {
            stream.stall = None;
            return;
        }
        match stream.stall {
            Some((since, marker)) if marker == progress.marker => {
                if now.duration_since(since) < timeout {
                    return;
                }
            }
            _ => {
                stream.stall = Some((now, progress.marker));
                return;
            }
        }
        let code = VarInt::from_u32(0);
        let _ = slot.conn.send_stream(id).reset(code);
        let _ = slot.conn.recv_stream(id).stop(code);
        let err = io::Error::new(
            io::ErrorKind::TimedOut,
            format!("write stalled: the peer took nothing for {} ms", timeout.as_millis()),
        );
        self.finish_stream(ch, id, Some(err));
    }

    /// Close a connection at the application's request. The transport raises
    /// no event for a close of its own, so its streams are told here.
    fn close_connection(&mut self, ch: ConnectionHandle, error_code: u64) {
        let Some(slot) = self.connections.get_mut(&ch) else {
            return;
        };
        let Ok(code) = VarInt::from_u64(error_code) else {
            return;
        };
        slot.conn.close(Instant::now(), code, Bytes::new());
        let err = io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("connection closed with application error {error_code:#x}"),
        );
        self.end_connection(ch, Some(err));
    }

    /// Tear down a stream. `err` is `Some` for abnormal teardown
    /// (STOP_SENDING / connection lost with a reason) and reaches
    /// [`ProtocolHandler::error`]; `None` is a clean FIN → `disconnected`.
    fn finish_stream(&mut self, ch: ConnectionHandle, id: StreamId, err: Option<io::Error>) {
        if let Some(slot) = self.connections.get_mut(&ch) {
            if let Some(mut stream) = slot.streams.remove(&id) {
                if !stream.app_notified {
                    stream.app_notified = true;
                    stream.endpoint.mark_closed();
                    match &err {
                        Some(e) => stream.handler.error(&mut stream.endpoint, e),
                        None => stream.handler.disconnected(&mut stream.endpoint),
                    }
                }
                slot.conn.retire_stream(id);
            }
        }
    }

    /// A connection the transport reports as lost. Clean local shutdown
    /// (`LocallyClosed`) still calls `disconnected`; every other
    /// [`ConnectionError`] is mapped to an `io::Error` and delivered via
    /// `ProtocolHandler::error` so protocols can read application /
    /// transport error codes.
    fn on_connection_lost(&mut self, ch: ConnectionHandle, reason: ConnectionError) {
        self.end_connection(ch, connection_lost_io_error(reason));
    }

    /// The connection is over, however that came about: tell its streams
    /// (`error` with `err`, or `disconnected` without), the handlers still
    /// waiting for a stream and the connection's hooks, and let go of what
    /// would write to it. [`Self::discard_drained`] removes the rest once the
    /// transport has finished with it.
    fn end_connection(&mut self, ch: ConnectionHandle, err: Option<io::Error>) {
        if self.connections.get(&ch).is_none_or(|slot| slot.ended) {
            return;
        }
        // Closed before any handler runs, so that one which asks for another
        // stream is refused.
        let queued = self.close_opens();
        let Some(slot) = self.connections.get_mut(&ch) else {
            return;
        };
        slot.ended = true;
        let mut unopened = Vec::new();
        if std::mem::take(&mut slot.client_pending_open) {
            if let DriverMode::Client { factory, .. } = &self.mode {
                unopened.push(Arc::clone(factory));
            }
        }
        unopened.extend(slot.pending_open_bi.drain(..));
        unopened.extend(queued);
        slot.pending_app_datagrams.clear();
        for (_, mut stream) in slot.streams.drain() {
            if !std::mem::replace(&mut stream.app_notified, true) {
                stream.endpoint.mark_closed();
                match &err {
                    Some(e) => stream.handler.error(&mut stream.endpoint, e),
                    None => stream.handler.disconnected(&mut stream.endpoint),
                }
            }
        }
        let (remote, security) = (slot.remote, security_info_from_conn(&slot.conn));
        let app = slot.app.take();

        // What never got as far as a stream or the handshake has no clean
        // end to report, so it is given a reason even for a local close.
        let cause = match &err {
            Some(e) => io::Error::new(e.kind(), e.to_string()),
            None => io::Error::new(io::ErrorKind::ConnectionAborted, "connection closed locally"),
        };
        self.fail_unopened(ch, remote, security, unopened, &cause);
        let app = app.or_else(|| match &self.mode {
            // A client's hooks are made at the handshake; make them now.
            DriverMode::ClientHooks { connection_factory, .. } => Some(connection_factory()),
            _ => None,
        });
        if let Some(mut app) = app {
            app.lost(&cause);
        }
    }

    /// Forget the connections that have ended and have nothing left to send
    /// or answer (RFC 9000 section 10.2).
    fn discard_drained(&mut self) {
        let endpoint = &mut self.endpoint;
        self.connections.retain(|ch, slot| {
            let keep = !(slot.ended && slot.conn.is_drained());
            if !keep {
                endpoint.forget(*ch);
            }
            keep
        });
    }

    fn flush_all_transmits(&mut self) -> io::Result<()> {
        // Endpoint-level transmits (if any) are handled via DatagramEvent::Response.
        let now = Instant::now();
        let handles: Vec<_> = self.connections.keys().copied().collect();
        for ch in handles {
            loop {
                self.send_buf.clear();
                let tx = match self.connections.get_mut(&ch) {
                    Some(slot) => slot.conn.poll_transmit_gso(
                        now,
                        crate::udp::max_gso_segments(),
                        &mut self.send_buf,
                    ),
                    None => break,
                };
                match tx {
                    Some(t) => self.send_transmit(t)?,
                    None => break,
                }
            }
        }
        Ok(())
    }

    fn send_transmit(&mut self, transmit: Transmit) -> io::Result<()> {
        let size = transmit.size;
        if size == 0 {
            return Ok(());
        }
        if size > self.send_buf.len() {
            return Ok(());
        }
        let buf = &self.send_buf[..size];
        let result = match &mut self.transport {
            DatagramTransport::Socket(socket) => {
                let socket = transmit.local.checked_sub(1).and_then(|i| self.preferred.get(i)).map_or(&*socket, |p| &p.0);
                crate::udp::send_transmit(socket, &transmit, buf)
            }
            DatagramTransport::Path(path) => {
                // Path transports don't speak Linux UDP_SEGMENT; deliver each
                // GSO segment as its own datagram (short-header packets have
                // no Length and must not share a UDP payload).
                for payload in crate::udp::udp_payloads(buf, transmit.segment_size) {
                    path.send(transmit.destination, payload, transmit.ecn, None)?;
                }
                Ok(())
            }
        };
        match result {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.pending_sends.enqueue_transmit(&transmit, buf);
                Ok(())
            }
            // Larger than the local link or route carries: as good as lost,
            // which is what path MTU discovery learns from.
            Err(e) if crate::udp::is_datagram_too_large(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Queue an RFC 9221 DATAGRAM. `None` = accepted (or buffered until
    /// `DatagramsUnblocked`). `Some` = a hard failure the application must see.
    fn try_queue_datagram(&mut self, ch: ConnectionHandle, payload: Vec<u8>) -> Option<io::Error> {
        let Some(slot) = self.connections.get_mut(&ch) else {
            return Some(io::Error::new(
                io::ErrorKind::NotConnected,
                "no QUIC connection for DATAGRAM",
            ));
        };
        match slot.conn.datagrams().send(Bytes::from(payload), false) {
            Ok(()) => None,
            Err(SendDatagramError::Blocked(data)) => {
                slot.pending_app_datagrams.push_back(data);
                None
            }
            Err(e) => Some(datagram_send_io_error(e)),
        }
    }

    fn flush_pending_app_datagrams(&mut self, ch: ConnectionHandle) {
        loop {
            let Some(slot) = self.connections.get_mut(&ch) else {
                return;
            };
            let Some(data) = slot.pending_app_datagrams.pop_front() else {
                return;
            };
            match slot.conn.datagrams().send(data, false) {
                Ok(()) => {}
                Err(SendDatagramError::Blocked(data)) => {
                    slot.pending_app_datagrams.push_front(data);
                    return;
                }
                Err(e) => {
                    let err = datagram_send_io_error(e);
                    self.notify_datagram_send_error(ch, None, err);
                    return;
                }
            }
        }
    }

    fn notify_datagram_send_error(
        &mut self,
        ch: ConnectionHandle,
        stream_id: Option<StreamId>,
        err: io::Error,
    ) {
        if let Some(id) = stream_id {
            if let Some(stream) = self
                .connections
                .get_mut(&ch)
                .and_then(|s| s.streams.get_mut(&id))
            {
                stream.handler.error(&mut stream.endpoint, &err);
            }
            return;
        }
        let ids: Vec<StreamId> = self
            .connections
            .get(&ch)
            .map(|s| s.streams.keys().copied().collect())
            .unwrap_or_default();
        for id in ids {
            if let Some(stream) = self
                .connections
                .get_mut(&ch)
                .and_then(|s| s.streams.get_mut(&id))
            {
                stream.handler.error(&mut stream.endpoint, &err);
            }
        }
        if let Some(app) = self.connections.get_mut(&ch).and_then(|s| s.app.as_mut()) {
            app.datagram_send_failed(&err);
        }
    }
}


/// Integration-test seam: set when the client driver opens its first bi
/// stream immediately after `connect()` because [`Connection::has_0rtt`]
/// was true (see `early_data_second_dial_opens_stream_before_connected`).
#[cfg(all(test, feature = "integration"))]
mod early_open_probe {
    use std::sync::atomic::{AtomicBool, Ordering};

    static DID_EARLY_OPEN: AtomicBool = AtomicBool::new(false);

    pub(super) fn reset() {
        DID_EARLY_OPEN.store(false, Ordering::SeqCst);
    }

    pub(super) fn note() {
        DID_EARLY_OPEN.store(true, Ordering::SeqCst);
    }

    pub(super) fn took() -> bool {
        DID_EARLY_OPEN.load(Ordering::SeqCst)
    }

    /// The probe is one process-wide flag, so tests that read it must not
    /// overlap.
    pub(super) static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
}

#[derive(Default)]
struct ConnRecorder {
    next_key: u64,
    actions: Vec<RecorderAction>,
}

enum RecorderAction {
    Open { dir: Dir, key: StreamKey },
    Write { key: StreamKey, data: Vec<u8> },
    Finish { key: StreamKey },
    SendDatagram { data: Vec<u8> },
    SetStreamPriority { stream_id: StreamId, priority: i32 },
}

impl QuicConnApi for ConnRecorder {
    fn open_uni(&mut self) -> Option<StreamKey> {
        let key = StreamKey::from_raw(self.next_key);
        self.next_key += 1;
        self.actions.push(RecorderAction::Open {
            dir: Dir::Uni,
            key,
        });
        Some(key)
    }

    fn open_bi(&mut self) -> Option<StreamKey> {
        let key = StreamKey::from_raw(self.next_key);
        self.next_key += 1;
        self.actions.push(RecorderAction::Open {
            dir: Dir::Bi,
            key,
        });
        Some(key)
    }

    fn write(&mut self, stream_key: StreamKey, data: &[u8]) {
        self.actions.push(RecorderAction::Write {
            key: stream_key,
            data: data.to_vec(),
        });
    }

    fn finish(&mut self, stream_key: StreamKey) {
        self.actions.push(RecorderAction::Finish { key: stream_key });
    }

    fn send_datagram(&mut self, payload: &[u8]) -> io::Result<()> {
        self.actions.push(RecorderAction::SendDatagram {
            data: payload.to_vec(),
        });
        Ok(())
    }

    fn set_stream_priority(&mut self, stream_id: StreamId, priority: i32) {
        self.actions.push(RecorderAction::SetStreamPriority {
            stream_id,
            priority,
        });
    }
}

#[cfg(all(test, feature = "integration"))]
mod tests {
    use super::*;
    use crate::config::{
        client_config_for_pem_bytes, client_config_for_pem_bytes_hopf, server_config_self_signed,
        server_config_self_signed_hopf,
    };
    use std::sync::Mutex as StdMutex;
    use hopf_core::{Endpoint, NopHandler, ProtocolHandler};

    struct Echo;

    impl ProtocolHandler for Echo {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                endpoint.send(data);
                *data = &[];
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    struct ClientProbe {
        sent: bool,
        got: Arc<StdMutex<Vec<u8>>>,
    }

    impl ProtocolHandler for ClientProbe {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            if !self.sent {
                endpoint.send(b"ping");
                self.sent = true;
            }
        }
        fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                self.got.lock().unwrap().extend_from_slice(data);
                *data = &[];
                endpoint.close();
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    /// Sends `ping`, and again once the connection has moved, noting where
    /// it moved to and what came back.
    struct MigratingClient {
        got: Arc<StdMutex<Vec<u8>>>,
        moved_to: Arc<StdMutex<Option<SocketAddr>>>,
    }

    impl ProtocolHandler for MigratingClient {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            endpoint.send(b"ping");
        }
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
            hopf_core::with_slice(buf, |data| {
                self.got.lock().unwrap().extend_from_slice(data);
                *data = &[];
            });
        }
        fn migrated(&mut self, endpoint: &mut dyn Endpoint) {
            if let Ok(hopf_core::PeerAddr::Inet(address)) = endpoint.remote_addr() {
                *self.moved_to.lock().unwrap() = Some(address);
            }
            endpoint.send(b"pong");
        }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    fn reserve_udp_port(ip: &str) -> SocketAddr {
        std::net::UdpSocket::bind(format!("{ip}:0")).unwrap().local_addr().unwrap()
    }

    /// RFC 9000 section 9.6: a client offered a preferred address ends up
    /// there, and the connection carries on.
    #[test]
    fn a_client_moves_to_the_servers_preferred_address() {
        for ip in ["127.0.0.1", "[::1]"] {
            if std::net::UdpSocket::bind(format!("{ip}:0")).is_err() {
                continue;
            }
            let preferred = reserve_udp_port(ip);
            let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
            let config = QuicListenConfig::new(
                format!("{ip}:0").parse().unwrap(),
                server_cfg,
                Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
            )
            .with_preferred_address(crate::QuicPreferredAddress::new(preferred));
            let server = listen_quic(config).unwrap();
            let got = Arc::new(StdMutex::new(Vec::new()));
            let moved_to = Arc::new(StdMutex::new(None));
            let (got2, moved2) = (Arc::clone(&got), Arc::clone(&moved_to));
            let client = connect_quic(QuicConnectConfig::new(
                server.local_addr,
                client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap(),
                "localhost",
                Arc::new(move || {
                    Box::new(MigratingClient { got: Arc::clone(&got2), moved_to: Arc::clone(&moved2) })
                        as Box<dyn ProtocolHandler>
                }),
            ))
            .unwrap();
            for _ in 0..200 {
                if got.lock().unwrap().as_slice() == b"pingpong" {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(*moved_to.lock().unwrap(), Some(preferred), "{ip}");
            // Past the time a failed validation would have sent it back.
            thread::sleep(Duration::from_millis(1500));
            assert_eq!(*moved_to.lock().unwrap(), Some(preferred), "{ip}: came back");
            assert_eq!(got.lock().unwrap().as_slice(), b"pingpong", "{ip}");
            client.shutdown();
            server.shutdown();
        }
    }

    /// Sends `ping` when connected and keeps what comes back; `send` lets the
    /// test write more, and `moved` records the local address after a move.
    struct Talker {
        got: Arc<StdMutex<Vec<u8>>>,
        handle: Arc<StdMutex<Option<hopf_core::ConnHandle>>>,
        moved: Arc<StdMutex<Option<SocketAddr>>>,
    }

    impl ProtocolHandler for Talker {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            *self.handle.lock().unwrap() = Some(endpoint.handle());
            endpoint.send(b"ping");
        }
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
            hopf_core::with_slice(buf, |data| {
                self.got.lock().unwrap().extend_from_slice(data);
                *data = &[];
            });
        }
        fn migrated(&mut self, endpoint: &mut dyn Endpoint) {
            if let Ok(hopf_core::PeerAddr::Inet(address)) = endpoint.local_addr() {
                *self.moved.lock().unwrap() = Some(address);
            }
        }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    /// Forwards between one client and `server`. Datagrams from any other
    /// client address are dropped, as by a NAT that lets no new flow out.
    fn one_flow_relay(server: SocketAddr) -> SocketAddr {
        let front = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let back = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        back.connect(server).unwrap();
        let address = front.local_addr().unwrap();
        let client = Arc::new(StdMutex::new(None));
        let (front2, back2, client2) = (front.try_clone().unwrap(), back.try_clone().unwrap(), Arc::clone(&client));
        thread::spawn(move || {
            let mut buf = [0u8; 65536];
            while let Ok((n, from)) = front2.recv_from(&mut buf) {
                if *client2.lock().unwrap().get_or_insert(from) == from {
                    let _ = back2.send(&buf[..n]);
                }
            }
        });
        thread::spawn(move || {
            let mut buf = [0u8; 65536];
            while let Ok(n) = back.recv(&mut buf) {
                if let Some(client) = *client.lock().unwrap() {
                    let _ = front.send_to(&buf[..n], client);
                }
            }
        });
        address
    }

    fn wait_for(what: impl Fn() -> bool) -> bool {
        for _ in 0..600 {
            if what() {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// An echo server, a client that has said `ping` and heard it back, and
    /// the client's record. `relayed` puts a one-flow relay between them.
    fn talking(
        relayed: bool,
    ) -> (QuicDriverHandle, QuicDriverHandle, Arc<StdMutex<Vec<u8>>>, Arc<StdMutex<Option<hopf_core::ConnHandle>>>, Arc<StdMutex<Option<SocketAddr>>>) {
        let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        )
        .with_hardening(crate::QuicListenHardening::permissive().migration(true)))
        .unwrap();
        let address = if relayed { one_flow_relay(server.local_addr) } else { server.local_addr };
        let got = Arc::new(StdMutex::new(Vec::new()));
        let handle = Arc::new(StdMutex::new(None));
        let moved = Arc::new(StdMutex::new(None));
        let (got2, handle2, moved2) = (Arc::clone(&got), Arc::clone(&handle), Arc::clone(&moved));
        let client = connect_quic(QuicConnectConfig::new(
            address,
            client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap(),
            "localhost",
            Arc::new(move || {
                Box::new(Talker { got: Arc::clone(&got2), handle: Arc::clone(&handle2), moved: Arc::clone(&moved2) })
                    as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();
        assert!(wait_for(|| got.lock().unwrap().as_slice() == b"ping"));
        (server, client, got, handle, moved)
    }

    fn migrate(client: &QuicDriverHandle, bind: &str) -> io::Result<SocketAddr> {
        let (tx, rx) = std::sync::mpsc::channel();
        client
            .migrate(bind.parse().unwrap(), move |result| {
                let _ = tx.send(result);
            })
            .unwrap();
        rx.recv_timeout(Duration::from_secs(15)).expect("no outcome")
    }

    fn say(handle: &Arc<StdMutex<Option<hopf_core::ConnHandle>>>, what: &'static [u8]) {
        let handle = handle.lock().unwrap().clone().unwrap();
        handle.with_endpoint(move |endpoint| endpoint.send(what));
    }

    #[test]
    fn a_client_migrates_to_a_new_socket() {
        let (server, client, got, handle, moved) = talking(false);
        // Twice, so that the second move starts from a migrated socket.
        for (word, all) in [(&b"pong"[..], &b"pingpong"[..]), (b"peng", b"pingpongpeng")] {
            let to = migrate(&client, "127.0.0.1:0").unwrap();
            assert_ne!(to.port(), 0);
            assert!(wait_for(|| *moved.lock().unwrap() == Some(to)), "no migrated callback");
            say(&handle, if word == b"pong" { b"pong" } else { b"peng" });
            assert!(wait_for(|| got.lock().unwrap().as_slice() == all));
        }
        client.shutdown();
        server.shutdown();
    }

    #[test]
    fn a_migration_nothing_answers_falls_back() {
        let (server, client, got, handle, moved) = talking(true);
        let err = migrate(&client, "127.0.0.1:0").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        say(&handle, b"pong");
        assert!(wait_for(|| got.lock().unwrap().as_slice() == b"pingpong"));
        assert_eq!(*moved.lock().unwrap(), None);
        client.shutdown();
        server.shutdown();
    }

    /// Refusals reach the callback and leave the connection alone.
    #[test]
    fn a_migration_is_refused_for_the_wrong_family_or_a_server() {
        let (server, client, got, handle, _) = talking(false);
        assert_eq!(migrate(&client, "[::1]:0").unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(migrate(&server, "127.0.0.1:0").unwrap_err().kind(), io::ErrorKind::Unsupported);
        say(&handle, b"pong");
        assert!(wait_for(|| got.lock().unwrap().as_slice() == b"pingpong"));
        client.shutdown();
        server.shutdown();
    }

    /// The kernel picks a listener's socket by the sender's address, so a
    /// client that moves can reach a thread that does not have it, which
    /// passes what it gets to the one that does.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_client_that_moves_keeps_its_thread() {
        let (mut server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        crate::apply_server_transport_options(&mut server_cfg, &crate::QuicTransportOptions::new().server_threads(4))
            .unwrap();
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        )
        .with_hardening(crate::QuicListenHardening::permissive().migration(true)))
        .unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
        let got = Arc::new(StdMutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        let client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(ClientProbe { sent: false, got: Arc::clone(&got2) }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();
        assert!(wait_for(|| got.lock().unwrap().as_slice() == b"ping"), "no echo");
        // Each new port falls to another of the four sockets three times in
        // four. A move the server never hears of does not succeed.
        for _ in 0..6 {
            // The connection ID the last move used up takes a round trip to
            // be replaced.
            eventually("a move", || match migrate(&client, "127.0.0.1:0") {
                Ok(_) => true,
                Err(e) if e.kind() == io::ErrorKind::Other => false,
                Err(e) => panic!("{e}"),
            });
        }
        client.shutdown();
        server.shutdown();
    }

    #[test]
    fn a_thread_that_falls_behind_is_not_queued_for_without_limit() {
        let poll = Poll::new().unwrap();
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let peer = Peer {
            cmd_tx,
            waker: Arc::new(DriverWaker::new(poll.registry(), WAKE_TOKEN).unwrap()),
            queued: Arc::default(),
        };
        for _ in 0..FORWARD_QUEUE_LIMIT + 100 {
            peer.forward(bytes::BytesMut::new(), "127.0.0.1:1".parse().unwrap(), None);
        }
        assert_eq!(cmd_rx.try_iter().count(), FORWARD_QUEUE_LIMIT);
    }

    /// A prompt to run the hooks reaches the connections of every thread.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_poke_reaches_every_serving_thread() {
        type Seen = Arc<StdMutex<std::collections::HashSet<thread::ThreadId>>>;
        struct Poked {
            armed: Arc<AtomicBool>,
            connected: Arc<StdMutex<usize>>,
            seen: Seen,
        }
        impl QuicConnection for Poked {
            fn connected(&mut self, _api: &mut dyn QuicConnApi) {
                *self.connected.lock().unwrap() += 1;
            }
            fn accept_bi(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
                Box::new(Echo)
            }
            fn accept_uni(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
                Box::new(NopHandler)
            }
            fn drive(&mut self, _api: &mut dyn QuicConnApi) {
                if self.armed.load(Ordering::Acquire) {
                    self.seen.lock().unwrap().insert(thread::current().id());
                }
            }
        }

        let (mut server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        crate::apply_server_transport_options(&mut server_cfg, &crate::QuicTransportOptions::new().server_threads(4))
            .unwrap();
        let (armed, connected, seen) = (Arc::<AtomicBool>::default(), Arc::<StdMutex<usize>>::default(), Seen::default());
        let (a, c, s) = (Arc::clone(&armed), Arc::clone(&connected), Arc::clone(&seen));
        let server = listen_quic_hooks(crate::QuicListenHooksConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || {
                Box::new(Poked { armed: Arc::clone(&a), connected: Arc::clone(&c), seen: Arc::clone(&s) })
                    as Box<dyn QuicConnection>
            }),
        ))
        .unwrap();
        let clients: Vec<_> = (0..32)
            .map(|_| {
                connect_quic(QuicConnectConfig::new(
                    server.local_addr,
                    client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap(),
                    "localhost",
                    Arc::new(|| Box::new(NopHandler) as Box<dyn ProtocolHandler>),
                ))
                .unwrap()
            })
            .collect();
        assert!(wait_for(|| *connected.lock().unwrap() == 32), "not all connected");
        // Let the handshakes' own traffic and timers finish.
        thread::sleep(Duration::from_secs(1));
        armed.store(true, Ordering::Release);
        server.poke_hooks().unwrap();
        assert!(wait_for(|| seen.lock().unwrap().len() > 1), "only one thread ran its hooks");
        for client in clients {
            client.shutdown();
        }
        server.shutdown();
    }

    /// Sharing a port between threads admits no other listener to it, and a
    /// server that has shut down leaves it free.
    #[test]
    fn a_shared_port_is_still_one_listeners() {
        let listen = |addr| {
            let (server_cfg, _) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
            listen_quic(QuicListenConfig::new(
                addr,
                server_cfg,
                Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
            ))
        };
        let first = listen("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = first.local_addr;
        let error = listen(addr).err().expect("the port is taken");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        first.shutdown();
        listen(addr).unwrap().shutdown();
    }

    /// A listener shares its port between several threads, each with the
    /// connections the kernel sends its way.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_listener_serves_connections_from_several_threads() {
        if thread::available_parallelism().map_or(1, |n| n.get()) < 2 {
            return;
        }
        struct WhichThread(Arc<StdMutex<std::collections::HashSet<thread::ThreadId>>>);

        impl ProtocolHandler for WhichThread {
            fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
                self.0.lock().unwrap().insert(thread::current().id());
                hopf_core::with_slice(buf, |data| {
                    endpoint.send(data);
                    *data = &[];
                });
            }
            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
        }

        let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let threads = Arc::new(StdMutex::new(std::collections::HashSet::new()));
        let threads2 = Arc::clone(&threads);
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || Box::new(WhichThread(Arc::clone(&threads2))) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();
        // Which socket a client reaches depends on its port: with this many
        // clients, all reaching one of two or more is not a chance worth
        // allowing for.
        let clients: Vec<_> = (0..32)
            .map(|_| {
                let got = Arc::new(StdMutex::new(Vec::new()));
                let got2 = Arc::clone(&got);
                let client = connect_quic(QuicConnectConfig::new(
                    server.local_addr,
                    client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap(),
                    "localhost",
                    Arc::new(move || {
                        Box::new(ClientProbe { sent: false, got: Arc::clone(&got2) }) as Box<dyn ProtocolHandler>
                    }),
                ))
                .unwrap();
                (client, got)
            })
            .collect();
        for (_, got) in &clients {
            assert!(wait_for(|| got.lock().unwrap().as_slice() == b"ping"), "no echo");
        }
        assert!(threads.lock().unwrap().len() > 1, "every connection was served by one thread");
        for (client, _) in clients {
            client.shutdown();
        }
        server.shutdown();
    }

    /// A handler answering on the driver's own thread, as a server's does,
    /// need not signal the driver: a signal costs a system call and cuts the
    /// next wait short, and the driver has only to go round again.
    #[test]
    fn answering_from_a_handler_does_not_signal_the_driver() {
        let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();
        let got = Arc::new(StdMutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        let client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap(),
            "localhost",
            Arc::new(move || {
                Box::new(ClientProbe { sent: false, got: Arc::clone(&got2) }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();
        assert!(wait_for(|| got.lock().unwrap().as_slice() == b"ping"), "no echo");
        assert_eq!(server.waker.own_signals(), 0, "the server's driver signalled itself");
        client.shutdown();
        server.shutdown();
    }

    /// A bulk echo with both ends running BBRv3, over real sockets.
    #[test]
    fn a_bulk_transfer_completes_with_bbr() {
        struct Bulk(Arc<StdMutex<Vec<u8>>>);

        impl ProtocolHandler for Bulk {
            fn connected(&mut self, endpoint: &mut dyn Endpoint) {
                let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
                endpoint.send(&data);
            }
            fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
                hopf_core::with_slice(buf, |data| {
                    self.0.lock().unwrap().extend_from_slice(data);
                    *data = &[];
                });
            }
            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
        }

        let options = crate::QuicTransportOptions::new().congestion_control(crate::CongestionAlgorithm::Bbr3);
        let (mut server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        crate::apply_server_transport_options(&mut server_cfg, &options).unwrap();
        let mut client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
        crate::apply_client_transport_options(&mut client_cfg, &options).unwrap();
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();
        let got = Arc::new(StdMutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        let client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || Box::new(Bulk(Arc::clone(&got2))) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();
        assert!(wait_for(|| got.lock().unwrap().len() == 1_000_000), "{} bytes back", got.lock().unwrap().len());
        assert!(got.lock().unwrap().iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
        client.shutdown();
        server.shutdown();
    }

    /// Clients cannot be told to send to a wildcard address.
    #[test]
    fn a_wildcard_preferred_address_is_refused() {
        let (server_cfg, _) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let config = QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        )
        .with_preferred_address(crate::QuicPreferredAddress::new("0.0.0.0:0".parse().unwrap()));
        assert_eq!(listen_quic(config).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));
    }

    /// Echo over a real UDP loopback with the hybrid ML-KEM policy on both
    /// peers, and with a PQC-enabled server facing a classical-only client.
    #[test]
    fn echo_with_hybrid_kx_and_classical_fallback() {
        use crate::config::{
            client_config_for_pem_bytes_with, server_config_self_signed_with, QuicTlsOptions,
        };

        let pqc = QuicTlsOptions::new().with_pqc();
        let (server_cfg, pem) =
            server_config_self_signed_with(&["localhost"], &[b"hq-interop"], pqc.clone()).unwrap();
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        for client_tls in [pqc, QuicTlsOptions::new()] {
            let client_cfg =
                client_config_for_pem_bytes_with(&pem, &[b"hq-interop"], client_tls).unwrap();
            let got = Arc::new(StdMutex::new(Vec::new()));
            let got2 = Arc::clone(&got);
            let client = connect_quic(QuicConnectConfig::new(
                server.local_addr,
                client_cfg,
                "localhost",
                Arc::new(move || {
                    Box::new(ClientProbe {
                        sent: false,
                        got: Arc::clone(&got2),
                    }) as Box<dyn ProtocolHandler>
                }),
            ))
            .unwrap();
            for _ in 0..200 {
                if got.lock().unwrap().as_slice() == b"ping" {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(got.lock().unwrap().as_slice(), b"ping");
            client.shutdown();
        }
        server.shutdown();
    }

    /// A raw UDP datagram in an unsupported version, big enough to be an
    /// Initial, gets a Version Negotiation packet back from a real listener.
    #[test]
    fn listener_answers_an_unsupported_version_over_udp_with_version_negotiation() {
        let (server_cfg, _pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (dcid, scid) = ([0xd0u8; 8], [0x5cu8; 6]);
        let mut probe = vec![0xc0u8];
        probe.extend_from_slice(&0x1a2a_3a4au32.to_be_bytes());
        probe.push(dcid.len() as u8);
        probe.extend_from_slice(&dcid);
        probe.push(scid.len() as u8);
        probe.extend_from_slice(&scid);
        probe.resize(1200, 0);
        sock.send_to(&probe, server.local_addr).unwrap();

        let mut buf = [0u8; 2048];
        let (n, from) = sock.recv_from(&mut buf).expect("Version Negotiation reply");
        assert_eq!(from, server.local_addr);
        let vn = crate::transport::packet::version_negotiation::parse(&buf[..n]).expect("a Version Negotiation packet");
        assert_eq!(vn.dst_cid, scid);
        assert_eq!(vn.src_cid, dcid);
        assert!(vn.versions.contains(&crate::transport::types::VERSION_V1), "{:x?}", vn.versions);

        // An undersized datagram is dropped without a reply.
        sock.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        sock.send_to(&probe[..1199], server.local_addr).unwrap();
        assert!(sock.recv_from(&mut buf).is_err(), "no reply expected to an undersized datagram");
        server.shutdown();
    }

    /// A v1-only client whose server answers with a Version Negotiation
    /// packet offering no v1 abandons the attempt (RFC 9000 section 6.2): it
    /// stops dialling instead of retransmitting its Initial or retrying.
    ///
    /// Observed on the wire, since a failure before the handshake completes
    /// has no stream handler to report to.
    #[test]
    fn client_stops_dialling_after_version_negotiation_offers_no_common_version() {
        let (_server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
        let fake_server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        fake_server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        let client = connect_quic(QuicConnectConfig::new(
            fake_server.local_addr().unwrap(),
            client_cfg,
            "localhost",
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        let mut buf = [0u8; 2048];
        let (n, client_addr) = fake_server.recv_from(&mut buf).expect("client Initial");
        let (version, dcid, scid) = {
            let (v, d, s) = crate::transport::packet::version_negotiation::parse_invariants(&buf[..n]).unwrap();
            (v, d.to_vec(), s.to_vec())
        };
        assert_eq!(version, crate::transport::types::VERSION_V1);
        let (dcid, scid) = (&dcid[..], &scid[..]);

        // A forged reply (wrong echoed IDs) must not stop the dial: the
        // client still retransmits its Initial after the ~1s probe timeout.
        // (This is also the control showing that silence below means abandon.)
        let forged = version_negotiation_reply(&[0xee; 8], dcid, &[0xff00_0020]);
        fake_server.send_to(&forged, client_addr).unwrap();
        fake_server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        fake_server.recv_from(&mut buf).expect("client should keep dialling after a forged reply");

        // A genuine one, from a server with no version in common, stops it.
        let genuine = version_negotiation_reply(scid, dcid, &[0xff00_0020, 0x6b33_43cf]);
        fake_server.send_to(&genuine, client_addr).unwrap();
        thread::sleep(Duration::from_millis(200));
        fake_server.set_nonblocking(true).unwrap();
        while fake_server.recv_from(&mut buf).is_ok() {} // datagrams already in flight
        fake_server.set_nonblocking(false).unwrap();
        fake_server.set_read_timeout(Some(Duration::from_millis(2600))).unwrap();
        assert!(
            fake_server.recv_from(&mut buf).is_err(),
            "client kept sending after a genuine Version Negotiation packet"
        );
        client.shutdown();
    }

    /// On the wire: a client preferring version 2 sends a v2 Initial, and on
    /// a genuine Version Negotiation packet offering only version 1 sends a
    /// fresh v1 Initial (new destination CID, same source CID).
    #[test]
    fn client_sends_a_version_1_initial_after_a_version_2_probe_is_negotiated_away() {
        use crate::QuicVersion::{V1, V2};
        let (_server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let mut client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
        Arc::make_mut(&mut client_cfg).versions(&[V2, V1]);
        let fake_server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        fake_server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let client = connect_quic(QuicConnectConfig::new(
            fake_server.local_addr().unwrap(),
            client_cfg,
            "localhost",
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        let mut buf = [0u8; 2048];
        let (n, client_addr) = fake_server.recv_from(&mut buf).expect("first Initial");
        let (v, dcid, scid) = {
            let (v, d, s) = crate::transport::packet::version_negotiation::parse_invariants(&buf[..n]).unwrap();
            (v, d.to_vec(), s.to_vec())
        };
        assert_eq!(v, V2.wire(), "first flight in the preferred version");
        assert!(n >= 1200, "an Initial datagram is padded to 1200 octets");

        fake_server.send_to(&version_negotiation_reply(&scid, &dcid, &[V1.wire()]), client_addr).unwrap();
        let (n2, _) = fake_server.recv_from(&mut buf).expect("restarted Initial");
        let (v2, dcid2, scid2) = crate::transport::packet::version_negotiation::parse_invariants(&buf[..n2]).unwrap();
        assert_eq!(v2, V1.wire(), "restarted in the offered version");
        assert_ne!(dcid2, dcid.as_slice(), "new destination connection ID");
        assert_eq!(scid2, scid.as_slice(), "same source connection ID");
        client.shutdown();
    }

    /// A Version Negotiation packet as a server would send it: the client's
    /// SCID first, its DCID second, then the offered versions.
    fn version_negotiation_reply(client_scid: &[u8], client_dcid: &[u8], versions: &[u32]) -> Vec<u8> {
        let mut vn = vec![0x8au8, 0, 0, 0, 0, client_scid.len() as u8];
        vn.extend_from_slice(client_scid);
        vn.push(client_dcid.len() as u8);
        vn.extend_from_slice(client_dcid);
        for v in versions {
            vn.extend_from_slice(&v.to_be_bytes());
        }
        vn
    }

    /// A listener issuing QUIC-LB connection IDs of assorted shapes (plaintext,
    /// single-block, odd and maximum-length four-pass) still completes real
    /// handshakes - through a Retry, since high-security hardening is the
    /// default - and echoes, so the short-header demux runs at the generator's
    /// CID length rather than the default 8.
    #[test]
    fn echo_over_udp_with_quic_lb_connection_ids() {
        use crate::{apply_server_quic_lb, QuicLbConfig};

        let shapes: Vec<QuicLbConfig> = vec![
            QuicLbConfig::new(0, &[0x11], 4).unwrap(),
            QuicLbConfig::new(2, &[1, 2, 3, 4], 12).unwrap().with_key([0x33; 16]).unwrap(),
            QuicLbConfig::new(4, &[9, 9, 9], 6).unwrap().with_key([0x44; 16]).unwrap().with_length_self_description(true),
            QuicLbConfig::new(6, &[7, 7], 17).unwrap().with_key([0x55; 16]).unwrap(),
        ];
        for lb in shapes {
            let (mut server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
            apply_server_quic_lb(&mut server_cfg, &lb);
            let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
            let server = listen_quic(QuicListenConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                server_cfg,
                Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
            ))
            .unwrap();

            let got = Arc::new(StdMutex::new(Vec::new()));
            let got2 = Arc::clone(&got);
            let client = connect_quic(QuicConnectConfig::new(
                server.local_addr,
                client_cfg,
                "localhost",
                Arc::new(move || {
                    Box::new(ClientProbe { sent: false, got: Arc::clone(&got2) }) as Box<dyn ProtocolHandler>
                }),
            ))
            .unwrap();
            for _ in 0..200 {
                if got.lock().unwrap().as_slice() == b"ping" {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(got.lock().unwrap().as_slice(), b"ping", "cid_len {}", lb.cid_len());
            client.shutdown();
            server.shutdown();
        }
    }

    /// Dial `server` echoing `ping` with a client speaking `client_versions`;
    /// true if the echo came back within a few seconds.
    fn echo_with_versions(
        server_versions: &[crate::QuicVersion],
        client_versions: &[crate::QuicVersion],
    ) -> bool {
        let (mut server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        Arc::make_mut(&mut server_cfg).versions(server_versions);
        let mut client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
        Arc::make_mut(&mut client_cfg).versions(client_versions);
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();
        let got = Arc::new(StdMutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        let client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || Box::new(ClientProbe { sent: false, got: Arc::clone(&got2) }) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();
        for _ in 0..150 {
            if got.lock().unwrap().as_slice() == b"ping" {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let ok = got.lock().unwrap().as_slice() == b"ping";
        client.shutdown();
        server.shutdown();
        ok
    }

    /// A version 2 client and a version 2 (and 1) server complete a real
    /// handshake over UDP, through the default Retry, and echo.
    #[test]
    fn echo_over_udp_in_quic_version_2() {
        use crate::QuicVersion::{V1, V2};
        assert!(echo_with_versions(&[V1, V2], &[V2]), "v2 client, dual-version server");
        assert!(echo_with_versions(&[V2], &[V2]), "v2 client, v2-only server");
        assert!(echo_with_versions(&[V1, V2], &[V1]), "v1 client stays supported");
    }

    /// Dual-stack: a client that prefers version 2 but also speaks version 1
    /// probes a v1-only server, receives Version Negotiation, restarts in
    /// version 1 and completes the handshake. A client with no version in
    /// common with the server gets nowhere, in either direction.
    #[test]
    fn a_version_2_client_falls_back_to_a_version_1_only_server() {
        use crate::QuicVersion::{V1, V2};
        assert!(echo_with_versions(&[V1], &[V2, V1]), "v2 probe, v1-only server: restart in v1");
        assert!(!echo_with_versions(&[V1], &[V2]), "v2-only client cannot reach a v1-only server");
        assert!(!echo_with_versions(&[V2], &[V1]), "v1-only client cannot reach a v2-only server");
    }

    /// RFC 9369 section 5: a session ticket is specific to the QUIC version
    /// that issued it. A ticket earned over version 1 must not be offered on a
    /// version 2 connection to the same server (and vice versa); each version
    /// resumes with its own. Observed as 0-RTT: the client opens its first
    /// stream before the handshake completes only when it holds a usable ticket.
    #[test]
    fn a_session_ticket_is_only_reused_on_the_version_that_issued_it() {
        use crate::config::{client_config_for_pem_bytes_with, server_config_self_signed_with, QuicTlsOptions};
        use crate::QuicVersion::{V1, V2};
        let _serial = early_open_probe::SERIAL.lock().unwrap_or_else(|e| e.into_inner());

        let tls = QuicTlsOptions::new().with_early_data();
        let (server_cfg, pem) = server_config_self_signed_with(&["localhost"], &[b"hq-interop"], tls.clone()).unwrap();
        let mut client_cfg = client_config_for_pem_bytes_with(&pem, &[b"hq-interop"], tls).unwrap();
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        // Dial once in `version`, returning whether the first stream was
        // opened as 0-RTT. The cloned config shares its ticket store.
        let mut dial = |version: crate::QuicVersion| -> bool {
            Arc::make_mut(&mut client_cfg).versions(&[version]);
            early_open_probe::reset();
            let got = Arc::new(StdMutex::new(Vec::new()));
            let got2 = Arc::clone(&got);
            let client = connect_quic(QuicConnectConfig::new(
                server.local_addr,
                Arc::clone(&client_cfg),
                "localhost",
                Arc::new(move || Box::new(ClientProbe { sent: false, got: Arc::clone(&got2) }) as Box<dyn ProtocolHandler>),
            ))
            .unwrap();
            for _ in 0..200 {
                if got.lock().unwrap().as_slice() == b"ping" {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(got.lock().unwrap().as_slice(), b"ping", "echo over {version:?}");
            for _ in 0..50 {
                if early_open_probe::took() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            let took = early_open_probe::took();
            client.shutdown();
            took
        };

        assert!(!dial(V1), "cold v1 dial has no ticket");
        assert!(!dial(V2), "v2 must not use the v1 ticket");
        assert!(dial(V2), "v2 resumes with the ticket its own dial earned");
        assert!(dial(V1), "v1 still resumes with its own ticket");
        server.shutdown();
    }

    #[test]
    fn spike_echo_one_stream() {
        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();

        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        let got = Arc::new(StdMutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(ClientProbe {
                    sent: false,
                    got: Arc::clone(&got2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        for _ in 0..200 {
            if got.lock().unwrap().as_slice() == b"ping" {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(got.lock().unwrap().as_slice(), b"ping");
        server.shutdown();
    }

    /// Sends a request, then does one thing to the stream from another
    /// thread, and records how the stream ended.
    struct Ending {
        then: Option<fn(&mut dyn Endpoint)>,
        ended: Arc<StdMutex<Option<String>>>,
    }

    impl Ending {
        fn later(endpoint: &mut dyn Endpoint, what: fn(&mut dyn Endpoint)) {
            let handle = endpoint.handle();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(200));
                handle.with_endpoint(what);
            });
        }
    }

    impl ProtocolHandler for Ending {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            endpoint.send(b"request");
            if let Some(what) = self.then.take() {
                Self::later(endpoint, what);
            }
        }
        fn receive(&mut self, _: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
            hopf_core::with_slice(buf, |data| *data = &[]);
        }
        fn disconnected(&mut self, _: &mut dyn Endpoint) {
            self.ended.lock().unwrap().get_or_insert_with(|| "disconnected".into());
        }
        fn error(&mut self, _: &mut dyn Endpoint, err: &io::Error) {
            self.ended.lock().unwrap().get_or_insert_with(|| format!("error: {err}"));
        }
    }

    /// How a client stream ends against an echo server, after doing `then`.
    fn how_a_stream_ends(then: Option<fn(&mut dyn Endpoint)>) -> Option<String> {
        let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();
        let ended = Arc::new(StdMutex::new(None));
        let ended2 = Arc::clone(&ended);
        let client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(Ending { then, ended: Arc::clone(&ended2) }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();
        for _ in 0..250 {
            if ended.lock().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        client.shutdown();
        server.shutdown();
        let result = ended.lock().unwrap().clone();
        result
    }

    #[test]
    fn closing_the_connection_tells_its_streams() {
        let ended = how_a_stream_ends(Some(|ep| ep.close_connection(0x101)));
        let ended = ended.expect("the handler was never told the connection closed");
        assert!(ended.starts_with("error: "), "{ended}");
    }

    #[test]
    fn spike_echo_one_stream_hopf() {
        let (server_cfg, pem) =
            server_config_self_signed_hopf(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes_hopf(&pem, &[b"hq-interop"]).unwrap();

        let server = listen_quic(
            QuicListenConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                server_cfg,
                Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
            )
            .with_hardening(crate::QuicListenHardening::permissive()),
        )
        .unwrap();

        let got = Arc::new(StdMutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(ClientProbe {
                    sent: false,
                    got: Arc::clone(&got2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        for _ in 0..200 {
            if got.lock().unwrap().as_slice() == b"ping" {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(got.lock().unwrap().as_slice(), b"ping");
        server.shutdown();
    }

    struct ConnectedProbe {
        connected: Arc<StdMutex<bool>>,
    }

    impl ProtocolHandler for ConnectedProbe {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {
            *self.connected.lock().unwrap() = true;
        }
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                *data = &[];
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    /// Regression test for issue #378's DoQ candidate validation: a real
    /// public DoQ resolver's certificate must validate against
    /// [`crate::config::client_config_public_trust`]'s public-WebPKI root
    /// set — every other client config in this crate trusts a
    /// caller-supplied root, so this is the one path that has to work
    /// against a genuine public CA chain. Talks to a well-known, stable
    /// public resolver that offers DoQ (not every public resolver does:
    /// some do not answer on UDP 853 at all). Needs real internet access,
    /// which is exactly why this lives behind this module's own
    /// `integration` feature gate rather than running in CI.
    ///
    #[test]
    fn client_config_public_trust_validates_a_real_public_doq_resolver() {
        use crate::config::client_config_public_trust;

        let client_cfg = client_config_public_trust(&[b"doq"]).unwrap();
        let addr: SocketAddr = "94.140.14.14:853".parse().unwrap();

        let connected = Arc::new(StdMutex::new(false));
        let connected2 = Arc::clone(&connected);
        let client = connect_quic(QuicConnectConfig::new(
            addr,
            client_cfg,
            "dns.adguard-dns.com",
            Arc::new(move || {
                Box::new(ConnectedProbe {
                    connected: Arc::clone(&connected2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        for _ in 0..250 {
            if *connected.lock().unwrap() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            *connected.lock().unwrap(),
            "handshake against a real public DoQ resolver should validate and succeed"
        );
        client.shutdown();
    }

    /// Companion to the real-endpoint test above, runnable with no network
    /// access at all: `client_config_public_trust` must reject a
    /// self-signed certificate exactly like any other public-WebPKI
    /// client would — proving the validation is real rather than the
    /// positive test above merely reaching a server that happens to
    /// accept anything.
    #[test]
    fn client_config_public_trust_rejects_a_self_signed_server() {
        use crate::config::client_config_public_trust;

        let (server_cfg, _pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(NopHandler) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        let client_cfg = client_config_public_trust(&[b"hq-interop"]).unwrap();
        let connected = Arc::new(StdMutex::new(false));
        let connected2 = Arc::clone(&connected);
        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(ConnectedProbe {
                    connected: Arc::clone(&connected2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        // A rejected handshake never calls `connected()` at all — give it
        // a generous window to make sure this isn't just "slower than the
        // happy path", then confirm it never arrived.
        thread::sleep(Duration::from_millis(500));
        assert!(
            !*connected.lock().unwrap(),
            "a self-signed certificate must not validate against the public WebPKI trust store"
        );
        server.shutdown();
    }

    /// [`crate::QuicDatagramPath`] backed by nothing but a channel to the
    /// peer's own [`QuicDriverHandle`] — no real socket, no OS network
    /// stack, proving the pluggable-transport seam itself works rather
    /// than just compiling.
    struct InMemoryDatagramPath {
        local_addr: SocketAddr,
        peer: Arc<StdMutex<Option<QuicDriverHandle>>>,
        open: Arc<AtomicBool>,
    }

    impl crate::path::QuicDatagramPath for InMemoryDatagramPath {
        fn send(
            &mut self,
            _dest: SocketAddr,
            data: &[u8],
            _ecn: Option<u8>,
            _segment_size: Option<usize>,
        ) -> io::Result<usize> {
            // There's only ever one peer on this pipe — `_dest` (which
            // `quinn-proto` always sets to the address `connect()`/`accept()`
            // negotiated) carries no extra routing information a real
            // multi-destination socket would need.
            let len = data.len();
            let guard = self.peer.lock().unwrap();
            let Some(handle) = guard.as_ref() else {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "peer not yet attached"));
            };
            handle.receive_path_datagram(data.to_vec(), self.local_addr)?;
            Ok(len)
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        fn is_open(&self) -> bool {
            self.open.load(Ordering::Acquire)
        }

        fn close(&mut self) -> io::Result<()> {
            self.open.store(false, Ordering::Release);
            Ok(())
        }
    }

    /// A full QUIC handshake plus one echoed stream, over two
    /// [`InMemoryDatagramPath`]s instead of real UDP sockets — the same
    /// scenario [`spike_echo_one_stream`] exercises over real loopback
    /// sockets, but proving [`listen_quic_with_path`]/
    /// [`connect_quic_with_path`] and [`QuicDriverHandle::receive_path_datagram`]
    /// are what actually carry it end to end.
    #[test]
    fn spike_echo_one_stream_over_a_pluggable_path() {
        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();

        // Addresses need only be distinct and stable — nothing routes on
        // them; every send is handed directly to the peer's driver.
        let server_addr: SocketAddr = "127.0.0.1:44433".parse().unwrap();
        let client_addr: SocketAddr = "127.0.0.1:44434".parse().unwrap();

        let server_handle_cell: Arc<StdMutex<Option<QuicDriverHandle>>> =
            Arc::new(StdMutex::new(None));
        let client_handle_cell: Arc<StdMutex<Option<QuicDriverHandle>>> =
            Arc::new(StdMutex::new(None));

        let server_path = Box::new(InMemoryDatagramPath {
            local_addr: server_addr,
            peer: Arc::clone(&client_handle_cell),
            open: Arc::new(AtomicBool::new(true)),
        });
        let client_path = Box::new(InMemoryDatagramPath {
            local_addr: client_addr,
            peer: Arc::clone(&server_handle_cell),
            open: Arc::new(AtomicBool::new(true)),
        });

        let server = listen_quic_with_path(
            QuicListenConfig::new(
                server_addr,
                server_cfg,
                Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
            ),
            server_path,
            server_addr,
        )
        .unwrap();
        *server_handle_cell.lock().unwrap() = Some(server);

        let got = Arc::new(StdMutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        let client = connect_quic_with_path(
            QuicConnectConfig::new(
                server_addr,
                client_cfg,
                "localhost",
                Arc::new(move || {
                    Box::new(ClientProbe {
                        sent: false,
                        got: Arc::clone(&got2),
                    }) as Box<dyn ProtocolHandler>
                }),
            ),
            client_path,
            client_addr,
        )
        .unwrap();
        *client_handle_cell.lock().unwrap() = Some(client);

        let started = Instant::now();
        for _ in 0..200 {
            if got.lock().unwrap().as_slice() == b"ping" {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(got.lock().unwrap().as_slice(), b"ping");
        // Regression: datagrams delivered through a path were processed
        // before the driver polled, but the packets and stream events they
        // produced were only flushed and serviced after the poll returned,
        // so every step of the exchange waited for a probe timeout (about
        // a second each) instead of going out at once.
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_millis(900), "echo over the path took {elapsed:?}: a probe timeout was waited for");

        server_handle_cell.lock().unwrap().take().unwrap().shutdown();
    }

    /// Default listen hardening requires Retry before accept; a normal
    /// quinn client still completes the handshake (extra localhost RTT).
    #[test]
    fn listen_hardening_retry_still_completes_handshake() {
        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();

        let server = listen_quic(
            QuicListenConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                server_cfg,
                Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
            )
            .with_hardening(crate::QuicListenHardening::high_security()),
        )
        .unwrap();

        let got = Arc::new(StdMutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(ClientProbe {
                    sent: false,
                    got: Arc::clone(&got2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        for _ in 0..200 {
            if got.lock().unwrap().as_slice() == b"ping" {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            got.lock().unwrap().as_slice(),
            b"ping",
            "handshake through Retry must succeed"
        );
        server.shutdown();
    }

    /// A handler that only consumes once it has the full expected message,
    /// otherwise leaves everything unconsumed — exercises the NIO
    /// compact-buffer fix from #179 (a token split across two chunks must
    /// reassemble) *and* proves `Endpoint::handle().with_endpoint(...)` now
    /// genuinely dispatches for a QUIC stream, which is what let this test
    /// actually be written for real instead of via a pure unit test of the
    /// extracted buffer logic.
    struct SplitTokenProbe {
        expected: &'static [u8],
        done: Arc<StdMutex<Option<Vec<u8>>>>,
    }

    impl ProtocolHandler for SplitTokenProbe {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                if data.len() < self.expected.len() {
                    return; // not enough yet — consume nothing, wait for more
                }
                *self.done.lock().unwrap() = Some(data.to_vec());
                *data = &[];
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    /// Sends `first` on `connected()`, then `second` ~40ms later via a real
    /// timer + `ConnHandle::with_endpoint` — the exact path that was a
    /// silent no-op before `QuicStreamEndpoint::handle()` returned a
    /// `ConnHandleBackend`-based handle instead of a bare `from_execute`
    /// one.
    struct FirstThenSecondSender {
        first: &'static [u8],
        second: &'static [u8],
    }

    impl ProtocolHandler for FirstThenSecondSender {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            endpoint.send(self.first);
            let second = self.second;
            let handle = endpoint.handle();
            endpoint.schedule_timer(
                Duration::from_millis(40),
                Box::new(move || {
                    handle.with_endpoint(move |ep| ep.send(second));
                }),
            );
        }
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                *data = &[];
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    #[test]
    fn conn_handle_with_endpoint_delivers_a_second_chunk_from_a_timer() {
        const FIRST: &[u8] = b"PIN";
        const SECOND: &[u8] = b"G-1234";
        const WHOLE: &[u8] = b"PING-1234";

        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();

        let done = Arc::new(StdMutex::new(None));
        let done2 = Arc::clone(&done);
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || {
                Box::new(SplitTokenProbe { expected: WHOLE, done: Arc::clone(&done2) })
                    as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(FirstThenSecondSender { first: FIRST, second: SECOND })
                    as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        for _ in 0..200 {
            if done.lock().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            done.lock().unwrap().as_deref(),
            Some(WHOLE),
            "ConnHandle::with_endpoint never delivered the second chunk for a QUIC stream"
        );

        server.shutdown();
    }

    /// Server-side handler for the poke regression test below: on its
    /// first `receive()` (the client's real opening bytes — a QUIC stream
    /// isn't visible to the peer at all until some data/FIN actually
    /// crosses the wire, so `connected()` alone can't be used to capture a
    /// handle for a still-nonexistent-to-the-peer stream), it defers —
    /// records nothing back to the client — and instead schedules a timer
    /// that pokes its own connection ~40ms later, via `ConnHandle::poke()`.
    /// This is the exact shape `hopf-http`'s H3 client uses: defer a
    /// response/request until some later fact is known, then resume via a
    /// cross-thread `poke()` rather than waiting on more inbound bytes.
    struct DefersThenPokesSelf {
        calls: Arc<StdMutex<Vec<usize>>>,
    }

    impl ProtocolHandler for DefersThenPokesSelf {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                let first_call = self.calls.lock().unwrap().is_empty();
                self.calls.lock().unwrap().push(data.len());
                *data = &[];
                if first_call {
                    let handle = endpoint.handle();
                    endpoint.schedule_timer(
                        Duration::from_millis(40),
                        Box::new(move || {
                            handle.poke();
                        }),
                    );
                }
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    /// Regression test for #331: `ConnHandle::poke()` on a QUIC stream's
    /// handle reached `QuicStreamEndpoint::poke_handler` — the trait's
    /// default no-op — with no path back to the stream's actual
    /// `ProtocolHandler::receive`. A handler that deferred work until a
    /// cross-thread `poke()` arrived (the shape `hopf-http`'s H3 client
    /// uses to resume a request once peer SETTINGS is known) just hung
    /// forever: nothing ever turned the poke into a `receive()` call.
    #[test]
    fn conn_handle_poke_reinvokes_the_stream_handler_with_empty_data() {
        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();

        let calls = Arc::new(StdMutex::new(Vec::new()));
        let calls2 = Arc::clone(&calls);
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || {
                Box::new(DefersThenPokesSelf { calls: Arc::clone(&calls2) }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(|| {
                Box::new(FirstThenSecondSender { first: b"hi", second: b"" }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        for _ in 0..200 {
            if calls.lock().unwrap().len() >= 2 {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[2usize, 0],
            "ConnHandle::poke() never re-invoked the stream's protocol handler \
             with an empty slice after the deferred first receive"
        );

        server.shutdown();
    }

    struct SecurityRecorder {
        out: Arc<StdMutex<Option<hopf_core::SecurityInfo>>>,
    }

    impl ProtocolHandler for SecurityRecorder {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            *self.out.lock().unwrap() = Some(endpoint.security_info().clone());
            // A stream that never sends anything never actually reaches the
            // peer (no STREAM frame implies its existence) — write a byte
            // so the server side sees it and its own connected() fires.
            endpoint.send(b"x");
        }
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                *data = &[];
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    /// The server offers two ALPNs; the client only offers the second, so
    /// the real negotiated protocol can't be the old hardcoded `h3` guess
    /// — proves `SecurityInfo` on both sides reflects the actual handshake
    /// (RFC 7301 ALPN, plus SNI on the server side), not a constant.
    #[test]
    fn security_info_reflects_real_negotiated_alpn_and_sni() {
        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"h3", b"custom-proto"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"custom-proto"]).unwrap();

        let server_seen = Arc::new(StdMutex::new(None));
        let server_seen2 = Arc::clone(&server_seen);
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || {
                Box::new(SecurityRecorder { out: Arc::clone(&server_seen2) }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        let client_seen = Arc::new(StdMutex::new(None));
        let client_seen2 = Arc::clone(&client_seen);
        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(SecurityRecorder { out: Arc::clone(&client_seen2) }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        for _ in 0..200 {
            if client_seen.lock().unwrap().is_some() && server_seen.lock().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        let client_info = client_seen.lock().unwrap().clone().expect("client never connected");
        let server_info = server_seen.lock().unwrap().clone().expect("server never accepted");
        assert_eq!(client_info.alpn(), Some(&b"custom-proto"[..]));
        assert_eq!(server_info.alpn(), Some(&b"custom-proto"[..]));
        assert_eq!(server_info.protocol(), Some("TLSv1.3"));
        assert_eq!(server_info.sni(), Some("localhost"));

        server.shutdown();
    }

    /// Records both clean `disconnected` and abnormal `error` teardown.
    struct TeardownRecorder {
        disconnected: Arc<std::sync::atomic::AtomicBool>,
        errored: Arc<std::sync::atomic::AtomicBool>,
        last_error: Arc<StdMutex<Option<io::Error>>>,
    }

    impl ProtocolHandler for TeardownRecorder {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            // Force the stream onto the wire so the peer's own connected()
            // fires too (a stream that never sends anything is never
            // observed by the peer at all).
            endpoint.send(b"x");
        }
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                *data = &[];
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {
            self.disconnected.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        fn error(&mut self, _endpoint: &mut dyn Endpoint, err: &io::Error) {
            self.errored.store(true, std::sync::atomic::Ordering::SeqCst);
            // Prefer retaining a typed close error when present so tests can
            // downcast; otherwise keep kind + Display text.
            let stored = if let Some(close) = crate::connection_close_error(err) {
                close.clone().into_io()
            } else {
                io::Error::new(err.kind(), err.to_string())
            };
            *self.last_error.lock().unwrap() = Some(stored);
        }
    }

    /// A real, much-shorter-than-default idle timeout applied via
    /// [`QuicTransportOptions`] actually tears the connection down on its
    /// own — proves the config is wired into quinn-proto's real transport
    /// parameters, not just accepted and ignored. Idle timeout is abnormal
    /// teardown, so it reaches `ProtocolHandler::error` (TimedOut), not
    /// the clean-close `disconnected` path.
    #[test]
    fn transport_options_shorten_the_idle_timeout() {
        use crate::config::{apply_client_transport_options, apply_server_transport_options, QuicTransportOptions};

        let (mut server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"idle-test"]).unwrap();
        let mut client_cfg = client_config_for_pem_bytes(&pem, &[b"idle-test"]).unwrap();

        let opts = QuicTransportOptions::new().max_idle_timeout(Duration::from_millis(200));
        apply_server_transport_options(&mut server_cfg, &opts).unwrap();
        apply_client_transport_options(&mut client_cfg, &opts).unwrap();

        let server_disconnected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_errored = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_last = Arc::new(StdMutex::new(None));
        let server_disconnected2 = Arc::clone(&server_disconnected);
        let server_errored2 = Arc::clone(&server_errored);
        let server_last2 = Arc::clone(&server_last);
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || {
                Box::new(TeardownRecorder {
                    disconnected: Arc::clone(&server_disconnected2),
                    errored: Arc::clone(&server_errored2),
                    last_error: Arc::clone(&server_last2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        let client_disconnected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client_errored = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client_last = Arc::new(StdMutex::new(None));
        let client_disconnected2 = Arc::clone(&client_disconnected);
        let client_errored2 = Arc::clone(&client_errored);
        let client_last2 = Arc::clone(&client_last);
        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(TeardownRecorder {
                    disconnected: Arc::clone(&client_disconnected2),
                    errored: Arc::clone(&client_errored2),
                    last_error: Arc::clone(&client_last2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        // No further traffic after the initial byte — with a 200ms idle
        // timeout, both sides must tear the connection down well within
        // this window; the default (30s) never would.
        for _ in 0..150 {
            if server_errored.load(std::sync::atomic::Ordering::SeqCst)
                && client_errored.load(std::sync::atomic::Ordering::SeqCst)
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            server_errored.load(std::sync::atomic::Ordering::SeqCst),
            "server never saw the idle timeout via error()"
        );
        assert!(
            client_errored.load(std::sync::atomic::Ordering::SeqCst),
            "client never saw the idle timeout via error()"
        );
        assert!(
            !server_disconnected.load(std::sync::atomic::Ordering::SeqCst),
            "idle timeout must not use the clean disconnected() path"
        );
        assert!(
            !client_disconnected.load(std::sync::atomic::Ordering::SeqCst),
            "idle timeout must not use the clean disconnected() path"
        );
        assert_eq!(
            server_last.lock().unwrap().as_ref().map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );

        server.shutdown();
    }

    /// Keep-alive probes applied via [`QuicTransportOptions`] keep a
    /// connection alive past what the idle timeout alone would allow —
    /// proves `keep_alive_interval` is wired into quinn-proto, not just
    /// accepted and ignored.
    #[test]
    fn transport_options_keepalive_prevents_idle_timeout() {
        use crate::config::{apply_client_transport_options, apply_server_transport_options, QuicTransportOptions};

        let (mut server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"ka-test"]).unwrap();
        let mut client_cfg = client_config_for_pem_bytes(&pem, &[b"ka-test"]).unwrap();

        // Same short idle as the teardown test, but with keep-alive well
        // under it on the client (one side is enough).
        let opts = QuicTransportOptions::new()
            .max_idle_timeout(Duration::from_millis(200))
            .keep_alive_interval(Duration::from_millis(50));
        apply_server_transport_options(
            &mut server_cfg,
            &QuicTransportOptions::new().max_idle_timeout(Duration::from_millis(200)),
        )
        .unwrap();
        apply_client_transport_options(&mut client_cfg, &opts).unwrap();

        let server_disconnected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_errored = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_last = Arc::new(StdMutex::new(None));
        let server_disconnected2 = Arc::clone(&server_disconnected);
        let server_errored2 = Arc::clone(&server_errored);
        let server_last2 = Arc::clone(&server_last);
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || {
                Box::new(TeardownRecorder {
                    disconnected: Arc::clone(&server_disconnected2),
                    errored: Arc::clone(&server_errored2),
                    last_error: Arc::clone(&server_last2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        let client_disconnected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client_errored = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client_last = Arc::new(StdMutex::new(None));
        let client_disconnected2 = Arc::clone(&client_disconnected);
        let client_errored2 = Arc::clone(&client_errored);
        let client_last2 = Arc::clone(&client_last);
        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(TeardownRecorder {
                    disconnected: Arc::clone(&client_disconnected2),
                    errored: Arc::clone(&client_errored2),
                    last_error: Arc::clone(&client_last2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        // Without keepalive, both sides disconnect by ~200ms. Wait several
        // idle periods; keep-alive must keep the connection up.
        thread::sleep(Duration::from_millis(800));
        assert!(
            !server_disconnected.load(std::sync::atomic::Ordering::SeqCst)
                && !server_errored.load(std::sync::atomic::Ordering::SeqCst),
            "server disconnected despite client keep-alive"
        );
        assert!(
            !client_disconnected.load(std::sync::atomic::Ordering::SeqCst)
                && !client_errored.load(std::sync::atomic::Ordering::SeqCst),
            "client disconnected despite its own keep-alive"
        );

        server.shutdown();
    }

    /// Peer `close_connection(app_error_code)` must reach the other side's
    /// `ProtocolHandler::error` as a [`crate::QuicConnectionCloseError`]
    /// carrying that code — not the argument-free `disconnected()` path.
    #[test]
    fn peer_application_close_delivers_connection_close_error() {
        const APP_CODE: u64 = 0x010c; // H3_REQUEST_CANCELLED

        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"close-test"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"close-test"]).unwrap();

        let server_disconnected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_errored = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_last = Arc::new(StdMutex::new(None));
        let server_disconnected2 = Arc::clone(&server_disconnected);
        let server_errored2 = Arc::clone(&server_errored);
        let server_last2 = Arc::clone(&server_last);
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || {
                Box::new(TeardownRecorder {
                    disconnected: Arc::clone(&server_disconnected2),
                    errored: Arc::clone(&server_errored2),
                    last_error: Arc::clone(&server_last2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        struct CloseAfterSend;
        impl ProtocolHandler for CloseAfterSend {
            fn connected(&mut self, endpoint: &mut dyn Endpoint) {
                endpoint.send(b"x");
                endpoint.close_connection(APP_CODE as u32);
            }
            fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                    *data = &[];
        });
    }
            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
        }

        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(|| Box::new(CloseAfterSend) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        for _ in 0..200 {
            if server_errored.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        assert!(
            server_errored.load(std::sync::atomic::Ordering::SeqCst),
            "server never received ProtocolHandler::error for the peer application close"
        );
        assert!(
            !server_disconnected.load(std::sync::atomic::Ordering::SeqCst),
            "application CONNECTION_CLOSE must not use disconnected()"
        );
        let last = server_last.lock().unwrap();
        let err = last.as_ref().expect("error payload");
        let close = crate::connection_close_error(err).expect("QuicConnectionCloseError");
        assert!(close.application_error);
        assert_eq!(close.error_code, APP_CODE);

        server.shutdown();
    }

    /// With early data opted in on both peers and a shared client config
    /// (so rustls can cache the session ticket), the second dial must open
    /// its first bi stream immediately after `connect()` — before
    /// `Event::Connected` — so application writes can ride as 0-RTT.
    #[test]
    fn early_data_second_dial_opens_stream_before_connected() {
        use crate::config::{
            client_config_for_pem_bytes_with, server_config_self_signed_with, QuicTlsOptions,
        };

        let _serial = early_open_probe::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let tls = QuicTlsOptions::new().with_early_data();
        let (server_cfg, pem) =
            server_config_self_signed_with(&["localhost"], &[b"hq-interop"], tls.clone()).unwrap();
        let client_cfg =
            client_config_for_pem_bytes_with(&pem, &[b"hq-interop"], tls).unwrap();

        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        let echo_once = |client_cfg: Arc<crate::QuicClientConfig>| {
            let got = Arc::new(StdMutex::new(Vec::new()));
            let got2 = Arc::clone(&got);
            let client = connect_quic(QuicConnectConfig::new(
                server.local_addr,
                client_cfg,
                "localhost",
                Arc::new(move || {
                    Box::new(ClientProbe {
                        sent: false,
                        got: Arc::clone(&got2),
                    }) as Box<dyn ProtocolHandler>
                }),
            ))
            .unwrap();
            for _ in 0..200 {
                if got.lock().unwrap().as_slice() == b"ping" {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(got.lock().unwrap().as_slice(), b"ping");
            client.shutdown();
        };

        // First dial: full handshake, fills the rustls session-ticket cache.
        early_open_probe::reset();
        echo_once(Arc::clone(&client_cfg));
        assert!(
            !early_open_probe::took(),
            "cold dial must not 0-RTT-open (no ticket yet)"
        );

        // Second dial: same ClientConfig Arc → ticket available → has_0rtt.
        early_open_probe::reset();
        echo_once(Arc::clone(&client_cfg));
        for _ in 0..50 {
            if early_open_probe::took() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            early_open_probe::took(),
            "resumed dial with early data enabled must open the first stream before Connected"
        );

        server.shutdown();
    }

    /// A dial made when there is no stream credit keeps its stream, and
    /// opens it once the handshake brings some: here the ticket is from a
    /// server that allowed no streams, and the one answering now does.
    #[test]
    fn a_stream_with_no_0rtt_credit_opens_after_the_handshake() {
        use crate::config::{
            apply_server_transport_options, client_config_for_pem_bytes_with,
            server_config_self_signed_with, QuicTlsOptions, QuicTransportOptions,
        };

        // Its 0-RTT dial sets the probe other tests read.
        let _serial = early_open_probe::SERIAL.lock().unwrap_or_else(|e| e.into_inner());

        let tls = QuicTlsOptions::new().with_early_data();
        let (server_cfg, pem) =
            server_config_self_signed_with(&["localhost"], &[b"hq-interop"], tls.clone()).unwrap();
        let client_cfg =
            client_config_for_pem_bytes_with(&pem, &[b"hq-interop"], tls).unwrap();
        let mut closed_cfg = server_cfg.clone();
        apply_server_transport_options(
            &mut closed_cfg,
            &QuicTransportOptions::new().max_concurrent_bidi_streams(0),
        )
        .unwrap();

        let listen = |cfg| {
            listen_quic(QuicListenConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                cfg,
                Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
            ))
            .unwrap()
        };
        let dial = |addr, got: &Arc<StdMutex<Vec<u8>>>| {
            let got = Arc::clone(got);
            connect_quic(QuicConnectConfig::new(
                addr,
                Arc::clone(&client_cfg),
                "localhost",
                Arc::new(move || {
                    Box::new(ClientProbe {
                        sent: false,
                        got: Arc::clone(&got),
                    }) as Box<dyn ProtocolHandler>
                }),
            ))
            .unwrap()
        };

        // Fill the ticket store. There is no stream to wait on, so allow the
        // ticket time to arrive.
        let closed = listen(closed_cfg);
        let got = Arc::new(StdMutex::new(Vec::new()));
        let client = dial(closed.local_addr, &got);
        thread::sleep(Duration::from_millis(500));
        client.shutdown();
        closed.shutdown();

        let server = listen(server_cfg);
        let got = Arc::new(StdMutex::new(Vec::new()));
        let client = dial(server.local_addr, &got);
        for _ in 0..200 {
            if got.lock().unwrap().as_slice() == b"ping" {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(got.lock().unwrap().as_slice(), b"ping");
        client.shutdown();
        server.shutdown();
    }

    /// Streams opened together leave in no particular order, and every one
    /// still reaches the server.
    #[test]
    fn streams_opened_together_are_all_answered() {
        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(Echo) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        let answers: Vec<_> = (0..16).map(|_| Arc::new(StdMutex::new(Vec::new()))).collect();
        let probe = |got: &Arc<StdMutex<Vec<u8>>>| {
            let got = Arc::clone(got);
            Arc::new(move || {
                Box::new(ClientProbe {
                    sent: false,
                    got: Arc::clone(&got),
                }) as Box<dyn ProtocolHandler>
            })
        };
        let client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            probe(&answers[0]),
        ))
        .unwrap();
        for got in &answers[1..] {
            client.open_bi(probe(got)).unwrap();
        }
        let answered = || answers.iter().filter(|got| got.lock().unwrap().as_slice() == b"ping").count();
        for _ in 0..200 {
            if answered() == answers.len() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(answered(), answers.len());
        client.shutdown();
        server.shutdown();
    }

    /// A stream sent in 0-RTT reaches a server whose handlers come from
    /// connection hooks, which it has only once the handshake completes.
    #[test]
    fn a_hooks_server_keeps_a_stream_sent_in_0rtt() {
        use crate::config::{
            client_config_for_pem_bytes_with, server_config_self_signed_with, QuicTlsOptions,
        };
        struct EchoStreams;
        impl QuicConnection for EchoStreams {
            fn connected(&mut self, _api: &mut dyn QuicConnApi) {}
            fn accept_bi(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
                Box::new(Echo)
            }
            fn accept_uni(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
                Box::new(NopHandler)
            }
        }

        // Its 0-RTT dial sets the probe other tests read.
        let _serial = early_open_probe::SERIAL.lock().unwrap_or_else(|e| e.into_inner());

        let tls = QuicTlsOptions::new().with_early_data();
        let (server_cfg, pem) =
            server_config_self_signed_with(&["localhost"], &[b"hq-interop"], tls.clone()).unwrap();
        let client_cfg =
            client_config_for_pem_bytes_with(&pem, &[b"hq-interop"], tls).unwrap();
        let server = listen_quic_hooks(crate::QuicListenHooksConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(EchoStreams) as Box<dyn QuicConnection>),
        ))
        .unwrap();

        let echo_once = || {
            let got = Arc::new(StdMutex::new(Vec::new()));
            let got2 = Arc::clone(&got);
            let client = connect_quic(QuicConnectConfig::new(
                server.local_addr,
                Arc::clone(&client_cfg),
                "localhost",
                Arc::new(move || {
                    Box::new(ClientProbe {
                        sent: false,
                        got: Arc::clone(&got2),
                    }) as Box<dyn ProtocolHandler>
                }),
            ))
            .unwrap();
            for _ in 0..100 {
                if got.lock().unwrap().as_slice() == b"ping" {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            client.shutdown();
            let answer = got.lock().unwrap().clone();
            answer
        };

        early_open_probe::reset();
        assert_eq!(echo_once(), b"ping", "cold dial");
        assert_eq!(echo_once(), b"ping", "0-RTT dial");
        assert!(early_open_probe::took(), "the second dial did not use 0-RTT");
        server.shutdown();
    }

    /// Holds the dial's first bi stream open until `release` is set, polling
    /// via the QUIC timer path so we can open a second stream against a
    /// peer that only grants one concurrent bidi at a time.
    struct HoldUntilRelease {
        release: Arc<std::sync::atomic::AtomicBool>,
        signaled: Arc<std::sync::atomic::AtomicBool>,
    }

    impl HoldUntilRelease {
        fn arm_poll(endpoint: &mut dyn Endpoint, release: Arc<std::sync::atomic::AtomicBool>) {
            let handle = endpoint.handle();
            endpoint.schedule_timer(
                Duration::from_millis(10),
                Box::new(move || {
                    handle.with_endpoint(move |ep| {
                        if release.load(std::sync::atomic::Ordering::SeqCst) {
                            ep.close();
                        } else {
                            Self::arm_poll(ep, release);
                        }
                    });
                }),
            );
        }
    }

    impl ProtocolHandler for HoldUntilRelease {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            endpoint.send(b"hold");
            self.signaled
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Self::arm_poll(endpoint, Arc::clone(&self.release));
        }
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                *data = &[];
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    /// When the peer advertises only one concurrent bidi stream, a second
    /// `open_bi` must queue (not fail) and complete once
    /// `StreamEvent::Available` reports new `MAX_STREAMS` credit.
    #[test]
    fn open_bi_queues_until_stream_credit_available() {
        use crate::config::{apply_server_transport_options, QuicTransportOptions};
        use std::sync::atomic::{AtomicBool, Ordering};
        struct EchoCloseOnPeerFin;
        impl ProtocolHandler for EchoCloseOnPeerFin {
            fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                    endpoint.send(data);
                    *data = &[];
        });
    }
            fn disconnected(&mut self, endpoint: &mut dyn Endpoint) {
                endpoint.close();
            }
            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
        }

        let (mut server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        apply_server_transport_options(
            &mut server_cfg,
            &QuicTransportOptions::new().max_concurrent_bidi_streams(1),
        )
        .unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();

        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(EchoCloseOnPeerFin) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        let release = Arc::new(AtomicBool::new(false));
        let first_up = Arc::new(AtomicBool::new(false));
        let client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            {
                let release = Arc::clone(&release);
                let first_up = Arc::clone(&first_up);
                Arc::new(move || {
                    Box::new(HoldUntilRelease {
                        release: Arc::clone(&release),
                        signaled: Arc::clone(&first_up),
                    }) as Box<dyn ProtocolHandler>
                })
            },
        ))
        .unwrap();

        for _ in 0..200 {
            if first_up.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            first_up.load(Ordering::SeqCst),
            "first (sole) stream never opened"
        );

        let second_up = Arc::new(AtomicBool::new(false));
        let second_up2 = Arc::clone(&second_up);
        client
            .open_bi(Arc::new(move || {
                Box::new(MarkConnected {
                    flag: Arc::clone(&second_up2),
                }) as Box<dyn ProtocolHandler>
            }))
            .expect("open_bi should queue under MAX_STREAMS, not fail");

        // While the first stream still occupies the only credit slot, the
        // queued open must not have attached yet.
        thread::sleep(Duration::from_millis(50));
        assert!(
            !second_up.load(Ordering::SeqCst),
            "second stream opened before MAX_STREAMS credit was freed"
        );

        release.store(true, Ordering::SeqCst);
        for _ in 0..200 {
            if second_up.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            second_up.load(Ordering::SeqCst),
            "queued open_bi never drained after StreamEvent::Available"
        );

        client.shutdown();
        server.shutdown();
    }

    /// Peer FIN must not force-close our send half: a handler should still be
    /// able to send later (e.g. from a timer) after `disconnected()`.
    #[test]
    fn peer_fin_does_not_force_finish_write() {
        struct DelayedReplyAfterPeerFin {
            payload: &'static [u8],
        }
        impl ProtocolHandler for DelayedReplyAfterPeerFin {
            fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                    *data = &[];
        });
    }
            fn disconnected(&mut self, endpoint: &mut dyn Endpoint) {
                let handle = endpoint.handle();
                let payload = self.payload.to_vec();
                endpoint.schedule_timer(
                    Duration::from_millis(20),
                    Box::new(move || {
                        handle.with_endpoint(move |ep| {
                            ep.send(&payload);
                            ep.close();
                        });
                    }),
                );
            }
            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
        }

        struct CollectReply {
            got: Arc<StdMutex<Vec<u8>>>,
        }
        impl ProtocolHandler for CollectReply {
            fn connected(&mut self, endpoint: &mut dyn Endpoint) {
                endpoint.send(b"request");
                endpoint.close(); // send FIN immediately after request bytes
            }
            fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                    self.got.lock().unwrap().extend_from_slice(data);
                    *data = &[];
                    endpoint.close();
        });
    }
            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
        }

        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();

        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| {
                Box::new(DelayedReplyAfterPeerFin {
                    payload: b"late-reply",
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        let got = Arc::new(StdMutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || Box::new(CollectReply { got: Arc::clone(&got2) }) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        for _ in 0..200 {
            if got.lock().unwrap().as_slice() == b"late-reply" {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(got.lock().unwrap().as_slice(), b"late-reply");
        server.shutdown();
    }

    struct MarkConnected {
        flag: Arc<std::sync::atomic::AtomicBool>,
    }

    impl ProtocolHandler for MarkConnected {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            self.flag
                .store(true, std::sync::atomic::Ordering::SeqCst);
            endpoint.send(b"second");
            endpoint.close();
        }
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                *data = &[];
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    /// RFC 9221: connection-scoped DATAGRAM send/recv via hooks.
    struct DatagramEchoConn {
        got: Arc<StdMutex<Vec<u8>>>,
        reply: Option<Vec<u8>>,
    }

    impl QuicConnection for DatagramEchoConn {
        fn connected(&mut self, _api: &mut dyn QuicConnApi) {}
        fn accept_bi(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
            Box::new(NopHandler)
        }
        fn accept_uni(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
            Box::new(NopHandler)
        }
        fn decode_datagram(&mut self, data: &[u8]) -> crate::DatagramDecode {
            self.got.lock().unwrap().extend_from_slice(data);
            self.reply = Some(b"pong".to_vec());
            crate::DatagramDecode::Drop
        }
        fn drive(&mut self, api: &mut dyn QuicConnApi) {
            if let Some(payload) = self.reply.take() {
                api.send_datagram(&payload)
                    .expect("echo DATAGRAM send");
            }
        }
    }

    struct DatagramClientConn {
        sent: bool,
        got: Arc<StdMutex<Vec<u8>>>,
    }

    impl QuicConnection for DatagramClientConn {
        fn connected(&mut self, api: &mut dyn QuicConnApi) {
            api.send_datagram(b"ping").expect("client DATAGRAM send");
            self.sent = true;
        }
        fn accept_bi(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
            Box::new(NopHandler)
        }
        fn accept_uni(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
            Box::new(NopHandler)
        }
        fn decode_datagram(&mut self, data: &[u8]) -> crate::DatagramDecode {
            self.got.lock().unwrap().extend_from_slice(data);
            crate::DatagramDecode::Drop
        }
    }

    #[test]
    fn quic_datagram_echo_round_trip() {
        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();

        let server_got = Arc::new(StdMutex::new(Vec::new()));
        let server_got2 = Arc::clone(&server_got);
        let server = listen_quic_hooks(crate::QuicListenHooksConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || {
                Box::new(DatagramEchoConn {
                    got: Arc::clone(&server_got2),
                    reply: None,
                }) as Box<dyn QuicConnection>
            }),
        ))
        .unwrap();

        let client_got = Arc::new(StdMutex::new(Vec::new()));
        let client_got2 = Arc::clone(&client_got);
        let _client = connect_quic_hooks(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(DatagramClientConn {
                    sent: false,
                    got: Arc::clone(&client_got2),
                }) as Box<dyn QuicConnection>
            }),
        )
        .unwrap();

        for _ in 0..200 {
            if client_got.lock().unwrap().as_slice() == b"pong"
                && server_got.lock().unwrap().as_slice() == b"ping"
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(server_got.lock().unwrap().as_slice(), b"ping");
        assert_eq!(client_got.lock().unwrap().as_slice(), b"pong");
        server.shutdown();
    }

    /// `QuicConnection` that opens one uni stream on `connected()` and
    /// writes a fixed payload to it — stands in for a peer's H3 control
    /// stream (SETTINGS) or QPACK streams, the scenario this regression
    /// test is really about.
    struct OpensUniAndWrites {
        payload: &'static [u8],
    }

    impl QuicConnection for OpensUniAndWrites {
        fn connected(&mut self, api: &mut dyn QuicConnApi) {
            let stream = api.open_uni().expect("open_uni");
            api.write(stream, self.payload);
        }
        fn accept_bi(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
            Box::new(NopHandler)
        }
        fn accept_uni(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
            Box::new(NopHandler)
        }
    }

    /// `ProtocolHandler` recording every byte read off a peer-opened uni
    /// stream — the receiving side of [`OpensUniAndWrites`].
    struct RecordsUniBytes {
        got: Arc<StdMutex<Vec<u8>>>,
    }

    impl ProtocolHandler for RecordsUniBytes {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                self.got.lock().unwrap().extend_from_slice(data);
                *data = &[];
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    struct AcceptsUniIntoRecorder {
        got: Arc<StdMutex<Vec<u8>>>,
    }

    impl QuicConnection for AcceptsUniIntoRecorder {
        fn connected(&mut self, _api: &mut dyn QuicConnApi) {}
        fn accept_bi(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
            Box::new(NopHandler)
        }
        fn accept_uni(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
            Box::new(RecordsUniBytes { got: Arc::clone(&self.got) })
        }
    }

    /// Regression test for #330: a stream *we* open (`open_uni`, the
    /// `apply_recorder` path) is correctly `send_only` — there's nothing to
    /// read from our own outbound stream. But `attach_stream_dir`, used
    /// exclusively for streams the *peer* opens (`StreamEvent::Opened` →
    /// `conn.streams().accept(dir)`), copied that same
    /// `send_only: matches!(dir, Dir::Uni)` — backwards for this case: a
    /// peer-opened uni stream is one *we* can only read, never write, so
    /// marking it `send_only` makes `read_stream` skip it forever. This is
    /// exactly the shape of H3's peer control/QPACK streams (SETTINGS,
    /// GOAWAY) — reading them is how a client ever learns
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL`, which CONNECT-UDP/CONNECT-IP
    /// (hopf-masque) depend on to send Extended CONNECT at all.
    #[test]
    fn client_reads_a_peer_opened_uni_stream() {
        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();

        let server = listen_quic_hooks(crate::QuicListenHooksConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(OpensUniAndWrites { payload: b"hello-uni" }) as Box<dyn QuicConnection>),
        ))
        .unwrap();

        let client_got = Arc::new(StdMutex::new(Vec::new()));
        let client_got2 = Arc::clone(&client_got);
        let _client = connect_quic_hooks(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(AcceptsUniIntoRecorder { got: Arc::clone(&client_got2) }) as Box<dyn QuicConnection>
            }),
        )
        .unwrap();

        for _ in 0..200 {
            if client_got.lock().unwrap().as_slice() == b"hello-uni" {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            client_got.lock().unwrap().as_slice(),
            b"hello-uni",
            "the client never read the peer-opened uni stream"
        );
        server.shutdown();
    }

    /// Calling `shutdown()` must flush queued application bytes (e.g. a GOAWAY
    /// written by `disconnecting()`) **and** send QUIC CONNECTION_CLOSE to every
    /// open peer before the driver thread exits.  The peer should therefore
    /// receive a `QuicConnectionCloseError` rather than an idle-timeout or
    /// transport-reset error.
    ///
    /// Regression test for: shutdown skipped GOAWAY + CONNECTION_CLOSE (#294).
    #[test]
    fn shutdown_sends_connection_close_to_peer() {
        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"shutdown-cc"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"shutdown-cc"]).unwrap();

        let client_got_error = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client_got_disconnect = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client_error_ref = Arc::clone(&client_got_error);
        let client_disconnect_ref = Arc::clone(&client_got_disconnect);

        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(NopHandler) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        struct IdleClient {
            errored: Arc<std::sync::atomic::AtomicBool>,
            disconnected: Arc<std::sync::atomic::AtomicBool>,
        }
        impl ProtocolHandler for IdleClient {
            fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                    *data = &[];
        });
    }
            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {
                self.disconnected.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {
                self.errored.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(IdleClient {
                    errored: Arc::clone(&client_error_ref),
                    disconnected: Arc::clone(&client_disconnect_ref),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        // Wait for the connection to be established.
        thread::sleep(Duration::from_millis(100));

        // Trigger a clean driver shutdown — this must send CONNECTION_CLOSE.
        server.shutdown();

        // Give the client a moment to receive and process the CONNECTION_CLOSE.
        for _ in 0..100 {
            if client_got_error.load(std::sync::atomic::Ordering::SeqCst)
                || client_got_disconnect.load(std::sync::atomic::Ordering::SeqCst)
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        assert!(
            client_got_error.load(std::sync::atomic::Ordering::SeqCst),
            "client must receive a CONNECTION_CLOSE error when server shuts down cleanly"
        );
        assert!(
            !client_got_disconnect.load(std::sync::atomic::Ordering::SeqCst),
            "CONNECTION_CLOSE must use error(), not disconnected()"
        );
    }

    /// RFC 9221: sending a DATAGRAM to a peer that did not advertise
    /// `max_datagram_frame_size` must surface [`crate::QuicDatagramSendError::UnsupportedByPeer`]
    /// instead of being swallowed.
    #[test]
    fn datagram_send_unsupported_by_peer_is_surfaced() {
        use crate::config::{apply_server_transport_options, QuicTransportOptions};

        let (mut server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"dgram-off"]).unwrap();
        apply_server_transport_options(
            &mut server_cfg,
            &QuicTransportOptions::new().datagram_receive_buffer_size(None),
        )
        .unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"dgram-off"]).unwrap();

        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(NopHandler) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        let got = Arc::new(StdMutex::new(None));
        let got2 = Arc::clone(&got);
        struct SendDatagramOnConnect {
            got: Arc<StdMutex<Option<crate::QuicDatagramSendError>>>,
        }
        impl ProtocolHandler for SendDatagramOnConnect {
            fn connected(&mut self, endpoint: &mut dyn Endpoint) {
                let _ = endpoint.send_datagram(b"ping");
            }
            fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                    *data = &[];
        });
    }
            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn error(&mut self, _endpoint: &mut dyn Endpoint, err: &io::Error) {
                *self.got.lock().unwrap() = crate::datagram_send_error(err);
            }
        }

        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(SendDatagramOnConnect {
                    got: Arc::clone(&got2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        for _ in 0..200 {
            if got.lock().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let err = *got.lock().unwrap();
        assert_eq!(err, Some(crate::QuicDatagramSendError::UnsupportedByPeer));
        server.shutdown();
    }

    /// Payload larger than the path MTU / DATAGRAM limit is TooLarge, not silent.
    #[test]
    fn datagram_send_too_large_is_surfaced() {
        let (server_cfg, pem) =
            server_config_self_signed(&["localhost"], &[b"dgram-big"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"dgram-big"]).unwrap();

        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(NopHandler) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        let got = Arc::new(StdMutex::new(None));
        let got2 = Arc::clone(&got);
        struct SendHuge {
            got: Arc<StdMutex<Option<crate::QuicDatagramSendError>>>,
        }
        impl ProtocolHandler for SendHuge {
            fn connected(&mut self, endpoint: &mut dyn Endpoint) {
                let huge = vec![0u8; 65535];
                let _ = endpoint.send_datagram(&huge);
            }
            fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                    *data = &[];
        });
    }
            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn error(&mut self, _endpoint: &mut dyn Endpoint, err: &io::Error) {
                *self.got.lock().unwrap() = crate::datagram_send_error(err);
            }
        }

        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(SendHuge {
                    got: Arc::clone(&got2),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();

        for _ in 0..200 {
            if got.lock().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            *got.lock().unwrap(),
            Some(crate::QuicDatagramSendError::TooLarge)
        );
        server.shutdown();
    }

    struct CountsBytes {
        total: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ProtocolHandler for CountsBytes {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                self.total.fetch_add(data.len(), std::sync::atomic::Ordering::SeqCst);
                *data = &[];
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    struct SendsBulk {
        size: usize,
        sent: bool,
    }

    impl ProtocolHandler for SendsBulk {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            if !self.sent {
                endpoint.send(&vec![0xab; self.size]);
                self.sent = true;
            }
        }
        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
                *data = &[];
        });
    }
        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
    }

    /// RFC 9000 section 4.1 end to end over UDP loopback: a transfer larger
    /// than the initial stream window completes because the receiver
    /// raises MAX_STREAM_DATA as its application reads. Regression: the
    /// limit advertised in the transport parameters was final, so the
    /// transfer stalled at the first window.
    #[test]
    fn a_transfer_larger_than_the_initial_stream_window_completes() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let (server_cfg, pem) =
            server_config_self_signed_hopf(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes_hopf(&pem, &[b"hq-interop"]).unwrap();

        let total = Arc::new(AtomicUsize::new(0));
        let total2 = Arc::clone(&total);
        let server = listen_quic(
            QuicListenConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                server_cfg,
                Arc::new(move || {
                    Box::new(CountsBytes { total: Arc::clone(&total2) }) as Box<dyn ProtocolHandler>
                }),
            )
            .with_hardening(crate::QuicListenHardening::permissive()),
        )
        .unwrap();

        // Three times the default 1 MiB stream window.
        const SIZE: usize = 3 * 1024 * 1024;
        let _client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(|| Box::new(SendsBulk { size: SIZE, sent: false }) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(30);
        while total.load(SeqCst) < SIZE && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(total.load(SeqCst), SIZE, "transfer stalled");
        server.shutdown();
    }

    fn inspect<R: Send + 'static>(
        handle: &QuicDriverHandle,
        look: impl FnOnce(&mut Driver) -> R + Send + 'static,
    ) -> R {
        assert!(handle.others.is_empty(), "only the first of several threads would be looked at");
        let (tx, rx) = std::sync::mpsc::channel();
        handle
            .cmd_tx
            .send(DriverCmd::Inspect(Box::new(move |driver| {
                let _ = tx.send(look(driver));
            })))
            .unwrap();
        let _ = handle.waker.wake();
        rx.recv_timeout(Duration::from_secs(5)).unwrap()
    }

    fn eventually(what: &str, mut ready: impl FnMut() -> bool) {
        for _ in 0..250 {
            if ready() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("timed out waiting for {what}");
    }

    type Ended = Arc<StdMutex<Option<String>>>;

    /// Records what reached a server stream and how it ended, and may close
    /// the whole connection once data arrives.
    struct Watched {
        close_with: Option<u32>,
        got: Arc<StdMutex<Vec<u8>>>,
        ended: Ended,
    }

    impl ProtocolHandler for Watched {
        fn connected(&mut self, _: &mut dyn Endpoint) {}
        fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
            hopf_core::with_slice(buf, |data| {
                self.got.lock().unwrap().extend_from_slice(data);
                *data = &[];
            });
            if let Some(code) = self.close_with.take() {
                endpoint.close_connection(code);
            }
        }
        fn disconnected(&mut self, _: &mut dyn Endpoint) {
            self.ended.lock().unwrap().get_or_insert_with(|| "disconnected".into());
        }
        fn error(&mut self, _: &mut dyn Endpoint, err: &io::Error) {
            self.ended.lock().unwrap().get_or_insert_with(|| format!("error: {err}"));
        }
    }

    /// A server and a client with one stream that has said "request".
    struct Pair {
        server: QuicDriverHandle,
        client: QuicDriverHandle,
        server_got: Arc<StdMutex<Vec<u8>>>,
        server_ended: Ended,
        client_ended: Ended,
    }

    /// A server configuration for tests that look inside the driver.
    fn one_thread_server() -> (Arc<crate::QuicServerConfig>, Vec<u8>) {
        let (mut server, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        crate::apply_server_transport_options(&mut server, &crate::QuicTransportOptions::new().server_threads(1))
            .unwrap();
        (server, pem)
    }

    fn pair(server_closes_with: Option<u32>) -> Pair {
        let (server_cfg, pem) = one_thread_server();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
        let server_got = Arc::new(StdMutex::new(Vec::new()));
        let server_ended = Ended::default();
        let (got, ended) = (Arc::clone(&server_got), Arc::clone(&server_ended));
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || {
                Box::new(Watched {
                    close_with: server_closes_with,
                    got: Arc::clone(&got),
                    ended: Arc::clone(&ended),
                }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();
        let client_ended = Ended::default();
        let ended = Arc::clone(&client_ended);
        let client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || {
                Box::new(Ending { then: None, ended: Arc::clone(&ended) }) as Box<dyn ProtocolHandler>
            }),
        ))
        .unwrap();
        Pair { server, client, server_got, server_ended, client_ended }
    }

    impl Pair {
        fn connections(handle: &QuicDriverHandle) -> usize {
            inspect(handle, |driver| driver.connections.len())
        }

        fn wait_for_request(&self) {
            eventually("the request", || self.server_got.lock().unwrap().as_slice() == b"request");
        }
    }

    #[test]
    fn a_connection_the_server_closed_is_discarded_after_its_closing_period() {
        let pair = pair(Some(7));
        eventually("the client to hear of the close", || pair.client_ended.lock().unwrap().is_some());
        eventually("the server to discard the connection", || Pair::connections(&pair.server) == 0);
        assert!(pair.server_ended.lock().unwrap().as_deref().is_some_and(|e| e.starts_with("error: ")));
        pair.client.shutdown();
        pair.server.shutdown();
    }

    #[test]
    fn open_bi_fails_once_the_client_has_closed_its_connection() {
        let pair = pair(None);
        pair.wait_for_request();
        inspect(&pair.client, |driver| {
            let ch = *driver.connections.keys().next().expect("a connection");
            driver.close_connection(ch, 0);
        });
        let again = pair.client.open_bi(Arc::new(|| Box::new(NopHandler) as Box<dyn ProtocolHandler>));
        assert!(again.is_err(), "a stream was accepted on a closed connection");
        eventually("the client to discard the connection", || Pair::connections(&pair.client) == 0);
        pair.client.shutdown();
        pair.server.shutdown();
    }

    type Heard = Arc<StdMutex<Vec<String>>>;

    /// Records what a handler is told, and may do something when it fails.
    struct Hearing {
        heard: Heard,
        on_connected: Option<Box<dyn FnOnce() + Send>>,
        on_error: Option<Box<dyn FnOnce() + Send>>,
    }

    impl ProtocolHandler for Hearing {
        fn connected(&mut self, _: &mut dyn Endpoint) {
            self.heard.lock().unwrap().push("connected".into());
            if let Some(then) = self.on_connected.take() {
                then();
            }
        }
        fn receive(&mut self, _: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
            buf.advance(buf.len());
        }
        fn disconnected(&mut self, _: &mut dyn Endpoint) {
            self.heard.lock().unwrap().push("disconnected".into());
        }
        fn error(&mut self, _: &mut dyn Endpoint, err: &io::Error) {
            self.heard.lock().unwrap().push(format!("error: {err}"));
            if let Some(then) = self.on_error.take() {
                then();
            }
        }
    }

    fn hearing(heard: &Heard) -> Arc<dyn Fn() -> Box<dyn ProtocolHandler> + Send + Sync> {
        let heard = Arc::clone(heard);
        Arc::new(move || {
            Box::new(Hearing { heard: Arc::clone(&heard), on_connected: None, on_error: None })
                as Box<dyn ProtocolHandler>
        })
    }

    /// A server, and a client configuration its handshake cannot succeed
    /// with: they have no application protocol in common.
    fn mismatched() -> (QuicDriverHandle, Arc<QuicClientConfig>) {
        let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"other"]).unwrap();
        let server = listen_quic(QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(|| Box::new(NopHandler) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();
        (server, client_cfg)
    }

    #[test]
    fn a_failed_handshake_reaches_every_handler_waiting_for_a_stream() {
        let (server, client_cfg) = mismatched();
        let (first, second) = (Heard::default(), Heard::default());
        let client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            hearing(&first),
        ))
        .unwrap();
        // The handshake may already have failed; then the open is refused.
        let queued = client.open_bi(hearing(&second)).is_ok();
        eventually("the dial's handler to hear", || !first.lock().unwrap().is_empty());
        if queued {
            eventually("the queued handler to hear", || !second.lock().unwrap().is_empty());
        }
        for heard in [&first, &second] {
            let heard = heard.lock().unwrap();
            assert!(heard.len() <= 1 && heard.iter().all(|h| h.starts_with("error: ")), "heard {heard:?}");
        }
        client.shutdown();
        server.shutdown();
    }

    #[test]
    fn shutting_down_before_the_handshake_reaches_the_waiting_handler() {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (_server, client_cfg) = mismatched();
        let heard = Heard::default();
        let client = connect_quic(QuicConnectConfig::new(
            silent.local_addr().unwrap(),
            client_cfg,
            "localhost",
            hearing(&heard),
        ))
        .unwrap();
        client.shutdown();
        let heard = heard.lock().unwrap();
        assert!(heard.len() == 1 && heard[0].starts_with("error: "), "heard {heard:?}");
    }

    #[test]
    fn a_failed_handshake_reaches_the_client_connection_hooks() {
        struct Hooks(Heard);
        impl crate::QuicConnection for Hooks {
            fn connected(&mut self, _: &mut dyn crate::QuicConnApi) {
                self.0.lock().unwrap().push("connected".into());
            }
            fn accept_bi(&mut self, _: StreamId) -> Box<dyn ProtocolHandler> {
                Box::new(NopHandler)
            }
            fn accept_uni(&mut self, _: StreamId) -> Box<dyn ProtocolHandler> {
                Box::new(NopHandler)
            }
            fn lost(&mut self, err: &io::Error) {
                self.0.lock().unwrap().push(format!("lost: {err}"));
            }
        }
        let (server, client_cfg) = mismatched();
        let heard = Heard::default();
        let hooks = Arc::clone(&heard);
        let client = connect_quic_hooks(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(move || Box::new(Hooks(Arc::clone(&hooks))) as Box<dyn crate::QuicConnection>),
        )
        .unwrap();
        eventually("the hooks to hear", || !heard.lock().unwrap().is_empty());
        client.shutdown();
        server.shutdown();
        let heard = heard.lock().unwrap();
        assert!(heard.len() == 1 && heard[0].starts_with("lost: "), "heard {heard:?}");
    }

    #[test]
    fn a_driver_that_cannot_send_tells_the_waiting_handler() {
        struct Unroutable;
        impl crate::path::QuicDatagramPath for Unroutable {
            fn send(&mut self, _: SocketAddr, _: &[u8], _: Option<u8>, _: Option<usize>) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "no route"))
            }
            fn local_addr(&self) -> io::Result<SocketAddr> {
                Ok("127.0.0.1:1".parse().unwrap())
            }
            fn is_open(&self) -> bool {
                true
            }
        }
        let (server, client_cfg) = mismatched();
        let heard = Heard::default();
        let client = crate::connect_quic_with_path(
            QuicConnectConfig::new(server.local_addr, client_cfg, "localhost", hearing(&heard)),
            Box::new(Unroutable),
            "127.0.0.1:1".parse().unwrap(),
        )
        .unwrap();
        eventually("the handler to hear", || !heard.lock().unwrap().is_empty());
        assert!(heard.lock().unwrap()[0].contains("no route"), "heard {:?}", heard.lock().unwrap());
        assert!(client.open_bi(hearing(&Heard::default())).is_err(), "a stream was accepted by a driver that had failed");
        client.shutdown();
        server.shutdown();
    }

    /// A handler may open another stream from a callback, which runs on the
    /// thread that opens streams.
    #[test]
    fn a_handler_may_open_a_stream_from_its_callback() {
        let pair = pair(None);
        pair.wait_for_request();
        let client = Arc::new(pair.client);
        let (first, second) = (Heard::default(), Heard::default());
        let (handle, seen, next) = (Arc::clone(&client), Arc::clone(&first), hearing(&second));
        client
            .open_bi(Arc::new(move || {
                let (handle, next) = (Arc::clone(&handle), Arc::clone(&next));
                Box::new(Hearing {
                    heard: Arc::clone(&seen),
                    on_connected: Some(Box::new(move || handle.open_bi(next).unwrap())),
                    on_error: None,
                }) as Box<dyn ProtocolHandler>
            }))
            .unwrap();
        eventually("the stream opened from the callback", || !second.lock().unwrap().is_empty());
        pair.server.shutdown();
    }

    #[test]
    fn a_transport_error_close_reaches_the_peer() {
        let pair = pair(None);
        pair.wait_for_request();
        inspect(&pair.server, |driver| {
            let slot = driver.connections.values_mut().next().expect("a connection");
            slot.conn.fail_for_test(0x0a);
        });
        eventually("the client to hear of the error", || pair.client_ended.lock().unwrap().is_some());
        eventually("the server to discard the connection", || Pair::connections(&pair.server) == 0);
        pair.client.shutdown();
        pair.server.shutdown();
    }

    #[test]
    fn shutting_the_driver_down_tells_its_streams() {
        let pair = pair(None);
        pair.wait_for_request();
        let Pair { server, client, server_ended, .. } = pair;
        server.shutdown();
        assert_eq!(server_ended.lock().unwrap().as_deref(), Some("disconnected"));
        client.shutdown();
    }

    #[test]
    fn a_datagram_that_closes_the_connection_tells_its_streams() {
        struct CloseOnDatagram(Ended);
        impl QuicConnection for CloseOnDatagram {
            fn connected(&mut self, _api: &mut dyn QuicConnApi) {}
            fn accept_bi(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
                Box::new(Watched {
                    close_with: None,
                    got: Arc::default(),
                    ended: Arc::clone(&self.0),
                })
            }
            fn accept_uni(&mut self, _stream_id: StreamId) -> Box<dyn ProtocolHandler> {
                Box::new(NopHandler)
            }
            fn decode_datagram(&mut self, _data: &[u8]) -> DatagramDecode {
                DatagramDecode::CloseConnection { error_code: 0x33 }
            }
        }
        /// Sends a request and then a datagram.
        struct RequestThenDatagram;
        impl ProtocolHandler for RequestThenDatagram {
            fn connected(&mut self, endpoint: &mut dyn Endpoint) {
                endpoint.send(b"request");
                let handle = endpoint.handle();
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(200));
                    handle.with_endpoint(|ep| ep.send_datagram(b"boom").unwrap());
                });
            }
            fn receive(&mut self, _: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
                hopf_core::with_slice(buf, |data| *data = &[]);
            }
            fn disconnected(&mut self, _: &mut dyn Endpoint) {}
            fn error(&mut self, _: &mut dyn Endpoint, _: &io::Error) {}
        }

        let (server_cfg, pem) = one_thread_server();
        let client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
        let ended = Ended::default();
        let at_server = Arc::clone(&ended);
        let server = listen_quic_hooks(crate::QuicListenHooksConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || Box::new(CloseOnDatagram(Arc::clone(&at_server))) as Box<dyn QuicConnection>),
        ))
        .unwrap();
        let client = connect_quic(QuicConnectConfig::new(
            server.local_addr,
            client_cfg,
            "localhost",
            Arc::new(|| Box::new(RequestThenDatagram) as Box<dyn ProtocolHandler>),
        ))
        .unwrap();
        eventually("the server's stream to be told", || ended.lock().unwrap().is_some());
        eventually("the server to discard the connection", || {
            inspect(&server, |driver| driver.connections.len()) == 0
        });
        client.shutdown();
        server.shutdown();
    }
}

#[cfg(test)]
mod security_sharing_tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn streams_of_one_connection_share_its_security_info() {
        let handshake = SecurityInfo::secure(Some(Bytes::from_static(b"h3")), Some("TLSv1.3".into()), None)
            .with_sni(Some("localhost".into()));
        let mut cache = None;
        // Before the handshake is done there is nothing to keep.
        let early = security_for(&mut cache, None);
        assert!(cache.is_none(), "a guess was kept as if it were the handshake");
        assert_eq!(early.protocol(), Some("TLSv1.3"));
        // Once it is, every stream gets the one value.
        let first = security_for(&mut cache, Some(&handshake));
        let second = security_for(&mut cache, Some(&handshake));
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.sni(), Some("localhost"));
        assert_eq!(first.alpn(), Some(&b"h3"[..]));
    }
}

// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Write backpressure on a TCP connection, plaintext and TLS: `write_room`,
//! `send_bytes`, `on_write_ready`, the write stall timeout, and
//! `StorageExecutor::send_from`.
//!
//! The server side is driven from the test through its [`ConnHandle`]; the
//! client is a peer that can be told to stop reading.
//!
//! Run with `cargo test -p hopf-core --features integration --test write_readiness`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hopf_core::{
    acceptor_from_pem_with_tcp_version_policy, connector_from_pem_with_tcp_version_policy, Bytes, ConnHandle,
    Endpoint, ProtocolHandler, Runtime, RuntimeConfig, TcpConnectorConfig, TcpListenerConfig, TcpTlsVersionPolicy,
    WRITE_HIGH_WATER,
};

const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
enum Transport {
    Plain,
    Tls13,
    Tls12,
}

const ALL: [Transport; 3] = [Transport::Plain, Transport::Tls13, Transport::Tls12];

/// The byte at `offset` of what the server sends in bulk.
fn pattern(offset: usize) -> u8 {
    (offset % 251) as u8
}

fn block(offset: usize, len: usize) -> Bytes {
    Bytes::from((offset..offset + len).map(pattern).collect::<Vec<u8>>())
}

/// What the client has received, and whether it is reading.
#[derive(Default)]
struct Received {
    count: AtomicUsize,
    /// Set as soon as a byte is not what [`pattern`] says.
    wrong: AtomicBool,
    closed: AtomicBool,
    handle: Mutex<Option<ConnHandle>>,
}

struct Client {
    received: Arc<Received>,
    ready: Sender<()>,
    secure: bool,
}

impl Client {
    fn ready(&mut self, endpoint: &mut dyn Endpoint) {
        // It reads nothing until the test says so.
        endpoint.pause_read();
        *self.received.handle.lock().unwrap() = Some(endpoint.handle());
        let _ = self.ready.send(());
    }
}

impl ProtocolHandler for Client {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        if !self.secure {
            self.ready(endpoint);
        }
    }
    fn security_established(&mut self, endpoint: &mut dyn Endpoint, _info: &hopf_core::SecurityInfo) {
        self.ready(endpoint);
    }
    fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        let n = buf.len();
        let (a, b) = buf.readable_spans();
        let mut offset = self.received.count.load(Ordering::SeqCst);
        for &byte in a.iter().chain(b) {
            if byte != pattern(offset) {
                self.received.wrong.store(true, Ordering::SeqCst);
            }
            offset += 1;
        }
        buf.advance(n);
        self.received.count.store(offset, Ordering::SeqCst);
    }
    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {
        self.received.closed.store(true, Ordering::SeqCst);
    }
    fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
}

struct Server {
    handle: Sender<ConnHandle>,
    errors: Sender<String>,
    secure: bool,
}

impl ProtocolHandler for Server {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        if !self.secure {
            let _ = self.handle.send(endpoint.handle());
        }
    }
    fn security_established(&mut self, endpoint: &mut dyn Endpoint, _info: &hopf_core::SecurityInfo) {
        let _ = self.handle.send(endpoint.handle());
    }
    fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        let n = buf.len();
        buf.advance(n);
    }
    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
    fn error(&mut self, _endpoint: &mut dyn Endpoint, err: &std::io::Error) {
        let _ = self.errors.send(err.to_string());
    }
}

struct Setup {
    rt: Runtime,
    _dir: tempfile::TempDir,
    server: ConnHandle,
    errors: Receiver<String>,
    received: Arc<Received>,
}

fn setup(transport: Transport, max_net_out: usize) -> Setup {
    setup_with(transport, move |cfg| cfg.max_net_out(max_net_out))
}

/// `listener` adjusts the server's side of the connection.
fn setup_with(transport: Transport, listener: impl FnOnce(TcpListenerConfig) -> TcpListenerConfig) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap().self_signed(&key).unwrap();
    let (cp, kp) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cp, cert.pem()).unwrap();
    std::fs::write(&kp, key.serialize_pem()).unwrap();
    let policy = match transport {
        Transport::Plain => None,
        Transport::Tls13 => Some(TcpTlsVersionPolicy::Tls13Only),
        Transport::Tls12 => Some(TcpTlsVersionPolicy::Tls12Only),
    };
    let secure = policy.is_some();

    let rt = Runtime::start(RuntimeConfig { worker_threads: 2, ..Default::default() }).unwrap();
    let (handle_tx, handle_rx) = channel();
    let (errors_tx, errors_rx) = channel();
    let mut cfg = TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
        Box::new(Server { handle: handle_tx.clone(), errors: errors_tx.clone(), secure }) as Box<dyn ProtocolHandler>
    });
    cfg = listener(cfg);
    if let Some(policy) = policy {
        cfg = cfg.with_tls(acceptor_from_pem_with_tcp_version_policy(&cp, &kp, &[], policy).unwrap());
    }
    let (addr, _) = rt.add_tcp_listener(cfg).unwrap();

    let received: Arc<Received> = Arc::default();
    let (ready_tx, ready_rx) = channel();
    let r = Arc::clone(&received);
    let mut connector = TcpConnectorConfig::new(addr, move || {
        Box::new(Client { received: Arc::clone(&r), ready: ready_tx.clone(), secure }) as Box<dyn ProtocolHandler>
    });
    if let Some(policy) = policy {
        let tls = connector_from_pem_with_tcp_version_policy(&cp, &[], policy).unwrap();
        connector = connector.with_tls(tls, "localhost");
    }
    rt.connect(connector).unwrap();

    ready_rx.recv_timeout(TIMEOUT).expect("client never ready");
    let server = handle_rx.recv_timeout(TIMEOUT).expect("server never ready");
    // Let the tickets and the rest of the handshake go by.
    std::thread::sleep(Duration::from_millis(200));
    Setup { rt, _dir: dir, server, errors: errors_rx, received }
}

impl Setup {
    fn start_reading(&self) {
        self.received.handle.lock().unwrap().clone().unwrap().with_endpoint(|ep| {
            ep.resume_read();
            ep.poke_handler();
        });
    }

    /// Runs `f` on the server's connection and returns what it returns.
    fn on_server<T: Send + 'static>(&self, f: impl FnOnce(&mut dyn Endpoint) -> T + Send + 'static) -> T {
        let (tx, rx) = channel();
        self.server.with_endpoint(move |ep| {
            let _ = tx.send(f(ep));
        });
        rx.recv_timeout(TIMEOUT).expect("the server's task never ran")
    }

    fn expect(&self, count: usize, what: &str) {
        let deadline = Instant::now() + TIMEOUT;
        while self.received.count.load(Ordering::SeqCst) < count {
            if let Ok(e) = self.errors.try_recv() {
                panic!("{what}: the server connection failed: {e}");
            }
            assert!(
                Instant::now() < deadline,
                "{what}: {} of {count} bytes arrived",
                self.received.count.load(Ordering::SeqCst)
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!self.received.wrong.load(Ordering::SeqCst), "{what}: bytes were changed or out of order");
        assert_eq!(self.received.count.load(Ordering::SeqCst), count, "{what}");
    }
}

#[test]
fn room_runs_out_for_a_peer_that_does_not_read_and_comes_back_when_it_does() {
    for transport in ALL {
        let s = setup(transport, 4 * 1024 * 1024);
        assert_eq!(s.on_server(|ep| ep.write_room()), WRITE_HIGH_WATER, "{transport:?}");

        // Write until there is no room, which the kernel's buffers put off.
        let mut sent = 0;
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let offset = sent;
            let (added, full) = s.on_server(move |ep| {
                let mut added = 0;
                if ep.write_room() > 0 {
                    ep.send_bytes(block(offset, 16 * 1024));
                    added = 16 * 1024;
                }
                (added, ep.write_room() == 0)
            });
            sent += added;
            if full {
                // Still full once the socket has had a chance to take some.
                std::thread::sleep(Duration::from_millis(50));
                if s.on_server(|ep| ep.write_room()) == 0 {
                    break;
                }
            }
            assert!(Instant::now() < deadline && sent < 64 * 1024 * 1024, "{transport:?}: never full ({sent})");
        }

        let (fired_tx, fired_rx) = channel();
        s.on_server(move |ep| {
            ep.on_write_ready(Some(Box::new(move |ep| {
                let _ = fired_tx.send(ep.write_room());
            })));
        });
        assert!(
            fired_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "{transport:?}: called with no room"
        );

        s.start_reading();
        let room = fired_rx.recv_timeout(TIMEOUT).expect("never called once the peer read");
        assert!(room > 0, "{transport:?}: called with no room");
        s.expect(sent, &format!("{transport:?}"));
    }
}

/// Sends from `offset` to `total` in blocks, waiting whenever there is no room.
fn pump(ep: &mut dyn Endpoint, mut offset: usize, total: usize) {
    while offset < total && ep.write_room() > 0 {
        let n = (total - offset).min(16 * 1024);
        ep.send_bytes(block(offset, n));
        offset += n;
    }
    if offset < total {
        ep.on_write_ready(Some(Box::new(move |ep| pump(ep, offset, total))));
    }
}

#[test]
fn a_sender_that_waits_for_room_moves_far_more_than_it_may_queue() {
    for transport in ALL {
        const TOTAL: usize = 32 * 1024 * 1024;
        // A sender that ran ahead of the peer would be over this at once.
        let s = setup(transport, 256 * 1024);
        s.on_server(|ep| pump(ep, 0, TOTAL));
        std::thread::sleep(Duration::from_millis(100));
        s.start_reading();
        s.expect(TOTAL, &format!("{transport:?}"));
    }
}

#[test]
fn a_large_buffer_taken_while_there_was_room_is_not_over_the_limit() {
    for transport in ALL {
        const TOTAL: usize = 8 * 1024 * 1024;
        let s = setup(transport, 128 * 1024);
        s.on_server(|ep| {
            ep.send_bytes(block(0, TOTAL));
            assert_eq!(ep.write_room(), 0);
            // Framing that follows it is taken as well.
            ep.send(&block(TOTAL, 7));
        });
        s.start_reading();
        s.expect(TOTAL + 7, &format!("{transport:?}"));
    }
}

#[test]
fn writing_on_with_no_room_still_meets_the_limit() {
    for transport in ALL {
        let s = setup(transport, 128 * 1024);
        s.on_server(|ep| {
            for i in 0..2000 {
                ep.send_bytes(block(i * 16 * 1024, 16 * 1024));
            }
        });
        let e = s.errors.recv_timeout(TIMEOUT).expect("the connection was not closed");
        assert!(e.contains("overflow"), "{transport:?}: {e}");
    }
}

#[test]
fn what_is_queued_by_reference_arrives_before_a_close() {
    for transport in ALL {
        const TOTAL: usize = 4 * 1024 * 1024;
        let s = setup(transport, 4 * 1024 * 1024);
        s.on_server(|ep| {
            ep.send_bytes(block(0, TOTAL));
            ep.close();
            assert_eq!(ep.write_room(), 0, "a closing connection has no room");
        });
        s.start_reading();
        s.expect(TOTAL, &format!("{transport:?}"));
        let deadline = Instant::now() + TIMEOUT;
        while !s.received.closed.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "{transport:?}: never closed");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn the_callback_runs_later_never_inside_the_call_that_registers_it() {
    for transport in ALL {
        let s = setup(transport, 4 * 1024 * 1024);
        let (fired_tx, fired_rx) = channel();
        s.on_server(move |ep| {
            let registering = Arc::new(AtomicBool::new(true));
            let seen = Arc::clone(&registering);
            ep.on_write_ready(Some(Box::new(move |_| {
                let _ = fired_tx.send(seen.load(Ordering::SeqCst));
            })));
            registering.store(false, Ordering::SeqCst);
        });
        let inside = fired_rx.recv_timeout(TIMEOUT).expect("never called, with room already");
        assert!(!inside, "{transport:?}");
    }
}

/// Sends a little and asks to be called again, `left` times.
fn trickle(ep: &mut dyn Endpoint, offset: usize, left: usize) {
    if left == 0 {
        return;
    }
    ep.send(&block(offset, 10));
    ep.on_write_ready(Some(Box::new(move |ep| trickle(ep, offset + 10, left - 1))));
}

#[test]
fn a_callback_that_sends_and_registers_again_keeps_being_called() {
    for transport in ALL {
        let s = setup(transport, 4 * 1024 * 1024);
        s.start_reading();
        s.on_server(|ep| trickle(ep, 0, 200));
        s.expect(2000, &format!("{transport:?}"));
    }
}

/// Fills the queue of a connection whose peer is not reading, until the kernel
/// will take no more either, and leaves a callback waiting for room. Returns
/// how much was sent, and what says that the callback ran.
fn wait_on_a_full_connection(s: &Setup) -> (usize, Receiver<()>) {
    let mut sent = 0;
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let offset = sent;
        sent += s.on_server(move |ep| {
            let mut added = 0;
            while ep.write_room() > 0 && added < 1024 * 1024 {
                ep.send_bytes(block(offset + added, 16 * 1024));
                added += 16 * 1024;
            }
            added
        });
        if sent == offset {
            std::thread::sleep(Duration::from_millis(100));
            if s.on_server(|ep| ep.write_room()) == 0 {
                break;
            }
        }
        assert!(Instant::now() < deadline && sent < 64 * 1024 * 1024, "never full ({sent})");
    }
    let (fired_tx, fired_rx) = channel();
    s.on_server(move |ep| {
        ep.on_write_ready(Some(Box::new(move |_| {
            let _ = fired_tx.send(());
        })));
    });
    (sent, fired_rx)
}

fn stalling(transport: Transport, timeout: Duration) -> Setup {
    setup_with(transport, move |cfg| cfg.write_stall_timeout(Some(timeout)))
}

#[test]
fn a_wait_for_room_that_the_peer_never_makes_times_out() {
    for transport in ALL {
        let s = stalling(transport, Duration::from_millis(700));
        let (_, fired) = wait_on_a_full_connection(&s);
        let e = s.errors.recv_timeout(Duration::from_secs(10)).expect("the sender was held for ever");
        assert!(e.contains("stalled"), "{transport:?}: {e}");
        assert!(fired.try_recv().is_err(), "{transport:?}: called with no room");
    }
}

#[test]
fn each_wait_for_room_is_timed_afresh() {
    for transport in ALL {
        let timeout = Duration::from_millis(1500);
        let s = stalling(transport, timeout);
        let mut total = 0;
        for round in 0..3 {
            // Not reading for most of a timeout, three times over.
            s.on_server(|_| ());
            s.received.handle.lock().unwrap().clone().unwrap().with_endpoint(|ep| ep.pause_read());
            std::thread::sleep(Duration::from_millis(50));
            let base = total;
            let (fired_tx, fired) = channel();
            total += s.on_server(move |ep| {
                let mut sent = 0;
                while ep.write_room() > 0 && sent < 32 * 1024 * 1024 {
                    ep.send_bytes(block(base + sent, 16 * 1024));
                    sent += 16 * 1024;
                }
                ep.on_write_ready(Some(Box::new(move |_| {
                    let _ = fired_tx.send(());
                })));
                sent
            });
            std::thread::sleep(timeout * 2 / 3);
            s.start_reading();
            fired.recv_timeout(TIMEOUT).unwrap_or_else(|_| panic!("{transport:?}: round {round}: never called"));
            s.expect(total, &format!("{transport:?} round {round}"));
        }
        assert!(s.errors.try_recv().is_err(), "{transport:?}: timed out though the peer kept reading");
    }
}

#[test]
fn a_close_that_the_peer_never_lets_finish_times_out() {
    for transport in ALL {
        let s = stalling(transport, Duration::from_millis(700));
        s.on_server(|ep| {
            ep.send_bytes(block(0, 32 * 1024 * 1024));
            ep.close();
        });
        let e = s.errors.recv_timeout(Duration::from_secs(10)).expect("the connection was held for ever");
        assert!(e.contains("stalled"), "{transport:?}: {e}");
    }
}

#[test]
fn with_nobody_waiting_or_no_timeout_a_quiet_peer_is_left_alone() {
    for transport in ALL {
        // Far more is queued than the kernel will hold, but nobody waits on it.
        const TOTAL: usize = 32 * 1024 * 1024;
        let s = stalling(transport, Duration::from_millis(300));
        s.on_server(|ep| ep.send_bytes(block(0, TOTAL)));
        assert!(s.errors.recv_timeout(Duration::from_millis(900)).is_err(), "{transport:?}");
        s.start_reading();
        s.expect(TOTAL, &format!("{transport:?}"));

        let s = setup_with(transport, |cfg| cfg.write_stall_timeout(None));
        let (sent, fired) = wait_on_a_full_connection(&s);
        assert!(s.errors.recv_timeout(Duration::from_millis(900)).is_err(), "{transport:?}");
        s.start_reading();
        fired.recv_timeout(TIMEOUT).expect("never called");
        s.expect(sent, &format!("{transport:?}"));
    }
}

/// A source of [`pattern`] bytes that counts what has been read of it and can
/// fail part-way.
struct Source {
    read: Arc<AtomicUsize>,
    len: usize,
    fail_at: Option<usize>,
}

impl std::io::Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let at = self.read.load(Ordering::SeqCst);
        if self.fail_at.is_some_and(|f| at >= f) {
            return Err(std::io::Error::other("the disk caught fire"));
        }
        let end = self.len.min(self.fail_at.unwrap_or(usize::MAX));
        let n = buf.len().min(end - at);
        for (i, byte) in buf[..n].iter_mut().enumerate() {
            *byte = pattern(at + i);
        }
        self.read.store(at + n, Ordering::SeqCst);
        Ok(n)
    }
}

fn send_source(s: &Setup, source: Source) -> Receiver<Result<u64, String>> {
    let (end_tx, end_rx) = channel();
    let storage = Arc::clone(s.rt.storage());
    s.on_server(move |ep| {
        storage.send_from(ep, source, move |_, result| {
            let _ = end_tx.send(result.map_err(|e| e.to_string()));
        });
    });
    end_rx
}

#[test]
fn a_source_is_read_only_as_fast_as_the_peer_takes_it() {
    for transport in ALL {
        const TOTAL: usize = 48 * 1024 * 1024;
        // Reading the whole source ahead of the peer would be over this.
        let s = setup(transport, 256 * 1024);
        let read = Arc::new(AtomicUsize::new(0));
        let ended = send_source(&s, Source { read: Arc::clone(&read), len: TOTAL, fail_at: None });

        std::thread::sleep(Duration::from_millis(500));
        let stopped_at = read.load(Ordering::SeqCst);
        assert!(stopped_at > 0 && stopped_at < TOTAL / 2, "{transport:?}: read {stopped_at} ahead of the peer");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(read.load(Ordering::SeqCst), stopped_at, "{transport:?}: still reading with no room");
        assert!(ended.try_recv().is_err(), "{transport:?}");

        s.start_reading();
        assert_eq!(ended.recv_timeout(TIMEOUT).unwrap(), Ok(TOTAL as u64), "{transport:?}");
        s.expect(TOTAL, &format!("{transport:?}"));
    }
}

#[test]
fn a_source_that_fails_is_reported_after_what_was_read_of_it() {
    for transport in ALL {
        const GOOD: usize = 300_000;
        let s = setup(transport, 4 * 1024 * 1024);
        s.start_reading();
        let read = Arc::default();
        let ended = send_source(&s, Source { read, len: 1 << 30, fail_at: Some(GOOD) });
        let error = ended.recv_timeout(TIMEOUT).unwrap().unwrap_err();
        assert!(error.contains("caught fire"), "{transport:?}: {error}");
        s.expect(GOOD, &format!("{transport:?}"));
    }
}

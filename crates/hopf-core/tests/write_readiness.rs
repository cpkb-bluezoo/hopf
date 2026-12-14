// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Write backpressure on a TCP connection, plaintext and TLS: `write_room`,
//! `send_bytes` and `on_write_ready`.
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
    _rt: Runtime,
    _dir: tempfile::TempDir,
    server: ConnHandle,
    errors: Receiver<String>,
    received: Arc<Received>,
}

fn setup(transport: Transport, max_net_out: usize) -> Setup {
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
    })
    .max_net_out(max_net_out);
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
    Setup { _rt: rt, _dir: dir, server, errors: errors_rx, received }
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

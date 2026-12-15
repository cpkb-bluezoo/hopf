// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Write backpressure on a QUIC stream: `write_room`, `send_bytes`,
//! `on_write_ready`, the write stall timeout, and
//! `StorageExecutor::send_from`. The counterpart of hopf-core's test of the
//! same name for TCP.
//!
//! The server's side of a stream is driven from the test through its
//! [`ConnHandle`]; the client is a peer that can be told to stop reading.
//!
//! Run with `cargo test -p hopf-quic --features integration --test write_readiness`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hopf_core::{
    Bytes, ConnHandle, Endpoint, ProtocolHandler, StorageConfig, StorageExecutor, WRITE_HIGH_WATER,
};
use hopf_quic::{
    apply_client_transport_options, apply_server_transport_options, client_config_for_pem_bytes,
    connect_quic, listen_quic, server_config_self_signed, QuicConnectConfig, QuicDriverHandle,
    QuicListenConfig, QuicListenHardening, QuicTransportOptions,
};

const TIMEOUT: Duration = Duration::from_secs(30);

/// The client's receive window: small, so that a paused client soon stops the
/// sender.
const WINDOW: u32 = 128 * 1024;

fn pattern(offset: usize) -> u8 {
    (offset % 251) as u8
}

fn block(offset: usize, len: usize) -> Bytes {
    Bytes::from((offset..offset + len).map(pattern).collect::<Vec<u8>>())
}

#[derive(Default)]
struct Received {
    count: AtomicUsize,
    wrong: AtomicBool,
    closed: AtomicBool,
    handle: Mutex<Option<ConnHandle>>,
}

struct Client {
    received: Arc<Received>,
}

impl ProtocolHandler for Client {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        // It reads nothing until the test says so. The server learns of the
        // stream from these first bytes.
        endpoint.pause_read();
        endpoint.send(b"go");
        *self.received.handle.lock().unwrap() = Some(endpoint.handle());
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
    /// How many times `receive` has had nothing new for it.
    empty_receives: Arc<AtomicUsize>,
    announced: bool,
}

impl ProtocolHandler for Server {
    fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        let n = buf.len();
        buf.advance(n);
        if n == 0 {
            self.empty_receives.fetch_add(1, Ordering::SeqCst);
        }
        if !self.announced {
            self.announced = true;
            let _ = self.handle.send(endpoint.handle());
        }
    }
    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
    fn error(&mut self, _endpoint: &mut dyn Endpoint, err: &std::io::Error) {
        let _ = self.errors.send(err.to_string());
    }
}

struct Setup {
    server: ConnHandle,
    errors: Receiver<String>,
    received: Arc<Received>,
    empty_receives: Arc<AtomicUsize>,
    _drivers: (QuicDriverHandle, QuicDriverHandle),
}

fn setup() -> Setup {
    setup_with(QuicTransportOptions::new())
}

fn setup_with(server_options: QuicTransportOptions) -> Setup {
    let (mut server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
    apply_server_transport_options(&mut server_cfg, &server_options).unwrap();
    let mut client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
    let window = QuicTransportOptions::new()
        .stream_receive_window(WINDOW)
        .stream_receive_window_ceiling(WINDOW);
    apply_client_transport_options(&mut client_cfg, &window).unwrap();

    let (handle_tx, handle_rx) = channel();
    let (errors_tx, errors_rx) = channel();
    let empty_receives: Arc<AtomicUsize> = Arc::default();
    let empties = Arc::clone(&empty_receives);
    let server = listen_quic(
        QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || {
                Box::new(Server {
                    handle: handle_tx.clone(),
                    errors: errors_tx.clone(),
                    empty_receives: Arc::clone(&empties),
                    announced: false,
                }) as Box<dyn ProtocolHandler>
            }),
        )
        .with_hardening(QuicListenHardening::permissive()),
    )
    .unwrap();

    let received: Arc<Received> = Arc::default();
    let r = Arc::clone(&received);
    let client = connect_quic(QuicConnectConfig::new(
        server.local_addr,
        client_cfg,
        "localhost",
        Arc::new(move || Box::new(Client { received: Arc::clone(&r) }) as Box<dyn ProtocolHandler>),
    ))
    .unwrap();

    let server_stream = handle_rx.recv_timeout(TIMEOUT).expect("no stream on the server");
    std::thread::sleep(Duration::from_millis(100));
    Setup {
        server: server_stream,
        errors: errors_rx,
        received,
        empty_receives,
        _drivers: (server, client),
    }
}

impl Setup {
    fn start_reading(&self) {
        self.received.handle.lock().unwrap().clone().unwrap().with_endpoint(|ep| ep.resume_read());
    }

    fn on_server<T: Send + 'static>(&self, f: impl FnOnce(&mut dyn Endpoint) -> T + Send + 'static) -> T {
        let (tx, rx) = channel();
        self.server.with_endpoint(move |ep| {
            let _ = tx.send(f(ep));
        });
        rx.recv_timeout(TIMEOUT).expect("the server's task never ran")
    }

    fn expect(&self, count: usize) {
        let deadline = Instant::now() + TIMEOUT;
        while self.received.count.load(Ordering::SeqCst) < count {
            if let Ok(e) = self.errors.try_recv() {
                panic!("the server stream failed: {e}");
            }
            assert!(
                Instant::now() < deadline,
                "{} of {count} bytes arrived",
                self.received.count.load(Ordering::SeqCst)
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!self.received.wrong.load(Ordering::SeqCst), "bytes were changed or out of order");
        assert_eq!(self.received.count.load(Ordering::SeqCst), count);
    }

    /// Fills the stream of a peer that is not reading until no more room comes,
    /// and leaves a callback waiting. Returns what was sent, and what says that
    /// the callback ran.
    fn wait_on_a_full_stream(&self) -> (usize, Receiver<usize>) {
        let mut sent = 0;
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let offset = sent;
            let added = self.on_server(move |ep| {
                let mut added = 0;
                while ep.write_room() > 0 && added < 4 * 1024 * 1024 {
                    ep.send_bytes(block(offset + added, 16 * 1024));
                    added += 16 * 1024;
                }
                added
            });
            sent += added;
            if added == 0 {
                std::thread::sleep(Duration::from_millis(100));
                if self.on_server(|ep| ep.write_room()) == 0 {
                    break;
                }
            }
            assert!(Instant::now() < deadline && sent < 8 * 1024 * 1024, "never full ({sent})");
        }
        let (fired_tx, fired_rx) = channel();
        self.on_server(move |ep| {
            ep.on_write_ready(Some(Box::new(move |ep| {
                let _ = fired_tx.send(ep.write_room());
            })));
        });
        (sent, fired_rx)
    }
}

#[test]
fn room_runs_out_for_a_peer_that_does_not_read_and_comes_back_when_it_does() {
    let s = setup();
    assert_eq!(s.on_server(|ep| ep.write_room()), WRITE_HIGH_WATER);
    let (sent, fired) = s.wait_on_a_full_stream();
    // The peer's window and no more than a block or so beyond what may wait.
    assert!(sent <= WINDOW as usize + WRITE_HIGH_WATER + 32 * 1024, "room for {sent} bytes");
    assert!(fired.recv_timeout(Duration::from_millis(300)).is_err(), "called with no room");
    s.start_reading();
    let room = fired.recv_timeout(TIMEOUT).expect("never called once the peer read");
    assert!(room > 0, "called with no room");
    s.expect(sent);
}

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
    const TOTAL: usize = 16 * 1024 * 1024;
    let s = setup();
    s.on_server(|ep| pump(ep, 0, TOTAL));
    s.start_reading();
    s.expect(TOTAL);
}

#[test]
fn a_callback_registered_with_nothing_queued_runs_later() {
    let s = setup();
    let (fired_tx, fired_rx) = channel();
    s.on_server(move |ep| {
        let registering = Arc::new(AtomicBool::new(true));
        let seen = Arc::clone(&registering);
        ep.on_write_ready(Some(Box::new(move |_| {
            let _ = fired_tx.send(seen.load(Ordering::SeqCst));
        })));
        registering.store(false, Ordering::SeqCst);
    });
    let inside = fired_rx.recv_timeout(Duration::from_secs(5)).expect("never called, with room already");
    assert!(!inside, "called from inside the call that registered it");
}

fn trickle(ep: &mut dyn Endpoint, offset: usize, left: usize) {
    if left == 0 {
        return;
    }
    ep.send(&block(offset, 10));
    ep.on_write_ready(Some(Box::new(move |ep| trickle(ep, offset + 10, left - 1))));
}

#[test]
fn a_callback_that_sends_and_registers_again_keeps_being_called() {
    let s = setup();
    s.start_reading();
    s.on_server(|ep| trickle(ep, 0, 200));
    s.expect(2000);
}

#[test]
fn a_poke_from_a_write_ready_callback_reaches_the_handler() {
    let s = setup();
    let before = s.empty_receives.load(Ordering::SeqCst);
    s.on_server(|ep| ep.on_write_ready(Some(Box::new(|ep| ep.poke_handler()))));
    let deadline = Instant::now() + Duration::from_secs(5);
    while s.empty_receives.load(Ordering::SeqCst) == before {
        assert!(Instant::now() < deadline, "the handler was never poked");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A source of [`pattern`] bytes that counts what has been read of it.
struct Source {
    read: Arc<AtomicUsize>,
    len: usize,
}

impl std::io::Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let at = self.read.load(Ordering::SeqCst);
        let n = buf.len().min(self.len - at);
        for (i, byte) in buf[..n].iter_mut().enumerate() {
            *byte = pattern(at + i);
        }
        self.read.store(at + n, Ordering::SeqCst);
        Ok(n)
    }
}

#[test]
fn a_source_is_read_only_as_fast_as_the_peer_takes_it() {
    const TOTAL: usize = 8 * 1024 * 1024;
    let s = setup();
    let storage = Arc::new(StorageExecutor::new(StorageConfig { threads: 1, queue_capacity: 16 }));
    let read: Arc<AtomicUsize> = Arc::default();
    let source = Source { read: Arc::clone(&read), len: TOTAL };
    let (end_tx, ended) = channel();
    s.on_server(move |ep| {
        storage.send_from(ep, source, move |_, result| {
            let _ = end_tx.send(result.map_err(|e| e.to_string()));
        });
    });

    std::thread::sleep(Duration::from_millis(500));
    let stopped_at = read.load(Ordering::SeqCst);
    assert!(stopped_at > 0 && stopped_at < 1024 * 1024, "read {stopped_at} ahead of the peer");
    assert!(ended.try_recv().is_err());

    s.start_reading();
    assert_eq!(ended.recv_timeout(TIMEOUT).expect("never ended"), Ok(TOTAL as u64));
    s.expect(TOTAL);
}

#[test]
fn what_is_queued_by_reference_arrives_before_a_close() {
    const TOTAL: usize = 4 * 1024 * 1024;
    let s = setup();
    s.on_server(|ep| {
        ep.send_bytes(block(0, TOTAL));
        ep.close();
        assert_eq!(ep.write_room(), 0, "a closing stream has no room");
    });
    s.start_reading();
    s.expect(TOTAL);
    let deadline = Instant::now() + TIMEOUT;
    while !s.received.closed.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "never closed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

const STALL: Duration = Duration::from_millis(500);

fn stall_setup() -> Setup {
    setup_with(QuicTransportOptions::new().write_stall_timeout(Some(STALL)))
}

impl Setup {
    fn expect_a_stall(&self) {
        let err = self.errors.recv_timeout(Duration::from_secs(10)).expect("still waiting");
        assert!(err.contains("write stalled"), "{err}");
    }
}

#[test]
fn a_wait_for_room_on_a_peer_that_takes_nothing_times_out() {
    let s = stall_setup();
    let (_, fired) = s.wait_on_a_full_stream();
    let started = Instant::now();
    s.expect_a_stall();
    assert!(started.elapsed() >= STALL - Duration::from_millis(100), "too soon");
    assert!(fired.try_recv().is_err());
}

#[test]
fn a_close_on_a_peer_that_takes_nothing_times_out() {
    let s = stall_setup();
    s.on_server(|ep| {
        ep.send_bytes(block(0, 4 * 1024 * 1024));
        ep.close();
    });
    s.expect_a_stall();
}

#[test]
fn data_queued_with_nobody_waiting_does_not_time_out() {
    let s = stall_setup();
    s.on_server(|ep| ep.send_bytes(block(0, 1 << 20)));
    assert!(s.errors.recv_timeout(STALL * 3).is_err());
    s.start_reading();
    s.expect(1 << 20);
}

#[test]
fn a_peer_that_is_slow_but_keeps_taking_data_does_not_time_out() {
    let s = stall_setup();
    s.on_server(|ep| {
        ep.send_bytes(block(0, 1 << 20));
        ep.close();
    });
    let client = s.received.handle.lock().unwrap().clone().unwrap();
    for _ in 0..6 {
        std::thread::sleep(STALL * 3 / 5);
        client.with_endpoint(|ep| ep.resume_read());
        std::thread::sleep(Duration::from_millis(20));
        client.with_endpoint(|ep| ep.pause_read());
    }
    s.start_reading();
    s.expect(1 << 20);
}

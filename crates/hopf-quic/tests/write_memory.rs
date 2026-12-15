// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! A transfer many times the size of the buffers holds no more heap for being
//! longer. The test has this binary to itself, since it counts every
//! allocation in it.
//!
//! Run with `cargo test -p hopf-quic --features integration --test write_memory`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::time::Duration;

use hopf_core::{Endpoint, ProtocolHandler, StorageConfig, StorageExecutor};
use hopf_quic::{
    apply_client_transport_options, client_config_for_pem_bytes, connect_quic, listen_quic,
    server_config_self_signed, QuicConnectConfig, QuicListenConfig, QuicListenHardening,
    QuicTransportOptions,
};

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
        PEAK.fetch_max(live, Ordering::SeqCst);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::SeqCst);
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const TOTAL: u64 = 64 * 1024 * 1024;

const PAUSE_EVERY: u64 = 64 * 1024;

/// The receiver's window, held still: what is in flight under it is the only
/// thing that may wait on the heap besides the queue itself.
const WINDOW: u32 = 256 * 1024;

struct Client {
    count: u64,
    done: Sender<u64>,
}

impl ProtocolHandler for Client {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        endpoint.send(b"go");
    }
    fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        let n = buf.len();
        buf.advance(n);
        // A peer slower than the source, so that the sender has to wait.
        if (self.count + n as u64) / PAUSE_EVERY != self.count / PAUSE_EVERY {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.count += n as u64;
    }
    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {
        let _ = self.done.send(self.count);
    }
    fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
}

struct Server {
    storage: Arc<StorageExecutor>,
    started: bool,
}

impl ProtocolHandler for Server {
    fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        let n = buf.len();
        buf.advance(n);
        if !self.started {
            self.started = true;
            let source = std::io::Read::take(std::io::repeat(7), TOTAL);
            self.storage.send_from(endpoint, source, |ep, result| {
                result.expect("sent");
                ep.close();
            });
        }
    }
    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
    fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
}

#[test]
fn heap_use_does_not_grow_with_the_size_of_a_transfer() {
    let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[b"hq-interop"]).unwrap();
    let mut client_cfg = client_config_for_pem_bytes(&pem, &[b"hq-interop"]).unwrap();
    let window = QuicTransportOptions::new()
        .stream_receive_window(WINDOW)
        .stream_receive_window_ceiling(WINDOW);
    apply_client_transport_options(&mut client_cfg, &window).unwrap();
    let storage = Arc::new(StorageExecutor::new(StorageConfig { threads: 1, queue_capacity: 16 }));
    let server = listen_quic(
        QuicListenConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            Arc::new(move || {
                Box::new(Server { storage: Arc::clone(&storage), started: false })
                    as Box<dyn ProtocolHandler>
            }),
        )
        .with_hardening(QuicListenHardening::permissive()),
    )
    .unwrap();

    let before = LIVE.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    let (done_tx, done) = channel();
    let _client = connect_quic(QuicConnectConfig::new(
        server.local_addr,
        client_cfg,
        "localhost",
        Arc::new(move || Box::new(Client { count: 0, done: done_tx.clone() }) as Box<dyn ProtocolHandler>),
    ))
    .unwrap();

    assert_eq!(done.recv_timeout(Duration::from_secs(120)), Ok(TOTAL));
    let grown = PEAK.load(Ordering::SeqCst).saturating_sub(before);
    println!("peak heap growth: {} KiB", grown / 1024);
    // Both ends are in this process.
    assert!(grown < 8 * 1024 * 1024, "{} KiB for {} KiB sent", grown / 1024, TOTAL / 1024);
}

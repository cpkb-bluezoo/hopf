// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! A transfer many times the size of the buffers holds no more heap for being
//! longer, plaintext and TLS. The test has this binary to itself, since it
//! counts every allocation in it.
//!
//! Run with `cargo test -p hopf-core --features integration --test write_memory`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::time::Duration;

use hopf_core::{
    acceptor_from_pem_with_tcp_version_policy, connector_from_pem_with_tcp_version_policy, Endpoint,
    ProtocolHandler, Runtime, RuntimeConfig, StorageConfig, StorageExecutor, TcpConnectorConfig,
    TcpListenerConfig, TcpTlsVersionPolicy,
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

struct Client {
    count: u64,
    done: Sender<u64>,
}

impl ProtocolHandler for Client {
    fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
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
    secure: bool,
}

impl Server {
    fn start(&self, endpoint: &mut dyn Endpoint) {
        let source = std::io::Read::take(std::io::repeat(7), TOTAL);
        self.storage.send_from(endpoint, source, |ep, result| {
            result.expect("sent");
            ep.close();
        });
    }
}

impl ProtocolHandler for Server {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        if !self.secure {
            self.start(endpoint);
        }
    }
    fn security_established(&mut self, endpoint: &mut dyn Endpoint, _info: &hopf_core::SecurityInfo) {
        self.start(endpoint);
    }
    fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        let n = buf.len();
        buf.advance(n);
    }
    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
    fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
}

#[test]
fn heap_use_does_not_grow_with_the_size_of_a_transfer() {
    let dir = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap().self_signed(&key).unwrap();
    let (cp, kp) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cp, cert.pem()).unwrap();
    std::fs::write(&kp, key.serialize_pem()).unwrap();

    let rt = Runtime::start(RuntimeConfig { worker_threads: 2, ..Default::default() }).unwrap();
    let storage = Arc::new(StorageExecutor::new(StorageConfig { threads: 1, queue_capacity: 16 }));
    for policy in [None, Some(TcpTlsVersionPolicy::Tls13Only), Some(TcpTlsVersionPolicy::Tls12Only)] {
        let secure = policy.is_some();
        let storage = Arc::clone(&storage);
        let mut listener = TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(Server { storage: Arc::clone(&storage), secure }) as Box<dyn ProtocolHandler>
        });
        if let Some(policy) = policy {
            listener = listener.with_tls(acceptor_from_pem_with_tcp_version_policy(&cp, &kp, &[], policy).unwrap());
        }
        let (addr, _) = rt.add_tcp_listener(listener).unwrap();

        let (done_tx, done) = channel();
        let mut connector = TcpConnectorConfig::new(addr, move || {
            Box::new(Client { count: 0, done: done_tx.clone() }) as Box<dyn ProtocolHandler>
        });
        if let Some(policy) = policy {
            let tls = connector_from_pem_with_tcp_version_policy(&cp, &[], policy).unwrap();
            connector = connector.with_tls(tls, "localhost");
        }

        let before = LIVE.load(Ordering::SeqCst);
        PEAK.store(before, Ordering::SeqCst);
        rt.connect(connector).unwrap();
        assert_eq!(done.recv_timeout(Duration::from_secs(120)), Ok(TOTAL), "{policy:?}");
        let grown = PEAK.load(Ordering::SeqCst).saturating_sub(before);
        println!("{policy:?}: peak heap growth: {} KiB", grown / 1024);
        assert!(grown < 4 * 1024 * 1024, "{policy:?}: {} KiB for {} KiB sent", grown / 1024, TOTAL / 1024);
    }
    rt.shutdown();
}

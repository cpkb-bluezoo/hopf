// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! WebDAV sends at the peer's pace: a download, a directory index and a
//! PROPFIND of any size are produced as the peer takes them, in constant
//! memory, and a peer that reads slowly does not occupy a storage thread.
//! The test has this binary to itself, since it counts every allocation in
//! it.
//!
//! Run with `cargo test -p hopf-webdav --features integration --test write_memory`.
#![cfg(feature = "integration")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hopf_core::storage::{StorageConfig, StorageExecutor};
use hopf_core::{ProtocolHandler, Runtime, RuntimeConfig, TcpListenerConfig};
use hopf_http::{CleartextHttpEndpoint, HttpLimits, ServerHandlerFactory};
use hopf_webdav::{WebDavConfig, WebDavFactory};

/// The tests count every allocation in the binary, so they take turns.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

fn serve(root: std::path::PathBuf, threads: usize, max_tree_entries: usize) -> (Runtime, SocketAddr) {
    let storage = Arc::new(StorageExecutor::new(StorageConfig { threads, queue_capacity: 4096 }));
    let config = WebDavConfig {
        root_path: root,
        allow_write: true,
        webdav_enabled: true,
        allow_unauthenticated_access: true,
        max_put_body: 1 << 30,
        ..Default::default()
    }
    .with_max_tree_entries(max_tree_entries);
    let factory = Arc::new(WebDavFactory::new(config, storage).unwrap());
    let rt = Runtime::start(RuntimeConfig::default()).unwrap();
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(CleartextHttpEndpoint::new(
                Arc::clone(&factory) as Arc<dyn ServerHandlerFactory>,
                HttpLimits { max_request_body: 1 << 30, ..HttpLimits::default() },
            )) as Box<dyn ProtocolHandler>
        }))
        .unwrap();
    (rt, addr)
}

/// Reads a response slowly, to its end, and returns the length of the body
/// and the peak heap growth meanwhile.
fn read_slowly(addr: SocketAddr, request: &str) -> (usize, usize) {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    c.write_all(request.as_bytes()).unwrap();
    // Let the server run ahead as far as it will.
    std::thread::sleep(Duration::from_millis(300));
    let mut total = 0usize;
    let mut buf = vec![0u8; 16 * 1024];
    let mut n_reads = 0u32;
    loop {
        match c.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) => panic!("read failed after {total} bytes: {e}"),
        }
        n_reads += 1;
        if n_reads % 64 == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    (total, PEAK.load(Ordering::SeqCst).saturating_sub(base))
}

const MIB: usize = 1024 * 1024;

/// A file of 64 MiB is downloaded to a slow peer in a few MiB of heap.
#[test]
fn a_download_holds_the_same_heap_whatever_its_size() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let f = fs::File::create(dir.path().join("big.bin")).unwrap();
    f.set_len(64 * MIB as u64).unwrap();
    let (_rt, addr) = serve(dir.path().to_path_buf(), 4, 1000);
    let (total, growth) = read_slowly(
        addr,
        "GET /big.bin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    eprintln!("download: {} KiB growth", growth / 1024);
    assert!(total > 64 * MIB);
    assert!(growth < 8 * MIB, "{} KiB of heap for a 64 MiB download", growth / 1024);
}

/// An index of a directory of many entries is built as it is sent.
#[test]
fn a_directory_index_holds_the_same_heap_whatever_its_size() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("many");
    fs::create_dir(&big).unwrap();
    for i in 0..60_000 {
        fs::File::create(big.join(format!("entry-with-a-longish-name-{i:08}.txt"))).unwrap();
    }
    let (_rt, addr) = serve(dir.path().to_path_buf(), 4, 1000);
    let (total, growth) = read_slowly(
        addr,
        "GET /many/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    eprintln!("index: {} bytes, {} KiB growth", total, growth / 1024);
    assert!(total > 5 * MIB);
    assert!(growth < 2 * MIB, "{} KiB of heap for a {} byte index", growth / 1024, total);
}

/// A PROPFIND over many resources is written as it is sent.
#[test]
fn a_propfind_holds_the_same_heap_whatever_its_size() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("many");
    fs::create_dir(&big).unwrap();
    for i in 0..20_000 {
        fs::File::create(big.join(format!("r{i:06}.txt"))).unwrap();
    }
    let (_rt, addr) = serve(dir.path().to_path_buf(), 4, 100_000);
    let body = r#"<?xml version="1.0"?><propfind xmlns="DAV:"><allprop/></propfind>"#;
    let (total, growth) = read_slowly(
        addr,
        &format!(
            "PROPFIND /many/ HTTP/1.1\r\nHost: localhost\r\nDepth: 1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    eprintln!("propfind: {} bytes, {} KiB growth", total, growth / 1024);
    assert!(total > 8 * MIB);
    // What grows with the number of resources is the list of them (a path
    // and an href each, capped by `max_tree_entries`); the document made
    // from them is not held.
    assert!(
        growth < total / 2,
        "{} KiB of heap for a {} byte multistatus",
        growth / 1024,
        total
    );
}

/// Downloads to peers that do not read take no storage thread while they
/// wait, so other requests are still served.
#[test]
fn slow_downloads_do_not_occupy_the_storage_threads() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let f = fs::File::create(dir.path().join("big.bin")).unwrap();
    f.set_len(64 * MIB as u64).unwrap();
    fs::write(dir.path().join("small.txt"), "hello").unwrap();
    // Two storage threads, and eight downloads that are never read.
    let (_rt, addr) = serve(dir.path().to_path_buf(), 2, 1000);
    let mut stuck = Vec::new();
    for _ in 0..8 {
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"GET /big.bin HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        stuck.push(c);
    }
    std::thread::sleep(Duration::from_millis(500));

    let started = Instant::now();
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"GET /small.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut got = String::new();
    c.read_to_string(&mut got).unwrap();
    assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    assert!(got.ends_with("hello"), "{got}");
    assert!(started.elapsed() < Duration::from_secs(3));
    drop(stuck);
}

/// A 64 MiB upload is written to disk and answered.
#[test]
fn an_upload_is_written_whole_and_in_little_heap() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let (_rt, addr) = serve(dir.path().to_path_buf(), 4, 1000);
    let len = 64 * MIB;
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    c.write_all(
        format!("PUT /up.bin HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let block = vec![5u8; 64 * 1024];
    for _ in 0..(len / block.len()) {
        if c.write_all(&block).is_err() {
            break;
        }
    }
    let mut got = String::new();
    let _ = c.read_to_string(&mut got);
    assert!(got.starts_with("HTTP/1.1 201"), "{got}");
    assert_eq!(fs::metadata(dir.path().join("up.bin")).unwrap().len(), len as u64);
    let growth = PEAK.load(Ordering::SeqCst).saturating_sub(base);
    eprintln!("upload: {} KiB growth", growth / 1024);
    assert!(growth < 8 * MIB, "{} KiB of heap for a 64 MiB upload", growth / 1024);
}

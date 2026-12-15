// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! A message many times the size of the buffers, retrieved by a client that
//! reads slowly, holds no more heap for being longer. The test has this
//! binary to itself, since it counts every allocation in it.
//!
//! Run with `cargo test -p hopf-pop3 --features integration --test write_memory`.
#![cfg(feature = "integration")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hopf_core::{Runtime, RuntimeConfig};
use hopf_mailbox::{AppendGuard, MailboxFactory, MaildirFactory};
use hopf_pop3::{Pop3Config, Pop3Service};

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

/// The size of the message, in lines of 80 bytes.
const LINES: usize = 800_000;

#[test]
fn a_large_message_is_sent_to_a_slow_client_in_constant_memory() {
    let root = tempfile::tempdir().unwrap();
    let factory = Arc::new(MaildirFactory::new(root.path()));
    let mut total = 0usize;
    {
        let mut store = factory.create_store();
        store.open("u").unwrap();
        let mut inbox = store.open_mailbox("INBOX", false).unwrap();
        let mut guard = AppendGuard::start(inbox.as_mut(), &BTreeSet::new(), None).unwrap();
        let head = b"From: a@x.org\r\nSubject: big\r\n\r\n";
        guard.append_content(head).unwrap();
        total += head.len();
        let mut piece = Vec::new();
        for i in 0..LINES {
            // A line starting with a dot is doubled on the wire.
            let line = if i % 1000 == 0 { format!(".{:077}\r\n", i) } else { format!("{:078}\r\n", i) };
            piece.extend_from_slice(line.as_bytes());
            if piece.len() >= 1 << 20 {
                guard.append_content(&piece).unwrap();
                total += piece.len();
                piece.clear();
            }
        }
        guard.append_content(&piece).unwrap();
        total += piece.len();
        guard.commit().unwrap();
        inbox.close(false).unwrap();
    }

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let users = Arc::new(hopf_auth::PasswordStore::new().with_user("u", "p"));
    let listen = "127.0.0.1:0".parse().unwrap();
    let config = Pop3Config::new(listen, "localhost", users, factory);
    let addr = Pop3Service::new(config, Arc::clone(&rt)).start().unwrap();

    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    writer.write_all(b"USER u\r\nPASS p\r\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("+OK"), "{line}");

    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    writer.write_all(b"RETR 1\r\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("+OK"), "{line}");

    // Read slowly, to the end of the message.
    let mut received = 0usize;
    let mut buf = vec![0u8; 16 * 1024];
    let mut tail = Vec::new();
    loop {
        let n = reader.read(&mut buf).expect("the message stalled");
        assert!(n > 0, "closed after {received} bytes");
        received += n;
        tail.extend_from_slice(&buf[..n]);
        if tail.len() > 8 {
            tail.drain(..tail.len() - 8);
        }
        // About 16 MB a second, far slower than the disk.
        std::thread::sleep(Duration::from_millis(1));
        if tail.ends_with(b"\r\n.\r\n") {
            break;
        }
    }
    let growth = PEAK.load(Ordering::SeqCst).saturating_sub(base);
    eprintln!("RETR of {} MiB: {} KiB growth", total >> 20, growth / 1024);
    // One dot in a thousand lines is doubled, and the terminator is added.
    assert_eq!(received, total + LINES / 1000 + 3);
    assert!(growth < 16 * 1024 * 1024, "{} KiB of heap for {} MiB", growth / 1024, total >> 20);

    // And the session carries on.
    writer.write_all(b"NOOP\r\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, "+OK\r\n");
}

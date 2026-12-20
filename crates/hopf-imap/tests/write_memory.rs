// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! A message many times the size of the buffers, fetched by a client that
//! reads slowly, holds no more heap for being longer. The test has this
//! binary to itself, since it counts every allocation in it.
//!
//! Run with `cargo test -p hopf-imap --features integration --test write_memory`.
#![cfg(feature = "integration")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use hopf_auth::crypto::generate_nonce_hex;
use hopf_core::{Runtime, RuntimeConfig};
use hopf_imap::{ImapConfig, ImapService};
use hopf_mailbox::{AppendGuard, MailboxFactory, MaildirFactory};

/// Made afresh for each run: the server is given it and the client logs in
/// with it.
static PASSWORD: LazyLock<String> = LazyLock::new(|| generate_nonce_hex(16));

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
fn a_large_message_is_fetched_by_a_slow_client_in_constant_memory() {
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
            piece.extend_from_slice(format!("{:078}\r\n", i).as_bytes());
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
    let users = Arc::new(hopf_auth::PasswordStore::new().with_user("u", PASSWORD.as_str()));
    let config = ImapConfig::new("127.0.0.1:0".parse().unwrap(), "localhost", users, factory);
    let addr = ImapService::new(config, Arc::clone(&rt)).start().unwrap();

    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let login = format!("a1 LOGIN u {}\r\n", *PASSWORD);
    for command in [login.as_str(), "a2 SELECT INBOX\r\n"] {
        writer.write_all(command.as_bytes()).unwrap();
        loop {
            line.clear();
            reader.read_line(&mut line).unwrap();
            if line.starts_with("a1 ") || line.starts_with("a2 ") {
                assert!(line.contains(" OK "), "{line}");
                break;
            }
        }
    }

    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    writer.write_all(b"a3 FETCH 1 (BODY.PEEK[])\r\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let declared: usize = line
        .trim_end()
        .rsplit('{')
        .next()
        .and_then(|n| n.strip_suffix('}'))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no literal in {line:?}"));
    assert_eq!(declared, total);

    // Read slowly, to the end of the message.
    let mut received = 0usize;
    let mut buf = vec![0u8; 16 * 1024];
    while received < declared {
        let want = buf.len().min(declared - received);
        let n = reader.read(&mut buf[..want]).expect("the message stalled");
        assert!(n > 0, "closed after {received} bytes");
        received += n;
        // About 16 MB a second, far slower than the disk.
        std::thread::sleep(Duration::from_millis(1));
    }
    let growth = PEAK.load(Ordering::SeqCst).saturating_sub(base);
    eprintln!("FETCH of {} MiB: {} KiB growth", total >> 20, growth / 1024);
    assert!(growth < 16 * 1024 * 1024, "{} KiB of heap for {} MiB", growth / 1024, total >> 20);

    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, ")\r\n");
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("a3 OK"), "{line}");

    // And the session carries on.
    writer.write_all(b"a4 NOOP\r\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("a4 OK"), "{line}");
}

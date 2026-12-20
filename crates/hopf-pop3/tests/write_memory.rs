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
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use hopf_auth::crypto::generate_nonce_hex;
use hopf_core::{Runtime, RuntimeConfig};
use hopf_mailbox::{AppendGuard, MailboxFactory, MaildirFactory};
use hopf_mailbox::Mailbox;
use hopf_pop3::{
    AuthenticateState, AuthorizationHandler, ClientConnected, ConnectedState, ListState,
    MailboxStatusState, MarkDeletedState, Pop3Config, Pop3ConnectionMetadata, Pop3HandlerFactory,
    Pop3Service, ResetState, RetrieveState, TopState, TransactionHandler, UidlState, UpdateState,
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

/// The size of the message, in lines of 80 bytes.
const LINES: usize = 800_000;

/// The tests count every allocation in this binary, so they take turns.
/// Made afresh for each run: the server is given it and the client logs in
/// with it.
static PASSWORD: LazyLock<String> = LazyLock::new(|| generate_nonce_hex(16));

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

#[test]
fn a_large_message_is_sent_to_a_slow_client_in_constant_memory() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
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
    let users = Arc::new(hopf_auth::PasswordStore::new().with_user("u", PASSWORD.as_str()));
    let listen = "127.0.0.1:0".parse().unwrap();
    let config = Pop3Config::new(listen, "localhost", users, factory);
    let addr = Pop3Service::new(config, Arc::clone(&rt)).start().unwrap();

    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    write!(writer, "USER u\r\nPASS {}\r\n", *PASSWORD).unwrap();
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

/// How many messages the fake mailbox of the second test lists.
const LISTED: u32 = 1_000_000;

/// A handler whose mailbox has a million messages, each 1000 octets.
#[derive(Clone)]
struct Big;

struct BigFactory;

impl Pop3HandlerFactory for BigFactory {
    fn create(&self) -> Box<dyn ClientConnected> {
        Box::new(Big)
    }
}

impl ClientConnected for Big {
    fn connected(&mut self, state: &mut dyn ConnectedState, _meta: &Pop3ConnectionMetadata) {
        state.accept_connection("ready", Box::new(Big));
    }
    fn disconnected(&mut self) {}
}

impl AuthorizationHandler for Big {
    fn authenticate(&mut self, state: &mut dyn AuthenticateState, _user: &str, _factory: &dyn MailboxFactory) {
        state.proceed_open(Box::new(Big));
    }
}

impl TransactionHandler for Big {
    fn mailbox_status(&mut self, _state: &mut dyn MailboxStatusState, _mailbox: &dyn Mailbox) {
        unreachable!()
    }
    fn list(&mut self, state: &mut dyn ListState, _mailbox: &dyn Mailbox, _n: u32) {
        let mut writer = state.begin_listing(LISTED);
        for number in 1..=LISTED {
            writer.message(number, 1000);
        }
        writer.end(Box::new(Big));
    }
    fn retrieve_message(&mut self, _state: &mut dyn RetrieveState, _mailbox: &dyn Mailbox, _n: u32) {
        unreachable!()
    }
    fn mark_deleted(&mut self, _state: &mut dyn MarkDeletedState, _mailbox: &mut dyn Mailbox, _n: u32) {
        unreachable!()
    }
    fn reset(&mut self, _state: &mut dyn ResetState, _mailbox: &mut dyn Mailbox) {
        unreachable!()
    }
    fn top(&mut self, _state: &mut dyn TopState, _mailbox: &dyn Mailbox, _n: u32, _lines: u32) {
        unreachable!()
    }
    fn uidl(&mut self, _state: &mut dyn UidlState, _mailbox: &dyn Mailbox, _n: u32) {
        unreachable!()
    }
    fn quit(&mut self, _state: &mut dyn UpdateState, _mailbox: &dyn Mailbox) {}
}

#[test]
fn a_listing_of_a_million_messages_is_sent_to_a_slow_client_as_there_is_room() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let factory = Arc::new(MaildirFactory::new(root.path()));
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let users = Arc::new(hopf_auth::PasswordStore::new().with_user("u", PASSWORD.as_str()));
    let config = Pop3Config::new("127.0.0.1:0".parse().unwrap(), "localhost", users, factory);
    let addr = Pop3Service::with_handler_factory(config, Arc::clone(&rt), Arc::new(BigFactory))
        .start()
        .unwrap();

    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    write!(writer, "USER u\r\nPASS {}\r\n", *PASSWORD).unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("+OK"), "{line}");

    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    writer.write_all(b"LIST\r\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("+OK"), "{line}");

    // Read slowly, to the terminating dot.
    let mut received = 0usize;
    let mut buf = vec![0u8; 16 * 1024];
    let mut tail = Vec::new();
    loop {
        let n = reader.read(&mut buf).expect("the listing stalled");
        assert!(n > 0, "closed after {received} bytes");
        received += n;
        tail.extend_from_slice(&buf[..n]);
        if tail.len() > 8 {
            tail.drain(..tail.len() - 8);
        }
        std::thread::sleep(Duration::from_millis(1));
        if tail.ends_with(b"\r\n.\r\n") {
            break;
        }
    }
    let growth = PEAK.load(Ordering::SeqCst).saturating_sub(base);
    eprintln!("LIST of {LISTED} messages ({} MiB): {} KiB growth", received >> 20, growth / 1024);
    // Every line is "<number> 1000\r\n"; the last line is the dot.
    let digits: usize = (1..=LISTED).map(|n| n.to_string().len()).sum();
    assert_eq!(received, digits + LISTED as usize * 7 + 3);
    // The listing is held as the numbers and sizes it was given (16 octets a
    // message), not as lines, and none of it is queued.
    assert!(growth < 40 * 1024 * 1024, "{} KiB of heap for {LISTED} messages", growth / 1024);

    writer.write_all(b"NOOP\r\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, "+OK\r\n");
}

// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! A message many times the size of the buffers, sent to a server that reads
//! slowly, or returned in a delivery status notification, holds no more heap
//! for being longer. The tests take turns, since they count every allocation
//! in this binary.
//!
//! Run with `cargo test -p hopf-smtp --features integration --test write_memory`.
#![cfg(feature = "integration")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hopf_core::{Runtime, RuntimeConfig};
use hopf_smtp::{
    DeliveryRequirements, DeliveryStatusNotification, DsnAction, DsnOriginal, DsnRecipientReport,
    DsnReturn, SmtpClient, SmtpSend,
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

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// A message of about 61 MiB, in lines of 80 bytes, some of them starting
/// with a dot (which is doubled on the wire).
fn write_message(path: &Path) -> usize {
    let mut file = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
    let mut total = 0;
    let head = b"From: a@example.com\r\nSubject: big\r\n\r\n";
    file.write_all(head).unwrap();
    total += head.len();
    for i in 0..800_000usize {
        let line = if i % 1000 == 0 { format!(".{:077}\r\n", i) } else { format!("{:078}\r\n", i) };
        file.write_all(line.as_bytes()).unwrap();
        total += line.len();
    }
    file.flush().unwrap();
    total
}

#[test]
fn a_large_message_is_sent_to_a_slow_server_in_constant_memory() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.eml");
    let total = write_message(&path);

    // A server that takes the message at about 16 MB a second.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = mpsc::channel();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::with_capacity(16 * 1024, stream);
        writer.write_all(b"220 slow.example ESMTP\r\n").unwrap();
        let mut line = String::new();
        let mut received = 0usize;
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap() == 0 {
                break;
            }
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("EHLO") {
                writer.write_all(b"250 slow.example\r\n").unwrap();
            } else if upper.starts_with("MAIL") || upper.starts_with("RCPT") {
                writer.write_all(b"250 OK\r\n").unwrap();
            } else if upper.starts_with("DATA") {
                writer.write_all(b"354 go\r\n").unwrap();
                let mut buf = vec![0u8; 16 * 1024];
                let mut tail: Vec<u8> = Vec::new();
                loop {
                    let n = reader.read(&mut buf).unwrap();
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
                writer.write_all(b"250 2.0.0 queued\r\n").unwrap();
            } else if upper.starts_with("QUIT") {
                writer.write_all(b"221 bye\r\n").unwrap();
                break;
            }
        }
        done_tx.send(received).unwrap();
    });

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let outcome = Arc::new(Mutex::new(None));
    let outcome2 = Arc::clone(&outcome);
    let send = SmtpSend::new("client.example")
        .mail_from("a@example.com")
        .rcpt_to("b@example.com")
        .message_file(&path)
        .on_complete(Box::new(move |ok| *outcome2.lock().unwrap() = Some(ok)));
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    SmtpClient::from_addr(addr).connect(&rt, Arc::new(send)).unwrap();

    let received = done_rx.recv_timeout(Duration::from_secs(60)).expect("the message was never taken");
    server.join().unwrap();
    let growth = PEAK.load(Ordering::SeqCst).saturating_sub(base);
    eprintln!("DATA of {} MiB: {} KiB growth", total >> 20, growth / 1024);
    // One dot in a thousand lines is doubled, and the terminator is added.
    assert_eq!(received, total + 800 + 3);
    for _ in 0..200 {
        if outcome.lock().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(*outcome.lock().unwrap(), Some(true));
    assert!(growth < 16 * 1024 * 1024, "{} KiB of heap for {} MiB", growth / 1024, total >> 20);
}

#[test]
fn a_notice_returning_a_large_message_in_full_is_written_in_constant_memory() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.eml");
    let total = write_message(&path);

    let dsn = DeliveryStatusNotification {
        reporting_mta: "mail.example".into(),
        reverse_path: Some(rmimeparser::EmailAddress::new(None, "alice", "example.com", true)),
        delivery: DeliveryRequirements { dsn_ret: Some(DsnReturn::Full), ..Default::default() },
        recipients: vec![DsnRecipientReport {
            final_recipient: "bob@example.com".into(),
            original_recipient: None,
            action: DsnAction::Failed,
            diagnostic: Some("mailbox full".into()),
        }],
        original_message: DsnOriginal::File(path.clone()),
    };
    let out = dir.path().join("notice.eml");
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    {
        let mut file = std::io::BufWriter::new(std::fs::File::create(&out).unwrap());
        assert!(dsn.render_to(&mut file).unwrap());
        file.flush().unwrap();
    }
    let growth = PEAK.load(Ordering::SeqCst).saturating_sub(base);
    let written = std::fs::metadata(&out).unwrap().len() as usize;
    eprintln!("notice of {} MiB: {} KiB growth", written >> 20, growth / 1024);
    assert!(written > total, "the whole message is returned");
    assert!(growth < 4 * 1024 * 1024, "{} KiB of heap for {} MiB", growth / 1024, total >> 20);
}

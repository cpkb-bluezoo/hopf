// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! A file many times the size of the buffers, sent to or taken from a client
//! that is slow, holds no more heap for being longer. The tests take turns,
//! since they count every allocation in this binary.
//!
//! Run with `cargo test -p hopf-ftp --features integration --test write_memory`.
#![cfg(feature = "integration")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use hopf_auth::crypto::generate_nonce_hex;
use hopf_core::{Runtime, RuntimeConfig};
use hopf_auth::PasswordTrustPolicy;
use hopf_ftp::{FtpClient, FtpConfig, FtpPut, FtpService};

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

/// Made afresh for each run: the server is given it and the client logs in
/// with it.
static PASSWORD: LazyLock<String> = LazyLock::new(|| generate_nonce_hex(16));

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

const SIZE: usize = 64 << 20;

fn start_server(root: &std::path::Path) -> (Arc<Runtime>, SocketAddr) {
    let policy = PasswordTrustPolicy::default().with_user("u", PASSWORD.as_str());
    let config = FtpConfig::new("127.0.0.1:0".parse().unwrap(), root, policy.shared());
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let bound = FtpService::new(config).start(Arc::clone(&rt)).unwrap();
    (rt, bound)
}

fn reply(ctrl: &mut TcpStream) -> String {
    let mut buf = [0u8; 4096];
    let n = ctrl.read(&mut buf).unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn command(ctrl: &mut TcpStream, cmd: &str) -> String {
    ctrl.write_all(cmd.as_bytes()).unwrap();
    reply(ctrl)
}

/// Logs in, selects TYPE I and opens a passive data connection.
fn session(bound: SocketAddr) -> (TcpStream, TcpStream) {
    let mut ctrl = TcpStream::connect(bound).unwrap();
    ctrl.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let _ = reply(&mut ctrl);
    let r = command(&mut ctrl, "USER u\r\n");
    assert!(r.starts_with("331") || r.starts_with("230"), "{r}");
    if r.starts_with("331") {
        let r = command(&mut ctrl, &format!("PASS {}\r\n", *PASSWORD));
        assert!(r.starts_with("230"), "{r}");
    }
    assert!(command(&mut ctrl, "TYPE I\r\n").starts_with("200"));
    let r = command(&mut ctrl, "PASV\r\n");
    let n: Vec<u16> = r[r.find('(').unwrap() + 1..r.find(')').unwrap()]
        .split(',')
        .map(|n| n.parse().unwrap())
        .collect();
    let data = TcpStream::connect(("127.0.0.1", n[4] * 256 + n[5])).unwrap();
    data.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    (ctrl, data)
}

#[test]
fn a_large_file_is_sent_to_a_slow_client_in_constant_memory() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    {
        let mut file = std::io::BufWriter::new(std::fs::File::create(dir.path().join("big.bin")).unwrap());
        let block = vec![b'x'; 1 << 20];
        for _ in 0..SIZE >> 20 {
            file.write_all(&block).unwrap();
        }
    }
    let (_rt, bound) = start_server(dir.path());
    let (mut ctrl, mut data) = session(bound);

    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    ctrl.write_all(b"RETR big.bin\r\n").unwrap();
    // Read slowly, to the end: about 16 MB a second, far slower than the disk.
    let mut received = 0usize;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = data.read(&mut buf).expect("the file stalled");
        if n == 0 {
            break;
        }
        received += n;
        std::thread::sleep(Duration::from_millis(1));
    }
    let growth = PEAK.load(Ordering::SeqCst).saturating_sub(base);
    eprintln!("RETR of {} MiB: {} KiB growth", SIZE >> 20, growth / 1024);
    assert_eq!(received, SIZE);
    assert!(growth < 16 * 1024 * 1024, "{} KiB of heap for {} MiB", growth / 1024, SIZE >> 20);

    let mut got = String::new();
    while !got.contains("226") {
        got.push_str(&reply(&mut ctrl));
    }
}

/// A server that takes an upload slowly (about 16 MB a second) and says how
/// much arrived.
fn slow_server() -> (SocketAddr, std::sync::mpsc::Receiver<usize>) {
    use std::io::BufRead;
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (got, arrived) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut ctrl, _) = listener.accept().unwrap();
        let mut lines = std::io::BufReader::new(ctrl.try_clone().unwrap()).lines();
        let mut passive = None;
        ctrl.write_all(b"220 slow\r\n").unwrap();
        while let Some(Ok(line)) = lines.next() {
            let verb = line.split(' ').next().unwrap_or("").to_ascii_uppercase();
            let answer = match verb.as_str() {
                "USER" => "331 password\r\n".to_string(),
                "PASS" => "230 in\r\n".to_string(),
                "PASV" => {
                    let data = TcpListener::bind("127.0.0.1:0").unwrap();
                    let port = data.local_addr().unwrap().port();
                    passive = Some(data);
                    format!("227 Entering Passive Mode (127,0,0,1,{},{})\r\n", port >> 8, port & 0xff)
                }
                "STOR" => {
                    let (mut data, _) = passive.take().unwrap().accept().unwrap();
                    ctrl.write_all(b"150 go\r\n").unwrap();
                    let mut received = 0usize;
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        let n = data.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        received += n;
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    got.send(received).unwrap();
                    "226 done\r\n".to_string()
                }
                "QUIT" => "221 bye\r\n".to_string(),
                _ => "200 ok\r\n".to_string(),
            };
            if ctrl.write_all(answer.as_bytes()).is_err() {
                break;
            }
        }
    });
    (addr, arrived)
}

/// `left` octets of `u`, made as they are read.
struct Generated {
    left: usize,
}

impl Read for Generated {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.left.min(buf.len());
        buf[..n].fill(b'u');
        self.left -= n;
        Ok(n)
    }
}

#[test]
fn a_large_upload_to_a_slow_server_is_sent_in_constant_memory() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let (addr, arrived) = slow_server();
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let (done, result) = std::sync::mpsc::channel();
    let put = FtpPut::new("big.bin", Box::new(Generated { left: SIZE }), move |r| {
        done.send(r).unwrap();
    });

    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    FtpClient::new(addr.ip().to_string())
        .port(addr.port())
        .credentials("u", "p")
        .prefer_epsv(false)
        .connect(&rt, Box::new(put))
        .unwrap();
    let result = result.recv_timeout(Duration::from_secs(60)).expect("the upload never ended");
    let growth = PEAK.load(Ordering::SeqCst).saturating_sub(base);
    eprintln!("STOR of {} MiB: {} KiB growth", SIZE >> 20, growth / 1024);
    result.expect("the upload failed");
    assert_eq!(arrived.recv_timeout(Duration::from_secs(10)).unwrap(), SIZE);
    assert!(growth < 16 * 1024 * 1024, "{} KiB of heap for {} MiB", growth / 1024, SIZE >> 20);
}

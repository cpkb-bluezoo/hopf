// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! A message many times the size of the buffers, written to a peer slower
//! than the source, holds no more heap for being longer: a response from a
//! server and a request from a client, on each HTTP version. The test has this binary
//! to itself, since it counts every allocation in it.
//!
//! Run with `cargo test -p hopf-http --features integration --test write_memory`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hopf_core::{Bytes, ProtocolHandler, Runtime, RuntimeConfig, TcpListenerConfig};
use hopf_http::{
    connect_http, ClientWritableCallback, CleartextHttpEndpoint, ClientHandler, DialSettings, HttpClientTimeouts, ClientHandlerFactory, ClientWriter, ContentEncodingServerFactory, H1Endpoint, Headers, HttpLimits, ServerContentEncodingPolicy,
    ServerHandler, ServerHandlerFactory, ServerWriter,
};

/// The tests count every allocation in the binary, so they take turns.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn alone() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
}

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

static TOTAL_BYTES: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

/// 64 MiB, or what `WRITE_MEMORY_MIB` says, for trying other sizes.
fn total() -> u64 {
    *TOTAL_BYTES.get_or_init(|| {
        let mib = std::env::var("WRITE_MEMORY_MIB").ok().and_then(|v| v.parse().ok()).unwrap_or(64);
        mib * 1024 * 1024
    })
}
const BLOCK: u64 = 16 * 1024;
const PAUSE_EVERY: usize = 64 * 1024;
/// How long a handler that pauses the body keeps it paused: long enough for
/// a peer that was not held back to send several MiB.
const PAUSED_FOR: Duration = Duration::from_millis(5);

/// A block that does not compress: what a pseudo-random generator makes of
/// `seed`.
fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Writes `left` more bytes in blocks, a block at a time, waiting for room
/// whenever the writer takes only part of one.
fn send_some(response: &mut dyn ServerWriter, mut left: u64, mut block: Bytes, random: bool) {
    loop {
        if block.is_empty() {
            if left == 0 {
                response.end_message();
                return;
            }
            let n = left.min(BLOCK);
            left -= n;
            block = if random {
                Bytes::from(noise(left, n as usize))
            } else {
                Bytes::from(vec![7u8; n as usize])
            };
        }
        response.body_content(&mut block);
        if !block.is_empty() {
            response.on_writable(Box::new(move |response| send_some(response, left, block, random)));
            return;
        }
    }
}

struct Big {
    sized: bool,
    random: bool,
}

impl ServerHandler for Big {
    fn headers(&mut self, response: &mut dyn ServerWriter, _headers: &Headers) {
        let mut h = Headers::new();
        h.status(200);
        if self.random {
            h.set("content-type", "text/plain");
        }
        if self.sized {
            h.set("content-length", total().to_string());
        }
        response.headers(h);
        send_some(response, total(), Bytes::new(), self.random);
    }
    fn request_complete(&mut self, _response: &mut dyn ServerWriter) {}
}

struct BigFactory {
    sized: bool,
    random: bool,
}

impl ServerHandlerFactory for BigFactory {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(Big { sized: self.sized, random: self.random })
    }
}

/// Reads a whole response, a little slower than the server can send it.
/// Returns the bytes read and the last five of them.
fn slow_get(addr: std::net::SocketAddr, extra: &str) -> (u64, Vec<u8>, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .write_all(format!("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{extra}\r\n").as_bytes())
        .unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut buf = vec![0u8; 64 * 1024];
    let mut count = 0usize;
    let mut tail = Vec::new();
    let mut head = Vec::new();
    loop {
        let n = match stream.read(&mut buf) {
            Ok(n) => n,
            Err(e) => panic!("read failed after {count} bytes: {e}"),
        };
        if n == 0 {
            break;
        }
        if (count + n) / PAUSE_EVERY != count / PAUSE_EVERY {
            std::thread::sleep(Duration::from_millis(1));
        }
        if head.len() < 512 {
            head.extend_from_slice(&buf[..n.min(512)]);
        }
        count += n;
        tail.extend_from_slice(&buf[..n]);
        let keep = tail.len().saturating_sub(5);
        tail.drain(..keep);
    }
    (count as u64, tail, String::from_utf8_lossy(&head).into_owned())
}

#[test]
fn http1_response_heap_does_not_grow_with_its_size() {
    let _alone = alone();
    let rt = Runtime::start(RuntimeConfig { worker_threads: 2, ..Default::default() }).unwrap();
    for sized in [true, false] {
        let factory: Arc<dyn ServerHandlerFactory> = Arc::new(BigFactory { sized, random: false });
        let listener = TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(H1Endpoint::server(Arc::clone(&factory), HttpLimits::default(), false))
                as Box<dyn ProtocolHandler>
        });
        let (addr, _) = rt.add_tcp_listener(listener).unwrap();

        let before = LIVE.load(Ordering::SeqCst);
        PEAK.store(before, Ordering::SeqCst);
        let (count, tail, _) = slow_get(addr, "");
        let grown = PEAK.load(Ordering::SeqCst).saturating_sub(before);
        println!("sized={sized}: {count} bytes, peak heap growth {} KiB", grown / 1024);

        // Headers, and for a chunked body the chunk framing, come on top.
        assert!(count > total(), "sized={sized}: only {count} bytes arrived");
        assert!(count < total() + total() / 100, "sized={sized}: {count} bytes");
        if !sized {
            assert_eq!(tail, b"0\r\n\r\n", "sized={sized}: the final chunk");
        }
        assert!(
            grown < 8 * 1024 * 1024,
            "sized={sized}: {} KiB of heap for {} KiB sent",
            grown / 1024,
            total() / 1024
        );
    }
    rt.shutdown();
}

/// The same through the content-coding wrapper, which holds a block of
/// output of its own: data that does not compress, so that what is read is
/// about what is sent, and the coder has real work to hold back on.
#[test]
fn compressed_http1_response_heap_does_not_grow_with_its_size() {
    let _alone = alone();
    let rt = Runtime::start(RuntimeConfig { worker_threads: 2, ..Default::default() }).unwrap();
    let limits = HttpLimits::default();
    let inner: Arc<dyn ServerHandlerFactory> = Arc::new(BigFactory { sized: false, random: true });
    let factory: Arc<dyn ServerHandlerFactory> =
        Arc::new(ContentEncodingServerFactory::new(inner, ServerContentEncodingPolicy::new(&limits)));
    let listener = TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
        Box::new(H1Endpoint::server(Arc::clone(&factory), limits, false)) as Box<dyn ProtocolHandler>
    });
    let (addr, _) = rt.add_tcp_listener(listener).unwrap();

    let before = LIVE.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    let (count, tail, head) = slow_get(addr, "Accept-Encoding: gzip\r\n");
    let grown = PEAK.load(Ordering::SeqCst).saturating_sub(before);
    println!("compressed: {count} bytes, peak heap growth {} KiB", grown / 1024);

    assert!(head.to_ascii_lowercase().contains("content-encoding: gzip"), "{head}");
    assert!(count > total() / 2, "only {count} bytes arrived");
    assert_eq!(tail, b"0\r\n\r\n", "the final chunk");
    assert!(
        grown < 8 * 1024 * 1024,
        "{} KiB of heap for {} KiB sent",
        grown / 1024,
        total() / 1024
    );
    rt.shutdown();
}

// ---------------------------------------------------------------------------
// HTTP/2
// ---------------------------------------------------------------------------

fn h2_frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(9 + payload.len());
    f.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    f.push(ty);
    f.push(flags);
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Reads one response over HTTP/2 with prior knowledge, a little slower than
/// the server can send it, giving the window back as it goes. Returns the
/// number of body bytes and the length of the longest DATA frame.
fn slow_h2_get(addr: std::net::SocketAddr) -> (u64, usize) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    hello.extend(h2_frame(0x4, 0, 0, &[]));
    // :method GET, :scheme http, :path /, :authority localhost.
    let mut block = vec![0x82, 0x86, 0x84, 0x41, 9];
    block.extend_from_slice(b"localhost");
    hello.extend(h2_frame(0x1, 0x4 | 0x1, 1, &block));
    stream.write_all(&hello).unwrap();

    let mut buf = vec![0u8; 64 * 1024];
    let mut have = 0usize;
    let mut count = 0u64;
    let mut longest = 0usize;
    let mut owed = 0u32;
    let mut since_pause = 0usize;
    loop {
        // A whole frame, or a read for more of it.
        if have >= 9 {
            let len = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]) as usize;
            if have >= 9 + len {
                let (ty, flags) = (buf[3], buf[4]);
                let id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
                match ty {
                    0x0 => {
                        count += len as u64;
                        longest = longest.max(len);
                        owed += len as u32;
                        since_pause += len;
                        if owed >= 32 * 1024 {
                            let inc = owed.to_be_bytes();
                            let mut out = h2_frame(0x8, 0, 0, &inc);
                            out.extend(h2_frame(0x8, 0, 1, &inc));
                            stream.write_all(&out).unwrap();
                            owed = 0;
                        }
                        if since_pause >= PAUSE_EVERY {
                            since_pause = 0;
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        if flags & 0x1 != 0 && id == 1 {
                            return (count, longest);
                        }
                    }
                    0x4 if flags & 0x1 == 0 => {
                        stream.write_all(&h2_frame(0x4, 0x1, 0, &[])).unwrap();
                    }
                    0x7 => panic!("GOAWAY after {count} bytes"),
                    0x3 => panic!("RST_STREAM after {count} bytes"),
                    _ => {}
                }
                buf.copy_within(9 + len.., 0);
                have -= 9 + len;
                continue;
            }
        }
        let n = match stream.read(&mut buf[have..]) {
            Ok(0) => panic!("closed after {count} bytes"),
            Ok(n) => n,
            Err(e) => panic!("read failed after {count} bytes: {e}"),
        };
        have += n;
    }
}

#[test]
fn http2_response_heap_does_not_grow_with_its_size() {
    let _alone = alone();
    let rt = Runtime::start(RuntimeConfig { worker_threads: 2, ..Default::default() }).unwrap();
    let factory: Arc<dyn ServerHandlerFactory> = Arc::new(BigFactory { sized: true, random: false });
    let listener = TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
        Box::new(CleartextHttpEndpoint::new(Arc::clone(&factory), HttpLimits::default()))
            as Box<dyn ProtocolHandler>
    });
    let (addr, _) = rt.add_tcp_listener(listener).unwrap();

    let before = LIVE.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    let (count, longest) = slow_h2_get(addr);
    let grown = PEAK.load(Ordering::SeqCst).saturating_sub(before);
    println!("h2: {count} bytes, longest DATA frame {longest}, peak heap growth {} KiB", grown / 1024);

    assert_eq!(count, total());
    assert!(
        grown < 8 * 1024 * 1024,
        "{} KiB of heap for {} KiB sent",
        grown / 1024,
        total() / 1024
    );
    rt.shutdown();
}

// ---------------------------------------------------------------------------
// HTTP/3
// ---------------------------------------------------------------------------

/// Counts the response body, reading a little slower than the server can
/// send it.
struct SlowReader {
    seen: Arc<std::sync::Mutex<(u64, bool)>>,
    since_pause: usize,
    /// Hold the response body back with `pause_body` instead of sleeping:
    /// the transport's flow control must then hold the server back.
    pause: bool,
    handle: Option<hopf_http::ClientRequestHandle>,
}

impl ClientHandler for SlowReader {
    fn start(&mut self, request: &mut dyn ClientWriter) {
        let mut h = Headers::new();
        h.set(":method", "GET");
        h.set(":path", "/");
        h.set("host", "localhost");
        request.headers(h);
        request.end_message();
        self.handle = Some(request.request_handle());
    }
    fn response_headers(&mut self, _: &mut dyn ClientWriter, _: &Headers) {}
    fn response_body_content(&mut self, request: &mut dyn ClientWriter, data: &[u8]) {
        self.seen.lock().unwrap().0 += data.len() as u64;
        self.since_pause += data.len();
        if self.since_pause >= PAUSE_EVERY {
            self.since_pause = 0;
            if self.pause {
                request.pause_body();
                if let Some(handle) = self.handle.clone() {
                    std::thread::spawn(move || {
                        std::thread::sleep(PAUSED_FOR);
                        handle.resume_body();
                    });
                }
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    fn response_complete(&mut self, _: &mut dyn ClientWriter) {
        self.seen.lock().unwrap().1 = true;
    }
}

struct SlowReaderFactory(Arc<std::sync::Mutex<(u64, bool)>>, bool);

impl ClientHandlerFactory for SlowReaderFactory {
    fn create_handler(&self) -> Box<dyn ClientHandler> {
        Box::new(SlowReader { seen: Arc::clone(&self.0), since_pause: 0, pause: self.1, handle: None })
    }
}

#[test]
fn http3_response_heap_does_not_grow_with_its_size() {
    let _alone = alone();
    use hopf_http::{connect_h3, listen_h3};
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};

    let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let server = listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(BigFactory { sized: false, random: false }),
        HttpLimits::default(),
    )
    .unwrap();

    let seen = Arc::new(std::sync::Mutex::new((0u64, false)));
    let before = LIVE.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    let _client = connect_h3(
        server.local_addr,
        client_cfg,
        "localhost",
        Arc::new(SlowReaderFactory(Arc::clone(&seen), false)),
        HttpLimits::default(),
    )
    .unwrap();
    for _ in 0..1200 {
        if seen.lock().unwrap().1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let (count, done) = *seen.lock().unwrap();
    let grown = PEAK.load(Ordering::SeqCst).saturating_sub(before);
    println!("h3: {count} bytes, peak heap growth {} KiB", grown / 1024);

    assert!(done, "only {count} bytes arrived");
    assert_eq!(count, total());
    // What QUIC itself keeps for the packets in flight grows with the
    // connection's windows and levels off with them (3.5 MiB for 16 MiB sent,
    // 13 MiB for 700 MiB), so the bound is the windows' and not the size's.
    assert!(
        grown < 24 * 1024 * 1024,
        "{} KiB of heap for {} KiB sent",
        grown / 1024,
        total() / 1024
    );
    server.shutdown();
}


// ---------------------------------------------------------------------------
// Requests: a client writing a body to a slow server
// ---------------------------------------------------------------------------

/// What a server that reads its request slowly has seen of it.
#[derive(Default)]
struct Received {
    bytes: u64,
    status_sent: bool,
}

/// Reads the request body a little slower than the client can send it, and
/// answers once it has all of it. The reactor's thread sleeps, so the
/// transport's own flow control is what holds the client back.
struct SlowSink {
    seen: Arc<std::sync::Mutex<Received>>,
    since_pause: usize,
    /// Hold the request body back with `pause_body` instead of sleeping:
    /// the transport's flow control must then hold the client back.
    pause: bool,
}

impl ServerHandler for SlowSink {
    fn headers(&mut self, _response: &mut dyn ServerWriter, _headers: &Headers) {}
    fn request_body_content(&mut self, response: &mut dyn ServerWriter, data: &[u8]) {
        self.seen.lock().unwrap().bytes += data.len() as u64;
        self.since_pause += data.len();
        if self.since_pause >= PAUSE_EVERY {
            self.since_pause = 0;
            if self.pause {
                response.pause_body();
                let handle = response.response_handle();
                std::thread::spawn(move || {
                    std::thread::sleep(PAUSED_FOR);
                    handle.resume_body();
                });
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    fn request_complete(&mut self, response: &mut dyn ServerWriter) {
        let mut h = Headers::new();
        h.status(200);
        h.set("content-length", "0");
        response.headers(h);
        response.end_message();
        self.seen.lock().unwrap().status_sent = true;
    }
}

struct SlowSinkFactory(Arc<std::sync::Mutex<Received>>, bool);

impl ServerHandlerFactory for SlowSinkFactory {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(SlowSink { seen: Arc::clone(&self.0), since_pause: 0, pause: self.1 })
    }
}

/// Writes `left` more bytes of one shared block, waiting for room whenever
/// the writer takes only part of one. The block is never copied, so the
/// source holds no memory of its own.
fn send_up(request: &mut dyn ClientWriter, mut left: u64, mut block: Bytes, pattern: Bytes) {
    loop {
        if block.is_empty() {
            if left == 0 {
                request.end_message();
                return;
            }
            let n = left.min(pattern.len() as u64) as usize;
            left -= n as u64;
            block = pattern.slice(..n);
        }
        request.body_content(&mut block);
        if !block.is_empty() {
            let callback: ClientWritableCallback =
                Box::new(move |request| send_up(request, left, block, pattern));
            request.on_writable(callback);
            return;
        }
    }
}

/// How a client upload ended.
#[derive(Default)]
struct Outcome {
    status: u16,
    done: bool,
    failed: Option<String>,
}

struct Upload {
    out: Arc<std::sync::Mutex<Outcome>>,
    sized: bool,
}

impl ClientHandler for Upload {
    fn start(&mut self, request: &mut dyn ClientWriter) {
        let mut h = Headers::new();
        h.set(":method", "POST");
        h.set(":path", "/");
        h.set("host", "localhost");
        if self.sized {
            h.set("content-length", total().to_string());
        } else {
            h.set("transfer-encoding", "chunked");
        }
        request.headers(h);
        request.start_request_body();
        send_up(request, total(), Bytes::new(), Bytes::from(vec![7u8; BLOCK as usize]));
    }
    fn response_headers(&mut self, _: &mut dyn ClientWriter, headers: &Headers) {
        self.out.lock().unwrap().status = headers.status_code();
    }
    fn response_complete(&mut self, _: &mut dyn ClientWriter) {
        self.out.lock().unwrap().done = true;
    }
    fn request_failed(&mut self, _: &mut dyn ClientWriter, err: &std::io::Error) {
        let mut out = self.out.lock().unwrap();
        out.failed = Some(err.to_string());
        out.done = true;
    }
}

struct UploadFactory {
    out: Arc<std::sync::Mutex<Outcome>>,
    sized: bool,
}

impl ClientHandlerFactory for UploadFactory {
    fn create_handler(&self) -> Box<dyn ClientHandler> {
        Box::new(Upload { out: Arc::clone(&self.out), sized: self.sized })
    }
}

/// A server that takes a request of any size.
fn upload_limits() -> HttpLimits {
    HttpLimits { max_request_body: usize::MAX, ..HttpLimits::default() }
}

fn wait_for(out: &Arc<std::sync::Mutex<Outcome>>, seconds: u64) {
    for _ in 0..seconds * 20 {
        if out.lock().unwrap().done {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One upload over cleartext HTTP/1.1 or HTTP/2 to a server that reads it
/// slowly. Returns the bytes the server saw and the heap the transfer grew.
fn upload_over_tcp(http2: bool, sized: bool, pause: bool) -> (u64, u64, Outcome) {
    let rt = Arc::new(Runtime::start(RuntimeConfig { worker_threads: 2, ..Default::default() }).unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Received::default()));
    let server: Arc<dyn ServerHandlerFactory> = Arc::new(SlowSinkFactory(Arc::clone(&seen), pause));
    let listener = TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
        Box::new(CleartextHttpEndpoint::new(Arc::clone(&server), upload_limits()))
            as Box<dyn ProtocolHandler>
    });
    let (addr, _) = rt.add_tcp_listener(listener).unwrap();

    let out = Arc::new(std::sync::Mutex::new(Outcome::default()));
    let before = LIVE.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    connect_http(
        &rt,
        &addr.ip().to_string(),
        addr.port(),
        Arc::new(UploadFactory { out: Arc::clone(&out), sized }),
        http2,
        DialSettings {
            limits: HttpLimits::default(),
            timeouts: HttpClientTimeouts::default(),
            resolver: None,
        },
    )
    .unwrap();
    wait_for(&out, 60);
    let grown = PEAK.load(Ordering::SeqCst).saturating_sub(before);
    let bytes = seen.lock().unwrap().bytes;
    let outcome = std::mem::take(&mut *out.lock().unwrap());
    if let Ok(rt) = Arc::try_unwrap(rt) {
        rt.shutdown();
    }
    (bytes, grown as u64, outcome)
}

#[test]
fn http1_request_heap_does_not_grow_with_its_size() {
    let _alone = alone();
    for sized in [true, false] {
        let (bytes, grown, outcome) = upload_over_tcp(false, sized, false);
        println!("h1 request sized={sized}: {bytes} bytes, peak heap growth {} KiB", grown / 1024);
        assert!(outcome.done && outcome.failed.is_none(), "sized={sized}: {:?}", outcome.failed);
        assert_eq!(outcome.status, 200, "sized={sized}");
        assert_eq!(bytes, total(), "sized={sized}");
        assert!(
            grown < 8 * 1024 * 1024,
            "sized={sized}: {} KiB of heap for {} KiB sent",
            grown / 1024,
            total() / 1024
        );
    }
}

#[test]
fn http2_request_heap_does_not_grow_with_its_size() {
    let _alone = alone();
    let (bytes, grown, outcome) = upload_over_tcp(true, false, false);
    println!("h2 request: {bytes} bytes, peak heap growth {} KiB", grown / 1024);
    assert!(outcome.done && outcome.failed.is_none(), "{:?}", outcome.failed);
    assert_eq!(outcome.status, 200);
    assert_eq!(bytes, total());
    assert!(
        grown < 8 * 1024 * 1024,
        "{} KiB of heap for {} KiB sent",
        grown / 1024,
        total() / 1024
    );
}

#[test]
fn http3_request_heap_does_not_grow_with_its_size() {
    use hopf_http::{connect_h3, listen_h3};
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};
    let _alone = alone();

    let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Received::default()));
    let server = listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(SlowSinkFactory(Arc::clone(&seen), false)),
        upload_limits(),
    )
    .unwrap();

    let out = Arc::new(std::sync::Mutex::new(Outcome::default()));
    let before = LIVE.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    let _client = connect_h3(
        server.local_addr,
        client_cfg,
        "localhost",
        Arc::new(UploadFactory { out: Arc::clone(&out), sized: false }),
        HttpLimits::default(),
    )
    .unwrap();
    wait_for(&out, 60);
    let grown = PEAK.load(Ordering::SeqCst).saturating_sub(before);
    let bytes = seen.lock().unwrap().bytes;
    println!("h3 request: {bytes} bytes, peak heap growth {} KiB", grown / 1024);

    let o = out.lock().unwrap();
    assert!(o.done && o.failed.is_none(), "after {bytes} bytes: {:?}", o.failed);
    assert_eq!(o.status, 200);
    assert_eq!(bytes, total());
    // As for the response: what QUIC keeps for the packets in flight follows
    // the connection's windows, not the size.
    assert!(
        grown < 24 * 1024 * 1024,
        "{} KiB of heap for {} KiB sent",
        grown / 1024,
        total() / 1024
    );
    drop(o);
    server.shutdown();
}

// ---------------------------------------------------------------------------
// Holding the body back: pause_body must reach the peer through flow control
// ---------------------------------------------------------------------------

/// The same uploads, to a server that holds the request body back with
/// `pause_body` and lets it go from another thread. Nothing then reads the
/// body for a while, so what holds the client back is the transport's flow
/// control: HTTP/2 must not open the stream's window again, and HTTP/3 must
/// stop reading the QUIC stream.
#[test]
fn http1_paused_request_heap_does_not_grow_with_its_size() {
    let _alone = alone();
    let (bytes, grown, outcome) = upload_over_tcp(false, false, true);
    println!("h1 paused request: {bytes} bytes, peak heap growth {} KiB", grown / 1024);
    assert!(outcome.done && outcome.failed.is_none(), "{:?}", outcome.failed);
    assert_eq!(bytes, total());
    assert!(grown < 8 * 1024 * 1024, "{} KiB of heap for {} KiB sent", grown / 1024, total() / 1024);
}

#[test]
fn http2_paused_request_heap_does_not_grow_with_its_size() {
    let _alone = alone();
    let (bytes, grown, outcome) = upload_over_tcp(true, false, true);
    println!("h2 paused request: {bytes} bytes, peak heap growth {} KiB", grown / 1024);
    assert!(outcome.done && outcome.failed.is_none(), "{:?}", outcome.failed);
    assert_eq!(bytes, total());
    assert!(grown < 8 * 1024 * 1024, "{} KiB of heap for {} KiB sent", grown / 1024, total() / 1024);
}

#[test]
fn http3_paused_request_heap_does_not_grow_with_its_size() {
    use hopf_http::{connect_h3, listen_h3};
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};
    let _alone = alone();

    let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Received::default()));
    let server = listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(SlowSinkFactory(Arc::clone(&seen), true)),
        upload_limits(),
    )
    .unwrap();
    let out = Arc::new(std::sync::Mutex::new(Outcome::default()));
    let before = LIVE.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    let _client = connect_h3(
        server.local_addr,
        client_cfg,
        "localhost",
        Arc::new(UploadFactory { out: Arc::clone(&out), sized: false }),
        HttpLimits::default(),
    )
    .unwrap();
    wait_for(&out, 60);
    let grown = PEAK.load(Ordering::SeqCst).saturating_sub(before);
    let bytes = seen.lock().unwrap().bytes;
    println!("h3 paused request: {bytes} bytes, peak heap growth {} KiB", grown / 1024);
    let o = out.lock().unwrap();
    assert!(o.done && o.failed.is_none(), "after {bytes} bytes: {:?}", o.failed);
    assert_eq!(bytes, total());
    assert!(grown < 24 * 1024 * 1024, "{} KiB of heap for {} KiB sent", grown / 1024, total() / 1024);
    drop(o);
    server.shutdown();
}

/// One download over cleartext HTTP/1.1 or HTTP/2 to a client that holds the
/// response body back with `pause_body`. Returns the bytes it saw and the heap
/// the transfer grew.
fn paused_download_over_tcp(http2: bool) -> (u64, bool, u64) {
    let rt = Arc::new(Runtime::start(RuntimeConfig { worker_threads: 2, ..Default::default() }).unwrap());
    let server: Arc<dyn ServerHandlerFactory> = Arc::new(BigFactory { sized: false, random: false });
    let listener = TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
        Box::new(CleartextHttpEndpoint::new(Arc::clone(&server), HttpLimits::default()))
            as Box<dyn ProtocolHandler>
    });
    let (addr, _) = rt.add_tcp_listener(listener).unwrap();

    let seen = Arc::new(std::sync::Mutex::new((0u64, false)));
    let before = LIVE.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    connect_http(
        &rt,
        &addr.ip().to_string(),
        addr.port(),
        Arc::new(SlowReaderFactory(Arc::clone(&seen), true)),
        http2,
        DialSettings {
            limits: HttpLimits::default(),
            timeouts: HttpClientTimeouts::default(),
            resolver: None,
        },
    )
    .unwrap();
    for _ in 0..1200 {
        if seen.lock().unwrap().1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let grown = PEAK.load(Ordering::SeqCst).saturating_sub(before);
    let (count, done) = *seen.lock().unwrap();
    if let Ok(rt) = Arc::try_unwrap(rt) {
        rt.shutdown();
    }
    (count, done, grown as u64)
}

#[test]
fn http1_paused_response_heap_does_not_grow_with_its_size() {
    let _alone = alone();
    let (count, done, grown) = paused_download_over_tcp(false);
    println!("h1 paused response: {count} bytes, peak heap growth {} KiB", grown / 1024);
    assert!(done, "only {count} bytes arrived");
    assert_eq!(count, total());
    assert!(grown < 8 * 1024 * 1024, "{} KiB of heap for {} KiB sent", grown / 1024, total() / 1024);
}

#[test]
fn http2_paused_response_heap_does_not_grow_with_its_size() {
    let _alone = alone();
    let (count, done, grown) = paused_download_over_tcp(true);
    println!("h2 paused response: {count} bytes, peak heap growth {} KiB", grown / 1024);
    assert!(done, "only {count} bytes arrived");
    assert_eq!(count, total());
    assert!(grown < 8 * 1024 * 1024, "{} KiB of heap for {} KiB sent", grown / 1024, total() / 1024);
}

#[test]
fn http3_paused_response_heap_does_not_grow_with_its_size() {
    use hopf_http::{connect_h3, listen_h3};
    use hopf_quic::{client_config_for_pem_bytes, server_config_self_signed, ALPN_H3};
    let _alone = alone();

    let (server_cfg, pem) = server_config_self_signed(&["localhost"], &[ALPN_H3]).unwrap();
    let client_cfg = client_config_for_pem_bytes(&pem, &[ALPN_H3]).unwrap();
    let server = listen_h3(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg,
        Arc::new(BigFactory { sized: false, random: false }),
        HttpLimits::default(),
    )
    .unwrap();
    let seen = Arc::new(std::sync::Mutex::new((0u64, false)));
    let before = LIVE.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    let _client = connect_h3(
        server.local_addr,
        client_cfg,
        "localhost",
        Arc::new(SlowReaderFactory(Arc::clone(&seen), true)),
        HttpLimits::default(),
    )
    .unwrap();
    for _ in 0..1200 {
        if seen.lock().unwrap().1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let (count, done) = *seen.lock().unwrap();
    let grown = PEAK.load(Ordering::SeqCst).saturating_sub(before);
    println!("h3 paused response: {count} bytes, peak heap growth {} KiB", grown / 1024);
    assert!(done, "only {count} bytes arrived");
    assert_eq!(count, total());
    assert!(grown < 24 * 1024 * 1024, "{} KiB of heap for {} KiB sent", grown / 1024, total() / 1024);
    server.shutdown();
}

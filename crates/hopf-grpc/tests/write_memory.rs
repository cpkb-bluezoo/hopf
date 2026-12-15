// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! A gRPC call that carries many times the size of the buffers, to or from
//! a peer slower than the sender, holds no more heap for being longer: a
//! server-streaming response and a client-streaming request. The test has
//! this binary to itself, since it counts every allocation in it.
//!
//! Run with `cargo test -p hopf-grpc --features integration --test write_memory`.
#![cfg(feature = "integration")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hopf_core::{ProtocolHandler, Runtime, RuntimeConfig, TcpListenerConfig};
use hopf_grpc::{
    GrpcCall, GrpcCallHandler, GrpcClient, GrpcClientCall, GrpcHandlerFactory, GrpcResponseHandler,
    GrpcService, ProtoFileParser, ProtoMessageHandler, ProtoParseError, ScalarValue,
};
use hopf_http::{
    connect_http, CleartextHttpEndpoint, ClientHandlerFactory, DialSettings, HttpClientTimeouts,
    HttpLimits, ServerHandlerFactory,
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

/// The tests count every allocation in the binary, so they take turns.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

const ECHO_PROTO: &str = include_str!("grpcio/echo.proto");
const TEXT: usize = 60 * 1000;
const MESSAGES: usize = 1100; // about 64 MiB

fn pause_sometimes(n: usize) {
    if n % 16 == 0 {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The request a server-streaming or client-streaming call reads: the text
/// is not kept.
#[derive(Default)]
struct Request {
    repeat: i32,
    length: usize,
}

/// Reads a message of the Echo service, to the field the call needs.
struct Reader {
    request: Request,
    /// Called with the whole message once it ends.
    on_end: Box<dyn FnMut(&Request) + Send>,
}

impl ProtoMessageHandler for Reader {
    fn start_message(&mut self, _type_name: &str) -> Result<(), ProtoParseError> {
        self.request = Request::default();
        Ok(())
    }
    fn end_message(&mut self) -> Result<(), ProtoParseError> {
        (self.on_end)(&self.request);
        Ok(())
    }
    fn field(&mut self, name: &str, value: ScalarValue) -> Result<(), ProtoParseError> {
        match (name, value) {
            ("repeat_count", ScalarValue::I32(n)) => self.request.repeat = n,
            ("message", ScalarValue::String(s)) => self.request.length = s.len(),
            _ => {}
        }
        Ok(())
    }
    fn start_field(&mut self, _name: &str, _type_name: &str) -> Result<(), ProtoParseError> {
        Ok(())
    }
    fn end_field(&mut self) -> Result<(), ProtoParseError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Server streaming: the server sends one message at a time, as there is room.
// ---------------------------------------------------------------------------

/// Sends one message, then waits for room before the next, so a message
/// is queued only when the one before it has gone.
fn send_next(call: GrpcCall, left: usize) {
    if left == 0 {
        call.close();
        return;
    }
    let mut message = call.open_message(None).unwrap();
    message.field("message", ScalarValue::String("x".repeat(TEXT))).unwrap();
    message.field("length", ScalarValue::I32(TEXT as i32)).unwrap();
    message.complete().unwrap();
    let again = call.clone();
    call.on_writable(move || send_next(again, left - 1));
}

struct Watch {
    reader: Reader,
}

impl ProtoMessageHandler for Watch {
    fn start_message(&mut self, t: &str) -> Result<(), ProtoParseError> {
        self.reader.start_message(t)
    }
    fn end_message(&mut self) -> Result<(), ProtoParseError> {
        self.reader.end_message()
    }
    fn field(&mut self, n: &str, v: ScalarValue) -> Result<(), ProtoParseError> {
        self.reader.field(n, v)
    }
    fn start_field(&mut self, n: &str, t: &str) -> Result<(), ProtoParseError> {
        self.reader.start_field(n, t)
    }
    fn end_field(&mut self) -> Result<(), ProtoParseError> {
        self.reader.end_field()
    }
}
impl GrpcCallHandler for Watch {}

/// `Collect`: counts the bytes of the messages it is sent, and answers with
/// the total.
struct Collect {
    call: GrpcCall,
    reader: Reader,
    total: Arc<AtomicUsize>,
}

impl ProtoMessageHandler for Collect {
    fn start_message(&mut self, t: &str) -> Result<(), ProtoParseError> {
        self.reader.start_message(t)
    }
    fn end_message(&mut self) -> Result<(), ProtoParseError> {
        self.reader.end_message()?;
        // A slow consumer.
        let n = self.total.load(Ordering::SeqCst) / TEXT;
        pause_sometimes(n);
        Ok(())
    }
    fn field(&mut self, n: &str, v: ScalarValue) -> Result<(), ProtoParseError> {
        self.reader.field(n, v)
    }
    fn start_field(&mut self, n: &str, t: &str) -> Result<(), ProtoParseError> {
        self.reader.start_field(n, t)
    }
    fn end_field(&mut self) -> Result<(), ProtoParseError> {
        self.reader.end_field()
    }
}
impl GrpcCallHandler for Collect {
    fn end_requests(&mut self) {
        let mut message = self.call.open_message(None).unwrap();
        message.field("message", ScalarValue::String("done".into())).unwrap();
        message.field("length", ScalarValue::I32(self.total.load(Ordering::SeqCst) as i32)).unwrap();
        message.complete().unwrap();
    }
}

struct Service {
    total: Arc<AtomicUsize>,
}

impl GrpcService for Service {
    fn start_unary_call(
        &self,
        _path: &str,
        _call: GrpcCall,
    ) -> Option<Box<dyn ProtoMessageHandler>> {
        None
    }

    fn streaming_supported(&self) -> bool {
        true
    }

    fn start_call(&self, path: &str, call: GrpcCall) -> Option<Box<dyn GrpcCallHandler>> {
        if path.ends_with("/Watch") {
            let c = call.clone();
            Some(Box::new(Watch {
                reader: Reader {
                    request: Request::default(),
                    on_end: Box::new(move |r| {
                        // The request says how many to send.
                        let count = r.repeat as usize;
                        let again = c.clone();
                        c.on_writable(move || send_next(again, count));
                    }),
                },
            }))
        } else if path.ends_with("/Collect") {
            let total = Arc::clone(&self.total);
            let counted = Arc::clone(&self.total);
            Some(Box::new(Collect {
                call,
                reader: Reader {
                    request: Request::default(),
                    on_end: Box::new(move |r| {
                        counted.fetch_add(r.length, Ordering::SeqCst);
                    }),
                },
                total,
            }))
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// The client's side of a call.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Outcome {
    messages: usize,
    bytes: usize,
    status: Option<i32>,
    errors: Vec<String>,
}

#[derive(Clone, Default)]
struct Shared(Arc<(Mutex<Outcome>, Condvar)>);

impl Shared {
    fn update(&self, f: impl FnOnce(&mut Outcome)) {
        let (lock, cond) = &*self.0;
        f(&mut lock.lock().unwrap());
        cond.notify_all();
    }

    fn finish(&self) -> Outcome {
        let (lock, cond) = &*self.0;
        let start = Instant::now();
        let mut outcome = lock.lock().unwrap();
        while outcome.status.is_none() {
            let left = Duration::from_secs(60)
                .checked_sub(start.elapsed())
                .expect("the call never finished");
            outcome = cond.wait_timeout(outcome, left).unwrap().0;
        }
        std::mem::take(&mut *outcome)
    }
}

/// Takes the messages a call answers with, slowly.
struct Recorder {
    shared: Shared,
    slow: bool,
}

struct Decoder {
    shared: Shared,
    slow: bool,
    length: usize,
}

impl GrpcResponseHandler for Recorder {
    fn start_message(&mut self, _type_name: Option<&str>) -> Option<Box<dyn ProtoMessageHandler>> {
        Some(Box::new(Decoder { shared: self.shared.clone(), slow: self.slow, length: 0 }))
    }
    fn on_error(&mut self, error: &str) {
        self.shared.update(|o| o.errors.push(error.to_string()));
    }
    fn on_complete(&mut self, status: i32, _message: &str) {
        self.shared.update(|o| o.status = Some(status));
    }
}

impl ProtoMessageHandler for Decoder {
    fn start_message(&mut self, _type_name: &str) -> Result<(), ProtoParseError> {
        self.length = 0;
        Ok(())
    }
    fn end_message(&mut self) -> Result<(), ProtoParseError> {
        let (length, n) = (self.length, {
            let mut count = 0;
            self.shared.update(|o| {
                o.messages += 1;
                count = o.messages;
            });
            count
        });
        self.shared.update(|o| o.bytes += length);
        if self.slow {
            pause_sometimes(n);
        }
        Ok(())
    }
    fn field(&mut self, name: &str, value: ScalarValue) -> Result<(), ProtoParseError> {
        if let ("message", ScalarValue::String(s)) = (name, value) {
            self.length = s.len();
        }
        Ok(())
    }
    fn start_field(&mut self, _name: &str, _type_name: &str) -> Result<(), ProtoParseError> {
        Ok(())
    }
    fn end_field(&mut self) -> Result<(), ProtoParseError> {
        Ok(())
    }
}

struct Fixture {
    rt: Arc<Runtime>,
    port: u16,
}

impl Fixture {
    fn start() -> Self {
        let proto = ProtoFileParser::parse(ECHO_PROTO).unwrap();
        let service = Arc::new(Service { total: Arc::new(AtomicUsize::new(0)) });
        let factory: Arc<dyn ServerHandlerFactory> = Arc::new(GrpcHandlerFactory::new(proto, service));
        let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
        let (addr, _) = rt
            .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
                Box::new(CleartextHttpEndpoint::new(
                    Arc::clone(&factory),
                    HttpLimits { max_request_body: usize::MAX, ..HttpLimits::default() },
                )) as Box<dyn ProtocolHandler>
            }))
            .unwrap();
        Fixture { rt, port: addr.port() }
    }

    fn client(&self) -> GrpcClient {
        GrpcClient::new(ProtoFileParser::parse(ECHO_PROTO).unwrap())
            .authority(format!("127.0.0.1:{}", self.port))
    }

    fn dial(&self, factory: impl ClientHandlerFactory + 'static) {
        connect_http(
            &self.rt,
            "127.0.0.1",
            self.port,
            Arc::new(factory),
            true,
            DialSettings {
                limits: HttpLimits::default(),
                timeouts: HttpClientTimeouts::default(),
                resolver: None,
            },
        )
        .unwrap();
    }
}

fn echo_request(message: &str, repeat_count: u32) -> Vec<u8> {
    fn varint(mut n: u64, out: &mut Vec<u8>) {
        while n >= 0x80 {
            out.push((n as u8 & 0x7F) | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
    }
    let mut out = Vec::new();
    if !message.is_empty() {
        out.push(0x0A);
        varint(message.len() as u64, &mut out);
        out.extend_from_slice(message.as_bytes());
    }
    if repeat_count != 0 {
        out.push(0x10);
        varint(u64::from(repeat_count), &mut out);
    }
    out
}

#[test]
fn a_server_stream_is_sent_one_message_at_a_time_in_constant_memory() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let f = Fixture::start();
    let shared = Shared::default();
    let (factory, call) = f
        .client()
        .streaming_call("/hopftest.Echo/Watch", Box::new(Recorder { shared: shared.clone(), slow: true }));
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    f.dial(factory);
    call.send(&echo_request("go", MESSAGES as u32));
    call.half_close();
    let out = shared.finish();
    let growth = PEAK.load(Ordering::SeqCst).saturating_sub(base);
    eprintln!("server stream: {} messages, {} KiB growth", out.messages, growth / 1024);
    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(out.status, Some(0));
    assert_eq!(out.messages, MESSAGES);
    assert_eq!(out.bytes, MESSAGES * TEXT);
    assert!(growth < 16 * 1024 * 1024, "{} KiB of heap for {} MiB", growth / 1024, out.bytes >> 20);
}

#[test]
fn a_client_stream_is_sent_one_message_at_a_time_in_constant_memory() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let f = Fixture::start();
    let shared = Shared::default();
    let (factory, call) = f
        .client()
        .streaming_call("/hopftest.Echo/Collect", Box::new(Recorder { shared: shared.clone(), slow: false }));
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);

    fn send_more(call: GrpcClientCall, left: usize) {
        if left == 0 {
            call.half_close();
            return;
        }
        call.send(&echo_request(&"y".repeat(TEXT), 0));
        let again = call.clone();
        call.on_writable(move || send_more(again, left - 1));
    }

    f.dial(factory);
    send_more(call, MESSAGES);
    let out = shared.finish();
    let growth = PEAK.load(Ordering::SeqCst).saturating_sub(base);
    eprintln!("client stream: {} KiB growth", growth / 1024);
    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(out.status, Some(0));
    assert_eq!(out.messages, 1);
    assert!(growth < 16 * 1024 * 1024, "{} KiB of heap for {} MiB", growth / 1024, (MESSAGES * TEXT) >> 20);
}

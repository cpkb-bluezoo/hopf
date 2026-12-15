// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! A message many times the size of the buffers, sent in parts to a peer
//! slower than the sender, holds no more heap for being longer. The test has
//! this binary to itself, since it counts every allocation in it.
//!
//! Run with `cargo test -p hopf-websocket --features integration --test write_memory`.
#![cfg(feature = "integration")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hopf_core::{Bytes, ConnHandle, ProtocolHandler, Runtime, RuntimeConfig, TcpListenerConfig};
use hopf_http::{CleartextHttpEndpoint, Headers, HttpLimits, ServerHandlerFactory};
use hopf_websocket::{
    WebSocketConfig, WebSocketFactory, WsEventHandler, WsEventHandlerFactory, WsSession,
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

const TOTAL: usize = 64 * 1024 * 1024;
const BLOCK: usize = 16 * 1024;

/// Sends one binary message of `TOTAL` bytes, a block at a time, whenever
/// the transport has room.
struct Big {
    left: usize,
    block: Bytes,
}

impl Big {
    fn send(&mut self, session: &mut WsSession<'_>) {
        loop {
            if self.block.is_empty() {
                if self.left == 0 {
                    return;
                }
                let n = self.left.min(BLOCK);
                self.left -= n;
                self.block = Bytes::from(vec![3u8; n]);
            }
            let fin = self.left == 0;
            session.send_binary_part(&mut self.block, fin);
            if !self.block.is_empty() {
                // Not taken: `writable` says when to go on.
                return;
            }
            if fin {
                return;
            }
        }
    }
}

impl WsEventHandler for Big {
    fn opened(&mut self, session: &mut WsSession<'_>, _conn: &ConnHandle) {
        self.send(session);
    }
    fn writable(&mut self, session: &mut WsSession<'_>) {
        self.send(session);
    }
}

struct BigFactory;

impl WsEventHandlerFactory for BigFactory {
    fn create(&self, _path: &str, _headers: &Headers, _conn: ConnHandle) -> Box<dyn WsEventHandler> {
        Box::new(Big { left: TOTAL, block: Bytes::new() })
    }
}

#[test]
fn a_long_message_is_sent_in_parts_in_constant_memory() {
    let factory = Arc::new(WebSocketFactory::new(BigFactory, WebSocketConfig::default()));
    let rt = Runtime::start(RuntimeConfig::default()).unwrap();
    let (addr, _) = rt
        .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
            Box::new(CleartextHttpEndpoint::new(
                Arc::clone(&factory) as Arc<dyn ServerHandlerFactory>,
                HttpLimits::default(),
            )) as Box<dyn ProtocolHandler>
        }))
        .unwrap();

    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    c.write_all(
        b"GET /big HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .unwrap();

    // Read slowly, and count the payload bytes in the frames.
    let mut buf = vec![0u8; 16 * 1024];
    let mut got = Vec::new();
    let mut payload = 0usize;
    let mut finished = false;
    let mut reads = 0u32;
    let mut head_done = false;
    while !finished {
        let n = c.read(&mut buf).expect("the message stalled");
        assert!(n > 0, "closed after {payload} bytes");
        got.extend_from_slice(&buf[..n]);
        if !head_done {
            let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            got.drain(..end + 4);
            head_done = true;
        }
        // Take whole frames off the front.
        loop {
            if got.len() < 2 {
                break;
            }
            let (len, head) = match got[1] & 0x7f {
                126 if got.len() >= 4 => (u16::from_be_bytes([got[2], got[3]]) as usize, 4),
                127 if got.len() >= 10 => {
                    (u64::from_be_bytes(got[2..10].try_into().unwrap()) as usize, 10)
                }
                126 | 127 => break,
                l => (l as usize, 2),
            };
            if got.len() < head + len {
                break;
            }
            payload += len;
            finished = got[0] & 0x80 != 0;
            got.drain(..head + len);
            if finished {
                break;
            }
        }
        reads += 1;
        if reads % 64 == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(payload, TOTAL);
    let growth = PEAK.load(Ordering::SeqCst).saturating_sub(base);
    eprintln!("websocket: {} KiB growth", growth / 1024);
    assert!(growth < 8 * 1024 * 1024, "{} KiB of heap for a 64 MiB message", growth / 1024);
    rt.shutdown();
}

// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! DNS-over-QUIC server — feature `server` + `doq`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use hopf_core::{Endpoint, ProtocolHandler};
use hopf_quic::{listen_quic, QuicDriverHandle, QuicListenConfig, QuicServerConfig};

use crate::server::framed::{dispatch_to_endpoint, write_length_prefixed, ConnectionState, Outbox};
use crate::server::{DnsServiceHandle, DnsTransport};

/// ALPN for DoQ.
#[allow(dead_code)]
pub const DOQ_ALPN: &[u8] = b"doq";

/// Listen for DoQ (ALPN `doq`) on `addr`.
pub fn listen_dns_doq(
    addr: SocketAddr,
    server: Arc<QuicServerConfig>,
    service: DnsServiceHandle,
) -> io::Result<QuicDriverHandle> {
    let svc = service;
    listen_quic(QuicListenConfig::new(
        addr,
        server,
        Arc::new(move || {
            Box::new(DoqServerHandler {
                service: svc.clone(),
                buf: Vec::new(),
                conn: ConnectionState::default(),
                outbox: Outbox::default(),
            }) as Box<dyn ProtocolHandler>
        }),
    ))
}

struct DoqServerHandler {
    service: DnsServiceHandle,
    buf: Vec<u8>,
    conn: ConnectionState,
    outbox: Outbox,
}

impl ProtocolHandler for DoqServerHandler {
    fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            self.buf.extend_from_slice(data);
            *data = &[];
            while self.buf.len() >= 2 {
                let len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
                if self.buf.len() < 2 + len {
                    break;
                }
                let payload = self.buf[2..2 + len].to_vec();
                self.buf.drain(..2 + len);
                let conn = self.conn.info(endpoint);
                if !dispatch_to_endpoint(
                    &self.service,
                    endpoint,
                    &payload,
                    &conn,
                    DnsTransport::Doq,
                    write_length_prefixed,
                    None,
                    &self.outbox,
                ) {
                    // RFC 9250 §4.3: a malformed DNS message on the stream is
                    // a protocol violation, not something to silently drop.
                    endpoint.abort(crate::client::doq::DOQ_PROTOCOL_ERROR);
                    return;
                }
            }
        });
    }

    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

    fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
}

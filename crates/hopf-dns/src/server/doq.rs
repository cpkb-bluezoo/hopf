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
                outbox: Outbox::for_one_query(),
                asked: false,
            }) as Box<dyn ProtocolHandler>
        }),
    ))
}

struct DoqServerHandler {
    service: DnsServiceHandle,
    buf: Vec<u8>,
    conn: ConnectionState,
    outbox: Outbox,
    /// The stream's query has arrived; anything after it is not read
    /// (RFC 9250 §4.2).
    asked: bool,
}

impl ProtocolHandler for DoqServerHandler {
    fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            self.buf.extend_from_slice(data);
            *data = &[];
            while !self.asked && self.buf.len() >= 2 {
                let len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
                if self.buf.len() < 2 + len {
                    break;
                }
                let payload = self.buf[2..2 + len].to_vec();
                self.asked = true;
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
            if self.asked {
                self.buf.clear();
            }
        });
    }

    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

    fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::zone::{Acl, AuthoritativeZoneHandler, Zone, ZoneOptions};
    use crate::server::DnsService;
    use crate::wire::{DnsMessage, DnsQuestion, DnsType};
    use hopf_core::testing::Peer;

    /// A stream to a server of `hosts` TXT records of 200 bytes.
    fn stream(hosts: usize) -> Peer<DoqServerHandler> {
        let mut text = String::from("$TTL 60\n@ SOA ns h 1 2 3 4 5\n NS ns\nns A 192.0.2.1\n");
        for i in 0..hosts {
            text.push_str(&format!("host{i:05} TXT \"{}\"\n", "x".repeat(200)));
        }
        let zone = Zone::from_zone_text(&text, Some("example.com")).unwrap();
        let options = ZoneOptions::new().allow_transfer(Acl::any());
        let handler = AuthoritativeZoneHandler::builder().zone_with(zone, options).build().unwrap();
        let handler = DoqServerHandler {
            service: DnsServiceHandle::new(DnsService::with_handler(handler)),
            buf: Vec::new(),
            conn: ConnectionState::default(),
            outbox: Outbox::for_one_query(),
            asked: false,
        };
        Peer::connect(handler, |_| false)
    }

    fn framed(question: DnsQuestion) -> Vec<u8> {
        let bytes = DnsMessage::new(0, 0, vec![question], vec![], vec![], vec![]).serialize().unwrap();
        let mut out = (bytes.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&bytes);
        out
    }

    fn soa() -> Vec<u8> {
        framed(DnsQuestion::in_class("example.com", DnsType::Soa))
    }

    #[test]
    fn the_stream_is_finished_after_the_answer() {
        let mut stream = stream(1);
        assert!(!stream.run_bytes(&soa()).is_empty());
        assert!(stream.is_closed(), "no FIN after the response (RFC 9250 §4.2)");
    }

    #[test]
    fn a_transfer_is_finished_after_its_last_message() {
        let mut stream = stream(1000);
        let first = stream.run_bytes(&framed(DnsQuestion::opaque("example.com", 252, 1)));
        assert!(!first.is_empty());
        assert!(!stream.is_closed(), "finished with most of the zone unsent");
        for _ in 0..100 {
            stream.drain();
            stream.take_bytes();
        }
        assert!(stream.is_closed(), "no FIN after the last message");
    }

    #[test]
    fn a_second_query_on_a_stream_is_not_answered() {
        let mut stream = stream(1);
        let mut both = soa();
        both.extend(soa());
        let out = stream.run_bytes(&both);
        assert_eq!(out.len(), 2 + usize::from(u16::from_be_bytes([out[0], out[1]])), "one response");
        assert!(stream.is_closed());
    }
}

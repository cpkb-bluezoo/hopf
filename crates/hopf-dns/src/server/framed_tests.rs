// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Zone transfers over a stream connection: the test plays the client over a
//! [`Peer`], which holds what is sent to it until the test takes it.

use std::sync::Arc;

use hopf_core::testing::Peer;

use super::FramedServerHandler;
use crate::server::zone::{Acl, AuthoritativeZoneHandler, Zone, ZoneOptions};
use crate::server::{DnsService, DnsServiceHandle, DnsTransport};
use crate::wire::{DnsMessage, DnsQuestion, DnsResourceRecord, DnsType};

const TYPE_AXFR: u16 = 252;
/// What may be queued on a connection: the high water mark, and the message
/// that crossed it.
const QUEUE_BOUND: usize = 64 * 1024 + 20 * 1024;

/// About 700 KiB of records.
fn zone() -> Zone {
    let mut text = String::from("$TTL 60\n@ SOA ns h 1 2 3 4 5\n NS ns\nns A 192.0.2.1\n");
    let filler = "x".repeat(200);
    for i in 0..3000 {
        text.push_str(&format!("host{i:05} TXT \"{filler}\"\n"));
    }
    Zone::from_zone_text(&text, Some("example.com")).unwrap()
}

fn service(max_in_flight: Option<usize>) -> Arc<DnsServiceHandle> {
    let options = ZoneOptions::new().allow_transfer(Acl::any()).allow_update(Acl::any()).notify_ns_records(false);
    let handler = AuthoritativeZoneHandler::builder().zone_with(zone(), options).build().unwrap();
    let mut service = DnsService::with_handler(handler);
    service.set_max_in_flight(max_in_flight);
    Arc::new(DnsServiceHandle::new(service))
}

fn connection(service: &Arc<DnsServiceHandle>) -> Peer<FramedServerHandler> {
    Peer::connect(FramedServerHandler::new(Arc::clone(service), DnsTransport::Tcp), |_| false)
}

fn framed(message: &DnsMessage) -> Vec<u8> {
    let bytes = message.serialize().unwrap();
    let mut out = (bytes.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&bytes);
    out
}

fn axfr(id: u16) -> Vec<u8> {
    let question = vec![DnsQuestion::opaque("example.com", TYPE_AXFR, 1)];
    framed(&DnsMessage::new(id, 0, question, vec![], vec![], vec![]))
}

fn messages(mut wire: &[u8]) -> Vec<DnsMessage> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        let len = usize::from(u16::from_be_bytes([wire[0], wire[1]]));
        out.push(DnsMessage::parse(&wire[2..2 + len]).unwrap());
        wire = &wire[2 + len..];
    }
    out
}

/// Take what is queued, and go on taking until nothing more comes.
fn read_to_end(peer: &mut Peer<FramedServerHandler>, mut got: Vec<u8>) -> Vec<u8> {
    loop {
        peer.drain();
        let more = peer.take_bytes();
        if more.is_empty() {
            return got;
        }
        assert!(more.len() <= QUEUE_BOUND, "{} bytes queued at once", more.len());
        got.extend(more);
    }
}

fn records(messages: &[DnsMessage], id: u16) -> Vec<DnsResourceRecord> {
    messages.iter().filter(|m| m.id == id).flat_map(|m| m.answers.clone()).collect()
}

fn assert_whole_zone(records: &[DnsResourceRecord]) {
    let zone = zone();
    assert_eq!(records.len(), zone.record_count() + 1);
    assert_eq!(records.last(), Some(&zone.soa_record()));
    assert_eq!(&records[..records.len() - 1], &zone.records()[..]);
}

#[test]
fn a_transfer_is_written_as_the_connection_takes_it() {
    let mut client = connection(&service(None));
    let first = client.run_bytes(&axfr(7));
    assert!(first.len() <= QUEUE_BOUND, "{} bytes queued for a client that has read nothing", first.len());
    let all = read_to_end(&mut client, first);
    assert_whole_zone(&records(&messages(&all), 7));
}

#[test]
fn a_transfer_is_of_the_zone_as_it_was_asked_for() {
    let service = service(None);
    let mut client = connection(&service);
    let first = client.run_bytes(&axfr(7));

    let update = DnsMessage::new(
        9,
        5 << 11,
        vec![DnsQuestion::in_class("example.com", DnsType::Soa)],
        vec![],
        vec![
            DnsResourceRecord::opaque("host02999.example.com", 16, 255, 0, vec![]),
            DnsResourceRecord::a("new.example.com", 60, std::net::Ipv4Addr::new(9, 9, 9, 9)),
        ],
        vec![],
    );
    let reply = connection(&service).run_bytes(&framed(&update));
    assert_eq!(messages(&reply)[0].rcode(), 0);

    let all = read_to_end(&mut client, first);
    assert_whole_zone(&records(&messages(&all), 7));
}

#[test]
fn a_transfer_counts_as_a_query_in_flight_until_it_is_written() {
    let mut client = connection(&service(Some(1)));
    let mut queries = axfr(7);
    queries.extend(framed(&DnsMessage::query(8, DnsQuestion::in_class("example.com", DnsType::Soa), false)));
    let first = client.run_bytes(&queries);
    assert!(messages(&first).iter().all(|m| m.id == 7), "answered past the limit");
    let all = messages(&read_to_end(&mut client, first));
    assert_eq!(all.last().unwrap().id, 8);
    assert_whole_zone(&records(&all, 7));
}

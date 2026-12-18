// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Server side of zone transfer: AXFR (RFC 5936) and IXFR (RFC 1995)
//! response messages.

use std::iter::{self, Peekable};
use std::sync::Arc;

use super::model::{serial_gt, JournalEntry, Zone};
use crate::wire::{DnsMessage, DnsResourceRecord, FLAG_AA, FLAG_RA};

/// Payload budget per message. Well under the 64 KiB a TCP message may
/// carry, and estimated without name compression so it is never exceeded.
const MESSAGE_BUDGET: usize = 16 * 1024;
const TYPE_SOA: u16 = 6;

fn estimate(rr: &DnsResourceRecord) -> usize {
    rr.name.len() + 2 + 10 + rr.rdata.len()
}

type Records = Box<dyn Iterator<Item = DnsResourceRecord> + Send>;

/// The response messages of one transfer, each packed when it is asked for, so
/// that a zone is never held a second time. The question is echoed in the
/// first message only (RFC 5936 §2.2.1).
pub(crate) struct XfrMessages {
    template: DnsMessage,
    records: Peekable<Records>,
    first: bool,
    done: bool,
}

impl Iterator for XfrMessages {
    type Item = DnsMessage;

    fn next(&mut self) -> Option<DnsMessage> {
        if self.done {
            return None;
        }
        let mut message = self.template.clone();
        if !std::mem::take(&mut self.first) {
            message.questions.clear();
        }
        let mut size = 0;
        while let Some(rr) = self.records.peek() {
            let n = estimate(rr);
            if size > 0 && size + n > MESSAGE_BUDGET {
                break;
            }
            size += n;
            message.answers.extend(self.records.next());
        }
        self.done = self.records.peek().is_none();
        Some(message)
    }
}

fn pack(query: &DnsMessage, records: impl Iterator<Item = DnsResourceRecord> + Send + 'static) -> XfrMessages {
    let mut template = query.response_template(0);
    template.flags &= !FLAG_RA;
    template.flags |= FLAG_AA;
    XfrMessages {
        template,
        records: (Box::new(records) as Records).peekable(),
        first: true,
        done: false,
    }
}

/// AXFR: SOA, every other record, SOA again.
pub(crate) fn axfr(query: &DnsMessage, zone: &Zone) -> XfrMessages {
    pack(query, zone.record_stream().chain(iter::once(zone.soa_record())))
}

/// One step of history in RFC 1995 order: the old SOA, then what went; the new
/// SOA, then what came.
fn difference(entry: &Arc<JournalEntry>) -> Vec<DnsResourceRecord> {
    let is_soa = |r: &&DnsResourceRecord| r.raw_type == TYPE_SOA;
    let side = |records: &[DnsResourceRecord]| {
        let soa = records.iter().filter(is_soa);
        soa.chain(records.iter().filter(|r| !is_soa(r))).cloned().collect::<Vec<_>>()
    };
    let mut out = side(&entry.deleted);
    out.extend(side(&entry.added));
    out
}

/// IXFR for a client at `client_serial` (RFC 1995 §4): nothing to do, the
/// journalled differences, or (when the journal does not reach back) an
/// AXFR-style full transfer.
pub(crate) fn ixfr(query: &DnsMessage, zone: &Zone, client_serial: u32) -> XfrMessages {
    let current = zone.soa_record();
    if !serial_gt(zone.serial(), client_serial) {
        return pack(query, iter::once(current));
    }
    let Some(entries) = zone.changes_since(client_serial) else {
        return axfr(query, zone);
    };
    let differences = entries.into_iter().flat_map(|e| difference(&e));
    pack(query, iter::once(current.clone()).chain(differences).chain(iter::once(current)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{DnsQuestion, DnsType};
    use std::net::Ipv4Addr;

    fn axfr(query: &DnsMessage, zone: &Zone) -> Vec<DnsMessage> {
        super::axfr(query, zone).collect()
    }

    fn ixfr(query: &DnsMessage, zone: &Zone, client_serial: u32) -> Vec<DnsMessage> {
        super::ixfr(query, zone, client_serial).collect()
    }

    fn zone_with(n: usize) -> Zone {
        let mut text = String::from("$TTL 60\n@ SOA ns h 1 2 3 4 5\n NS ns\nns A 192.0.2.1\n");
        for i in 0..n {
            text.push_str(&format!("host{i:05}.some-longer-owner-name-to-take-space A 10.0.{}.{}\n", i / 250, i % 250));
        }
        Zone::from_zone_text(&text, Some("example.com")).unwrap()
    }

    fn query(ty: DnsType) -> DnsMessage {
        DnsMessage::query(7, DnsQuestion::in_class("example.com", ty), false)
    }

    #[test]
    fn axfr_is_soa_first_and_last_and_carries_every_record_once() {
        let z = zone_with(3);
        let msgs = axfr(&query(DnsType::Any), &z);
        assert_eq!(msgs.len(), 1);
        let a = &msgs[0].answers;
        assert_eq!(a.first().unwrap().raw_type, 6);
        assert_eq!(a.last().unwrap().raw_type, 6);
        assert_eq!(a.len(), z.record_count() + 1);
        assert!(msgs[0].flags & FLAG_AA != 0);
    }

    #[test]
    fn large_zones_split_into_messages_that_each_fit_a_tcp_frame() {
        let z = zone_with(2000);
        let msgs = axfr(&query(DnsType::Any), &z);
        assert!(msgs.len() > 2, "{} messages", msgs.len());
        assert_eq!(msgs[0].questions.len(), 1, "question only in the first");
        assert!(msgs[1..].iter().all(|m| m.questions.is_empty()));
        let total: usize = msgs.iter().map(|m| m.answers.len()).sum();
        assert_eq!(total, z.record_count() + 1);
        for m in &msgs {
            assert!(m.serialize().unwrap().len() < 65535);
            assert_eq!(m.id, 7);
        }
        assert_eq!(msgs.last().unwrap().answers.last().unwrap().raw_type, 6, "ends with SOA");
        // Reassembled and parsed back, it rebuilds the same zone.
        let mut records = Vec::new();
        for m in &msgs {
            records.extend(DnsMessage::parse(&m.serialize().unwrap()).unwrap().answers);
        }
        records.pop();
        let back = Zone::from_records("example.com", 60, records).unwrap();
        assert_eq!(back.records(), z.records());
    }

    #[test]
    fn ixfr_up_to_date_is_a_single_soa() {
        let z = zone_with(1);
        let m = ixfr(&query(DnsType::Soa), &z, z.serial());
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].answers.len(), 1);
        assert_eq!(m[0].answers[0].raw_type, 6);
    }

    #[test]
    fn ixfr_sends_differences_in_rfc_1995_order() {
        use crate::server::zone::update;
        let mut z = zone_with(1);
        let before = z.serial();
        let add = DnsResourceRecord::a("new.example.com", 60, Ipv4Addr::new(9, 9, 9, 9));
        let upd = DnsMessage::new(
            1,
            5 << 11,
            vec![DnsQuestion::in_class("example.com", DnsType::Soa)],
            vec![],
            vec![add.clone()],
            vec![],
        );
        assert!(update::apply(&mut z, &upd).changed);
        let m = ixfr(&query(DnsType::Soa), &z, before);
        assert_eq!(m.len(), 1);
        let types: Vec<u16> = m[0].answers.iter().map(|r| r.raw_type).collect();
        // SOA(new) SOA(old) [no deletions besides SOA] SOA(new) A SOA(new)
        assert_eq!(types, [6, 6, 6, 1, 6]);
        let serials: Vec<u32> = m[0].answers.iter().filter_map(|r| r.as_soa()).map(|s| s.serial).collect();
        assert_eq!(serials, [before + 1, before, before + 1, before + 1]);
    }

    #[test]
    fn ixfr_falls_back_to_a_full_transfer_when_the_journal_is_short() {
        let z = zone_with(2);
        let msgs = ixfr(&query(DnsType::Soa), &Zone::from_records("example.com", 60, {
            // A copy whose serial is ahead of anything journalled.
            let mut r = z.records();
            r[0] = DnsResourceRecord::soa("example.com", 60, "ns", "h", 50, 2, 3, 4, 5).unwrap();
            r
        }).unwrap(), 3);
        assert!(msgs[0].answers.len() > 3, "AXFR-style: SOA, records, SOA");
        assert_eq!(msgs[0].answers.first().unwrap().raw_type, 6);
        assert_eq!(msgs[0].answers.last().unwrap().raw_type, 6);
    }
}

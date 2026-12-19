// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Delivery rate sampling (draft-ietf-ccwg-bbr section 4.1): each packet
//! records how much had been delivered when it left, and its
//! acknowledgement says how much has been delivered since, over how long.

use std::time::{Duration, Instant};

/// What the sender's delivery record was when a packet left.
#[derive(Debug, Clone, Copy, Default)]
pub struct TxState {
    /// Bytes delivered on the path by then.
    pub delivered: u64,
    /// When that count was last advanced.
    pub delivered_time: Option<Instant>,
    /// Send time of the first packet of the flight being delivered then.
    pub first_send_time: Option<Instant>,
    /// Sent while the application, not the path, was limiting.
    pub app_limited: bool,
    /// Bytes in flight once this packet was, itself included.
    pub in_flight: u64,
    /// Bytes declared lost on the path by then.
    pub lost: u64,
}

/// What one acknowledgement says about the path.
#[derive(Debug, Clone, Copy)]
pub struct RateSample {
    /// Bytes per second delivered over the sample's interval; `None` if the
    /// interval is shorter than the path allows, and so says nothing.
    pub delivery_rate: Option<f64>,
    /// Bytes delivered over the interval.
    pub delivered: u64,
    /// The longer of the time the data took to send and to be acknowledged.
    pub interval: Duration,
    /// The delivered count when the newest acknowledged packet left.
    pub prior_delivered: u64,
    /// The rate may be low for want of data to send.
    pub app_limited: bool,
    /// Bytes in flight when the newest acknowledged packet left.
    pub tx_in_flight: u64,
    /// Bytes lost since it left.
    pub lost: u64,
    /// Bytes this acknowledgement newly delivered.
    pub newly_acked: u64,
    /// Bytes in flight now.
    pub bytes_in_flight: u64,
    /// The round trip of the newest acknowledged packet, delays included.
    pub rtt: Duration,
}

/// The newest of the packets an acknowledgement covers.
#[derive(Debug, Clone, Copy)]
struct Newest {
    tx: TxState,
    time_sent: Instant,
}

/// The acknowledgements of one ACK frame, gathered before sampling.
#[derive(Debug, Default)]
pub struct AckedBatch {
    newest: Option<Newest>,
    bytes: u64,
    /// When the frame arrived.
    at: Option<Instant>,
}

/// The delivery record of one path.
#[derive(Debug, Default)]
pub struct DeliveryRate {
    delivered: u64,
    delivered_time: Option<Instant>,
    first_send_time: Option<Instant>,
    /// Packets sent before `delivered` passes this are application-limited.
    app_limited_until: u64,
    lost: u64,
}

impl DeliveryRate {
    /// A packet of `bytes` leaves, with `bytes_in_flight` ahead of it.
    pub fn on_packet_sent(&mut self, now: Instant, bytes: u64, bytes_in_flight: u64) -> TxState {
        // From idle, the intervals start afresh.
        if bytes_in_flight == 0 {
            self.first_send_time = Some(now);
            self.delivered_time = Some(now);
        }
        TxState {
            delivered: self.delivered,
            delivered_time: self.delivered_time,
            first_send_time: self.first_send_time,
            app_limited: self.app_limited_until > 0,
            in_flight: bytes_in_flight + bytes,
            lost: self.lost,
        }
    }

    /// There is nothing more to send: what is in flight, and what follows
    /// until it is delivered, does not show what the path can carry.
    pub fn on_app_limited(&mut self, bytes_in_flight: u64) {
        self.app_limited_until = (self.delivered + bytes_in_flight).max(1);
    }

    /// Whether what is sent now counts as application-limited.
    pub fn is_app_limited(&self) -> bool {
        self.app_limited_until > 0
    }

    /// `bytes` were declared lost.
    pub fn on_packet_lost(&mut self, bytes: u64) {
        self.lost += bytes;
    }

    /// A packet sent at `time_sent`, recorded as `tx`, was acknowledged.
    pub fn on_packet_acked(&mut self, batch: &mut AckedBatch, tx: TxState, time_sent: Instant, bytes: u64, now: Instant) {
        self.delivered += bytes;
        self.delivered_time = Some(now);
        batch.bytes += bytes;
        batch.at = Some(now);
        let newer = batch
            .newest
            .is_none_or(|n| (tx.delivered, time_sent) >= (n.tx.delivered, n.time_sent));
        if newer {
            batch.newest = Some(Newest { tx, time_sent });
        }
    }

    /// The sample an ACK frame's packets give; `None` if it covered none.
    /// An interval shorter than `min_rtt` cannot be a true one.
    pub fn sample(&mut self, batch: AckedBatch, min_rtt: Duration, bytes_in_flight: u64) -> Option<RateSample> {
        if self.delivered > self.app_limited_until {
            self.app_limited_until = 0;
        }
        let Newest { tx, time_sent } = batch.newest?;
        // A late acknowledgement of an old packet does not move this back.
        self.first_send_time = self.first_send_time.max(Some(time_sent));
        let send_elapsed = time_sent.saturating_duration_since(tx.first_send_time?);
        let ack_elapsed = self.delivered_time?.saturating_duration_since(tx.delivered_time?);
        let interval = send_elapsed.max(ack_elapsed);
        let delivered = self.delivered - tx.delivered;
        let delivery_rate = (interval >= min_rtt && !interval.is_zero())
            .then(|| delivered as f64 / interval.as_secs_f64());
        Some(RateSample {
            delivery_rate,
            delivered,
            interval,
            prior_delivered: tx.delivered,
            app_limited: tx.app_limited,
            tx_in_flight: tx.in_flight,
            lost: self.lost - tx.lost,
            newly_acked: batch.bytes,
            bytes_in_flight,
            rtt: batch.at?.saturating_duration_since(time_sent),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(100);

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// A packet in a test: its record and send time.
    type Sent = (TxState, Instant);

    fn send(rate: &mut DeliveryRate, at: Instant, in_flight: &mut u64) -> Sent {
        let tx = rate.on_packet_sent(at, 1000, *in_flight);
        *in_flight += 1000;
        (tx, at)
    }

    fn ack(rate: &mut DeliveryRate, packets: &[Sent], at: Instant, in_flight: &mut u64) -> RateSample {
        let mut batch = AckedBatch::default();
        for &(tx, sent) in packets {
            rate.on_packet_acked(&mut batch, tx, sent, 1000, at);
            *in_flight -= 1000;
        }
        rate.sample(batch, RTT, *in_flight).expect("a sample")
    }

    /// A flight a round trip long, sent and delivered at a steady rate,
    /// gives that rate.
    #[test]
    fn a_steady_flow_gives_its_rate() {
        let t = Instant::now();
        let mut rate = DeliveryRate::default();
        let mut in_flight = 0;
        // A packet every 10 ms, each acknowledged 100 ms later.
        let mut sent = Vec::new();
        for i in 0..10 {
            sent.push(send(&mut rate, t + ms(10 * i), &mut in_flight));
        }
        let mut last = None;
        for i in 0..30u64 {
            let now = t + ms(100 + 10 * i);
            sent.push(send(&mut rate, now, &mut in_flight));
            last = Some(ack(&mut rate, &sent[i as usize..=i as usize], now, &mut in_flight));
        }
        let sample = last.unwrap();
        let measured = sample.delivery_rate.expect("a rate");
        assert!((measured - 100_000.0).abs() < 1_000.0, "{measured}");
        assert!(!sample.app_limited);
        assert_eq!(sample.newly_acked, 1000);
    }

    /// Samples from packets sent after the data ran out are marked, until
    /// all that was in flight then is delivered.
    #[test]
    fn samples_are_marked_while_application_limited() {
        let t = Instant::now();
        let mut rate = DeliveryRate::default();
        let mut in_flight = 0;
        let first = send(&mut rate, t, &mut in_flight);
        rate.on_app_limited(in_flight);
        let second = send(&mut rate, t + ms(50), &mut in_flight);
        assert!(!ack(&mut rate, &[first], t + ms(100), &mut in_flight).app_limited);
        assert!(ack(&mut rate, &[second], t + ms(150), &mut in_flight).app_limited);
        let third = send(&mut rate, t + ms(200), &mut in_flight);
        assert!(!ack(&mut rate, &[third], t + ms(300), &mut in_flight).app_limited, "the mark outlived the flight");
    }

    /// An acknowledgement of an earlier packet arriving after a later one's
    /// gives a sample over its own interval, and does not disturb the next.
    #[test]
    fn a_reordered_acknowledgement_does_not_distort_the_next_sample() {
        let t = Instant::now();
        let mut rate = DeliveryRate::default();
        let mut in_flight = 0;
        let a = send(&mut rate, t, &mut in_flight);
        let b = send(&mut rate, t + ms(10), &mut in_flight);
        let c = send(&mut rate, t + ms(20), &mut in_flight);
        let newest = ack(&mut rate, &[c], t + ms(120), &mut in_flight);
        assert_eq!(newest.delivered, 1000);
        let late = ack(&mut rate, &[a], t + ms(125), &mut in_flight);
        assert_eq!(late.delivered, 2000, "delivered since the old packet left");
        assert_eq!(late.interval, ms(125));
        // Sent now, its send interval runs from the newest packet delivered.
        let d = send(&mut rate, t + ms(130), &mut in_flight);
        assert_eq!(d.0.first_send_time, Some(c.1));
        let _ = ack(&mut rate, &[b], t + ms(135), &mut in_flight);
    }

    /// Within one acknowledgement the most recently sent packet is sampled,
    /// whatever the order they are processed in.
    #[test]
    fn the_newest_packet_of_an_acknowledgement_is_sampled() {
        let t = Instant::now();
        let mut rate = DeliveryRate::default();
        let mut in_flight = 0;
        let a = send(&mut rate, t, &mut in_flight);
        let b = send(&mut rate, t + ms(10), &mut in_flight);
        let sample = ack(&mut rate, &[b, a], t + ms(110), &mut in_flight);
        assert_eq!(sample.tx_in_flight, 2000);
        assert_eq!(sample.delivered, 2000);
    }

    /// Acknowledgements bunched into less than a round trip give no rate,
    /// and losses since a packet left are reported with its sample.
    #[test]
    fn a_short_interval_gives_no_rate() {
        let t = Instant::now();
        let mut rate = DeliveryRate::default();
        let mut in_flight = 0;
        let a = send(&mut rate, t, &mut in_flight);
        rate.on_packet_lost(3000);
        let sample = ack(&mut rate, &[a], t + ms(5), &mut in_flight);
        assert_eq!(sample.delivery_rate, None);
        assert_eq!(sample.lost, 3000);
    }
}

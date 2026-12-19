// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Bulk senders sharing one bottleneck, on a virtual clock. Each sender is
//! the connection's own loss detector, congestion controller and pacer; the
//! link is a drop-tail queue with a fixed rate and delay, and may lose
//! packets at random. Everything is seeded, so a run repeats exactly.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::transport::types::SpaceId;

use super::bbr::{Bbr3, State};
use super::{CongestionAlgorithm, LossDetector, Pacer, PathRecovery};

const MDS: usize = 1200;
/// Timers fire on this grid, as the driver's do.
const TICK: Duration = Duration::from_millis(1);

/// The bottleneck.
#[derive(Clone, Copy)]
struct Link {
    /// Bytes per second.
    rate: f64,
    /// Round trip without queueing.
    rtt: Duration,
    /// Bytes the queue holds.
    buffer: f64,
    /// Fraction of packets lost at random.
    loss: f64,
}

impl Link {
    fn new(mbit: f64, rtt_ms: u64, buffer_bdp: f64) -> Self {
        let rate = mbit * 125_000.0;
        let rtt = Duration::from_millis(rtt_ms);
        Self { rate, rtt, buffer: buffer_bdp * rate * rtt.as_secs_f64(), loss: 0.0 }
    }

    fn lossy(mut self, loss: f64) -> Self {
        self.loss = loss;
        self
    }
}

enum Event {
    Arrives { flow: usize, pn: u64 },
    Acked { flow: usize, largest: u64, ranges: Vec<(u64, u64)> },
}

struct Flow {
    path: PathRecovery,
    loss: LossDetector,
    pacer: Pacer,
    next_pn: u64,
    probe: bool,
    /// What the receiver has, newest range last.
    received: Vec<(u64, u64)>,
    /// Bytes delivered in each tenth of a second.
    delivered: Vec<u64>,
    /// The controller's state and estimates each time they change.
    states: Vec<State>,
}

struct Sim {
    link: Link,
    start: Instant,
    now: Instant,
    events: BTreeMap<(Instant, u64), Event>,
    order: u64,
    busy_until: Instant,
    flows: Vec<Flow>,
    random: u64,
    queueing: Duration,
    queued_packets: u32,
}

impl Sim {
    fn new(link: Link, algorithms: &[CongestionAlgorithm]) -> Self {
        let start = Instant::now();
        let flows = algorithms
            .iter()
            .enumerate()
            .map(|(i, &algorithm)| {
                let mut path = PathRecovery::new(0, MDS, algorithm);
                if algorithm == CongestionAlgorithm::Bbr3 {
                    path.congestion = Box::new(Bbr3::new(MDS, 1234 + 99 * i as u64));
                }
                let mut loss = LossDetector::new();
                loss.set_handshake_confirmed(true);
                let pacer = Pacer::new(MDS, super::CongestionController::initial_window(MDS));
                Flow { path, loss, pacer, next_pn: 0, probe: false, received: Vec::new(), delivered: Vec::new(), states: Vec::new() }
            })
            .collect();
        Self {
            link,
            start,
            now: start,
            events: BTreeMap::new(),
            order: 0,
            busy_until: start,
            flows,
            random: 0x9e37_79b9_7f4a_7c15,
            queueing: Duration::ZERO,
            queued_packets: 0,
        }
    }

    fn push(&mut self, at: Instant, event: Event) {
        self.order += 1;
        self.events.insert((at, self.order), event);
    }

    fn lost_at_random(&mut self) -> bool {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        (self.random % 1_000_000) as f64 / 1e6 < self.link.loss
    }

    fn transmit(&mut self, i: usize) {
        let flow = &mut self.flows[i];
        let pn = flow.next_pn;
        flow.next_pn += 1;
        flow.loss.on_packet_sent(&mut flow.path, SpaceId::Data, pn, self.now, true, true, MDS, Vec::new());
        flow.pacer.on_sent(MDS);
        let waiting = self.busy_until.saturating_duration_since(self.now);
        if waiting.as_secs_f64() * self.link.rate + MDS as f64 > self.link.buffer {
            return;
        }
        self.queueing += waiting;
        self.queued_packets += 1;
        self.busy_until = self.busy_until.max(self.now) + Duration::from_secs_f64(MDS as f64 / self.link.rate);
        if !self.lost_at_random() {
            let at = self.busy_until + self.link.rtt / 2;
            self.push(at, Event::Arrives { flow: i, pn });
        }
    }

    /// Send what flow `i` may; returns when its pacer will next let it.
    fn flush(&mut self, i: usize) -> Option<Instant> {
        loop {
            let flow = &mut self.flows[i];
            if std::mem::take(&mut flow.probe) {
                self.transmit(i);
                continue;
            }
            let cc = flow.path.congestion();
            if !cc.can_send(MDS) {
                return None;
            }
            let rtt = flow.path.rtt();
            if rtt.has_rtt_sample() {
                let srtt = rtt.smoothed_rtt();
                let cc = flow.path.congestion();
                let rate = cc.pacing_rate(srtt);
                let (quantum, in_flight) = (cc.send_quantum(rate, MDS), cc.bytes_in_flight());
                if !flow.pacer.allow_at(self.now, MDS, rate, quantum, in_flight) {
                    let wait = flow.pacer.deadline().expect("deadline") - self.now;
                    let ticks = wait.as_nanos().div_ceil(TICK.as_nanos()) as u32;
                    return Some(self.now + TICK * ticks.max(1));
                }
            }
            self.transmit(i);
        }
    }

    fn timer(&self, i: usize) -> Option<Instant> {
        let flow = &self.flows[i];
        flow.loss.loss_detection_timeout(&flow.path, false, true, true, Duration::ZERO, self.now)
    }

    fn record(&mut self, i: usize) {
        if let Some((state, ..)) = self.flows[i].path.congestion().model_for_tests() {
            if self.flows[i].states.last() != Some(&state) {
                self.flows[i].states.push(state);
            }
        }
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Arrives { flow: i, pn } => {
                let slot = (self.now - self.start).as_millis() as usize / 100;
                let flow = &mut self.flows[i];
                flow.delivered.resize(flow.delivered.len().max(slot + 1), 0);
                flow.delivered[slot] += MDS as u64;
                match flow.received.last_mut() {
                    Some(last) if last.1 + 1 == pn => last.1 = pn,
                    _ => flow.received.push((pn, pn)),
                }
                let skip = flow.received.len().saturating_sub(32);
                let ranges = flow.received[skip..].to_vec();
                let at = self.now + self.link.rtt / 2;
                self.push(at, Event::Acked { flow: i, largest: pn, ranges });
            }
            Event::Acked { flow: i, largest, ranges } => {
                let flow = &mut self.flows[i];
                flow.loss.on_ack_received(
                    &mut flow.path,
                    SpaceId::Data,
                    largest,
                    Duration::ZERO,
                    &ranges,
                    Duration::ZERO,
                    self.now,
                    true,
                );
                self.record(i);
            }
        }
    }

    /// Run until `seconds` have passed since the start.
    fn run_until(&mut self, seconds: f64) {
        let end = self.start + Duration::from_secs_f64(seconds);
        while self.now < end {
            let mut wake = end;
            for i in 0..self.flows.len() {
                if let Some(at) = self.flush(i) {
                    wake = wake.min(at);
                }
                if let Some(at) = self.timer(i) {
                    wake = wake.min(at.max(self.now + Duration::from_micros(10)));
                }
            }
            if let Some(&(at, _)) = self.events.keys().next() {
                wake = wake.min(at);
            }
            self.now = wake.max(self.now);
            while self.events.keys().next().is_some_and(|&(at, _)| at <= self.now) {
                let (_, event) = self.events.pop_first().expect("event");
                self.handle(event);
            }
            for i in 0..self.flows.len() {
                if self.timer(i).is_some_and(|at| at <= self.now) {
                    let flow = &mut self.flows[i];
                    let result = flow.loss.on_loss_detection_timeout(&mut flow.path, true, true, Duration::ZERO, self.now);
                    flow.probe = result.probe_space.is_some();
                }
            }
        }
    }

    /// Megabits per second delivered to flow `i` between two times.
    fn throughput(&self, i: usize, from: f64, to: f64) -> f64 {
        let slots = (from * 10.0) as usize..(to * 10.0) as usize;
        let bytes: u64 = slots.map(|s| self.flows[i].delivered.get(s).copied().unwrap_or(0)).sum();
        bytes as f64 / (to - from) / 125_000.0
    }

    fn mean_queueing_ms(&self) -> f64 {
        self.queueing.as_secs_f64() * 1000.0 / f64::from(self.queued_packets.max(1))
    }

    /// The first flow's bandwidth estimate in megabits, and minimum RTT.
    fn model(&self) -> (State, f64, Duration) {
        let (state, max_bw, min_rtt) = self.flows[0].path.congestion().model_for_tests().expect("BBR");
        (state, max_bw / 125_000.0, min_rtt)
    }
}

const BBR: CongestionAlgorithm = CongestionAlgorithm::Bbr3;
const CUBIC: CongestionAlgorithm = CongestionAlgorithm::Cubic;

#[test]
fn startup_finds_the_bandwidth_and_drains_the_queue() {
    let mut sim = Sim::new(Link::new(10.0, 40, 3.0), &[BBR]);
    sim.run_until(5.0);
    let (state, bw, min_rtt) = sim.model();
    assert!(matches!(state, State::ProbeBwDown | State::ProbeBwCruise | State::ProbeBwRefill | State::ProbeBwUp), "{state:?}");
    // DOWN may give way to CRUISE on the acknowledgement that enters it.
    assert_eq!(sim.flows[0].states[..2], [State::Startup, State::Drain]);
    assert_eq!(sim.flows[0].states.iter().filter(|s| matches!(s, State::Startup | State::Drain)).count(), 2);
    assert!((9.0..10.5).contains(&bw), "bandwidth estimate {bw} of 10");
    assert!(min_rtt >= Duration::from_millis(40) && min_rtt < Duration::from_millis(45), "{min_rtt:?}");
    let got = sim.throughput(0, 2.0, 5.0);
    assert!(got > 9.0, "{got} Mbit/s of 10");
}

#[test]
fn a_long_flow_cycles_through_probe_bw_and_probe_rtt() {
    let mut sim = Sim::new(Link::new(10.0, 40, 3.0), &[BBR]);
    sim.run_until(30.0);
    let states = &sim.flows[0].states;
    for state in [State::ProbeBwDown, State::ProbeBwCruise, State::ProbeBwRefill, State::ProbeBwUp, State::ProbeRtt] {
        assert!(states.contains(&state), "never in {state:?}: {states:?}");
    }
    let cycle = [State::ProbeBwCruise, State::ProbeBwRefill, State::ProbeBwUp, State::ProbeBwDown];
    assert!(states.windows(4).any(|w| w == cycle), "no whole cycle: {states:?}");
    // About every ten seconds, not continually.
    let probes = states.iter().filter(|s| **s == State::ProbeRtt).count();
    assert!((1..=3).contains(&probes), "{probes} visits to ProbeRTT in 30 s");
    assert!(sim.throughput(0, 2.0, 30.0) > 9.0);
}

#[test]
fn the_estimate_follows_the_bottleneck_up_and_down() {
    let mut sim = Sim::new(Link::new(10.0, 40, 3.0), &[BBR]);
    sim.run_until(5.0);
    sim.link.rate *= 2.0;
    sim.run_until(15.0);
    let bw = sim.model().1;
    assert!((18.0..21.0).contains(&bw), "bandwidth estimate {bw} of 20");
    sim.link.rate /= 4.0;
    sim.run_until(30.0);
    let bw = sim.model().1;
    assert!((4.5..5.5).contains(&bw), "bandwidth estimate {bw} of 5");
    assert!(sim.throughput(0, 25.0, 30.0) > 4.2);
}

/// Random loss that collapses a loss-based controller leaves BBR most of
/// the link. Not all of it: each lossy round trip still lowers the
/// short-term bounds until the next probe, and with some forty packets in
/// flight one loss is over the 2% threshold.
#[test]
fn random_loss_does_not_collapse_the_rate() {
    let link = Link::new(10.0, 40, 1.0).lossy(0.01);
    let mut bbr = Sim::new(link, &[BBR]);
    bbr.run_until(20.0);
    let mut cubic = Sim::new(link, &[CUBIC]);
    cubic.run_until(20.0);
    let (b, c) = (bbr.throughput(0, 5.0, 20.0), cubic.throughput(0, 5.0, 20.0));
    assert!(b > 6.0, "BBR {b} Mbit/s of 10");
    assert!(b > 2.0 * c, "BBR {b}, CUBIC {c}");
}

#[test]
fn a_shallow_buffer_bounds_the_data_in_flight() {
    let mut sim = Sim::new(Link::new(10.0, 40, 0.2), &[BBR]);
    sim.run_until(20.0);
    let got = sim.throughput(0, 5.0, 20.0);
    assert!(got > 7.0, "{got} Mbit/s of 10");
}

#[test]
fn two_bbr_flows_share_the_link() {
    let mut sim = Sim::new(Link::new(20.0, 40, 1.0), &[BBR, BBR]);
    sim.run_until(60.0);
    let (a, b) = (sim.throughput(0, 30.0, 60.0), sim.throughput(1, 30.0, 60.0));
    assert!(a + b > 17.0, "{a} + {b} of 20");
    let jain = (a + b).powi(2) / (2.0 * (a * a + b * b));
    assert!(jain > 0.8, "{a} against {b}");
}

/// The figures quoted in the documentation:
/// `cargo test -p hopf-quic --lib compare_with_cubic -- --ignored --nocapture`.
#[test]
#[ignore = "a report, not a check"]
fn compare_with_cubic() {
    let links = [
        ("10 Mbit/s, 40 ms, 1 BDP buffer", Link::new(10.0, 40, 1.0)),
        ("10 Mbit/s, 40 ms, 0.2 BDP buffer", Link::new(10.0, 40, 0.2)),
        ("10 Mbit/s, 40 ms, 8 BDP buffer", Link::new(10.0, 40, 8.0)),
        ("10 Mbit/s, 40 ms, 1 BDP, 1% loss", Link::new(10.0, 40, 1.0).lossy(0.01)),
        ("100 Mbit/s, 100 ms, 1 BDP buffer", Link::new(100.0, 100, 1.0)),
    ];
    println!("\nalone: link | algorithm | Mbit/s | mean queueing ms");
    for (name, link) in links {
        for algorithm in [CUBIC, BBR] {
            let mut sim = Sim::new(link, &[algorithm]);
            sim.run_until(60.0);
            println!("{name} | {algorithm:?} | {:.2} | {:.1}", sim.throughput(0, 0.0, 60.0), sim.mean_queueing_ms());
        }
    }
    println!("\nshared: link | flows | Mbit/s each");
    for buffer in [0.5, 1.0, 4.0] {
        for pair in [[CUBIC, CUBIC], [BBR, BBR], [BBR, CUBIC]] {
            let mut sim = Sim::new(Link::new(20.0, 40, buffer), &pair);
            sim.run_until(120.0);
            println!(
                "20 Mbit/s, 40 ms, {buffer} BDP | {pair:?} | {:.2} / {:.2}",
                sim.throughput(0, 30.0, 120.0),
                sim.throughput(1, 30.0, 120.0)
            );
        }
    }
}

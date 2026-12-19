// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! BBRv3 as described by draft-ietf-ccwg-bbr-07 (Experimental). Names follow
//! the draft's pseudocode so that the two can be read side by side.
//!
//! Two departures:
//!
//! - The draft gives no response to ECN. Here a round trip that sees new CE
//!   marks lowers the short-term bounds as a lossy round does, and does
//!   nothing else.
//! - Loss recovery here never finds that a loss was spurious, so the state
//!   the draft saves in order to undo its response to one is not kept.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::congestion::{CongestionAlgorithm, CongestionController, Controller};
use super::delivery_rate::{RateSample, TxState};

const INFINITY: u64 = u64::MAX;

const STARTUP_PACING_GAIN: f64 = 2.77;
const DRAIN_PACING_GAIN: f64 = 0.5;
const DEFAULT_CWND_GAIN: f64 = 2.0;
const PACING_MARGIN_PERCENT: f64 = 1.0;
const LOSS_THRESH: f64 = 0.02;
const BETA: f64 = 0.7;
const HEADROOM: f64 = 0.15;
const MIN_PIPE_CWND_PACKETS: u64 = 4;
const STARTUP_FULL_LOSS_COUNT: u32 = 6;
const EXTRA_ACKED_FILTER_LEN: u64 = 10;
const MIN_RTT_FILTER_LEN: Duration = Duration::from_secs(10);
const PROBE_RTT_CWND_GAIN: f64 = 0.5;
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
/// The send quantum, in time at the pacing rate. The draft suggests 1 ms;
/// the driver's timer can be that late by itself, and credit not held is
/// rate lost.
const QUANTUM: Duration = Duration::from_millis(2);
const MAX_QUANTUM: u64 = 64 * 1024;

/// The state machine's states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Startup,
    Drain,
    ProbeBwDown,
    ProbeBwCruise,
    ProbeBwRefill,
    ProbeBwUp,
    ProbeRtt,
}

impl State {
    fn in_probe_bw(self) -> bool {
        matches!(self, Self::ProbeBwDown | Self::ProbeBwCruise | Self::ProbeBwRefill | Self::ProbeBwUp)
    }
}

/// A BBRv3 controller for one path.
#[derive(Debug)]
pub struct Bbr3 {
    // The connection state the draft calls C.
    smss: u64,
    initial_cwnd: u64,
    cwnd: u64,
    bytes_in_flight: u64,
    delivered: u64,
    lost: u64,
    /// `None` until there is a round-trip time to work one out from.
    pacing_rate: Option<f64>,
    /// The window was used in full in this round trip, or the last.
    cwnd_limited: [bool; 2],

    state: State,
    pacing_gain: f64,
    cwnd_gain: f64,

    round_count: u64,
    round_start: bool,
    next_round_delivered: u64,
    idle_restart: bool,
    drain_start_round: u64,

    /// `max_bw` over this ProbeBW cycle and the last: `(cycle, bandwidth)`.
    max_bw_filter: [(u64, f64); 2],
    cycle_count: u64,
    max_bw: f64,
    bw_shortterm: f64,
    bw: f64,
    min_rtt: Option<Duration>,
    min_rtt_stamp: Instant,
    min_rtt_expired: bool,
    extra_acked: u64,
    /// Decreasing `(round, bytes)`, the front being the windowed maximum.
    extra_acked_filter: VecDeque<(u64, u64)>,
    extra_acked_interval_start: Option<Instant>,
    extra_acked_delivered: u64,
    max_inflight: u64,
    inflight_longterm: u64,
    inflight_shortterm: u64,

    bw_latest: f64,
    inflight_latest: u64,
    loss_round_delivered: u64,
    loss_round_start: bool,
    loss_in_round: bool,
    loss_events_in_round: u32,
    /// When the current loss recovery episode began.
    recovery_start: Option<Instant>,
    prior_cwnd: u64,

    full_bw_reached: bool,
    full_bw_now: bool,
    full_bw: f64,
    full_bw_count: u32,

    bw_probe_stopping: bool,
    check_probe_loss: bool,
    bw_probe_up_acked: u64,
    probe_up_acked_per_inc: u64,
    bw_probe_up_rounds: u32,
    rounds_since_probe_up: u64,
    reno_rounds_bound: u64,
    bw_probe_wait: Duration,
    cycle_stamp: Option<Instant>,
    prev_probe_too_high: bool,
    prev_probe_precautionary: bool,

    probe_rtt_done_stamp: Option<Instant>,
    probe_rtt_round_done: bool,
    probe_rtt_cwnd: u64,

    random: u64,
}

impl Bbr3 {
    /// A controller for a new path, its probe timing drawn from `seed`.
    pub fn new(max_datagram_size: usize, seed: u64) -> Self {
        let smss = max_datagram_size.max(1) as u64;
        let initial_cwnd = CongestionController::initial_window(max_datagram_size);
        Self {
            smss,
            initial_cwnd,
            cwnd: initial_cwnd,
            bytes_in_flight: 0,
            delivered: 0,
            lost: 0,
            pacing_rate: None,
            cwnd_limited: [false; 2],
            state: State::Startup,
            pacing_gain: STARTUP_PACING_GAIN,
            cwnd_gain: DEFAULT_CWND_GAIN,
            round_count: 0,
            round_start: false,
            next_round_delivered: 0,
            idle_restart: false,
            drain_start_round: 0,
            max_bw_filter: [(0, 0.0); 2],
            cycle_count: 0,
            max_bw: 0.0,
            bw_shortterm: f64::INFINITY,
            bw: 0.0,
            min_rtt: None,
            // Meaningless until `min_rtt` is set, which sets this too.
            min_rtt_stamp: Instant::now(),
            min_rtt_expired: false,
            extra_acked: 0,
            extra_acked_filter: VecDeque::new(),
            extra_acked_interval_start: None,
            extra_acked_delivered: 0,
            max_inflight: initial_cwnd,
            inflight_longterm: INFINITY,
            inflight_shortterm: INFINITY,
            bw_latest: 0.0,
            inflight_latest: 0,
            loss_round_delivered: 0,
            loss_round_start: false,
            loss_in_round: false,
            loss_events_in_round: 0,
            recovery_start: None,
            prior_cwnd: 0,
            full_bw_reached: false,
            full_bw_now: false,
            full_bw: 0.0,
            full_bw_count: 0,
            bw_probe_stopping: false,
            check_probe_loss: false,
            bw_probe_up_acked: 0,
            probe_up_acked_per_inc: INFINITY,
            bw_probe_up_rounds: 0,
            rounds_since_probe_up: 0,
            reno_rounds_bound: 63,
            bw_probe_wait: Duration::ZERO,
            cycle_stamp: None,
            prev_probe_too_high: false,
            prev_probe_precautionary: false,
            probe_rtt_done_stamp: None,
            probe_rtt_round_done: false,
            probe_rtt_cwnd: INFINITY,
            random: seed | 1,
        }
    }

    /// A pseudo-random number (xorshift): only the spread matters.
    fn random(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random
    }

    fn min_pipe_cwnd(&self) -> u64 {
        MIN_PIPE_CWND_PACKETS * self.smss
    }

    // Round trips.

    fn start_round(&mut self) {
        self.next_round_delivered = self.delivered;
    }

    fn update_round(&mut self, rs: &RateSample) {
        self.round_start = rs.prior_delivered >= self.next_round_delivered;
        if self.round_start {
            self.start_round();
            self.round_count += 1;
            self.rounds_since_probe_up += 1;
            self.cwnd_limited = [false, self.cwnd_limited[0]];
        }
    }

    fn is_cwnd_limited(&self) -> bool {
        self.cwnd_limited.contains(&true)
    }

    // The path model.

    fn update_max_bw(&mut self, rs: &RateSample) {
        self.update_round(rs);
        let Some(rate) = rs.delivery_rate else {
            return;
        };
        if rate > 0.0 && (rate >= self.max_bw || !rs.app_limited) {
            let cycle = self.cycle_count;
            let slot = &mut self.max_bw_filter[(cycle & 1) as usize];
            if slot.0 != cycle {
                *slot = (cycle, 0.0);
            }
            slot.1 = slot.1.max(rate);
            self.max_bw = self
                .max_bw_filter
                .iter()
                .filter(|(at, _)| *at + 1 >= cycle)
                .fold(0.0, |max, (_, rate)| max.max(*rate));
        }
    }

    fn update_ack_aggregation(&mut self, rs: &RateSample, now: Instant) {
        let start = *self.extra_acked_interval_start.get_or_insert(now);
        let mut expected = (self.bw * now.saturating_duration_since(start).as_secs_f64()) as u64;
        if self.extra_acked_delivered <= expected {
            self.extra_acked_delivered = 0;
            self.extra_acked_interval_start = Some(now);
            expected = 0;
        }
        self.extra_acked_delivered += rs.newly_acked;
        let extra = self.extra_acked_delivered.saturating_sub(expected).min(self.cwnd);
        let window = if self.full_bw_reached { EXTRA_ACKED_FILTER_LEN } else { 1 };
        while self.extra_acked_filter.back().is_some_and(|(_, v)| *v <= extra) {
            self.extra_acked_filter.pop_back();
        }
        self.extra_acked_filter.push_back((self.round_count, extra));
        while self.extra_acked_filter.front().is_some_and(|(round, _)| round + window <= self.round_count) {
            self.extra_acked_filter.pop_front();
        }
        self.extra_acked = self.extra_acked_filter.front().map_or(0, |(_, v)| *v);
    }

    fn reset_congestion_signals(&mut self) {
        self.loss_in_round = false;
        self.loss_events_in_round = 0;
        self.bw_latest = 0.0;
        self.inflight_latest = 0;
    }

    fn reset_short_term_model(&mut self) {
        self.bw_shortterm = f64::INFINITY;
        self.inflight_shortterm = INFINITY;
    }

    fn update_latest_delivery_signals(&mut self, rs: &RateSample) {
        self.loss_round_start = false;
        self.bw_latest = self.bw_latest.max(rs.delivery_rate.unwrap_or(0.0));
        self.inflight_latest = self.inflight_latest.max(rs.delivered);
        if rs.prior_delivered >= self.loss_round_delivered {
            self.loss_round_delivered = self.delivered;
            self.loss_round_start = true;
        }
    }

    fn advance_latest_delivery_signals(&mut self, rs: &RateSample) {
        if self.loss_round_start {
            self.bw_latest = rs.delivery_rate.unwrap_or(0.0);
            self.inflight_latest = rs.delivered;
            self.loss_events_in_round = 0;
        }
    }

    fn update_congestion_signals(&mut self, rs: &RateSample) {
        self.update_max_bw(rs);
        if !self.loss_round_start {
            return;
        }
        self.adapt_lower_bounds_from_congestion();
        self.loss_in_round = false;
    }

    fn is_probing_bw(&self) -> bool {
        matches!(self.state, State::Startup | State::ProbeBwRefill | State::ProbeBwUp)
    }

    fn adapt_lower_bounds_from_congestion(&mut self) {
        if self.is_probing_bw() || !self.loss_in_round {
            return;
        }
        if self.bw_shortterm == f64::INFINITY {
            self.bw_shortterm = self.max_bw;
        }
        if self.inflight_shortterm == INFINITY {
            self.inflight_shortterm = self.cwnd;
        }
        self.bw_shortterm = self.bw_latest.max(BETA * self.bw_shortterm);
        self.inflight_shortterm = self.inflight_latest.max((BETA * self.inflight_shortterm as f64) as u64);
    }

    fn note_loss(&mut self) {
        if !self.loss_in_round {
            self.loss_round_delivered = self.delivered;
        }
        self.loss_in_round = true;
    }

    fn bound_bw_for_model(&mut self) {
        self.bw = self.max_bw.min(self.bw_shortterm);
    }

    fn is_inflight_too_high(rs: &RateSample) -> bool {
        rs.lost as f64 > rs.tx_in_flight as f64 * LOSS_THRESH
    }

    // Volumes.

    fn bdp_multiple(&self, gain: f64) -> u64 {
        match self.min_rtt {
            None => self.initial_cwnd,
            Some(rtt) => (gain * self.bw * rtt.as_secs_f64()) as u64,
        }
    }

    fn quantization_budget(&self, inflight: u64) -> u64 {
        // For QUIC the offload budget is the send quantum.
        let rate = self.pacing_rate.unwrap_or(0.0);
        let cap = inflight.max(self.quantum(rate, self.smss)).max(self.min_pipe_cwnd());
        if self.state == State::ProbeBwUp {
            cap + 2 * self.smss
        } else {
            cap
        }
    }

    fn inflight(&self, gain: f64) -> u64 {
        self.quantization_budget(self.bdp_multiple(gain))
    }

    fn target_inflight(&self) -> u64 {
        self.bdp_multiple(1.0).min(self.cwnd)
    }

    fn inflight_with_headroom(&self) -> u64 {
        if self.inflight_longterm == INFINITY {
            return INFINITY;
        }
        let headroom = self.smss.max((HEADROOM * self.inflight_longterm as f64) as u64);
        self.inflight_longterm.saturating_sub(headroom).max(self.min_pipe_cwnd())
    }

    fn quantum(&self, rate: f64, smss: u64) -> u64 {
        ((rate * QUANTUM.as_secs_f64()) as u64).min(MAX_QUANTUM).max(2 * smss)
    }

    // Startup and Drain.

    fn reset_full_bw(&mut self) {
        self.full_bw = 0.0;
        self.full_bw_count = 0;
        self.full_bw_now = false;
    }

    fn check_full_bw_reached(&mut self, rs: &RateSample) {
        if self.full_bw_now || !self.round_start || rs.app_limited {
            return;
        }
        let Some(rate) = rs.delivery_rate else {
            return;
        };
        if rate >= self.full_bw * 1.25 {
            self.reset_full_bw();
            self.full_bw = rate;
            return;
        }
        self.full_bw_count += 1;
        self.full_bw_now = self.full_bw_count >= 3;
        if self.full_bw_now {
            self.full_bw_reached = true;
        }
    }

    fn enter_startup(&mut self) {
        self.state = State::Startup;
        self.pacing_gain = STARTUP_PACING_GAIN;
        self.cwnd_gain = DEFAULT_CWND_GAIN;
    }

    fn check_startup_high_loss(&mut self, rs: &RateSample) {
        if self.full_bw_reached
            || !self.loss_round_start
            || self.recovery_start.is_none()
            || self.loss_events_in_round < STARTUP_FULL_LOSS_COUNT
            || !Self::is_inflight_too_high(rs)
        {
            return;
        }
        self.full_bw_reached = true;
        self.inflight_longterm = self.bdp_multiple(1.0).max(self.inflight_latest);
    }

    fn check_startup_done(&mut self, rs: &RateSample) {
        self.check_startup_high_loss(rs);
        if self.state == State::Startup && self.full_bw_reached {
            self.state = State::Drain;
            self.pacing_gain = DRAIN_PACING_GAIN;
            self.cwnd_gain = DEFAULT_CWND_GAIN;
            self.drain_start_round = self.round_count;
        }
    }

    fn check_drain_done(&mut self, now: Instant) {
        if self.state == State::Drain
            && (self.bytes_in_flight <= self.inflight(1.0) || self.round_count > self.drain_start_round + 3)
        {
            self.start_probe_bw_down(now);
        }
    }

    // ProbeBW.

    fn pick_probe_wait(&mut self) {
        self.rounds_since_probe_up = self.random() & 1;
        self.reno_rounds_bound = 62 + (self.random() & 1);
        self.bw_probe_wait = Duration::from_millis(2000 + self.random() % 1001);
    }

    fn start_probe_bw_down(&mut self, now: Instant) {
        self.reset_congestion_signals();
        self.probe_up_acked_per_inc = INFINITY;
        self.pick_probe_wait();
        self.cycle_stamp = Some(now);
        self.bw_probe_stopping = true;
        self.start_round();
        self.state = State::ProbeBwDown;
        self.pacing_gain = 0.9;
        self.cwnd_gain = DEFAULT_CWND_GAIN;
    }

    fn start_probe_bw_cruise(&mut self) {
        self.state = State::ProbeBwCruise;
        self.pacing_gain = 1.0;
        self.cwnd_gain = DEFAULT_CWND_GAIN;
    }

    fn start_probe_bw_refill(&mut self) {
        self.reset_short_term_model();
        self.bw_probe_up_rounds = 0;
        self.bw_probe_up_acked = 0;
        self.prev_probe_precautionary = false;
        self.bw_probe_stopping = false;
        self.start_round();
        self.state = State::ProbeBwRefill;
        self.pacing_gain = 1.0;
        self.cwnd_gain = DEFAULT_CWND_GAIN;
    }

    fn start_probe_bw_up(&mut self, rs: &RateSample) {
        self.start_round();
        self.reset_full_bw();
        self.full_bw = rs.delivery_rate.unwrap_or(0.0);
        self.state = State::ProbeBwUp;
        self.pacing_gain = 1.25;
        self.cwnd_gain = 2.25;
        self.raise_inflight_longterm_slope();
    }

    fn is_time_to_probe_bw(&mut self, now: Instant) -> bool {
        let elapsed = self
            .cycle_stamp
            .is_some_and(|stamp| now.saturating_duration_since(stamp) > self.bw_probe_wait);
        let reno_rounds = (self.target_inflight() / self.smss).min(self.reno_rounds_bound);
        if elapsed || self.rounds_since_probe_up >= reno_rounds {
            self.start_probe_bw_refill();
            return true;
        }
        false
    }

    fn is_time_to_cruise(&self) -> bool {
        self.bytes_in_flight <= self.inflight_with_headroom() && self.bytes_in_flight <= self.inflight(1.0)
    }

    fn is_time_to_go_down(&mut self, rs: &RateSample) -> bool {
        if self.prev_probe_too_high && self.bytes_in_flight >= self.inflight_longterm {
            self.prev_probe_precautionary = true;
            return true;
        }
        if self.is_cwnd_limited() && self.cwnd >= self.inflight_longterm {
            // It is the bound that limits the rate, not the path.
            self.reset_full_bw();
            self.full_bw = rs.delivery_rate.unwrap_or(0.0);
            return false;
        }
        self.full_bw_now
    }

    fn update_probe_bw_cycle_phase(&mut self, rs: &RateSample, now: Instant) {
        if !self.full_bw_reached || self.adapt_long_term_model(rs) {
            return;
        }
        match self.state {
            State::ProbeBwDown => {
                if !self.is_time_to_probe_bw(now) && self.is_time_to_cruise() {
                    self.start_probe_bw_cruise();
                }
            }
            State::ProbeBwCruise => {
                self.is_time_to_probe_bw(now);
            }
            State::ProbeBwRefill => {
                if self.round_start {
                    self.check_probe_loss = true;
                    self.start_probe_bw_up(rs);
                }
            }
            State::ProbeBwUp => {
                if self.is_time_to_go_down(rs) {
                    self.prev_probe_too_high = false;
                    self.start_probe_bw_down(now);
                }
            }
            State::Startup | State::Drain | State::ProbeRtt => {}
        }
    }

    fn raise_inflight_longterm_slope(&mut self) {
        let growth = 1u64 << self.bw_probe_up_rounds;
        self.bw_probe_up_rounds = (self.bw_probe_up_rounds + 1).min(30);
        self.probe_up_acked_per_inc = (self.cwnd / growth).max(self.smss);
    }

    fn probe_inflight_longterm_upward(&mut self, rs: &RateSample) {
        if !self.is_cwnd_limited() || self.cwnd < self.inflight_longterm {
            return;
        }
        self.bw_probe_up_acked += rs.newly_acked;
        if self.bw_probe_up_acked >= self.probe_up_acked_per_inc {
            let delta = self.bw_probe_up_acked / self.probe_up_acked_per_inc;
            self.bw_probe_up_acked -= delta * self.probe_up_acked_per_inc;
            self.inflight_longterm = self.inflight_longterm.saturating_add(delta * self.smss);
        }
        if self.round_start {
            self.raise_inflight_longterm_slope();
        }
    }

    /// Whether this decided a state transition.
    fn adapt_long_term_model(&mut self, rs: &RateSample) -> bool {
        if self.bw_probe_stopping && self.round_start {
            // The last of the samples from the bandwidth probe.
            self.check_probe_loss = false;
            self.bw_probe_stopping = false;
            if self.state.in_probe_bw() && !rs.app_limited {
                self.cycle_count += 1;
            }
            if self.state.in_probe_bw() && self.prev_probe_precautionary && !self.prev_probe_too_high {
                self.start_probe_bw_refill();
                return true;
            }
        }
        if !Self::is_inflight_too_high(rs) && self.inflight_longterm != INFINITY {
            self.inflight_longterm = self.inflight_longterm.max(rs.tx_in_flight);
            if self.state == State::ProbeBwUp {
                self.probe_inflight_longterm_upward(rs);
            }
        }
        false
    }

    /// A probe for bandwidth lost too much: `tx_in_flight` is how much was
    /// in flight when the losses crossed the threshold.
    fn handle_inflight_too_high(&mut self, tx_in_flight: u64, app_limited: bool, now: Instant) {
        self.prev_probe_too_high = true;
        self.check_probe_loss = false;
        if !app_limited {
            self.inflight_longterm = tx_in_flight.max((self.target_inflight() as f64 * BETA) as u64);
        }
        if self.state == State::ProbeBwUp {
            self.start_probe_bw_down(now);
        }
    }

    // ProbeRTT.

    fn update_min_rtt(&mut self, rs: &RateSample, now: Instant) {
        self.min_rtt_expired =
            self.min_rtt.is_some() && now.saturating_duration_since(self.min_rtt_stamp) > MIN_RTT_FILTER_LEN;
        if self.min_rtt_expired {
            self.probe_rtt_cwnd = self.bdp_multiple(PROBE_RTT_CWND_GAIN);
        }
        if self.min_rtt_expired || self.min_rtt.is_none_or(|min| rs.rtt < min) {
            self.min_rtt = Some(rs.rtt);
            self.min_rtt_stamp = now;
        }
    }

    fn probe_rtt_cwnd(&self) -> u64 {
        self.bdp_multiple(PROBE_RTT_CWND_GAIN).min(self.probe_rtt_cwnd).max(self.min_pipe_cwnd())
    }

    fn check_probe_rtt(&mut self, rs: &RateSample, now: Instant) {
        if self.state != State::ProbeRtt && self.min_rtt_expired && !self.idle_restart {
            self.save_cwnd();
            self.state = State::ProbeRtt;
            self.pacing_gain = 1.0;
            self.cwnd_gain = PROBE_RTT_CWND_GAIN;
            self.probe_rtt_done_stamp = None;
            self.bw_probe_stopping = true;
            self.start_round();
        }
        if self.state == State::ProbeRtt {
            self.handle_probe_rtt(now);
        }
        if rs.delivered > 0 {
            self.idle_restart = false;
        }
    }

    fn handle_probe_rtt(&mut self, now: Instant) {
        if self.probe_rtt_done_stamp.is_none() {
            if self.bytes_in_flight <= self.probe_rtt_cwnd() {
                self.probe_rtt_done_stamp = Some(now + PROBE_RTT_DURATION);
                self.probe_rtt_round_done = false;
                self.start_round();
            }
        } else {
            self.probe_rtt_round_done |= self.round_start;
            if self.probe_rtt_round_done {
                self.check_probe_rtt_done(now);
            }
        }
    }

    fn check_probe_rtt_done(&mut self, now: Instant) {
        if self.probe_rtt_done_stamp.is_some_and(|done| now > done) {
            self.min_rtt_stamp = now;
            self.restore_cwnd();
            self.exit_probe_rtt(now);
        }
    }

    fn exit_probe_rtt(&mut self, now: Instant) {
        self.reset_short_term_model();
        if self.full_bw_reached {
            self.start_probe_bw_down(now);
            self.start_probe_bw_cruise();
        } else {
            self.enter_startup();
        }
    }

    // Control parameters.

    fn init_pacing_rate(&self, rtt: Duration) -> f64 {
        STARTUP_PACING_GAIN * self.initial_cwnd as f64 / rtt.max(Duration::from_millis(1)).as_secs_f64()
    }

    fn set_pacing_rate_with_gain(&mut self, gain: f64) {
        let rate = gain * self.bw * (100.0 - PACING_MARGIN_PERCENT) / 100.0;
        if rate > 0.0 && (self.full_bw_reached || self.pacing_rate.is_none_or(|old| rate > old)) {
            self.pacing_rate = Some(rate);
        }
    }

    fn save_cwnd(&mut self) {
        self.prior_cwnd = if self.recovery_start.is_none() && self.state != State::ProbeRtt {
            self.cwnd
        } else {
            self.prior_cwnd.max(self.cwnd)
        };
    }

    fn restore_cwnd(&mut self) {
        self.cwnd = self.cwnd.max(self.prior_cwnd);
    }

    fn set_cwnd(&mut self, rs: &RateSample) {
        let cap = self.bdp_multiple(self.cwnd_gain).saturating_add(self.extra_acked);
        self.max_inflight = self.quantization_budget(cap);
        if self.full_bw_reached {
            self.cwnd = (self.cwnd + rs.newly_acked).min(self.max_inflight);
        } else if self.cwnd < self.max_inflight || self.delivered < self.initial_cwnd {
            self.cwnd += rs.newly_acked;
        }
        self.cwnd = self.cwnd.max(self.min_pipe_cwnd());
        if self.state == State::ProbeRtt {
            self.cwnd = self.cwnd.min(self.probe_rtt_cwnd());
        }
        self.bound_cwnd_for_model();
    }

    fn bound_cwnd_for_model(&mut self) {
        let cap = if self.state.in_probe_bw() && self.state != State::ProbeBwCruise {
            self.inflight_longterm
        } else if matches!(self.state, State::ProbeRtt | State::ProbeBwCruise) {
            self.inflight_with_headroom()
        } else {
            INFINITY
        };
        let cap = cap.min(self.inflight_shortterm).max(self.min_pipe_cwnd());
        self.cwnd = self.cwnd.min(cap);
    }
}

impl Controller for Bbr3 {
    fn algorithm(&self) -> CongestionAlgorithm {
        CongestionAlgorithm::Bbr3
    }

    /// Restarting from idle: pace at the estimated rate, neither probing
    /// nor slowing.
    fn on_transmit(&mut self, now: Instant, app_limited: bool) {
        if self.bytes_in_flight == 0 && app_limited {
            self.idle_restart = true;
            self.extra_acked_interval_start = Some(now);
            if self.state.in_probe_bw() {
                self.set_pacing_rate_with_gain(1.0);
            } else if self.state == State::ProbeRtt {
                self.check_probe_rtt_done(now);
            }
        }
    }

    fn on_packet_sent(&mut self, bytes: usize) {
        self.bytes_in_flight += bytes as u64;
        if self.bytes_in_flight + self.smss > self.cwnd {
            self.cwnd_limited[0] = true;
        }
    }

    fn on_packet_acked(&mut self, sent_time: Instant, bytes: usize, _limited: bool, _now: Instant, _rtt: Duration) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes as u64);
        if self.recovery_start.is_some_and(|start| sent_time > start) {
            self.recovery_start = None;
            self.restore_cwnd();
        }
    }

    fn on_ack(&mut self, rs: &RateSample, now: Instant) {
        self.delivered += rs.newly_acked;
        if self.pacing_rate.is_none() {
            self.pacing_rate = Some(self.init_pacing_rate(rs.rtt));
        }
        self.update_latest_delivery_signals(rs);
        self.update_congestion_signals(rs);
        self.update_ack_aggregation(rs, now);
        self.check_full_bw_reached(rs);
        self.check_startup_done(rs);
        self.check_drain_done(now);
        self.update_probe_bw_cycle_phase(rs, now);
        self.update_min_rtt(rs, now);
        self.check_probe_rtt(rs, now);
        self.advance_latest_delivery_signals(rs);
        self.bound_bw_for_model();
        self.set_pacing_rate_with_gain(self.pacing_gain);
        self.set_cwnd(rs);
    }

    fn on_packet_lost(&mut self, bytes: usize, tx: &TxState, now: Instant) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes as u64);
        self.lost += bytes as u64;
        self.note_loss();
        self.loss_events_in_round += 1;
        if !self.check_probe_loss {
            return;
        }
        let size = bytes as u64;
        let lost = self.lost.saturating_sub(tx.lost);
        if lost as f64 > tx.in_flight as f64 * LOSS_THRESH {
            // How far into this packet the losses crossed the threshold.
            let inflight_before = tx.in_flight.saturating_sub(size) as f64;
            let lost_before = lost.saturating_sub(size) as f64;
            let prefix = ((LOSS_THRESH * inflight_before - lost_before) / (1.0 - LOSS_THRESH)).max(0.0);
            self.handle_inflight_too_high((inflight_before + prefix) as u64, tx.app_limited, now);
        }
    }

    fn on_congestion_event(&mut self, sent_time: Instant, now: Instant) {
        // One recovery episode covers all that was in flight when it began.
        if self.recovery_start.is_some_and(|start| sent_time <= start) {
            return;
        }
        self.save_cwnd();
        self.recovery_start = Some(now);
    }

    fn on_ecn_ce(&mut self, _sent_time: Instant, _now: Instant) {
        self.note_loss();
    }

    /// The draft's response to a retransmission timeout.
    fn on_persistent_congestion(&mut self) {
        self.save_cwnd();
        self.cwnd = self.bytes_in_flight + self.smss;
    }

    fn on_rtt_sample(&mut self, _latest_rtt: Duration) {}

    fn wants_app_limited(&self) -> bool {
        // Low rate samples taken while draining say nothing of the path.
        self.state == State::ProbeRtt
    }

    fn remove_from_bytes_in_flight(&mut self, bytes: usize) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes as u64);
    }

    fn restore_bytes_in_flight(&mut self, bytes: u64) {
        self.bytes_in_flight = bytes;
    }

    fn set_max_datagram_size(&mut self, size: usize) {
        self.smss = size.max(1) as u64;
        self.cwnd = self.cwnd.max(self.min_pipe_cwnd());
    }

    fn reset(&mut self) {
        let (in_flight, seed) = (self.bytes_in_flight, self.random());
        *self = Self::new(self.smss as usize, seed);
        self.bytes_in_flight = in_flight;
    }

    fn congestion_window(&self) -> u64 {
        self.cwnd
    }

    fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }

    fn ssthresh(&self) -> u64 {
        INFINITY
    }

    fn pacing_rate(&self, smoothed_rtt: Duration) -> f64 {
        self.pacing_rate.unwrap_or_else(|| self.init_pacing_rate(smoothed_rtt)).max(1.0)
    }

    fn send_quantum(&self, rate: f64, max_datagram_size: usize) -> u64 {
        self.quantum(rate, max_datagram_size as u64)
    }

    fn in_slow_start(&self) -> bool {
        !self.full_bw_reached
    }

    #[cfg(test)]
    fn set_congestion_window_for_tests(&mut self, window: u64) {
        self.cwnd = window;
    }

    #[cfg(test)]
    fn model_for_tests(&self) -> Option<(State, f64, Duration)> {
        Some((self.state, self.max_bw, self.min_rtt.unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MDS: usize = 1200;

    fn sample(prior_delivered: u64, newly_acked: u64) -> RateSample {
        RateSample {
            delivery_rate: Some(1_000_000.0),
            delivered: 40_000,
            interval: Duration::from_millis(40),
            prior_delivered,
            app_limited: false,
            tx_in_flight: 40_000,
            lost: 0,
            newly_acked,
            bytes_in_flight: 40_000,
            rtt: Duration::from_millis(40),
        }
    }

    /// A controller that has seen enough flat round trips to leave Startup.
    fn settled(now: Instant) -> Bbr3 {
        let mut bbr = Bbr3::new(MDS, 7);
        for round in 0..12u64 {
            bbr.on_packet_sent(40_000);
            bbr.on_packet_acked(now, 40_000, false, now, Duration::ZERO);
            bbr.on_ack(&sample(round * 40_000, 40_000), now + Duration::from_millis(40 * round));
        }
        assert!(bbr.full_bw_reached);
        assert!(bbr.state.in_probe_bw(), "{:?}", bbr.state);
        bbr
    }

    /// The draft says nothing of ECN; hopf's choice is that a round with new
    /// CE marks lowers the short-term bounds as a lossy round does.
    #[test]
    fn new_ce_marks_lower_the_short_term_bounds() {
        let now = Instant::now();
        let mut bbr = settled(now);
        assert_eq!(bbr.inflight_shortterm, INFINITY);
        let window = bbr.congestion_window();
        bbr.on_ecn_ce(now, now);
        // The round ends with the acknowledgement of what was sent since.
        bbr.on_ack(&sample(bbr.delivered, 1200), now + Duration::from_millis(600));
        assert!(bbr.inflight_shortterm < window, "{} against {window}", bbr.inflight_shortterm);
        assert!(bbr.bw_shortterm <= bbr.max_bw);
        assert_eq!(bbr.inflight_longterm, INFINITY, "CE is no probe that lost too much");
    }

    /// A recovery episode leaves the window to the model, and ends when a
    /// packet sent after it began is acknowledged.
    #[test]
    fn a_loss_does_not_itself_cut_the_window() {
        let now = Instant::now();
        let mut bbr = settled(now);
        let window = bbr.congestion_window();
        bbr.on_packet_sent(1200);
        bbr.on_packet_lost(1200, &TxState { in_flight: 40_000, ..TxState::default() }, now);
        bbr.on_congestion_event(now, now);
        assert_eq!(bbr.congestion_window(), window);
        bbr.on_packet_acked(now + Duration::from_millis(1), 0, false, now, Duration::ZERO);
        assert!(bbr.recovery_start.is_none());
    }

    #[test]
    fn persistent_congestion_leaves_room_for_one_datagram() {
        let now = Instant::now();
        let mut bbr = settled(now);
        bbr.on_persistent_congestion();
        assert_eq!(bbr.congestion_window(), bbr.bytes_in_flight() + MDS as u64);
    }
}

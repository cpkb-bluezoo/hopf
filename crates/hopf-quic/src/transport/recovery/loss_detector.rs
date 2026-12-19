// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Per-connection loss detection (RFC 9002 section 6 / Appendix A).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::transport::types::{SpaceId, StreamId};

use super::delivery_rate::AckedBatch;
use super::path_recovery::PathRecovery;
use super::sent_packet::{RecoverableFrame, SentPacket};

/// RFC 9002 §6.1.1: reordering tolerance in packets.
pub const K_PACKET_THRESHOLD: u64 = 3;

/// RFC 9002 §6.1.2: reordering tolerance in time (RTT multiplier).
pub const K_TIME_THRESHOLD: f64 = 9.0 / 8.0;

/// RFC 9002 Appendix A.2: timer granularity.
pub const K_GRANULARITY: Duration = Duration::from_millis(1);

/// RFC 9002 §7.6.1: persistent congestion duration multiplier.
pub const K_PERSISTENT_CONGESTION_THRESHOLD: u32 = 3;

/// Result of [`LossDetector::on_ack_received`].
#[derive(Debug)]
pub struct AckResult {
    /// Packets newly acknowledged by this ACK.
    pub newly_acked: Vec<SentPacket>,
    /// Packets newly declared lost while processing this ACK.
    pub newly_lost: Vec<SentPacket>,
}

/// Result of [`LossDetector::on_loss_detection_timeout`].
#[derive(Debug)]
pub struct TimeoutResult {
    /// Packets lost by time-threshold detection (empty if PTO).
    pub newly_lost: Vec<SentPacket>,
    /// Space the loss was detected in (`None` if PTO).
    pub loss_space: Option<SpaceId>,
    /// Space a probe should be sent in (`None` if time-threshold loss).
    pub probe_space: Option<SpaceId>,
}

#[derive(Debug)]
struct SpaceState {
    sent: BTreeMap<u64, SentPacket>,
    ack_eliciting_in_flight: usize,
    largest_acked: Option<u64>,
    time_of_last_ack_eliciting: Option<Instant>,
    loss_time: Option<Instant>,
}

impl SpaceState {
    fn new() -> Self {
        Self {
            sent: BTreeMap::new(),
            ack_eliciting_in_flight: 0,
            largest_acked: None,
            time_of_last_ack_eliciting: None,
            loss_time: None,
        }
    }
}

/// Loss detector: the packets in flight, per space. The round-trip and
/// congestion state they feed belongs to the path, passed in as
/// [`PathRecovery`].
#[derive(Debug)]
pub struct LossDetector {
    spaces: [SpaceState; 3],
    pto_count: u32,
    handshake_confirmed: bool,
    /// When a packet was last sent or acknowledged: what a probe with
    /// nothing in flight is timed from.
    timer_base: Option<Instant>,
    /// RFC 9002 section 7.8: the last flush ran out of data (or the peer's
    /// flow control held it back) rather than being limited by the
    /// congestion window, so acknowledgements must not grow the window.
    app_limited: bool,
}

impl Default for LossDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl LossDetector {
    /// Create a loss detector with nothing in flight.
    pub fn new() -> Self {
        Self {
            spaces: [SpaceState::new(), SpaceState::new(), SpaceState::new()],
            pto_count: 0,
            handshake_confirmed: false,
            timer_base: None,
            app_limited: false,
        }
    }

    /// Record whether the sender is application-limited (RFC 9002 section
    /// 7.8): true when the last flush stopped for lack of data or because of
    /// the peer's flow control, false when the congestion window stopped it.
    pub fn set_app_limited(&mut self, app_limited: bool) {
        self.app_limited = app_limited;
    }

    /// Record that the handshake is confirmed (RFC 9001 §4.1.2).
    pub fn set_handshake_confirmed(&mut self, confirmed: bool) {
        self.handshake_confirmed = confirmed;
    }

    /// Whether the handshake is confirmed.
    pub fn handshake_confirmed(&self) -> bool {
        self.handshake_confirmed
    }

    /// Record that a packet was sent (Appendix A.5 `OnPacketSent`).
    // RFC 9002 loss-detection inputs; each is an independent per-packet fact, not a natural bundle.
    #[allow(clippy::too_many_arguments)]
    pub fn on_packet_sent(
        &mut self,
        path: &mut PathRecovery,
        space: SpaceId,
        packet_number: u64,
        now: Instant,
        ack_eliciting: bool,
        in_flight: bool,
        sent_bytes: usize,
        frames: Vec<RecoverableFrame>,
    ) {
        let mut packet = SentPacket::new(
            packet_number,
            now,
            ack_eliciting,
            in_flight,
            sent_bytes,
            frames,
        );
        packet.path_id = path.id;
        if in_flight {
            let in_flight = path.congestion.bytes_in_flight();
            packet.tx = path.rate.on_packet_sent(now, sent_bytes as u64, in_flight);
            path.congestion.on_transmit(now, path.rate.is_app_limited());
        }
        if ack_eliciting && in_flight {
            self.timer_base = Some(now);
        }
        let sp = self.space_mut(space);
        if ack_eliciting && in_flight {
            sp.ack_eliciting_in_flight += 1;
        }
        if in_flight && ack_eliciting {
            sp.time_of_last_ack_eliciting = Some(now);
        }
        sp.sent.insert(packet_number, packet);
        if in_flight {
            path.congestion.on_packet_sent(sent_bytes);
        }
    }

    /// Process a received ACK frame (Appendix A.7 `OnAckReceived`).
    // RFC 9002 loss-detection inputs; each is an independent per-ACK fact, not a natural bundle.
    #[allow(clippy::too_many_arguments)]
    pub fn on_ack_received(
        &mut self,
        path: &mut PathRecovery,
        space: SpaceId,
        largest_acked: u64,
        ack_delay: Duration,
        ack_ranges: &[(u64, u64)],
        max_ack_delay: Duration,
        now: Instant,
        peer_address_validated: bool,
    ) -> AckResult {
        self.on_ack_received_ecn(path, space, largest_acked, ack_delay, ack_ranges, max_ack_delay, now, peer_address_validated, &mut |_| false)
    }

    /// [`Self::on_ack_received`], asking `congestion_experienced` whether the
    /// ACK reports a new CE mark for the packets it newly acknowledges; if so
    /// that is a congestion event (RFC 9002 section 7.1), entered before they
    /// can open the window.
    // RFC 9002 loss-detection inputs; each is an independent per-ACK fact, not a natural bundle.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_ack_received_ecn(
        &mut self,
        path: &mut PathRecovery,
        space: SpaceId,
        largest_acked: u64,
        ack_delay: Duration,
        ack_ranges: &[(u64, u64)],
        max_ack_delay: Duration,
        now: Instant,
        peer_address_validated: bool,
        congestion_experienced: &mut dyn FnMut(&[SentPacket]) -> bool,
    ) -> AckResult {
        {
            let sp = self.space_mut(space);
            sp.largest_acked = Some(match sp.largest_acked {
                Some(cur) => cur.max(largest_acked),
                None => largest_acked,
            });
        }

        let newly_acked = self.detect_and_remove_acked(space, ack_ranges);
        if newly_acked.is_empty() {
            return AckResult {
                newly_acked,
                newly_lost: Vec::new(),
            };
        }
        self.timer_base = Some(now);

        let largest_newly_acked = newly_acked.last().unwrap();
        if largest_newly_acked.packet_number == largest_acked
            && largest_newly_acked.path_id == path.id
            && newly_acked.iter().any(|p| p.ack_eliciting)
        {
            let sample = now.saturating_duration_since(largest_newly_acked.time_sent);
            path.rtt
                .on_rtt_sample(sample, ack_delay, max_ack_delay, self.handshake_confirmed);
            path.congestion.on_rtt_sample(path.rtt.latest_rtt());
            if path.first_rtt_sample.is_none() {
                path.first_rtt_sample = Some(now);
            }
        }

        let newly_lost = self.detect_and_remove_lost(path, space, now);
        self.on_packets_lost(path, &newly_lost, max_ack_delay, now);

        if congestion_experienced(&newly_acked) {
            let sent = newly_acked.iter().filter(|p| p.path_id == path.id).map(|p| p.time_sent).max();
            if let Some(sent) = sent {
                path.congestion.on_ecn_ce(sent, now);
            }
        }

        let mut batch = AckedBatch::default();
        for acked in &newly_acked {
            if acked.in_flight && acked.path_id == path.id {
                path.congestion.on_packet_acked(
                    acked.time_sent,
                    acked.sent_bytes,
                    self.app_limited,
                    now,
                    path.rtt.smoothed_rtt(),
                );
                path.rate.on_packet_acked(&mut batch, acked.tx, acked.time_sent, acked.sent_bytes as u64, now);
            }
        }
        let in_flight = path.congestion.bytes_in_flight();
        if let Some(sample) = path.rate.sample(batch, path.rtt.min_rtt(), in_flight) {
            path.congestion.on_ack(&sample, now);
            if path.congestion.wants_app_limited() {
                path.on_app_limited();
            }
        }

        if peer_address_validated {
            self.pto_count = 0;
        }

        AckResult {
            newly_acked,
            newly_lost,
        }
    }

    fn detect_and_remove_acked(
        &mut self,
        space: SpaceId,
        ack_ranges: &[(u64, u64)],
    ) -> Vec<SentPacket> {
        let sp = self.space_mut(space);
        let mut newly_acked = BTreeMap::new();
        for &(low, high) in ack_ranges {
            if low > high {
                continue;
            }
            let keys: Vec<u64> = sp.sent.range(low..=high).map(|(k, _)| *k).collect();
            for pn in keys {
                if let Some(packet) = sp.sent.remove(&pn) {
                    if packet.ack_eliciting && packet.in_flight {
                        sp.ack_eliciting_in_flight =
                            sp.ack_eliciting_in_flight.saturating_sub(1);
                    }
                    newly_acked.insert(pn, packet);
                }
            }
        }
        newly_acked.into_values().collect()
    }

    fn detect_and_remove_lost(&mut self, path: &PathRecovery, space: SpaceId, now: Instant) -> Vec<SentPacket> {
        let largest_acked = match self.space(space).largest_acked {
            Some(v) => v,
            None => return Vec::new(),
        };

        let latest = path.rtt.latest_rtt();
        let smoothed = path.rtt.smoothed_rtt();
        let base_ms = latest.max(smoothed).as_millis() as f64;
        let loss_delay =
            Duration::from_millis((K_TIME_THRESHOLD * base_ms).max(1.0) as u64).max(K_GRANULARITY);
        let lost_send_time = now.checked_sub(loss_delay);

        let sp = self.space_mut(space);
        sp.loss_time = None;

        let candidates: Vec<u64> = sp.sent.range(..=largest_acked).map(|(k, _)| *k).collect();
        let mut lost = Vec::new();
        for pn in candidates {
            let Some(packet) = sp.sent.get(&pn) else {
                continue;
            };
            let time_lost = lost_send_time
                .map(|t| packet.time_sent <= t)
                .unwrap_or(false);
            let packet_lost = largest_acked >= packet.packet_number + K_PACKET_THRESHOLD;
            if time_lost || packet_lost {
                let packet = sp.sent.remove(&pn).unwrap();
                if packet.ack_eliciting && packet.in_flight {
                    sp.ack_eliciting_in_flight = sp.ack_eliciting_in_flight.saturating_sub(1);
                }
                lost.push(packet);
            } else {
                let candidate = packet.time_sent + loss_delay;
                sp.loss_time = Some(match sp.loss_time {
                    Some(cur) => cur.min(candidate),
                    None => candidate,
                });
            }
        }
        lost
    }

    fn on_packets_lost(
        &mut self,
        path: &mut PathRecovery,
        lost: &[SentPacket],
        max_ack_delay: Duration,
        now: Instant,
    ) {
        if lost.is_empty() {
            return;
        }
        let mut sent_time_of_last_loss: Option<Instant> = None;
        for packet in lost {
            if packet.in_flight && packet.path_id == path.id {
                // A lost MTU probe says nothing about congestion.
                if packet.mtu_probe {
                    path.congestion.remove_from_bytes_in_flight(packet.sent_bytes);
                    continue;
                }
                path.rate.on_packet_lost(packet.sent_bytes as u64);
                path.congestion.on_packet_lost(packet.sent_bytes, &packet.tx, now);
                sent_time_of_last_loss = Some(match sent_time_of_last_loss {
                    Some(t) => t.max(packet.time_sent),
                    None => packet.time_sent,
                });
            }
        }
        if let Some(sent) = sent_time_of_last_loss {
            path.congestion.on_congestion_event(sent, now);
        }

        if path.first_rtt_sample.is_none() {
            return;
        }
        if self.is_in_persistent_congestion(path, lost, max_ack_delay) {
            path.congestion.on_persistent_congestion();
        }
    }

    fn is_in_persistent_congestion(
        &self,
        path: &PathRecovery,
        lost: &[SentPacket],
        max_ack_delay: Duration,
    ) -> bool {
        let Some(first_rtt) = path.first_rtt_sample else {
            return false;
        };
        let smoothed_ms = path.rtt.smoothed_rtt().as_millis() as u64;
        let rttvar_ms = path.rtt.rtt_var().as_millis() as u64;
        let gran_ms = K_GRANULARITY.as_millis() as u64;
        let max_ack_ms = max_ack_delay.as_millis() as u64;
        let duration_threshold = Duration::from_millis(
            (smoothed_ms + (4 * rttvar_ms).max(gran_ms) + max_ack_ms)
                * u64::from(K_PERSISTENT_CONGESTION_THRESHOLD),
        );

        let mut run_first_ack_eliciting: Option<&SentPacket> = None;
        let mut previous: Option<&SentPacket> = None;
        for packet in lost.iter().filter(|p| p.path_id == path.id && !p.mtu_probe) {
            if packet.time_sent <= first_rtt {
                run_first_ack_eliciting = None;
                previous = None;
                continue;
            }
            let continues_run = previous
                .map(|p| packet.packet_number == p.packet_number + 1)
                .unwrap_or(false);
            if !continues_run {
                run_first_ack_eliciting = None;
            }
            if packet.ack_eliciting {
                match run_first_ack_eliciting {
                    None => run_first_ack_eliciting = Some(packet),
                    Some(first) => {
                        if packet
                            .time_sent
                            .saturating_duration_since(first.time_sent)
                            >= duration_threshold
                        {
                            return true;
                        }
                    }
                }
            }
            previous = Some(packet);
        }
        false
    }

    /// When the loss detection timer should next fire (Appendix A.8).
    pub fn loss_detection_timeout(
        &self,
        path: &PathRecovery,
        server_at_anti_amplification_limit: bool,
        peer_address_validated: bool,
        has_handshake_keys: bool,
        max_ack_delay: Duration,
        now: Instant,
    ) -> Option<Instant> {
        if let Some(t) = self.earliest_loss_time() {
            return Some(t);
        }
        if server_at_anti_amplification_limit {
            return None;
        }
        if !self.has_ack_eliciting_in_flight() && peer_address_validated {
            return None;
        }
        self.pto_time_and_space(path, peer_address_validated, has_handshake_keys, max_ack_delay, now)
            .0
    }

    fn earliest_loss_time(&self) -> Option<Instant> {
        self.spaces
            .iter()
            .filter_map(|s| s.loss_time)
            .min()
    }

    fn earliest_loss_space(&self) -> SpaceId {
        let mut best: Option<(Instant, SpaceId)> = None;
        for (i, sp) in self.spaces.iter().enumerate() {
            if let Some(t) = sp.loss_time {
                let space = index_to_space(i);
                best = Some(match best {
                    Some((cur, s)) if t >= cur => (cur, s),
                    _ => (t, space),
                });
            }
        }
        best.map(|(_, s)| s).unwrap_or(SpaceId::Initial)
    }

    fn has_ack_eliciting_in_flight(&self) -> bool {
        self.spaces.iter().any(|s| s.ack_eliciting_in_flight > 0)
    }

    fn has_ack_eliciting_in_flight_space(&self, space: SpaceId) -> bool {
        self.space(space).ack_eliciting_in_flight > 0
    }

    fn pto_time_and_space(
        &self,
        path: &PathRecovery,
        _peer_address_validated: bool,
        has_handshake_keys: bool,
        max_ack_delay: Duration,
        now: Instant,
    ) -> (Option<Instant>, SpaceId) {
        let smoothed_ms = path.rtt.smoothed_rtt().as_millis() as u64;
        let rttvar_ms = path.rtt.rtt_var().as_millis() as u64;
        let gran_ms = K_GRANULARITY.as_millis() as u64;
        let base_ms = smoothed_ms + (4 * rttvar_ms).max(gran_ms);
        let duration = Duration::from_millis(base_ms << self.pto_count.min(16));

        if !self.has_ack_eliciting_in_flight() {
            let space = if has_handshake_keys {
                SpaceId::Handshake
            } else {
                SpaceId::Initial
            };
            // Appendix A.8 sets the timer when something happens; here it is
            // worked out when asked for, so a deadline counted from `now`
            // would recede for ever.
            return (Some(self.timer_base.unwrap_or(now) + duration), space);
        }

        let mut pto_timeout: Option<Instant> = None;
        let mut pto_space = SpaceId::Initial;
        for space in [SpaceId::Initial, SpaceId::Handshake, SpaceId::Data] {
            if !self.has_ack_eliciting_in_flight_space(space) {
                continue;
            }
            let mut level_duration = duration;
            if space == SpaceId::Data {
                if !self.handshake_confirmed {
                    return (pto_timeout, pto_space);
                }
                level_duration += max_ack_delay * (1u32 << self.pto_count.min(16));
            }
            let Some(last) = self.space(space).time_of_last_ack_eliciting else {
                continue;
            };
            let candidate = last + level_duration;
            if pto_timeout.map(|t| candidate < t).unwrap_or(true) {
                pto_timeout = Some(candidate);
                pto_space = space;
            }
        }
        (pto_timeout, pto_space)
    }

    /// Handle loss detection timer expiry (Appendix A.9).
    pub fn on_loss_detection_timeout(
        &mut self,
        path: &mut PathRecovery,
        peer_address_validated: bool,
        has_handshake_keys: bool,
        max_ack_delay: Duration,
        now: Instant,
    ) -> TimeoutResult {
        if self.earliest_loss_time().is_some() {
            let space = self.earliest_loss_space();
            let lost = self.detect_and_remove_lost(path, space, now);
            self.on_packets_lost(path, &lost, max_ack_delay, now);
            return TimeoutResult {
                newly_lost: lost,
                loss_space: Some(space),
                probe_space: None,
            };
        }

        let (_, probe_space) =
            self.pto_time_and_space(path, peer_address_validated, has_handshake_keys, max_ack_delay, now);
        self.pto_count = self.pto_count.saturating_add(1);
        TimeoutResult {
            newly_lost: Vec::new(),
            loss_space: None,
            probe_space: Some(probe_space),
        }
    }

    /// The frames a Probe Timeout probe repeats (RFC 9002 section 6.2.4):
    /// those of the oldest ack-eliciting packet still in flight in `space`
    /// that carries any data (a probe PING or an ACK-only packet does not).
    /// The frames are moved out of the record, so if the packet is later
    /// declared lost nothing is requeued twice; the packet itself stays in
    /// flight, and is not declared lost here.
    pub fn oldest_ack_eliciting_frames(&mut self, space: SpaceId) -> Option<Vec<RecoverableFrame>> {
        let sp = self.space_mut(space);
        let packet = sp.sent.values_mut().find(|p| {
            p.ack_eliciting
                && p.in_flight
                && p.frames.iter().any(|f| !matches!(f, RecoverableFrame::Ping))
        })?;
        Some(std::mem::take(&mut packet.frames))
    }

    /// Whether any 1-RTT packet still in flight carries a frame for stream
    /// `id` (its data, FIN, RESET_STREAM, STOP_SENDING or a limit).
    pub fn has_in_flight_stream(&self, id: StreamId) -> bool {
        self.space(SpaceId::Data).sent.values().any(|p| {
            p.frames.iter().any(|f| match f {
                RecoverableFrame::Stream { id: sid, .. }
                | RecoverableFrame::ResetStream { id: sid, .. }
                | RecoverableFrame::StopSending { id: sid, .. }
                | RecoverableFrame::MaxStreamData { id: sid, .. }
                | RecoverableFrame::StreamDataBlocked { id: sid, .. } => *sid == id,
                _ => false,
            })
        })
    }

    /// Forget one sent packet without declaring it lost or acknowledged: it
    /// leaves bytes in flight and the ack-eliciting count, with no
    /// congestion event. For packets the peer is known to have discarded
    /// rather than dropped on the path, such as 0-RTT packets sent before a
    /// Retry (RFC 9000 section 17.2.5.2).
    pub fn discard_packet(&mut self, path: &mut PathRecovery, space: SpaceId, packet_number: u64) {
        let sp = self.space_mut(space);
        let Some(packet) = sp.sent.remove(&packet_number) else {
            return;
        };
        if packet.ack_eliciting && packet.in_flight {
            sp.ack_eliciting_in_flight = sp.ack_eliciting_in_flight.saturating_sub(1);
            sp.time_of_last_ack_eliciting = sp
                .sent
                .values()
                .filter(|p| p.ack_eliciting && p.in_flight)
                .map(|p| p.time_sent)
                .max();
        }
        if packet.in_flight && packet.path_id == path.id {
            path.congestion.remove_from_bytes_in_flight(packet.sent_bytes);
        }
    }

    /// Note that a packet went somewhere other than the current path, so
    /// that no path learns from its fate (RFC 9000 section 9.4).
    pub fn detach_from_path(&mut self, space: SpaceId, packet_number: u64) {
        if let Some(packet) = self.space_mut(space).sent.get_mut(&packet_number) {
            packet.path_id = u64::MAX;
        }
    }

    /// Record that the packet just sent was marked for congestion
    /// notification.
    pub(crate) fn mark_ecn(&mut self, space: SpaceId, packet_number: u64) {
        if let Some(packet) = self.space_mut(space).sent.get_mut(&packet_number) {
            packet.ecn_marked = true;
        }
    }

    /// Mark the packet just sent as a path MTU probe.
    pub(crate) fn mark_mtu_probe(&mut self, space: SpaceId, packet_number: u64) {
        if let Some(packet) = self.space_mut(space).sent.get_mut(&packet_number) {
            packet.mtu_probe = true;
        }
    }

    /// Bytes still in flight of the packets sent on path `path_id`.
    pub fn bytes_in_flight_on(&self, path_id: u64) -> u64 {
        self.spaces
            .iter()
            .flat_map(|s| s.sent.values())
            .filter(|p| p.in_flight && p.path_id == path_id)
            .map(|p| p.sent_bytes as u64)
            .sum()
    }

    /// Discard all tracked state for a packet number space (Appendix A.11).
    pub fn discard_packet_number_space(&mut self, path: &mut PathRecovery, space: SpaceId) {
        let sp = self.space_mut(space);
        let in_flight: Vec<usize> = sp
            .sent
            .values()
            .filter(|p| p.in_flight && p.path_id == path.id)
            .map(|p| p.sent_bytes)
            .collect();
        sp.sent.clear();
        sp.ack_eliciting_in_flight = 0;
        sp.time_of_last_ack_eliciting = None;
        sp.loss_time = None;
        for bytes in in_flight {
            path.congestion.remove_from_bytes_in_flight(bytes);
        }
        self.pto_count = 0;
    }

    fn space(&self, id: SpaceId) -> &SpaceState {
        &self.spaces[space_index(id)]
    }

    fn space_mut(&mut self, id: SpaceId) -> &mut SpaceState {
        &mut self.spaces[space_index(id)]
    }
}

fn space_index(id: SpaceId) -> usize {
    match id {
        SpaceId::Initial => 0,
        SpaceId::Handshake => 1,
        SpaceId::Data => 2,
    }
}

fn index_to_space(i: usize) -> SpaceId {
    match i {
        0 => SpaceId::Initial,
        1 => SpaceId::Handshake,
        _ => SpaceId::Data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::recovery::CongestionAlgorithm;

    fn detector() -> (LossDetector, PathRecovery) {
        (LossDetector::new(), PathRecovery::new(0, 1200, CongestionAlgorithm::NewReno))
    }

    fn base() -> Instant {
        Instant::now()
    }

    fn at(base: Instant, ms: u64) -> Instant {
        base + Duration::from_millis(ms)
    }

    #[test]
    fn on_packet_sent_tracks_bytes_in_flight() {
        let (mut d, mut p) = detector();
        let b = base();
        d.on_packet_sent(&mut p, SpaceId::Data, 0, at(b, 100), true, true, 500, vec![]);
        assert_eq!(p.congestion().bytes_in_flight(), 500);
    }

    #[test]
    fn ack_acknowledges_packet_and_takes_rtt_sample() {
        let (mut d, mut p) = detector();
        let b = base();
        d.on_packet_sent(&mut p, SpaceId::Data, 0, at(b, 100), true, true, 500, vec![]);
        let result = d.on_ack_received(
            &mut p,
            SpaceId::Data,
            0,
            Duration::ZERO,
            &[(0, 0)],
            Duration::from_millis(25),
            at(b, 150),
            true,
        );
        assert_eq!(result.newly_acked.len(), 1);
        assert_eq!(result.newly_acked[0].packet_number, 0);
        assert!(result.newly_lost.is_empty());
        assert_eq!(p.rtt().latest_rtt(), Duration::from_millis(50));
        assert_eq!(p.congestion().bytes_in_flight(), 0);
    }

    #[test]
    fn packet_threshold_loss_detection() {
        let (mut d, mut p) = detector();
        let b = base();
        d.on_packet_sent(&mut p, SpaceId::Initial, 0, at(b, 0), true, true, 50, vec![]);
        d.on_ack_received(
            &mut p,
            SpaceId::Initial,
            0,
            Duration::ZERO,
            &[(0, 0)],
            Duration::from_millis(25),
            at(b, 200),
            true,
        );

        d.on_packet_sent(&mut p, SpaceId::Data, 0, at(b, 1000), true, true, 100, vec![]);
        d.on_packet_sent(&mut p, SpaceId::Data, 1, at(b, 1000), true, true, 100, vec![]);
        d.on_packet_sent(&mut p, SpaceId::Data, 2, at(b, 1000), true, true, 100, vec![]);
        d.on_packet_sent(&mut p, SpaceId::Data, 3, at(b, 1005), true, true, 100, vec![]);

        let result = d.on_ack_received(
            &mut p,
            SpaceId::Data,
            3,
            Duration::ZERO,
            &[(3, 3)],
            Duration::from_millis(25),
            at(b, 1010),
            true,
        );
        assert_eq!(result.newly_acked.len(), 1);
        assert_eq!(result.newly_lost.len(), 1);
        assert_eq!(result.newly_lost[0].packet_number, 0);
    }

    #[test]
    fn time_threshold_loss_detection() {
        let (mut d, mut p) = detector();
        let b = base();
        d.on_packet_sent(&mut p, SpaceId::Initial, 0, at(b, 0), true, true, 50, vec![]);
        d.on_ack_received(
            &mut p,
            SpaceId::Initial,
            0,
            Duration::ZERO,
            &[(0, 0)],
            Duration::from_millis(25),
            at(b, 50),
            true,
        );

        d.on_packet_sent(&mut p, SpaceId::Data, 0, at(b, 1000), true, true, 100, vec![]);
        d.on_packet_sent(&mut p, SpaceId::Data, 1, at(b, 1000), true, true, 100, vec![]);
        d.on_packet_sent(&mut p, SpaceId::Data, 2, at(b, 1300), true, true, 100, vec![]);

        let result = d.on_ack_received(
            &mut p,
            SpaceId::Data,
            2,
            Duration::ZERO,
            &[(2, 2)],
            Duration::from_millis(25),
            at(b, 1350),
            true,
        );
        assert_eq!(result.newly_acked.len(), 1);
        assert_eq!(result.newly_lost.len(), 2);
        let lost_pns: Vec<u64> = result.newly_lost.iter().map(|p| p.packet_number).collect();
        assert!(lost_pns.contains(&0));
        assert!(lost_pns.contains(&1));
    }

    #[test]
    fn no_timeout_when_nothing_ack_eliciting_in_flight() {
        let (d, p) = detector();
        let b = base();
        assert!(d
            .loss_detection_timeout(&p, false, true, true, Duration::from_millis(25), at(b, 1000))
            .is_none());
    }

    #[test]
    fn pto_timeout_computation_and_backoff() {
        let (mut d, mut p) = detector();
        let b = base();
        d.set_handshake_confirmed(true);
        d.on_packet_sent(&mut p, SpaceId::Data, 0, at(b, 1000), true, true, 100, vec![]);

        let first = d
            .loss_detection_timeout(&p, false, true, true, Duration::from_millis(25), at(b, 1000))
            .unwrap();
        assert_eq!(first, at(b, 2022));

        let result =
            d.on_loss_detection_timeout(&mut p, true, true, Duration::from_millis(25), at(b, 2022));
        assert!(result.newly_lost.is_empty());
        assert_eq!(result.probe_space, Some(SpaceId::Data));

        let second = d
            .loss_detection_timeout(&p, false, true, true, Duration::from_millis(25), at(b, 2022))
            .unwrap();
        assert_eq!(second, at(b, 3044));
    }

    #[test]
    fn discard_packet_number_space_clears_state() {
        let (mut d, mut p) = detector();
        let b = base();
        d.on_packet_sent(&mut p, SpaceId::Initial, 0, at(b, 1000), true, true, 300, vec![]);
        assert_eq!(p.congestion().bytes_in_flight(), 300);
        d.discard_packet_number_space(&mut p, SpaceId::Initial);
        assert_eq!(p.congestion().bytes_in_flight(), 0);
        let result = d.on_ack_received(
            &mut p,
            SpaceId::Initial,
            0,
            Duration::ZERO,
            &[(0, 0)],
            Duration::from_millis(25),
            at(b, 1100),
            true,
        );
        assert!(result.newly_acked.is_empty());
    }

    #[test]
    fn oldest_ack_eliciting_frames_skips_probes_and_takes_the_frames_once() {
        let (mut d, mut p) = detector();
        let b = base();
        d.on_packet_sent(&mut p, SpaceId::Data, 0, at(b, 100), true, true, 50, vec![RecoverableFrame::Ping]);
        d.on_packet_sent(&mut p, SpaceId::Data, 1, at(b, 100), false, false, 50, vec![]);
        d.on_packet_sent(&mut p, SpaceId::Data, 2, at(b, 200), true, true, 500, vec![RecoverableFrame::HandshakeDone]);
        d.on_packet_sent(&mut p, SpaceId::Data, 3, at(b, 300), true, true, 500, vec![RecoverableFrame::HandshakeDone]);
        let frames = d.oldest_ack_eliciting_frames(SpaceId::Data).expect("pn 2 has data");
        assert!(matches!(frames[..], [RecoverableFrame::HandshakeDone]));
        // pn 2 stays in flight but has nothing left to repeat; pn 3 is next.
        assert_eq!(p.congestion().bytes_in_flight(), 1050);
        assert!(d.oldest_ack_eliciting_frames(SpaceId::Data).is_some());
        assert!(d.oldest_ack_eliciting_frames(SpaceId::Data).is_none());
    }

    #[test]
    fn discard_packet_forgets_it_without_a_congestion_event() {
        let (mut d, mut p) = detector();
        let b = base();
        d.on_packet_sent(&mut p, SpaceId::Data, 0, at(b, 100), true, true, 500, vec![]);
        d.on_packet_sent(&mut p, SpaceId::Data, 1, at(b, 200), true, true, 300, vec![]);
        d.discard_packet(&mut p, SpaceId::Data, 0);
        assert_eq!(p.congestion().bytes_in_flight(), 300);
        assert_eq!(p.congestion().congestion_window(), 12_000);
        assert!(d.has_ack_eliciting_in_flight());
        d.discard_packet(&mut p, SpaceId::Data, 1);
        assert_eq!(p.congestion().bytes_in_flight(), 0);
        assert!(!d.has_ack_eliciting_in_flight());
        // Unknown packet numbers are ignored.
        d.discard_packet(&mut p, SpaceId::Data, 7);
        let result = d.on_ack_received(
            &mut p,
            SpaceId::Data,
            0,
            Duration::ZERO,
            &[(0, 1)],
            Duration::from_millis(25),
            at(b, 300),
            true,
        );
        assert!(result.newly_acked.is_empty());
    }

    #[test]
    fn loss_detection_timeout_notifies_congestion_controller() {
        let (mut d, mut p) = detector();
        let b = base();
        d.on_packet_sent(&mut p, SpaceId::Initial, 0, at(b, 0), true, true, 50, vec![]);
        d.on_ack_received(
            &mut p,
            SpaceId::Initial,
            0,
            Duration::ZERO,
            &[(0, 0)],
            Duration::from_millis(25),
            at(b, 200),
            true,
        );

        d.on_packet_sent(&mut p, SpaceId::Data, 0, at(b, 1000), true, true, 100, vec![]);
        d.on_packet_sent(&mut p, SpaceId::Data, 1, at(b, 1050), false, true, 50, vec![]);
        d.on_ack_received(
            &mut p,
            SpaceId::Data,
            1,
            Duration::ZERO,
            &[(1, 1)],
            Duration::from_millis(25),
            at(b, 1100),
            true,
        );

        let result =
            d.on_loss_detection_timeout(&mut p, true, true, Duration::from_millis(25), at(b, 1300));
        assert_eq!(result.newly_lost.len(), 1);
        // Initial ACK grew the window by 50 (unlike Gumdrop's millis-0
        // InCongestionRecovery quirk), then pn1's ACK grew by another 50:
        // 12000+50+50=12100, halved on loss -> 6050.
        assert_eq!(p.congestion().congestion_window(), 6050);
    }

    /// Each packet carries the path's delivery record as it was when it
    /// left: what had been delivered and lost, and what was in flight.
    #[test]
    fn packets_record_the_delivery_state_they_left_in() {
        let mut path = PathRecovery::new(0, 1200, CongestionAlgorithm::Cubic);
        let mut loss = LossDetector::new();
        let t = Instant::now();
        let send = |loss: &mut LossDetector, path: &mut PathRecovery, pn: u64, at: Instant| {
            loss.on_packet_sent(path, SpaceId::Data, pn, at, true, true, 1000, Vec::new());
        };
        let ack = |loss: &mut LossDetector, path: &mut PathRecovery, pn: u64, at: Instant| {
            loss.on_ack_received(path, SpaceId::Data, pn, Duration::ZERO, &[(pn, pn)], Duration::ZERO, at, true)
        };
        for pn in 0..5 {
            send(&mut loss, &mut path, pn, t + Duration::from_millis(pn));
        }
        // Packet 4 alone: 0 and 1 are three behind it, and lost.
        let first = ack(&mut loss, &mut path, 4, t + Duration::from_millis(100));
        assert_eq!(first.newly_acked[0].tx.in_flight, 5000);
        assert_eq!(first.newly_lost.len(), 2);
        path.on_app_limited();
        send(&mut loss, &mut path, 5, t + Duration::from_millis(101));
        let second = ack(&mut loss, &mut path, 5, t + Duration::from_millis(200));
        let tx = second.newly_acked[0].tx;
        assert_eq!((tx.delivered, tx.lost, tx.in_flight), (1000, 2000, 3000));
        assert!(tx.app_limited);
    }
}

use std::any::Any;
use std::fmt::Debug;
use std::sync::Arc;

use rand::{Rng, SeedableRng};

use crate::congestion::bbr::bw_estimation::BandwidthEstimation;
use crate::congestion::bbr::min_max::MinMax;
use crate::congestion::ControllerMetrics;
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

use super::{Controller, ControllerFactory, BASE_DATAGRAM_SIZE};

mod bw_estimation;
mod delivery;
mod min_max;

/// Experimental! Use at your own risk.
///
/// Aims for reduced buffer bloat and improved performance over high bandwidth-delay product networks.
/// Based on google's quiche implementation <https://source.chromium.org/chromium/chromium/src/+/master:net/third_party/quiche/src/quic/core/congestion_control/bbr_sender.cc>
/// of BBR <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control>.
/// More discussion and links at <https://groups.google.com/g/bbr-dev>.
#[derive(Debug, Clone)]
pub struct Bbr {
    config: Arc<BbrConfig>,
    current_mtu: u64,
    max_bandwidth: BandwidthEstimation,
    last_app_limited_ack: Option<bool>,
    acked_bytes: u64,
    mode: Mode,
    loss_state: LossState,
    recovery_state: RecoveryState,
    recovery_window: u64,
    is_at_full_bandwidth: bool,
    pacing_gain: f32,
    high_gain: f32,
    drain_gain: f32,
    cwnd_gain: f32,
    high_cwnd_gain: f32,
    last_cycle_start: Option<Instant>,
    current_cycle_offset: u8,
    init_cwnd: u64,
    min_cwnd: u64,
    prev_in_flight_count: u64,
    exit_probe_rtt_at: Option<Instant>,
    min_rtt_timestamp: Option<Instant>,
    min_rtt: Duration,
    exiting_quiescence: bool,
    pacing_rate: u64,
    max_acked_packet_number: u64,
    max_sent_packet_number: u64,
    end_recovery_at_packet_number: u64,
    cwnd: u64,
    current_round_trip_end_packet_number: u64,
    round_count: u64,
    bw_at_last_round: u64,
    round_wo_bw_gain: u64,
    ack_aggregation: AckAggregationState,
    random_number_generator: rand::rngs::StdRng,
}

impl Bbr {
    /// Construct a state using the given `config` and current time `now`
    pub fn new(config: Arc<BbrConfig>, current_mtu: u16) -> Self {
        let initial_window = config.initial_window;
        Self {
            config,
            current_mtu: current_mtu as u64,
            max_bandwidth: BandwidthEstimation::default(),
            last_app_limited_ack: None,
            acked_bytes: 0,
            mode: Mode::Startup,
            loss_state: Default::default(),
            recovery_state: RecoveryState::NotInRecovery,
            recovery_window: 0,
            is_at_full_bandwidth: false,
            pacing_gain: K_DEFAULT_HIGH_GAIN,
            high_gain: K_DEFAULT_HIGH_GAIN,
            drain_gain: 1.0 / K_DEFAULT_HIGH_GAIN,
            cwnd_gain: K_DEFAULT_HIGH_GAIN,
            high_cwnd_gain: K_DEFAULT_HIGH_GAIN,
            last_cycle_start: None,
            current_cycle_offset: 0,
            init_cwnd: initial_window,
            min_cwnd: calculate_min_window(current_mtu as u64),
            prev_in_flight_count: 0,
            exit_probe_rtt_at: None,
            min_rtt_timestamp: None,
            min_rtt: Default::default(),
            exiting_quiescence: false,
            pacing_rate: 0,
            max_acked_packet_number: 0,
            max_sent_packet_number: 0,
            end_recovery_at_packet_number: 0,
            cwnd: initial_window,
            current_round_trip_end_packet_number: 0,
            round_count: 0,
            bw_at_last_round: 0,
            round_wo_bw_gain: 0,
            ack_aggregation: AckAggregationState::default(),
            random_number_generator: rand::rngs::StdRng::from_os_rng(),
        }
    }

    fn enter_startup_mode(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.high_gain;
        self.cwnd_gain = self.high_cwnd_gain;
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.cwnd_gain = K_DERIVED_HIGH_CWNDGAIN;
        self.last_cycle_start = Some(now);
        // Pick a random offset for the gain cycle out of {0, 2..7} range. 1 is
        // excluded because in that case increased gain and decreased gain would not
        // follow each other.
        let mut rand_index = self
            .random_number_generator
            .random_range(0..K_PACING_GAIN.len() as u8 - 1);
        if rand_index >= 1 {
            rand_index += 1;
        }
        self.current_cycle_offset = rand_index;
        self.pacing_gain = K_PACING_GAIN[rand_index as usize];
    }

    fn update_recovery_state(&mut self, is_round_start: bool) {
        // Exit recovery when there are no losses for a round.
        if self.loss_state.has_losses() {
            self.end_recovery_at_packet_number = self.max_sent_packet_number;
        }
        match self.recovery_state {
            // Enter conservation on the first loss.
            RecoveryState::NotInRecovery if self.loss_state.has_losses() => {
                self.recovery_state = RecoveryState::Conservation;
                // This will cause the |recovery_window| to be set to the
                // correct value in CalculateRecoveryWindow().
                self.recovery_window = 0;
                // Since the conservation phase is meant to be lasting for a whole
                // round, extend the current round as if it were started right now.
                self.current_round_trip_end_packet_number =
                    self.max_sent_packet_number;
            }
            RecoveryState::Growth | RecoveryState::Conservation => {
                if self.recovery_state == RecoveryState::Conservation
                    && is_round_start
                {
                    self.recovery_state = RecoveryState::Growth;
                }
                // Exit recovery if appropriate.
                if !self.loss_state.has_losses()
                    && self.max_acked_packet_number
                        > self.end_recovery_at_packet_number
                {
                    self.recovery_state = RecoveryState::NotInRecovery;
                }
            }
            _ => {}
        }
    }

    fn update_gain_cycle_phase(&mut self, now: Instant, in_flight: u64) {
        // In most cases, the cycle is advanced after an RTT passes.
        let mut should_advance_gain_cycling = self
            .last_cycle_start
            .map(|last_cycle_start| {
                now.duration_since(last_cycle_start) > self.min_rtt
            })
            .unwrap_or(false);
        // If the pacing gain is above 1.0, the connection is trying to probe the
        // bandwidth by increasing the number of bytes in flight to at least
        // pacing_gain * BDP.  Make sure that it actually reaches the target, as
        // long as there are no losses suggesting that the buffers are not able to
        // hold that much.
        if self.pacing_gain > 1.0
            && !self.loss_state.has_losses()
            && self.prev_in_flight_count < self.get_target_cwnd(self.pacing_gain)
        {
            should_advance_gain_cycling = false;
        }

        // If pacing gain is below 1.0, the connection is trying to drain the extra
        // queue which could have been incurred by probing prior to it.  If the
        // number of bytes in flight falls down to the estimated BDP value earlier,
        // conclude that the queue has been successfully drained and exit this cycle
        // early.
        if self.pacing_gain < 1.0 && in_flight <= self.get_target_cwnd(1.0) {
            should_advance_gain_cycling = true;
        }

        if should_advance_gain_cycling {
            self.current_cycle_offset =
                (self.current_cycle_offset + 1) % K_PACING_GAIN.len() as u8;
            self.last_cycle_start = Some(now);
            // Stay in low gain mode until the target BDP is hit.  Low gain mode
            // will be exited immediately when the target BDP is achieved.
            if DRAIN_TO_TARGET
                && self.pacing_gain < 1.0
                && (K_PACING_GAIN[self.current_cycle_offset as usize] - 1.0).abs()
                    < f32::EPSILON
                && in_flight > self.get_target_cwnd(1.0)
            {
                return;
            }
            self.pacing_gain = K_PACING_GAIN[self.current_cycle_offset as usize];
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant, in_flight: u64) {
        if self.mode == Mode::Startup && self.is_at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = self.drain_gain;
            self.cwnd_gain = self.high_cwnd_gain;
        }
        if self.mode == Mode::Drain && in_flight <= self.get_target_cwnd(1.0) {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    fn is_min_rtt_expired(&self, now: Instant, app_limited: bool) -> bool {
        !app_limited
            && self.min_rtt_timestamp.is_some_and(|last| {
                now.saturating_duration_since(last) > Duration::from_secs(10)
            })
    }

    fn maybe_enter_or_exit_probe_rtt(
        &mut self,
        now: Instant,
        is_round_start: bool,
        bytes_in_flight: u64,
        app_limited: bool,
    ) {
        let min_rtt_expired = self.is_min_rtt_expired(now, app_limited);
        if min_rtt_expired && !self.exiting_quiescence && self.mode != Mode::ProbeRtt
        {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            // Do not decide on the time to exit ProbeRtt until the
            // |bytes_in_flight| is at the target small value.
            self.exit_probe_rtt_at = None;
        }

        if self.mode == Mode::ProbeRtt {
            match self.exit_probe_rtt_at {
                None => {
                    // If the window has reached the appropriate size, schedule exiting
                    // ProbeRtt.  The CWND during ProbeRtt is
                    // kMinimumCongestionWindow, but we allow an extra packet since QUIC
                    // checks CWND before sending a packet.
                    if bytes_in_flight < self.get_probe_rtt_cwnd() + self.current_mtu
                    {
                        const K_PROBE_RTT_TIME: Duration =
                            Duration::from_millis(200);
                        self.exit_probe_rtt_at = Some(now + K_PROBE_RTT_TIME);
                    }
                }
                Some(exit_time) if is_round_start && now >= exit_time => {
                    self.min_rtt_timestamp = Some(now);
                    if !self.is_at_full_bandwidth {
                        self.enter_startup_mode();
                    } else {
                        self.enter_probe_bandwidth_mode(now);
                    }
                }
                Some(_) => {}
            }
        }

        self.exiting_quiescence = false;
    }

    fn get_target_cwnd(&self, gain: f32) -> u64 {
        let bw = self.max_bandwidth.get_estimate();
        let bdp = self.min_rtt.as_micros().saturating_mul(u128::from(bw));
        let bdpf = bdp as f64;
        let cwnd = ((gain as f64 * bdpf) / 1_000_000f64) as u64;
        // BDP estimate will be zero if no bandwidth samples are available yet.
        if cwnd == 0 {
            return self.init_cwnd;
        }
        cwnd.max(self.min_cwnd)
    }

    fn get_probe_rtt_cwnd(&self) -> u64 {
        const K_MODERATE_PROBE_RTT_MULTIPLIER: f32 = 0.75;
        if PROBE_RTT_BASED_ON_BDP {
            return self.get_target_cwnd(K_MODERATE_PROBE_RTT_MULTIPLIER);
        }
        self.min_cwnd
    }

    fn calculate_pacing_rate(&mut self) {
        let bw = self.max_bandwidth.get_estimate();
        if bw == 0 {
            return;
        }
        let target_rate = (bw as f64 * self.pacing_gain as f64) as u64;
        if self.is_at_full_bandwidth {
            self.pacing_rate = target_rate;
            return;
        }

        // Pace at the rate of initial_window / RTT as soon as RTT measurements are
        // available.
        if self.pacing_rate == 0 && self.min_rtt.as_nanos() != 0 {
            self.pacing_rate =
                BandwidthEstimation::bw_from_delta(self.init_cwnd, self.min_rtt)
                    .unwrap();
            return;
        }

        // Do not decrease the pacing rate during startup.
        if self.pacing_rate < target_rate {
            self.pacing_rate = target_rate;
        }
    }

    fn calculate_cwnd(&mut self, bytes_acked: u64, excess_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let mut target_window = self.get_target_cwnd(self.cwnd_gain);
        if self.is_at_full_bandwidth {
            // Add the max recently measured ack aggregation to CWND.
            target_window = target_window
                .saturating_add(self.ack_aggregation.max_ack_height.get());
        } else {
            // Add the most recent excess acked.  Because CWND never decreases in
            // STARTUP, this will automatically create a very localized max filter.
            target_window = target_window.saturating_add(excess_acked);
        }
        // Instead of immediately setting the target CWND as the new one, BBR grows
        // the CWND towards |target_window| by only increasing it |bytes_acked| at a
        // time.
        if self.is_at_full_bandwidth {
            self.cwnd = target_window.min(self.cwnd + bytes_acked);
        } else if self.cwnd < target_window || self.acked_bytes < self.init_cwnd {
            // If the connection is not yet out of startup phase, do not decrease
            // the window.
            self.cwnd += bytes_acked;
        }

        // Enforce the limits on the congestion window.
        if self.cwnd < self.min_cwnd {
            self.cwnd = self.min_cwnd;
        }
    }

    fn calculate_recovery_window(
        &mut self,
        bytes_acked: u64,
        bytes_lost: u64,
        in_flight: u64,
    ) {
        if !self.recovery_state.in_recovery() {
            return;
        }
        // Set up the initial recovery window.
        if self.recovery_window == 0 {
            self.recovery_window = self.min_cwnd.max(in_flight + bytes_acked);
            return;
        }

        // Remove losses from the recovery window, while accounting for a potential
        // integer underflow.
        if self.recovery_window >= bytes_lost {
            self.recovery_window -= bytes_lost;
        } else {
            // k_max_segment_size = current_mtu
            self.recovery_window = self.current_mtu;
        }
        // In CONSERVATION mode, just subtracting losses is sufficient.  In GROWTH,
        // release additional |bytes_acked| to achieve a slow-start-like behavior.
        if self.recovery_state == RecoveryState::Growth {
            self.recovery_window += bytes_acked;
        }

        // Sanity checks.  Ensure that we always allow to send at least an MSS or
        // |bytes_acked| in response, whichever is larger.
        self.recovery_window = self
            .recovery_window
            .max(in_flight + bytes_acked)
            .max(self.min_cwnd);
    }

    /// <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control#section-4.3.2.2>
    fn check_if_full_bw_reached(&mut self, app_limited: bool) {
        if app_limited {
            return;
        }
        let target =
            (self.bw_at_last_round as f64 * K_STARTUP_GROWTH_TARGET as f64) as u64;
        let bw = self.max_bandwidth.get_estimate();
        if bw >= target {
            self.bw_at_last_round = bw;
            self.round_wo_bw_gain = 0;
            self.ack_aggregation.max_ack_height.reset();
            return;
        }

        self.round_wo_bw_gain += 1;
        if self.round_wo_bw_gain
            >= K_ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP as u64
            || (self.recovery_state.in_recovery())
        {
            self.is_at_full_bandwidth = true;
        }
    }

    fn record_ack(
        &mut self,
        now: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.last_app_limited_ack = Some(app_limited);
        self.acked_bytes += bytes;
        // Like Xray's maybeUpdateMinRtt, age the first measured minimum, not
        // the initial RTT estimate. An improved minimum restarts the interval.
        let Some(sample) = rtt.min_rtt_sample() else {
            return;
        };
        let expired = self.is_min_rtt_expired(now, app_limited);
        if expired || self.min_rtt_timestamp.is_none() || sample < self.min_rtt {
            self.min_rtt = sample;
            // Keep expiry visible to on_end_acks until ProbeRTT completes.
            if !expired {
                self.min_rtt_timestamp = Some(now);
            }
        }
    }
}

impl Controller for Bbr {
    fn on_path_migration(&mut self) {
        self.max_bandwidth.on_path_migration();
        // The new path starts with an empty in-flight set. Do not let ProbeBw
        // use a flight-size sample from the previous path to advance its gain cycle.
        self.prev_in_flight_count = 0;
        self.last_app_limited_ack = None;
    }

    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.max_sent_packet_number = last_packet_number;
        self.max_bandwidth.on_sent(now, bytes);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.max_bandwidth
            .on_ack(now, sent, bytes, self.round_count, app_limited);
        self.record_ack(now, bytes, app_limited, rtt);
    }

    fn on_packet_sent(
        &mut self,
        now: Instant,
        space: crate::SpaceId,
        packet_number: u64,
        bytes: u64,
        bytes_in_flight: u64,
        app_limited: bool,
        ack_eliciting: bool,
    ) {
        if ack_eliciting {
            self.max_bandwidth.delivery.sent(
                now,
                space,
                packet_number,
                bytes,
                bytes_in_flight,
                app_limited,
            );
        }
    }

    fn on_ack_with_packet_state(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        space: crate::SpaceId,
        packet_number: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.max_bandwidth
            .on_packet_ack(now, sent, space, packet_number, bytes);
        self.record_ack(now, bytes, app_limited, rtt);
    }

    fn on_packet_discarded(&mut self, space: crate::SpaceId, packet_number: u64) {
        self.max_bandwidth.delivery.discard(space, packet_number);
    }

    fn on_space_discarded(&mut self, space: crate::SpaceId) {
        self.max_bandwidth.delivery.discard_space(space);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.max_bandwidth.finish_batch(self.round_count);
        let bytes_acked = self.max_bandwidth.bytes_acked_this_window();
        let excess_acked = self.ack_aggregation.update_ack_aggregation_bytes(
            bytes_acked,
            now,
            self.round_count,
            self.max_bandwidth.get_estimate(),
        );
        self.max_bandwidth.end_acks(self.round_count, app_limited);
        if let Some(largest_acked_packet) = largest_packet_num_acked {
            self.max_acked_packet_number = largest_acked_packet;
        }

        let mut is_round_start = false;
        if bytes_acked > 0 {
            is_round_start = self.max_acked_packet_number
                > self.current_round_trip_end_packet_number;
            if is_round_start {
                self.current_round_trip_end_packet_number =
                    self.max_sent_packet_number;
                self.round_count += 1;
            }
        }

        self.update_recovery_state(is_round_start);

        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle_phase(now, in_flight);
        }

        if is_round_start && !self.is_at_full_bandwidth {
            self.check_if_full_bw_reached(app_limited);
        }

        self.maybe_exit_startup_or_drain(now, in_flight);

        self.maybe_enter_or_exit_probe_rtt(
            now,
            is_round_start,
            in_flight,
            app_limited,
        );

        // After the model is updated, recalculate the pacing rate and congestion window.
        self.calculate_pacing_rate();
        self.calculate_cwnd(bytes_acked, excess_acked);
        self.calculate_recovery_window(
            bytes_acked,
            self.loss_state.lost_bytes,
            in_flight,
        );

        self.prev_in_flight_count = in_flight;
        self.loss_state.reset();
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.loss_state.lost_bytes += lost_bytes;
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = new_mtu as u64;
        self.min_cwnd = calculate_min_window(self.current_mtu);
        self.init_cwnd = self.config.initial_window.max(self.min_cwnd);
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            return self.get_probe_rtt_cwnd();
        } else if self.recovery_state.in_recovery() && self.mode != Mode::Startup {
            return self.cwnd.min(self.recovery_window);
        }
        self.cwnd
    }

    fn pace_from_last_send(&self) -> bool {
        true
    }

    fn pacing_rate_override(&self) -> Option<u64> {
        // Keep Quinn's window-based ramp until BBR detects full bandwidth.
        // Pacing from early samples slowed short transfers. The switch is
        // one-way for this controller and includes the drain phase.
        if !self.is_at_full_bandwidth {
            return None;
        }

        // Xray v26.12.22 bbrSender.PacingRate and bandwidthForPacer.
        // Quinn tracks bytes/s internally. Only the metrics API uses bits/s.
        let rate = if self.pacing_rate == 0 {
            let rtt = if self.min_rtt.is_zero() {
                Duration::from_millis(100)
            } else {
                self.min_rtt
            };
            (self.init_cwnd as f64 * f64::from(self.high_gain) / rtt.as_secs_f64())
                as u64
        } else {
            self.pacing_rate
        };
        Some(rate.max(64 * 1024))
    }

    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            // During the window-based ramp qlog retains the BBR model
            // rate (possibly zero). It is not an enforced pacing limit yet.
            pacing_rate: Some(
                self.pacing_rate_override()
                    .unwrap_or(self.pacing_rate)
                    .saturating_mul(8),
            ),
            bbr_bandwidth_bytes_per_second: Some(self.max_bandwidth.get_estimate()),
            bbr_mode: Some(match self.mode {
                Mode::Startup => "startup",
                Mode::Drain => "drain",
                Mode::ProbeBw => "probe_bw",
                Mode::ProbeRtt => "probe_rtt",
            }),
            bbr_round_count: Some(self.round_count),
            bbr_app_limited: self.last_app_limited_ack,
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Configuration for the [`Bbr`] congestion controller
#[derive(Debug, Clone)]
pub struct BbrConfig {
    initial_window: u64,
}

impl BbrConfig {
    /// Default limit on the amount of outstanding data in bytes.
    ///
    /// Recommended value: `min(10 * max_datagram_size, max(2 * max_datagram_size, 14720))`
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for BbrConfig {
    fn default() -> Self {
        Self {
            initial_window: K_MAX_INITIAL_CONGESTION_WINDOW * BASE_DATAGRAM_SIZE,
        }
    }
}

impl ControllerFactory for BbrConfig {
    fn build(
        self: Arc<Self>,
        _now: Instant,
        current_mtu: u16,
    ) -> Box<dyn Controller> {
        Box::new(Bbr::new(self, current_mtu))
    }
}

#[derive(Debug, Default, Copy, Clone)]
struct AckAggregationState {
    max_ack_height: MinMax,
    aggregation_epoch_start_time: Option<Instant>,
    aggregation_epoch_bytes: u64,
}

impl AckAggregationState {
    fn update_ack_aggregation_bytes(
        &mut self,
        newly_acked_bytes: u64,
        now: Instant,
        round: u64,
        max_bandwidth: u64,
    ) -> u64 {
        // Compute how many bytes are expected to be delivered, assuming max
        // bandwidth is correct.
        let elapsed = now.saturating_duration_since(
            self.aggregation_epoch_start_time.unwrap_or(now),
        );
        // A high delivery rate multiplied by even a short idle interval
        // in microseconds can overflow before converting to bytes.
        let expected_bytes_acked = u128::from(max_bandwidth)
            .saturating_mul(elapsed.as_micros())
            / 1_000_000;
        let expected_bytes_acked =
            expected_bytes_acked.min(u128::from(u64::MAX)) as u64;

        // Reset the current aggregation epoch as soon as the ack arrival rate is
        // less than or equal to the max bandwidth.
        if self.aggregation_epoch_bytes <= expected_bytes_acked {
            // Reset to start measuring a new aggregation epoch.
            self.aggregation_epoch_bytes = newly_acked_bytes;
            self.aggregation_epoch_start_time = Some(now);
            return 0;
        }

        // Compute how many extra bytes were delivered vs max bandwidth.
        // Include the bytes most recently acknowledged to account for stretch acks.
        self.aggregation_epoch_bytes += newly_acked_bytes;
        let diff = self.aggregation_epoch_bytes - expected_bytes_acked;
        self.max_ack_height.update_max(round, diff);
        diff
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Mode {
    // Startup phase of the connection.
    Startup,
    // After achieving the highest possible bandwidth during the startup, lower
    // the pacing rate in order to drain the queue.
    Drain,
    // Cruising mode.
    ProbeBw,
    // Temporarily slow down sending in order to empty the buffer and measure
    // the real minimum RTT.
    ProbeRtt,
}

// Indicates how the congestion control limits the amount of bytes in flight.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum RecoveryState {
    // Do not limit.
    NotInRecovery,
    // Allow an extra outstanding byte for each byte acknowledged.
    Conservation,
    // Allow two extra outstanding bytes for each byte acknowledged (slow
    // start).
    Growth,
}

impl RecoveryState {
    pub(super) fn in_recovery(&self) -> bool {
        !matches!(self, Self::NotInRecovery)
    }
}

#[derive(Debug, Clone, Default)]
struct LossState {
    lost_bytes: u64,
}

impl LossState {
    pub(super) fn reset(&mut self) {
        self.lost_bytes = 0;
    }

    pub(super) fn has_losses(&self) -> bool {
        self.lost_bytes != 0
    }
}

fn calculate_min_window(current_mtu: u64) -> u64 {
    4 * current_mtu
}

// The gain used for the STARTUP, equal to 2/ln(2).
const K_DEFAULT_HIGH_GAIN: f32 = 2.885;
// The newly derived CWND gain for STARTUP, 2.
const K_DERIVED_HIGH_CWNDGAIN: f32 = 2.0;
// The cycle of gains used during the ProbeBw stage.
const K_PACING_GAIN: [f32; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

const K_STARTUP_GROWTH_TARGET: f32 = 1.25;
const K_ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP: u8 = 3;

// Do not allow initial congestion window to be greater than 200 packets.
const K_MAX_INITIAL_CONGESTION_WINDOW: u64 = 200;

const PROBE_RTT_BASED_ON_BDP: bool = true;
// Hysteria v2.6.1 leaves bbrSender.drainToTarget at its false zero value.
const DRAIN_TO_TARGET: bool = false;

#[cfg(test)]
mod startup_cwnd_tests {
    use super::*;

    fn fresh_bbr() -> Bbr {
        Bbr::new(Arc::new(BbrConfig::default()), BASE_DATAGRAM_SIZE as u16)
    }

    #[test]
    fn startup_stops_growing_once_cwnd_exceeds_target_after_initial_acks() {
        let mut bbr = fresh_bbr();
        let target = bbr.get_target_cwnd(bbr.cwnd_gain);
        bbr.cwnd = target * 2;
        bbr.acked_bytes = bbr.init_cwnd;
        bbr.calculate_cwnd(1_200, 0);
        assert_eq!(
            bbr.cwnd,
            target * 2,
            "startup must not grow beyond its target"
        );
    }

    #[test]
    fn packet_state_callbacks_forward_to_aggregate_sampler() {
        let mut controller: Box<dyn Controller> = Box::new(fresh_bbr());
        let start = Instant::now();
        let second_send = start + Duration::from_micros(100);
        let first_ack = start + Duration::from_micros(200);
        let second_ack = start + Duration::from_micros(300);
        let rtt = RttEstimator::new_for_test(Duration::from_millis(10));

        controller.on_packet_sent(
            start,
            crate::packet::SpaceId::Data,
            0,
            1_200,
            0,
            false,
            true,
        );
        controller.on_sent(start, 1_200, 0);
        controller.on_packet_sent(
            second_send,
            crate::packet::SpaceId::Data,
            1,
            1_200,
            1_200,
            false,
            true,
        );
        controller.on_sent(second_send, 1_200, 1);
        controller.on_ack_with_packet_state(
            first_ack,
            start,
            1_200,
            crate::packet::SpaceId::Data,
            0,
            false,
            &rtt,
        );
        controller.on_ack_with_packet_state(
            second_ack,
            second_send,
            1_200,
            crate::packet::SpaceId::Data,
            1,
            false,
            &rtt,
        );
        controller.on_ack_batch(second_ack, 2_400, 0, false, Some(1));

        assert!(controller
            .metrics()
            .bbr_bandwidth_bytes_per_second
            .is_some_and(|bandwidth| bandwidth > 0));
    }

    #[test]
    fn metrics_report_the_latest_ack_app_limited_input() {
        let mut bbr = fresh_bbr();
        assert_eq!(bbr.metrics().bbr_app_limited, None);

        let now = Instant::now();
        let rtt = RttEstimator::new_for_test(Duration::from_millis(10));
        bbr.on_ack(now, now, 1_200, true, &rtt);

        assert_eq!(bbr.metrics().bbr_app_limited, Some(true));
    }

    #[test]
    fn probe_bw_drain_advances_after_rtt_when_target_drain_is_disabled() {
        let mut bbr = fresh_bbr();
        let cycle_start = Instant::now();
        let now = cycle_start + Duration::from_millis(20);
        let target = bbr.get_target_cwnd(1.0);

        bbr.mode = Mode::ProbeBw;
        bbr.current_cycle_offset = 1;
        bbr.pacing_gain = K_PACING_GAIN[1];
        bbr.last_cycle_start = Some(cycle_start);
        bbr.min_rtt = Duration::from_millis(10);

        bbr.update_gain_cycle_phase(now, target + 1);

        assert_eq!(bbr.current_cycle_offset, 2);
        assert_eq!(bbr.pacing_gain, K_PACING_GAIN[2]);
    }

    #[test]
    fn path_migration_clears_old_flight_before_probe_bw_gain_gate() {
        let mut bbr = fresh_bbr();
        let cycle_start = Instant::now();
        let now = cycle_start + Duration::from_millis(20);
        bbr.mode = Mode::ProbeBw;
        bbr.current_cycle_offset = 0;
        bbr.pacing_gain = K_PACING_GAIN[0];
        bbr.last_cycle_start = Some(cycle_start);
        bbr.min_rtt = Duration::from_millis(10);
        bbr.prev_in_flight_count = bbr.get_target_cwnd(bbr.pacing_gain);

        bbr.on_path_migration();
        bbr.update_gain_cycle_phase(now, 0);

        assert_eq!(bbr.prev_in_flight_count, 0);
        assert_eq!(bbr.current_cycle_offset, 0);
        assert_eq!(bbr.pacing_gain, K_PACING_GAIN[0]);
    }

    #[test]
    fn startup_grows_below_target_or_while_draining_initial_acks() {
        let mut below_target = fresh_bbr();
        let target = below_target.get_target_cwnd(below_target.cwnd_gain);
        below_target.cwnd = target - 2_400;
        below_target.acked_bytes = below_target.init_cwnd;
        below_target.calculate_cwnd(1_200, 0);
        assert_eq!(below_target.cwnd, target - 1_200);

        let mut initial_acks = fresh_bbr();
        initial_acks.cwnd = target * 2;
        initial_acks.acked_bytes = initial_acks.init_cwnd - 1;
        initial_acks.calculate_cwnd(1_200, 0);
        assert_eq!(initial_acks.cwnd, target * 2 + 1_200);
    }
}

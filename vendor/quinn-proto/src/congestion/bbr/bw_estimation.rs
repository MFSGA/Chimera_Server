use std::fmt::{Debug, Display, Formatter};

use super::delivery::DeliverySampler;
use super::min_max::MinMax;
use crate::{Duration, Instant};

#[derive(Clone, Debug, Default)]
pub(crate) struct BandwidthEstimation {
    pub(super) delivery: DeliverySampler,
    total_acked: u64,
    prev_total_acked: u64,
    acked_time: Option<Instant>,
    prev_acked_time: Option<Instant>,
    total_sent: u64,
    prev_total_sent: u64,
    sent_time: Option<Instant>,
    prev_sent_time: Option<Instant>,
    max_filter: MinMax,
    acked_at_last_window: u64,
}

impl BandwidthEstimation {
    pub(crate) fn on_sent(&mut self, now: Instant, bytes: u64) {
        self.prev_total_sent = self.total_sent;
        self.total_sent += bytes;
        self.prev_sent_time = self.sent_time;
        self.sent_time = Some(now);
    }

    pub(super) fn on_packet_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        space: crate::SpaceId,
        number: u64,
        bytes: u64,
    ) {
        // Even a missing sampling snapshot must not skip congestion accounting.
        self.total_acked += bytes;
        self.delivery.ack(now, sent, space, number, bytes);
    }

    pub(super) fn finish_batch(&mut self, round: u64) {
        self.delivery.finish_batch(&mut self.max_filter, round);
    }

    // Compatibility path for callers without packet-number callbacks.
    pub(crate) fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        round: u64,
        app_limited: bool,
    ) {
        self.prev_total_acked = self.total_acked;
        self.total_acked += bytes;
        self.prev_acked_time = self.acked_time;
        self.acked_time = Some(now);

        let prev_sent_time = match self.prev_sent_time {
            Some(prev_sent_time) => prev_sent_time,
            None => return,
        };

        let send_rate = match self.sent_time {
            Some(sent_time) if sent_time > prev_sent_time => Self::bw_from_delta(
                self.total_sent - self.prev_total_sent,
                sent_time - prev_sent_time,
            )
            .unwrap_or(0),
            _ => u64::MAX, // will take the min of send and ack, so this is just a skip
        };

        let ack_rate = match self.prev_acked_time {
            Some(prev_acked_time) => Self::bw_from_delta(
                self.total_acked - self.prev_total_acked,
                now - prev_acked_time,
            )
            .unwrap_or(0),
            None => 0,
        };

        let bandwidth = send_rate.min(ack_rate);
        if !app_limited || self.max_filter.get() < bandwidth {
            self.max_filter.update_max(round, bandwidth);
        }
    }

    /// Reset sampling intervals after the connection moves to a new network path.
    /// Keep the learned maximum bandwidth while ensuring samples do not span two paths.
    pub(crate) fn on_path_migration(&mut self) {
        self.delivery = DeliverySampler::default();
        self.acked_at_last_window = self.total_acked;
        self.prev_total_sent = self.total_sent;
        self.prev_sent_time = None;
        self.sent_time = None;
        self.prev_total_acked = self.total_acked;
        self.prev_acked_time = None;
        self.acked_time = None;
    }

    pub(crate) fn bytes_acked_this_window(&self) -> u64 {
        self.total_acked - self.acked_at_last_window
    }

    pub(crate) fn end_acks(&mut self, _current_round: u64, _app_limited: bool) {
        self.acked_at_last_window = self.total_acked;
    }

    pub(crate) fn get_estimate(&self) -> u64 {
        self.max_filter.get()
    }

    pub(crate) const fn bw_from_delta(bytes: u64, delta: Duration) -> Option<u64> {
        let window_duration_ns = delta.as_nanos();
        if window_duration_ns == 0 {
            return None;
        }
        // A delivery interval can span a whole flight, not just one MTU.
        if window_duration_ns <= u64::MAX as u128 {
            if let Some(scaled) = bytes.checked_mul(1_000_000_000) {
                return Some(scaled / window_duration_ns as u64);
            }
        }
        let rate = (bytes as u128 * 1_000_000_000) / window_duration_ns;
        Some(if rate > u64::MAX as u128 {
            u64::MAX
        } else {
            rate as u64
        })
    }
}

impl Display for BandwidthEstimation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:.3} MB/s",
            self.get_estimate() as f32 / (1024 * 1024) as f32
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_non_app_limited_samples_expire_the_old_maximum() {
        let mut estimate = BandwidthEstimation::default();
        let start = Instant::now();
        estimate.on_sent(start, 1_000);
        estimate.on_sent(start + Duration::from_millis(1), 1_000);
        estimate.on_ack(start + Duration::from_millis(1), start, 1_000, 1, false);
        estimate.on_ack(start + Duration::from_millis(2), start, 1_000, 1, false);
        assert_eq!(estimate.get_estimate(), 1_000_000);

        for round in 2..=20 {
            let now = start + Duration::from_millis(round * 10);
            estimate.on_sent(now, 100);
            estimate.on_ack(now, start, 100, round, false);
        }
        assert!(estimate.get_estimate() < 1_000_000);
    }

    #[test]
    fn app_limited_samples_can_raise_but_do_not_lower_the_maximum() {
        let mut estimate = BandwidthEstimation::default();
        let start = Instant::now();
        estimate.on_sent(start, 1_000);
        estimate.on_sent(start + Duration::from_millis(1), 1_000);
        estimate.on_ack(start + Duration::from_millis(1), start, 1_000, 1, true);
        estimate.on_ack(start + Duration::from_millis(2), start, 1_000, 1, true);
        assert_eq!(estimate.get_estimate(), 1_000_000);
        for round in 2..=20 {
            let now = start + Duration::from_millis(round * 10);
            estimate.on_sent(now, 100);
            estimate.on_ack(now, start, 100, round, true);
        }
        assert_eq!(estimate.get_estimate(), 1_000_000);
    }
}

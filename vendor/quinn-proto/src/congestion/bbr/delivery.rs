//! Per-path delivery samples for BBR. See Xray v26.12.22
//! transport/internet/hysteria/congestion/bbr/bandwidth_sampler.go,
//! OnPacketSent and onPacketAcknowledged.

use std::collections::VecDeque;

use rustc_hash::FxHashMap;

use super::bw_estimation::BandwidthEstimation;
use super::min_max::MinMax;
use crate::{Instant, SpaceId};

#[derive(Clone, Copy, Debug)]
struct Anchor {
    sent: Instant,
    acked: Instant,
    total_sent: u64,
}

#[derive(Clone, Debug)]
struct Snapshot {
    total_sent: u64,
    delivered: u64,
    ack_origin: Instant,
    send_rate: u64,
    app_limited: bool,
}

/// Sent packet numbers normally advance in small steps. Index the active
/// span directly, as in Xray's packetNumberIndexedQueue, but never allocate
/// a slot for every skipped number when the flight is sparse.
#[derive(Clone, Debug)]
enum Snapshots {
    Dense {
        first: u64,
        live: usize,
        slots: VecDeque<Option<Snapshot>>,
    },
    Sparse(FxHashMap<u64, Snapshot>),
}

impl Default for Snapshots {
    fn default() -> Self {
        Self::Dense {
            first: 0,
            live: 0,
            slots: VecDeque::new(),
        }
    }
}

impl Snapshots {
    // Normally append the very next packet, including across deque wraparound.
    #[inline]
    fn insert(&mut self, number: u64, snapshot: Snapshot) {
        let (first, live, slots) = match self {
            Self::Sparse(map) => {
                map.insert(number, snapshot);
                return;
            }
            Self::Dense { first, live, slots } => (first, live, slots),
        };
        if number.checked_sub(*first) == Some(slots.len() as u64) {
            slots.push_back(Some(snapshot));
            *live += 1;
            return;
        }
        if slots.is_empty() {
            *first = number;
        }
        // Allow small holes at startup. Once the window grows, a gap
        // must keep it at least half full. Check in u64 before resizing.
        let max_span = live.saturating_mul(2).max(128);
        let Some(offset) =
            number.checked_sub(*first).filter(|&n| n < max_span as u64)
        else {
            let mut map = Self::collect_sparse(*first, slots, *live);
            map.insert(number, snapshot);
            *self = Self::Sparse(map);
            return;
        };
        let i = offset as usize;
        if i < slots.len() {
            if slots[i].replace(snapshot).is_none() {
                *live += 1;
            }
            return;
        }
        if i > slots.len() {
            slots.resize_with(i, || None);
        }
        slots.push_back(Some(snapshot));
        *live += 1;
    }

    #[inline]
    fn remove(&mut self, number: u64) -> Option<Snapshot> {
        match self {
            Self::Sparse(map) => {
                let value = map.remove(&number)?;
                if map.is_empty() {
                    *self = Self::default();
                } else if map.capacity() > 512 && map.len() < map.capacity() / 4 {
                    map.shrink_to(map.len() * 2);
                }
                Some(value)
            }
            Self::Dense { first, live, slots } => {
                let i = usize::try_from(number.checked_sub(*first)?).ok()?;
                let value = if i == 0 {
                    let head = slots.pop_front()??;
                    *first = first.saturating_add(1);
                    while slots.front().is_some_and(Option::is_none) {
                        slots.pop_front();
                        *first = first.saturating_add(1);
                    }
                    head
                } else {
                    slots.get_mut(i)?.take()?
                };
                *live -= 1;
                // An early outstanding packet can pin many already removed
                // slots. Stop retaining holes rather than moving the rest
                // of the flight on each out-of-order removal.
                if slots.capacity() > 512 && *live < slots.capacity() / 4 {
                    if slots.len() > *live * 2 {
                        *self =
                            Self::Sparse(Self::collect_sparse(*first, slots, *live));
                    } else {
                        slots.shrink_to(*live * 2);
                    }
                }
                Some(value)
            }
        }
    }

    #[cold]
    fn collect_sparse(
        first: u64,
        slots: &mut VecDeque<Option<Snapshot>>,
        live: usize,
    ) -> FxHashMap<u64, Snapshot> {
        let mut map = FxHashMap::default();
        map.reserve(live);
        for (i, entry) in slots.drain(..).enumerate() {
            if let Some(snapshot) = entry {
                map.insert(first + i as u64, snapshot);
            }
        }
        map
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct DeliverySampler {
    // Only ACK-eliciting packets tracked by this path. A packet number can
    // exist in all three spaces at once and need not be contiguous.
    packets: [Snapshots; 3],
    total_sent: u64,
    delivered: u64,
    anchor: Option<Anchor>,
    peak: u64,
    limited_peak: u64,
}

impl DeliverySampler {
    #[inline]
    pub(super) fn sent(
        &mut self,
        now: Instant,
        space: SpaceId,
        number: u64,
        bytes: u64,
        in_flight: u64,
        app_limited: bool,
    ) {
        if bytes == 0 {
            return;
        }
        self.total_sent += bytes;
        if in_flight == 0 {
            self.anchor = None;
        }
        // Restart at the first send after idle. Padded non-eliciting packets
        // may already count as in flight when we see our first tracked send.
        let anchor = self.anchor.get_or_insert(Anchor {
            sent: now,
            acked: now,
            total_sent: self.total_sent,
        });
        // The sending slope is fixed at send time. Equal timestamps (one
        // datagram batch) provide no upper bound on the delivery rate.
        let send_rate = BandwidthEstimation::bw_from_delta(
            self.total_sent - anchor.total_sent,
            now.saturating_duration_since(anchor.sent),
        )
        .unwrap_or(u64::MAX);
        let snapshot = Snapshot {
            total_sent: self.total_sent,
            delivered: self.delivered,
            ack_origin: anchor.acked,
            send_rate,
            app_limited,
        };
        self.packets[space as usize].insert(number, snapshot);
    }

    #[inline]
    pub(super) fn ack(
        &mut self,
        now: Instant,
        sent: Instant,
        space: SpaceId,
        number: u64,
        bytes: u64,
    ) {
        let Some(snapshot) = self.remove(space, number) else {
            return;
        };
        self.delivered += bytes;
        // Keep the ACK origin paired with the delivered counter even
        // for reordered packets, without moving the send origin back.
        if let Some(anchor) = &mut self.anchor {
            anchor.acked = now.max(anchor.acked);
            if snapshot.total_sent >= anchor.total_sent {
                anchor.sent = sent;
                anchor.total_sent = snapshot.total_sent;
            }
        }
        // Multiple ACKs at the same instant cover an increasing byte range
        // since each packet's send-time snapshot, not a zero-length interval.
        let Some(ack_rate) = BandwidthEstimation::bw_from_delta(
            self.delivered - snapshot.delivered,
            now.saturating_duration_since(snapshot.ack_origin),
        ) else {
            return;
        };
        let sample = ack_rate.min(snapshot.send_rate);
        let peak = if snapshot.app_limited {
            &mut self.limited_peak
        } else {
            &mut self.peak
        };
        *peak = (*peak).max(sample);
    }

    pub(super) fn finish_batch(&mut self, filter: &mut MinMax, round: u64) {
        // A higher application-limited sample must not keep a stale peak
        // alive by hiding an ordinary sample from the same ACK batch.
        let peak = std::mem::take(&mut self.peak);
        if peak != 0 {
            filter.update_max(round, peak);
        }
        let limited = std::mem::take(&mut self.limited_peak);
        if limited > filter.get() {
            filter.update_max(round, limited);
        }
    }

    #[inline]
    fn remove(&mut self, space: SpaceId, number: u64) -> Option<Snapshot> {
        self.packets[space as usize].remove(number)
    }

    pub(super) fn discard(&mut self, space: SpaceId, number: u64) {
        self.remove(space, number);
    }

    pub(super) fn discard_space(&mut self, space: SpaceId) {
        self.packets[space as usize] = Snapshots::default();
    }
}

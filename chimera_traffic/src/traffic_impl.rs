use super::CounterSnapshot;
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    fmt,
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::SystemTime,
};

#[derive(Clone)]
pub struct TrafficContext {
    pub protocol: &'static str,
    pub identity: Option<String>,
    pub policy_identities: Vec<String>,
    pub inbound_tag: Option<String>,
    pub outbound_tag: Option<String>,
    pub client_ip: Option<IpAddr>,
    pub user_level: u32,
    pub stats_user_uplink: Option<bool>,
    pub stats_user_downlink: Option<bool>,
    pub stats_user_online: Option<bool>,
    pub stats_inbound_uplink: Option<bool>,
    pub stats_inbound_downlink: Option<bool>,
    pub stats_outbound_uplink: Option<bool>,
    pub stats_outbound_downlink: Option<bool>,
}

impl fmt::Debug for TrafficContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrafficContext")
            .field("protocol", &self.protocol)
            .field("identity", &self.identity.as_ref().map(|_| "[redacted]"))
            .field("policy_identity_count", &self.policy_identities.len())
            .field("inbound_tag", &self.inbound_tag)
            .field("outbound_tag", &self.outbound_tag)
            .field("client_ip", &self.client_ip)
            .field("user_level", &self.user_level)
            .field("stats_user_uplink", &self.stats_user_uplink)
            .field("stats_user_downlink", &self.stats_user_downlink)
            .field("stats_user_online", &self.stats_user_online)
            .field("stats_inbound_uplink", &self.stats_inbound_uplink)
            .field("stats_inbound_downlink", &self.stats_inbound_downlink)
            .field("stats_outbound_uplink", &self.stats_outbound_uplink)
            .field("stats_outbound_downlink", &self.stats_outbound_downlink)
            .finish()
    }
}

impl TrafficContext {
    pub const fn new(protocol: &'static str) -> Self {
        Self {
            protocol,
            identity: None,
            policy_identities: Vec::new(),
            inbound_tag: None,
            outbound_tag: None,
            client_ip: None,
            user_level: 0,
            stats_user_uplink: None,
            stats_user_downlink: None,
            stats_user_online: None,
            stats_inbound_uplink: None,
            stats_inbound_downlink: None,
            stats_outbound_uplink: None,
            stats_outbound_downlink: None,
        }
    }

    pub fn with_identity(mut self, identity: impl Into<String>) -> Self {
        self.identity = Some(identity.into());
        self
    }

    pub fn with_policy_identity(mut self, identity: impl Into<String>) -> Self {
        let identity = identity.into();
        if !identity.is_empty() && !self.policy_identities.contains(&identity) {
            self.policy_identities.push(identity);
        }
        self
    }

    pub fn with_inbound_tag(mut self, tag: impl Into<String>) -> Self {
        self.inbound_tag = Some(tag.into());
        self
    }

    pub fn with_outbound_tag(mut self, tag: impl Into<String>) -> Self {
        let tag = tag.into();
        self.outbound_tag = (!tag.is_empty()).then_some(tag);
        self
    }

    pub fn with_client_ip(mut self, ip: IpAddr) -> Self {
        self.client_ip = Some(ip);
        self
    }

    pub fn with_user_level(mut self, level: u32) -> Self {
        self.user_level = level;
        self
    }

    pub fn set_user_stats_policy(
        &mut self,
        uplink: bool,
        downlink: bool,
        online: bool,
    ) {
        self.stats_user_uplink = Some(uplink);
        self.stats_user_downlink = Some(downlink);
        self.stats_user_online = Some(online);
    }

    pub fn set_system_stats_policy(
        &mut self,
        inbound_uplink: bool,
        inbound_downlink: bool,
        outbound_uplink: bool,
        outbound_downlink: bool,
    ) {
        self.stats_inbound_uplink = Some(inbound_uplink);
        self.stats_inbound_downlink = Some(inbound_downlink);
        self.stats_outbound_uplink = Some(outbound_uplink);
        self.stats_outbound_downlink = Some(outbound_downlink);
    }
}

impl Default for TrafficContext {
    fn default() -> Self {
        Self {
            protocol: "unknown",
            identity: None,
            policy_identities: Vec::new(),
            inbound_tag: None,
            outbound_tag: None,
            client_ip: None,
            user_level: 0,
            stats_user_uplink: None,
            stats_user_downlink: None,
            stats_user_online: None,
            stats_inbound_uplink: None,
            stats_inbound_downlink: None,
            stats_outbound_uplink: None,
            stats_outbound_downlink: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TransferTotals {
    pub connections: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

type TrafficBytes = (u64, u64);

fn add_traffic_bytes(target: &mut TrafficBytes, totals: &TransferTotals) {
    target.0 = target.0.saturating_add(totals.upload_bytes);
    target.1 = target.1.saturating_add(totals.download_bytes);
}

impl TransferTotals {
    fn accumulate(&mut self, upload: u64, download: u64) {
        self.connections = self.connections.saturating_add(1);
        self.upload_bytes = self.upload_bytes.saturating_add(upload);
        self.download_bytes = self.download_bytes.saturating_add(download);
    }

    fn merge(&mut self, other: &Self) {
        self.connections = self.connections.saturating_add(other.connections);
        self.upload_bytes = self.upload_bytes.saturating_add(other.upload_bytes);
        self.download_bytes =
            self.download_bytes.saturating_add(other.download_bytes);
    }
}

#[derive(Clone, Default)]
pub struct TrafficSnapshot {
    pub total: TransferTotals,
    pub per_protocol: HashMap<String, TransferTotals>,
    pub per_identity: HashMap<(String, String), TransferTotals>,
    pub per_inbound: HashMap<String, TransferTotals>,
    pub per_outbound: HashMap<String, TransferTotals>,
    pub per_inbound_user: HashMap<(String, String), TransferTotals>,
    pub known_identities: HashSet<String>,
}

impl fmt::Debug for TrafficSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrafficSnapshot")
            .field("total", &self.total)
            .field("per_protocol", &self.per_protocol)
            .field("per_identity_count", &self.per_identity.len())
            .field("per_inbound", &self.per_inbound)
            .field("per_outbound", &self.per_outbound)
            .field("per_inbound_user_count", &self.per_inbound_user.len())
            .field("known_identity_count", &self.known_identities.len())
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct TrafficRecordPlan<'a> {
    upload: u64,
    download: u64,
    protocol: &'static str,
    identity: Option<&'a str>,
    inbound_tag: Option<&'a str>,
    outbound_tag: Option<&'a str>,
    record_user: bool,
    user_upload: u64,
    user_download: u64,
    record_inbound: bool,
    inbound_upload: u64,
    inbound_download: u64,
    record_outbound: bool,
    outbound_upload: u64,
    outbound_download: u64,
}

fn plan_traffic_record<'a>(
    context: &'a TrafficContext,
    upload: u64,
    download: u64,
) -> TrafficRecordPlan<'a> {
    let record_user_uplink = context.stats_user_uplink.unwrap_or(true);
    let record_user_downlink = context.stats_user_downlink.unwrap_or(true);
    let record_inbound_uplink = context.stats_inbound_uplink.unwrap_or(true);
    let record_inbound_downlink = context.stats_inbound_downlink.unwrap_or(true);
    let record_outbound_uplink = context.stats_outbound_uplink.unwrap_or(true);
    let record_outbound_downlink = context.stats_outbound_downlink.unwrap_or(true);

    TrafficRecordPlan {
        upload,
        download,
        protocol: context.protocol,
        identity: context.identity.as_deref(),
        inbound_tag: context.inbound_tag.as_deref(),
        outbound_tag: context.outbound_tag.as_deref(),
        record_user: record_user_uplink || record_user_downlink,
        user_upload: if record_user_uplink { upload } else { 0 },
        user_download: if record_user_downlink { download } else { 0 },
        record_inbound: record_inbound_uplink || record_inbound_downlink,
        inbound_upload: if record_inbound_uplink { upload } else { 0 },
        inbound_download: if record_inbound_downlink { download } else { 0 },
        record_outbound: record_outbound_uplink || record_outbound_downlink,
        outbound_upload: if record_outbound_uplink { upload } else { 0 },
        outbound_download: if record_outbound_downlink {
            download
        } else {
            0
        },
    }
}

#[derive(Default)]
struct InboundStats {
    totals: TransferTotals,
    per_user: HashMap<String, TransferTotals>,
}

#[derive(Default)]
struct IdentityProtocolStats {
    totals: TransferTotals,
    per_identity: HashMap<String, TransferTotals>,
}

#[derive(Default)]
struct StatsInner {
    total: TransferTotals,
    per_protocol: HashMap<&'static str, TransferTotals>,
    per_identity: HashMap<&'static str, IdentityProtocolStats>,
    per_inbound: HashMap<String, InboundStats>,
    per_outbound: HashMap<String, TransferTotals>,
    known_identities: HashSet<String>,
}

fn accumulate_string_key(
    totals: &mut HashMap<String, TransferTotals>,
    key: &str,
    upload: u64,
    download: u64,
) -> bool {
    if let Some(existing) = totals.get_mut(key) {
        existing.accumulate(upload, download);
        return false;
    }
    let mut value = TransferTotals::default();
    value.accumulate(upload, download);
    totals.insert(key.to_owned(), value);
    true
}

fn accumulate_inbound(
    totals: &mut HashMap<String, InboundStats>,
    inbound: &str,
    identity: Option<&str>,
    inbound_totals: Option<(u64, u64)>,
    user_totals: Option<(u64, u64)>,
) {
    if inbound_totals.is_none() && (identity.is_none() || user_totals.is_none()) {
        return;
    }

    let stats = if let Some(stats) = totals.get_mut(inbound) {
        stats
    } else {
        totals.entry(inbound.to_owned()).or_default()
    };
    if let Some((upload, download)) = inbound_totals {
        stats.totals.accumulate(upload, download);
    }
    if let (Some(identity), Some((upload, download))) = (identity, user_totals) {
        accumulate_string_key(&mut stats.per_user, identity, upload, download);
    }
}

impl StatsInner {
    fn apply(&mut self, plan: TrafficRecordPlan<'_>) {
        let TrafficRecordPlan {
            upload,
            download,
            protocol,
            identity,
            inbound_tag,
            outbound_tag,
            record_user,
            user_upload,
            user_download,
            record_inbound,
            inbound_upload,
            inbound_download,
            record_outbound,
            outbound_upload,
            outbound_download,
        } = plan;

        self.total.accumulate(upload, download);
        if let Some(identity) = identity {
            let protocol_stats = self.per_identity.entry(protocol).or_default();
            protocol_stats.totals.accumulate(upload, download);
            if record_user {
                let identity_inserted = accumulate_string_key(
                    &mut protocol_stats.per_identity,
                    identity,
                    user_upload,
                    user_download,
                );
                if identity_inserted && !self.known_identities.contains(identity) {
                    self.known_identities.insert(identity.to_owned());
                }
            }
        } else {
            self.per_protocol
                .entry(protocol)
                .or_default()
                .accumulate(upload, download);
        }
        if let Some(tag) = inbound_tag {
            accumulate_inbound(
                &mut self.per_inbound,
                tag,
                identity,
                record_inbound.then_some((inbound_upload, inbound_download)),
                record_user.then_some((user_upload, user_download)),
            );
        }
        if record_outbound && let Some(tag) = outbound_tag {
            accumulate_string_key(
                &mut self.per_outbound,
                tag,
                outbound_upload,
                outbound_download,
            );
        }
    }

    #[cfg(test)]
    fn snapshot(&self) -> TrafficSnapshot {
        let mut snapshot = TrafficSnapshot::default();
        merge_stats_into_snapshot(&mut snapshot, self);
        snapshot
    }
}

const TRAFFIC_SHARD_COUNT: usize = 32;

const FAST_TRAFFIC_PROTOCOLS: [&str; 13] = [
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria2",
    "tuic",
    "socks",
    "http",
    "dokodemo-door",
    "vless-reverse",
    "wireguard",
    "tsubasa",
    "unknown",
];

fn fast_traffic_protocol_index(protocol: &str) -> Option<usize> {
    FAST_TRAFFIC_PROTOCOLS
        .iter()
        .position(|candidate| *candidate == protocol)
}

#[derive(Debug, Default)]
struct AtomicTransferTotals {
    connections: AtomicU64,
    upload_bytes: AtomicU64,
    download_bytes: AtomicU64,
}

impl AtomicTransferTotals {
    fn accumulate(&self, upload: u64, download: u64) {
        saturating_atomic_add(&self.connections, 1);
        saturating_atomic_add(&self.upload_bytes, upload);
        saturating_atomic_add(&self.download_bytes, download);
    }

    fn merge_into(&self, totals: &mut TransferTotals) {
        totals.merge(&TransferTotals {
            connections: self.connections.load(Ordering::Relaxed),
            upload_bytes: self.upload_bytes.load(Ordering::Relaxed),
            download_bytes: self.download_bytes.load(Ordering::Relaxed),
        });
    }
}

fn saturating_atomic_add(counter: &AtomicU64, value: u64) {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_add(value);
        match counter.compare_exchange_weak(
            current,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

type FastTrafficShard = [AtomicTransferTotals; FAST_TRAFFIC_PROTOCOLS.len()];

fn merge_fast_traffic_into_snapshot(
    snapshot: &mut TrafficSnapshot,
    shards: &[FastTrafficShard; TRAFFIC_SHARD_COUNT],
) {
    for shard in shards {
        for (protocol, totals) in FAST_TRAFFIC_PROTOCOLS.iter().zip(shard) {
            let mut aggregate = TransferTotals::default();
            totals.merge_into(&mut aggregate);
            if aggregate.connections == 0 {
                continue;
            }
            snapshot.total.merge(&aggregate);
            snapshot
                .per_protocol
                .entry((*protocol).to_owned())
                .or_default()
                .merge(&aggregate);
        }
    }
}

thread_local! {
    static TRAFFIC_SHARD_INDEX: Cell<Option<usize>> = const { Cell::new(None) };
}

fn merge_string_totals_map(
    target: &mut HashMap<String, TransferTotals>,
    source: &HashMap<String, TransferTotals>,
) {
    for (key, totals) in source {
        target.entry(key.clone()).or_default().merge(totals);
    }
}

fn merge_stats_into_snapshot(snapshot: &mut TrafficSnapshot, stats: &StatsInner) {
    snapshot.total.merge(&stats.total);
    for (protocol, totals) in &stats.per_protocol {
        snapshot
            .per_protocol
            .entry((*protocol).to_owned())
            .or_default()
            .merge(totals);
    }
    for (protocol, protocol_stats) in &stats.per_identity {
        snapshot
            .per_protocol
            .entry((*protocol).to_owned())
            .or_default()
            .merge(&protocol_stats.totals);
        for (identity, totals) in &protocol_stats.per_identity {
            snapshot
                .per_identity
                .entry(((*protocol).to_owned(), identity.clone()))
                .or_default()
                .merge(totals);
        }
    }
    for (inbound, inbound_stats) in &stats.per_inbound {
        if inbound_stats.totals.connections != 0 {
            snapshot
                .per_inbound
                .entry(inbound.clone())
                .or_default()
                .merge(&inbound_stats.totals);
        }
        for (identity, totals) in &inbound_stats.per_user {
            snapshot
                .per_inbound_user
                .entry((inbound.clone(), identity.clone()))
                .or_default()
                .merge(totals);
        }
    }
    merge_string_totals_map(&mut snapshot.per_outbound, &stats.per_outbound);
    snapshot
        .known_identities
        .extend(stats.known_identities.iter().cloned());
}

// Reuse two contiguous buffers across shards. Copying just the name bytes and
// counters avoids allocating a String and hashing it for every row under the
// read lock. End offsets preserve arbitrary names, including empty ones.
#[derive(Default)]
struct CounterRows {
    names: String,
    rows: Vec<(usize, TrafficBytes)>,
}

impl CounterRows {
    fn push(&mut self, name: &str, bytes: TrafficBytes) {
        self.names.push_str(name);
        self.rows.push((self.names.len(), bytes));
    }

    fn merge_into(&mut self, totals: &mut HashMap<String, TrafficBytes>) {
        let mut start = 0;
        for (end, bytes) in self.rows.drain(..) {
            let name = &self.names[start..end];
            if let Some(entry) = totals.get_mut(name) {
                entry.0 = entry.0.saturating_add(bytes.0);
                entry.1 = entry.1.saturating_add(bytes.1);
            } else {
                totals.insert(name.to_owned(), bytes);
            }
            start = end;
        }
        self.names.clear();
    }
}

struct TrafficRecorder {
    shards: [RwLock<StatsInner>; TRAFFIC_SHARD_COUNT],
    fast_shards: [FastTrafficShard; TRAFFIC_SHARD_COUNT],
    next_thread_shard: AtomicUsize,
}

impl Default for TrafficRecorder {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::new(StatsInner::default())),
            fast_shards: std::array::from_fn(|_| {
                std::array::from_fn(|_| AtomicTransferTotals::default())
            }),
            next_thread_shard: AtomicUsize::new(0),
        }
    }
}

impl TrafficRecorder {
    fn global() -> &'static TrafficRecorder {
        static INSTANCE: OnceLock<TrafficRecorder> = OnceLock::new();
        INSTANCE.get_or_init(TrafficRecorder::default)
    }

    fn current_thread_shard_index(&self) -> usize {
        TRAFFIC_SHARD_INDEX.with(|slot| {
            if let Some(index) = slot.get() {
                return index;
            }
            let index = self.next_thread_shard.fetch_add(1, Ordering::Relaxed)
                % TRAFFIC_SHARD_COUNT;
            slot.set(Some(index));
            index
        })
    }

    fn current_thread_shard(&self) -> &RwLock<StatsInner> {
        &self.shards[self.current_thread_shard_index()]
    }

    fn record(&self, context: &TrafficContext, upload: u64, download: u64) {
        let plan = plan_traffic_record(context, upload, download);
        let shard_index = self.current_thread_shard_index();
        if !plan.record_user
            && !plan.record_inbound
            && !plan.record_outbound
            && let Some(protocol_index) = fast_traffic_protocol_index(plan.protocol)
        {
            self.fast_shards[shard_index][protocol_index]
                .accumulate(upload, download);
            return;
        }
        let mut guard = self
            .shards
            .get(shard_index)
            .expect("thread shard index is in range")
            .write()
            .expect("traffic stats shard poisoned");
        guard.apply(plan);
    }

    fn register_identity(&self, identity: impl Into<String>) {
        let identity = identity.into();
        if identity.is_empty() {
            return;
        }
        self.current_thread_shard()
            .write()
            .expect("traffic stats shard poisoned")
            .known_identities
            .insert(identity);
    }

    fn snapshot(&self) -> TrafficSnapshot {
        let mut snapshot = TrafficSnapshot::default();
        for shard in &self.shards {
            let guard = shard.read().expect("traffic stats shard poisoned");
            merge_stats_into_snapshot(&mut snapshot, &guard);
        }
        merge_fast_traffic_into_snapshot(&mut snapshot, &self.fast_shards);
        snapshot
    }

    fn counter_snapshot(&self) -> CounterSnapshot {
        let mut snapshot = CounterSnapshot::default();
        let mut users = CounterRows::default();
        let mut inbounds = CounterRows::default();
        let mut outbounds = CounterRows::default();
        for shard in &self.shards {
            {
                let guard = shard.read().expect("traffic stats shard poisoned");
                for identity in &guard.known_identities {
                    users.push(identity, (0, 0));
                }
                for (tag, inbound) in &guard.per_inbound {
                    let totals = &inbound.totals;
                    if totals.connections != 0 {
                        inbounds
                            .push(tag, (totals.upload_bytes, totals.download_bytes));
                    }
                    // User and inbound accounting can be enabled independently.
                    for (identity, totals) in &inbound.per_user {
                        users.push(
                            identity,
                            (totals.upload_bytes, totals.download_bytes),
                        );
                    }
                }
                for (tag, totals) in &guard.per_outbound {
                    outbounds
                        .push(tag, (totals.upload_bytes, totals.download_bytes));
                }
            }
            users.merge_into(&mut snapshot.users);
            inbounds.merge_into(&mut snapshot.inbounds);
            outbounds.merge_into(&mut snapshot.outbounds);
        }
        snapshot
    }

    fn user_traffic(&self, identity: &str) -> Option<TrafficBytes> {
        let mut found = false;
        let mut bytes = (0, 0);
        for shard in &self.shards {
            let guard = shard.read().expect("traffic stats shard poisoned");
            found |= guard.known_identities.contains(identity);
            for inbound in guard.per_inbound.values() {
                if let Some(totals) = inbound.per_user.get(identity) {
                    found = true;
                    add_traffic_bytes(&mut bytes, totals);
                }
            }
        }
        found.then_some(bytes)
    }

    fn user_traffic_for(
        &self,
        identities: &HashSet<String>,
    ) -> HashMap<String, TrafficBytes> {
        let mut totals = identities
            .iter()
            .cloned()
            .map(|identity| (identity, None))
            .collect::<HashMap<String, Option<TrafficBytes>>>();
        if totals.is_empty() {
            return HashMap::new();
        }

        for shard in &self.shards {
            let guard = shard.read().expect("traffic stats shard poisoned");
            if totals.len() < guard.known_identities.len() {
                for (identity, bytes) in &mut totals {
                    if guard.known_identities.contains(identity) {
                        bytes.get_or_insert((0, 0));
                    }
                }
            } else {
                for identity in &guard.known_identities {
                    if let Some(bytes) = totals.get_mut(identity) {
                        bytes.get_or_insert((0, 0));
                    }
                }
            }
            for inbound in guard.per_inbound.values() {
                if totals.len() < inbound.per_user.len() {
                    for (identity, bytes) in &mut totals {
                        if let Some(user_totals) = inbound.per_user.get(identity) {
                            add_traffic_bytes(
                                bytes.get_or_insert((0, 0)),
                                user_totals,
                            );
                        }
                    }
                } else {
                    for (identity, user_totals) in &inbound.per_user {
                        if let Some(bytes) = totals.get_mut(identity) {
                            add_traffic_bytes(
                                bytes.get_or_insert((0, 0)),
                                user_totals,
                            );
                        }
                    }
                }
            }
        }
        totals
            .into_iter()
            .filter_map(|(identity, bytes)| bytes.map(|bytes| (identity, bytes)))
            .collect()
    }

    fn inbound_traffic(&self, tag: &str) -> Option<TrafficBytes> {
        let mut found = false;
        let mut bytes = (0, 0);
        for shard in &self.shards {
            let guard = shard.read().expect("traffic stats shard poisoned");
            let Some(inbound) = guard.per_inbound.get(tag) else {
                continue;
            };
            if inbound.totals.connections == 0 {
                continue;
            }
            found = true;
            add_traffic_bytes(&mut bytes, &inbound.totals);
        }
        found.then_some(bytes)
    }

    fn outbound_traffic(&self, tag: &str) -> Option<TrafficBytes> {
        let mut found = false;
        let mut bytes = (0, 0);
        for shard in &self.shards {
            let guard = shard.read().expect("traffic stats shard poisoned");
            if let Some(totals) = guard.per_outbound.get(tag) {
                found = true;
                add_traffic_bytes(&mut bytes, totals);
            }
        }
        found.then_some(bytes)
    }
}

pub fn record_transfer(context: Option<TrafficContext>, upload: u64, download: u64) {
    match context.as_ref() {
        Some(context) => TrafficRecorder::global().record(context, upload, download),
        None => TrafficRecorder::global().record(
            &TrafficContext::default(),
            upload,
            download,
        ),
    }
}

pub fn record_transfer_ref(
    context: Option<&TrafficContext>,
    upload: u64,
    download: u64,
) {
    match context {
        Some(context) => TrafficRecorder::global().record(context, upload, download),
        None => TrafficRecorder::global().record(
            &TrafficContext::default(),
            upload,
            download,
        ),
    }
}

/// Register identities known from configuration before they generate traffic.
/// Xray exposes zero-valued user stats immediately, which lets panel clients
/// establish a baseline without dropping the first live sample.
pub fn register_identity(identity: impl Into<String>) {
    TrafficRecorder::global().register_identity(identity);
}

pub fn snapshot() -> TrafficSnapshot {
    TrafficRecorder::global().snapshot()
}

/// Capture only stats API counters, merging each shard after releasing its lock.
/// As with `snapshot`, each shard is sampled once, not at a single global instant.
pub fn counter_snapshot() -> CounterSnapshot {
    TrafficRecorder::global().counter_snapshot()
}

/// Read one user's aggregate inbound traffic without materializing a full
/// traffic snapshot. Returns `None` when the identity has never been exposed.
pub fn user_traffic(identity: &str) -> Option<(u64, u64)> {
    TrafficRecorder::global().user_traffic(identity)
}

/// Aggregate inbound traffic for requested identities without building a full
/// traffic snapshot. Registered identities with no inbound totals are returned
/// with zero bytes; identities absent from traffic stats are omitted.
pub fn user_traffic_for(
    identities: &HashSet<String>,
) -> HashMap<String, (u64, u64)> {
    TrafficRecorder::global().user_traffic_for(identities)
}

/// Read one inbound's totals without materializing a full traffic snapshot.
pub fn inbound_traffic(tag: &str) -> Option<(u64, u64)> {
    TrafficRecorder::global().inbound_traffic(tag)
}

/// Read one outbound's totals without materializing a full traffic snapshot.
pub fn outbound_traffic(tag: &str) -> Option<(u64, u64)> {
    TrafficRecorder::global().outbound_traffic(tag)
}

#[derive(Clone)]
pub struct ActiveConnectionSnapshot {
    pub inbound_tag: Option<String>,
    pub identity: Option<String>,
    pub client_ip: Option<IpAddr>,
    pub started_at: SystemTime,
}

impl fmt::Debug for ActiveConnectionSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ActiveConnectionSnapshot")
            .field("inbound_tag", &self.inbound_tag)
            .field("identity", &self.identity.as_ref().map(|_| "[redacted]"))
            .field("client_ip", &self.client_ip)
            .field("started_at", &self.started_at)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct ActiveConnection {
    inbound_tag: Option<String>,
    identity: Option<String>,
    client_ip: Option<IpAddr>,
    started_at: SystemTime,
}

fn plan_active_connection(
    context: &TrafficContext,
    started_at: SystemTime,
) -> ActiveConnection {
    ActiveConnection {
        inbound_tag: context.inbound_tag.clone(),
        identity: if context.stats_user_online.unwrap_or(true) {
            context.identity.clone()
        } else {
            None
        },
        client_ip: context.client_ip,
        started_at,
    }
}

impl From<ActiveConnection> for ActiveConnectionSnapshot {
    fn from(entry: ActiveConnection) -> Self {
        Self {
            inbound_tag: entry.inbound_tag,
            identity: entry.identity,
            client_ip: entry.client_ip,
            started_at: entry.started_at,
        }
    }
}

// Keep a single point-in-time view across all users and inbounds. Readers pin
// pages under the same lock as insert/remove, then scan them without the lock.
// A writer overlapping a slow reader copies at most two bounded pages, even
// when all connections belong to one user.
const CONNECTION_PAGE_SIZE: usize = 64;
const USER_BUCKETS: usize = 256;
type ConnectionPage = Arc<Vec<(usize, ActiveConnection)>>;

#[derive(Default)]
struct ConnectionBucket {
    pages: Vec<ConnectionPage>,
}

impl ConnectionBucket {
    fn push(&mut self, id: usize, entry: ActiveConnection) -> usize {
        if self
            .pages
            .last()
            .is_none_or(|page| page.len() == CONNECTION_PAGE_SIZE)
        {
            self.pages.push(Arc::default());
        }
        let page_index = self.pages.len() - 1;
        let page = Arc::make_mut(&mut self.pages[page_index]);
        let slot = page_index * CONNECTION_PAGE_SIZE + page.len();
        page.push((id, entry));
        slot
    }

    // Return the removed entry for destruction outside the table lock, and
    // the ID whose dense slot changed. Only copy each pinned page once.
    fn swap_remove(&mut self, slot: usize) -> (ActiveConnection, Option<usize>) {
        let last = self.pages.len() - 1;
        let index = slot / CONNECTION_PAGE_SIZE;
        let offset = slot % CONNECTION_PAGE_SIZE;
        let page = Arc::make_mut(&mut self.pages[last]);
        let (removed, moved) = if index == last {
            let (_, removed) = page.swap_remove(offset);
            (removed, page.get(offset).map(|(id, _)| *id))
        } else {
            let tail = page.pop().expect("indexed bucket has a nonempty tail");
            let moved = tail.0;
            let page = Arc::make_mut(&mut self.pages[index]);
            let (_, removed) = std::mem::replace(&mut page[offset], tail);
            (removed, Some(moved))
        };
        if self.pages[last].is_empty() {
            self.pages.pop();
        }
        (removed, moved)
    }
}

struct ConnectionTable {
    positions: slab::Slab<(usize, usize)>,
    buckets: [ConnectionBucket; USER_BUCKETS + 1],
}

impl Default for ConnectionTable {
    fn default() -> Self {
        Self {
            positions: slab::Slab::new(),
            buckets: std::array::from_fn(|_| ConnectionBucket::default()),
        }
    }
}

#[derive(Default)]
struct ActiveConnections {
    hash: RandomState,
    inner: RwLock<ConnectionTable>,
}

impl ActiveConnections {
    fn global() -> &'static ActiveConnections {
        static INSTANCE: OnceLock<ActiveConnections> = OnceLock::new();
        INSTANCE.get_or_init(ActiveConnections::default)
    }

    fn user_bucket(&self, identity: &str) -> usize {
        self.hash.hash_one(identity) as usize % USER_BUCKETS
    }

    fn insert(&self, entry: ActiveConnection) -> usize {
        let bucket = entry
            .identity
            .as_deref()
            .map_or(USER_BUCKETS, |user| self.user_bucket(user));
        let mut table = self.inner.write().expect("active connections poisoned");
        // One non-cloneable guard owns each live slot. Reuse is safe after
        // removal; a pinned page never dereferences its old IDs.
        let table = &mut *table;
        let position = table.positions.vacant_entry();
        let id = position.key();
        let slot = table.buckets[bucket].push(id, entry);
        position.insert((bucket, slot));
        id
    }

    fn remove(&self, id: usize) {
        let mut table = self.inner.write().expect("active connections poisoned");
        let (bucket, slot) = table.positions.remove(id);
        let (removed, moved) = table.buckets[bucket].swap_remove(slot);
        if let Some(moved) = moved {
            table.positions[moved].1 = slot;
        }
        drop(table);
        drop(removed);
    }

    fn pages(&self, identity: Option<&str>) -> Vec<ConnectionPage> {
        let bucket = identity.map(|user| self.user_bucket(user));
        let table = self.inner.read().expect("active connections poisoned");
        if let Some(index) = bucket {
            return table.buckets[index].pages.clone();
        }
        let mut pages = Vec::with_capacity(
            table.positions.len() / CONNECTION_PAGE_SIZE + USER_BUCKETS + 1,
        );
        for bucket in &table.buckets {
            pages.extend_from_slice(&bucket.pages);
        }
        pages
    }

    fn snapshot(&self) -> Vec<ActiveConnectionSnapshot> {
        let pages = self.pages(None);
        let mut entries =
            Vec::with_capacity(pages.iter().map(|page| page.len()).sum());
        for page in pages {
            entries
                .extend(page.iter().map(|(_, entry)| {
                    ActiveConnectionSnapshot::from(entry.clone())
                }));
        }
        entries
    }

    fn count(&self) -> usize {
        self.inner
            .read()
            .expect("active connections poisoned")
            .positions
            .len()
    }

    fn visit_online(
        &self,
        identity: Option<&str>,
        inbound_tag: Option<&str>,
        mut visit: impl FnMut(Option<&str>, IpAddr, SystemTime),
    ) {
        for page in self.pages(identity) {
            for (_, entry) in page.iter() {
                let Some(ip) = entry.client_ip else { continue };
                // A bucket only narrows the search. Always check exact names.
                if identity.is_some() && entry.identity.as_deref() != identity
                    || inbound_tag.is_some()
                        && entry.inbound_tag.as_deref() != inbound_tag
                {
                    continue;
                }
                visit(entry.identity.as_deref(), ip, entry.started_at);
            }
        }
    }

    fn client_ips_for_user(&self, identity: &str) -> Vec<IpAddr> {
        let mut ips = Vec::new();
        self.visit_online(Some(identity), None, |_, ip, _| ips.push(ip));
        ips
    }

    fn client_ips_for_inbound(&self, inbound_tag: &str) -> Vec<IpAddr> {
        let mut ips = Vec::new();
        self.visit_online(None, Some(inbound_tag), |_, ip, _| ips.push(ip));
        ips
    }
}

/// Visit the visible identity, client IP and start time of each matching
/// connection with an IP. Omitted filters match all. The view is captured
/// atomically and the callback never runs under the connection table lock.
pub fn visit_online_connections(
    identity: Option<&str>,
    inbound_tag: Option<&str>,
    visit: impl FnMut(Option<&str>, IpAddr, SystemTime),
) {
    ActiveConnections::global().visit_online(identity, inbound_tag, visit);
}

#[derive(Debug)]
pub struct ConnectionGuard {
    id: Option<usize>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            ActiveConnections::global().remove(id);
        }
    }
}

pub fn register_connection(context: Option<&TrafficContext>) -> ConnectionGuard {
    let context = match context {
        Some(ctx) => ctx,
        None => {
            return ConnectionGuard { id: None };
        }
    };

    let entry = plan_active_connection(context, SystemTime::now());
    let id = ActiveConnections::global().insert(entry);
    ConnectionGuard { id: Some(id) }
}

pub fn active_connections() -> Vec<ActiveConnectionSnapshot> {
    ActiveConnections::global().snapshot()
}

pub fn active_connection_count() -> usize {
    ActiveConnections::global().count()
}

/// Return only the client IPs for connections belonging to one user.
///
/// Unlike `active_connections`, this does not clone identity, inbound-tag, or
/// timestamp data for unrelated connections.
pub fn active_connection_ips_for_user(identity: &str) -> Vec<IpAddr> {
    ActiveConnections::global().client_ips_for_user(identity)
}

/// Return only the client IPs for connections accepted by one inbound.
pub fn active_connection_ips_for_inbound(inbound_tag: &str) -> Vec<IpAddr> {
    ActiveConnections::global().client_ips_for_inbound(inbound_tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_across_pinned_pages_preserves_snapshots_and_moved_ids() {
        let entries = ActiveConnections::default();
        let ctx = TrafficContext::new("vless").with_identity("alice");
        let insert = |i: usize| {
            let context = ctx.clone().with_inbound_tag(format!("in-{i}"));
            entries.insert(plan_active_connection(&context, SystemTime::now()))
        };
        let ids: Vec<_> = (0..=CONNECTION_PAGE_SIZE).map(insert).collect();
        let extra = insert(CONNECTION_PAGE_SIZE + 1);
        let pinned = entries.pages(Some("alice"));
        assert_eq!(pinned.len(), 2);

        // Repeatedly remove the ID moved to slot 1. First the tail page
        // shrinks, then it drains, then the moves stay on the first page.
        entries.remove(ids[1]);
        assert_eq!(entries.pages(None)[1].len(), 1);
        entries.remove(extra);
        assert_eq!(entries.pages(None).len(), 1);
        entries.remove(ids[CONNECTION_PAGE_SIZE]);
        entries.remove(ids[CONNECTION_PAGE_SIZE - 1]);
        let replacement = insert(CONNECTION_PAGE_SIZE + 2);
        let live = entries.snapshot();
        assert_eq!(live.len(), CONNECTION_PAGE_SIZE - 1);
        assert_eq!(
            live[1].inbound_tag,
            Some(format!("in-{}", CONNECTION_PAGE_SIZE - 2))
        );
        assert_eq!(
            live.last().unwrap().inbound_tag,
            Some(format!("in-{}", CONNECTION_PAGE_SIZE + 2))
        );

        entries.remove(replacement);
        for (i, id) in ids.into_iter().enumerate() {
            if i != 1 && i < CONNECTION_PAGE_SIZE - 1 {
                entries.remove(id);
            }
        }
        assert_eq!(entries.count(), 0);
        assert!(entries.pages(None).is_empty());
        assert_eq!(pinned[0][1].1.inbound_tag.as_deref(), Some("in-1"));
        assert_eq!(
            pinned[1][0].1.inbound_tag,
            Some(format!("in-{CONNECTION_PAGE_SIZE}"))
        );
    }

    #[test]
    fn active_connection_ip_queries_copy_only_matching_addresses() {
        let entries = ActiveConnections::default();
        entries.insert(ActiveConnection {
            inbound_tag: Some("in-a".into()),
            identity: Some("alice".into()),
            client_ip: Some("192.0.2.1".parse().unwrap()),
            started_at: SystemTime::now(),
        });
        entries.insert(ActiveConnection {
            inbound_tag: Some("in-b".into()),
            identity: Some("bob".into()),
            client_ip: Some("192.0.2.2".parse().unwrap()),
            started_at: SystemTime::now(),
        });

        assert_eq!(
            entries.client_ips_for_user("alice"),
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            entries.client_ips_for_inbound("in-b"),
            vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
        assert!(entries.client_ips_for_user("unknown").is_empty());
    }

    #[test]
    fn traffic_record_plan_derives_all_index_keys_before_mutation() {
        let context = TrafficContext::new("vless")
            .with_identity("alice")
            .with_inbound_tag("in")
            .with_outbound_tag("out");
        let plan = plan_traffic_record(&context, 7, 11);

        assert_eq!(plan.upload, 7);
        assert_eq!(plan.download, 11);
        assert_eq!(plan.protocol, "vless");
        assert_eq!(plan.identity, Some("alice"));
        assert_eq!(plan.inbound_tag, Some("in"));
        assert_eq!(plan.outbound_tag, Some("out"));
    }

    #[test]
    fn untagged_outbound_has_no_named_counter_but_keeps_user_and_inbound_totals() {
        let context = TrafficContext::new("vless")
            .with_identity("bob")
            .with_inbound_tag("in")
            .with_outbound_tag("previous")
            .with_outbound_tag("");
        let mut stats = StatsInner::default();
        stats.apply(plan_traffic_record(&context, 13, 17));
        let snapshot = stats.snapshot();
        assert!(snapshot.per_outbound.is_empty());
        assert_eq!(snapshot.per_inbound["in"].upload_bytes, 13);
        assert_eq!(
            snapshot.per_inbound_user[&("in".to_string(), "bob".to_string())]
                .download_bytes,
            17
        );
    }

    #[test]
    fn applying_traffic_record_plan_updates_every_index_consistently() {
        let mut stats = StatsInner::default();
        stats.apply(plan_traffic_record(
            &TrafficContext::new("vmess")
                .with_identity("bob")
                .with_inbound_tag("edge")
                .with_outbound_tag("direct"),
            13,
            17,
        ));
        let snapshot = stats.snapshot();

        assert_eq!(snapshot.total.connections, 1);
        assert_eq!(snapshot.total.upload_bytes, 13);
        assert_eq!(snapshot.total.download_bytes, 17);
        assert_eq!(snapshot.per_protocol["vmess"].upload_bytes, 13);
        assert_eq!(
            snapshot.per_identity[&("vmess".to_string(), "bob".to_string())]
                .download_bytes,
            17
        );
        assert_eq!(snapshot.per_inbound["edge"].connections, 1);
        assert_eq!(
            snapshot.per_inbound_user[&("edge".to_string(), "bob".to_string())]
                .connections,
            1
        );
        assert_eq!(snapshot.per_outbound["direct"].connections, 1);
        assert!(snapshot.known_identities.contains("bob"));
    }
    #[test]
    fn inbound_totals_and_users_share_internal_entry_without_changing_snapshot() {
        let mut stats = StatsInner::default();
        for context in [
            TrafficContext::new("vless")
                .with_identity("alice")
                .with_inbound_tag("edge"),
            TrafficContext::new("vless")
                .with_identity("bob")
                .with_inbound_tag("edge"),
            TrafficContext::new("dokodemo-door").with_inbound_tag("edge"),
        ] {
            stats.apply(plan_traffic_record(&context, 5, 7));
        }

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.per_inbound["edge"].connections, 3);
        assert_eq!(snapshot.per_inbound["edge"].upload_bytes, 15);
        assert_eq!(snapshot.per_inbound["edge"].download_bytes, 21);
        assert_eq!(
            snapshot.per_inbound_user[&("edge".to_string(), "alice".to_string())]
                .connections,
            1
        );
        assert_eq!(
            snapshot.per_inbound_user[&("edge".to_string(), "bob".to_string())]
                .connections,
            1
        );
        assert_eq!(snapshot.per_inbound_user.len(), 2);
    }

    #[test]
    fn tsubasa_protocol_totals_merge_with_detailed_counters() {
        let recorder = TrafficRecorder::default();
        let mut context = TrafficContext::new("tsubasa")
            .with_identity("alice")
            .with_inbound_tag("edge")
            .with_outbound_tag("direct");
        assert!(fast_traffic_protocol_index("tsubasa").is_some());
        context.set_user_stats_policy(false, false, false);
        context.set_system_stats_policy(false, false, false, false);
        recorder.record(&context, 7, 0);
        recorder.record(&context, 0, 11);
        assert_eq!(recorder.user_traffic("alice"), None);
        assert_eq!(recorder.inbound_traffic("edge"), None);
        assert_eq!(recorder.outbound_traffic("direct"), None);

        context.set_user_stats_policy(true, true, false);
        context.set_system_stats_policy(true, true, true, true);
        recorder.record(&context, 3, 5);
        assert_eq!(recorder.user_traffic("alice"), Some((3, 5)));
        assert_eq!(recorder.inbound_traffic("edge"), Some((3, 5)));
        assert_eq!(recorder.outbound_traffic("direct"), Some((3, 5)));
        let snapshot = recorder.snapshot();
        for totals in [&snapshot.total, &snapshot.per_protocol["tsubasa"]] {
            assert_eq!(totals.connections, 3);
            assert_eq!((totals.upload_bytes, totals.download_bytes), (10, 16));
        }
    }

    #[test]
    fn protocol_totals_and_identities_share_internal_entry_without_changing_snapshot()
     {
        let mut stats = StatsInner::default();
        for context in [
            TrafficContext::new("vless").with_identity("alice"),
            TrafficContext::new("vless").with_identity("bob"),
            TrafficContext::new("vless"),
        ] {
            stats.apply(plan_traffic_record(&context, 5, 7));
        }

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.per_protocol["vless"].connections, 3);
        assert_eq!(snapshot.per_protocol["vless"].upload_bytes, 15);
        assert_eq!(snapshot.per_protocol["vless"].download_bytes, 21);
        assert_eq!(
            snapshot.per_identity[&("vless".to_string(), "alice".to_string())]
                .connections,
            1
        );
        assert_eq!(
            snapshot.per_identity[&("vless".to_string(), "bob".to_string())]
                .connections,
            1
        );
        assert_eq!(snapshot.per_identity.len(), 2);
    }

    #[test]
    fn known_identity_remains_deduplicated_across_protocol_maps() {
        let mut stats = StatsInner::default();
        stats.known_identities.insert("alice".to_owned());

        for protocol in ["vless", "shadowsocks"] {
            stats.apply(plan_traffic_record(
                &TrafficContext::new(protocol).with_identity("alice"),
                7,
                11,
            ));
        }

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.known_identities.len(), 1);
        assert!(snapshot.known_identities.contains("alice"));
        assert_eq!(
            snapshot.per_identity[&("vless".to_string(), "alice".to_string())]
                .connections,
            1
        );
        assert_eq!(
            snapshot.per_identity[&("shadowsocks".to_string(), "alice".to_string())]
                .connections,
            1
        );
    }

    #[test]
    fn stats_policy_filters_user_and_system_dimensions_independently() {
        let mut stats = StatsInner::default();
        let mut context = TrafficContext::new("vless")
            .with_identity("alice")
            .with_inbound_tag("edge")
            .with_outbound_tag("direct");
        context.set_user_stats_policy(true, false, true);
        context.set_system_stats_policy(false, true, true, false);

        stats.apply(plan_traffic_record(&context, 100, 200));
        let snapshot = stats.snapshot();

        assert_eq!(snapshot.total.upload_bytes, 100);
        assert_eq!(snapshot.total.download_bytes, 200);
        assert_eq!(snapshot.per_protocol["vless"].upload_bytes, 100);
        assert_eq!(snapshot.per_protocol["vless"].download_bytes, 200);

        let user =
            &snapshot.per_identity[&("vless".to_string(), "alice".to_string())];
        assert_eq!(user.upload_bytes, 100);
        assert_eq!(user.download_bytes, 0);

        let inbound = &snapshot.per_inbound["edge"];
        assert_eq!(inbound.upload_bytes, 0);
        assert_eq!(inbound.download_bytes, 200);
        let inbound_user =
            &snapshot.per_inbound_user[&("edge".to_string(), "alice".to_string())];
        assert_eq!(inbound_user.upload_bytes, 100);
        assert_eq!(inbound_user.download_bytes, 0);

        let outbound = &snapshot.per_outbound["direct"];
        assert_eq!(outbound.upload_bytes, 100);
        assert_eq!(outbound.download_bytes, 0);
    }

    #[test]
    fn disabled_system_stats_do_not_create_zero_valued_dimension_entries() {
        let mut stats = StatsInner::default();
        let mut context = TrafficContext::new("trojan")
            .with_identity("alice")
            .with_inbound_tag("edge")
            .with_outbound_tag("direct");
        context.set_user_stats_policy(true, true, false);
        context.set_system_stats_policy(false, false, false, false);

        stats.apply(plan_traffic_record(&context, 7, 11));
        let snapshot = stats.snapshot();

        assert!(!snapshot.per_inbound.contains_key("edge"));
        assert!(!snapshot.per_outbound.contains_key("direct"));
        assert!(
            snapshot
                .per_inbound_user
                .contains_key(&("edge".to_string(), "alice".to_string()))
        );
    }

    #[test]
    fn direct_counter_reads_match_snapshot_presence_and_aggregation() {
        let recorder = TrafficRecorder::default();
        recorder.register_identity("configured-only");
        assert_eq!(recorder.user_traffic("configured-only"), Some((0, 0)));
        assert_eq!(recorder.user_traffic("missing"), None);

        for (inbound, upload, download) in [("edge-a", 13, 17), ("edge-b", 7, 11)] {
            recorder.record(
                &TrafficContext::new("vless")
                    .with_identity("alice")
                    .with_inbound_tag(inbound)
                    .with_outbound_tag("direct"),
                upload,
                download,
            );
        }

        assert_eq!(recorder.user_traffic("alice"), Some((20, 28)));
        let selected = HashSet::from([
            "configured-only".to_string(),
            "alice".to_string(),
            "hidden-user".to_string(),
            "missing".to_string(),
        ]);
        assert_eq!(
            recorder.user_traffic_for(&selected),
            HashMap::from([
                ("configured-only".to_string(), (0, 0)),
                ("alice".to_string(), (20, 28)),
            ])
        );
        assert_eq!(recorder.inbound_traffic("edge-a"), Some((13, 17)));
        assert_eq!(recorder.outbound_traffic("direct"), Some((20, 28)));
        assert_eq!(recorder.inbound_traffic("missing"), None);
        assert_eq!(recorder.outbound_traffic("missing"), None);

        recorder.record(
            &TrafficContext::new("vless").with_identity("without-inbound"),
            5,
            9,
        );
        assert_eq!(recorder.user_traffic("without-inbound"), Some((0, 0)));

        let mut hidden_user = TrafficContext::new("vless")
            .with_identity("hidden-user")
            .with_inbound_tag("hidden-inbound");
        hidden_user.set_user_stats_policy(false, false, false);
        recorder.record(&hidden_user, 2, 3);
        assert_eq!(recorder.user_traffic("hidden-user"), None);
        assert!(
            !recorder
                .user_traffic_for(&selected)
                .contains_key("hidden-user")
        );
        assert_eq!(recorder.inbound_traffic("hidden-inbound"), Some((2, 3)));

        let mut user_only = TrafficContext::new("vless")
            .with_identity("user-only")
            .with_inbound_tag("user-only-inbound");
        user_only.set_system_stats_policy(false, false, false, false);
        recorder.record(&user_only, 19, 23);
        assert_eq!(recorder.user_traffic("user-only"), Some((19, 23)));
        assert_eq!(recorder.inbound_traffic("user-only-inbound"), None);
    }

    #[test]
    fn batch_user_traffic_matches_for_sparse_and_broad_selections() {
        let recorder = TrafficRecorder::default();
        recorder.register_identity("configured-only");
        for (identity, upload, download) in [
            ("alice", 3, 5),
            ("bob", 7, 11),
            ("carol", 13, 17),
            ("dave", 19, 23),
        ] {
            recorder.record(
                &TrafficContext::new("vless")
                    .with_identity(identity)
                    .with_inbound_tag("edge"),
                upload,
                download,
            );
        }

        let sparse = HashSet::from([
            "alice".to_string(),
            "configured-only".to_string(),
            "missing".to_string(),
        ]);
        assert_eq!(
            recorder.user_traffic_for(&sparse),
            HashMap::from([
                ("alice".to_string(), (3, 5)),
                ("configured-only".to_string(), (0, 0)),
            ])
        );

        let broad = HashSet::from([
            "alice".to_string(),
            "bob".to_string(),
            "carol".to_string(),
            "dave".to_string(),
            "configured-only".to_string(),
            "missing".to_string(),
        ]);
        assert_eq!(
            recorder.user_traffic_for(&broad),
            HashMap::from([
                ("alice".to_string(), (3, 5)),
                ("bob".to_string(), (7, 11)),
                ("carol".to_string(), (13, 17)),
                ("dave".to_string(), (19, 23)),
                ("configured-only".to_string(), (0, 0)),
            ])
        );
    }

    #[test]
    #[ignore = "manual release-mode batch user query probe"]
    fn batch_user_traffic_query_probe() {
        use std::{hint::black_box, sync::Arc, time::Instant};

        const INBOUND_COUNT: usize = 128;
        const USER_COUNT: usize = 64;
        const WRITER_COUNT: usize = 4;
        const ITERATIONS: usize = 500;

        fn legacy_user_traffic_for(
            recorder: &TrafficRecorder,
            identities: &HashSet<String>,
        ) -> HashMap<String, Option<TrafficBytes>> {
            let mut totals = identities
                .iter()
                .cloned()
                .map(|identity| (identity, None))
                .collect::<HashMap<String, Option<TrafficBytes>>>();

            for shard in &recorder.shards {
                let guard = shard.read().expect("traffic stats shard poisoned");
                for identity in &guard.known_identities {
                    if let Some(bytes) = totals.get_mut(identity) {
                        bytes.get_or_insert((0, 0));
                    }
                }
                for inbound in guard.per_inbound.values() {
                    for (identity, user_totals) in &inbound.per_user {
                        if let Some(bytes) = totals.get_mut(identity) {
                            add_traffic_bytes(
                                bytes.get_or_insert((0, 0)),
                                user_totals,
                            );
                        }
                    }
                }
            }

            totals
        }

        let recorder = Arc::new(TrafficRecorder::default());
        let writers = (0..WRITER_COUNT)
            .map(|writer_index| {
                let recorder = Arc::clone(&recorder);
                std::thread::spawn(move || {
                    let first_inbound = writer_index * INBOUND_COUNT / WRITER_COUNT;
                    let end_inbound =
                        (writer_index + 1) * INBOUND_COUNT / WRITER_COUNT;
                    for inbound_index in first_inbound..end_inbound {
                        let inbound = format!("probe-inbound-{inbound_index}");
                        for user_index in 0..USER_COUNT {
                            let identity = format!("probe-user-{user_index}");
                            recorder.record(
                                &TrafficContext::new("probe")
                                    .with_identity(identity)
                                    .with_inbound_tag(&inbound),
                                1,
                                2,
                            );
                        }
                    }
                })
            })
            .collect::<Vec<_>>();
        for writer in writers {
            writer.join().expect("traffic probe writer");
        }

        for selection_size in [4, USER_COUNT] {
            let identities = (0..selection_size)
                .map(|index| format!("probe-user-{index}"))
                .collect::<HashSet<_>>();
            let expected = recorder.user_traffic_for(&identities);
            let legacy = legacy_user_traffic_for(&recorder, &identities)
                .into_iter()
                .filter_map(|(identity, bytes)| bytes.map(|bytes| (identity, bytes)))
                .collect::<HashMap<_, _>>();
            assert_eq!(expected, legacy);
            assert_eq!(expected.len(), selection_size);
            assert!(
                expected.values().all(|bytes| *bytes
                    == (INBOUND_COUNT as u64, (INBOUND_COUNT * 2) as u64))
            );

            let started = Instant::now();
            for _ in 0..ITERATIONS {
                black_box(legacy_user_traffic_for(&recorder, &identities));
            }
            let legacy_elapsed = started.elapsed();

            let started = Instant::now();
            for _ in 0..ITERATIONS {
                black_box(recorder.user_traffic_for(&identities));
            }
            let optimized_elapsed = started.elapsed();
            let ratio = legacy_elapsed.as_secs_f64()
                / optimized_elapsed.as_secs_f64().max(f64::MIN_POSITIVE);
            eprintln!(
                "inbounds={INBOUND_COUNT} users_per_inbound={USER_COUNT} writers={WRITER_COUNT} selected_users={selection_size} iterations={ITERATIONS} legacy={legacy_elapsed:?} optimized={optimized_elapsed:?} ratio={ratio:.2}x"
            );
        }
    }

    #[test]
    fn online_stats_policy_hides_identity_but_keeps_connection_metadata() {
        let started_at = SystemTime::UNIX_EPOCH;
        let mut context = TrafficContext::new("vless")
            .with_identity("alice")
            .with_inbound_tag("edge")
            .with_client_ip("192.0.2.1".parse().expect("test ip"));
        context.set_user_stats_policy(true, true, false);

        let hidden = plan_active_connection(&context, started_at);
        assert_eq!(hidden.inbound_tag.as_deref(), Some("edge"));
        assert_eq!(hidden.identity, None);
        assert_eq!(
            hidden.client_ip,
            Some("192.0.2.1".parse().expect("test ip"))
        );
        assert_eq!(hidden.started_at, started_at);

        context.set_user_stats_policy(true, true, true);
        let visible = plan_active_connection(&context, started_at);
        assert_eq!(visible.identity.as_deref(), Some("alice"));
    }

    #[test]
    fn sharded_recorder_aggregates_concurrent_updates_exactly() {
        const WRITERS: usize = 8;
        const RECORDS_PER_WRITER: usize = 256;

        let recorder = std::sync::Arc::new(TrafficRecorder::default());
        let writers = (0..WRITERS)
            .map(|_| {
                let recorder = std::sync::Arc::clone(&recorder);
                std::thread::spawn(move || {
                    for _ in 0..RECORDS_PER_WRITER {
                        recorder.record(
                            &TrafficContext::new("vless")
                                .with_identity("alice")
                                .with_inbound_tag("edge")
                                .with_outbound_tag("direct"),
                            7,
                            11,
                        );
                    }
                })
            })
            .collect::<Vec<_>>();

        for writer in writers {
            writer.join().expect("traffic writer thread");
        }

        let expected_records = (WRITERS * RECORDS_PER_WRITER) as u64;
        let snapshot = recorder.snapshot();
        assert_eq!(snapshot.total.connections, expected_records);
        assert_eq!(snapshot.total.upload_bytes, expected_records * 7);
        assert_eq!(snapshot.total.download_bytes, expected_records * 11);
        assert_eq!(snapshot.per_protocol["vless"].connections, expected_records);
        assert_eq!(snapshot.per_inbound["edge"].connections, expected_records);
        assert_eq!(
            snapshot.per_outbound["direct"].connections,
            expected_records
        );
        assert_eq!(
            snapshot.per_identity[&("vless".to_string(), "alice".to_string())]
                .connections,
            expected_records
        );
        assert_eq!(
            snapshot.per_inbound_user[&("edge".to_string(), "alice".to_string())]
                .connections,
            expected_records
        );
        assert!(snapshot.known_identities.contains("alice"));
        assert_eq!(
            recorder.user_traffic("alice"),
            Some((expected_records * 7, expected_records * 11))
        );
        assert_eq!(
            recorder.inbound_traffic("edge"),
            Some((expected_records * 7, expected_records * 11))
        );
        assert_eq!(
            recorder.outbound_traffic("direct"),
            Some((expected_records * 7, expected_records * 11))
        );
        assert_eq!(
            recorder
                .user_traffic_for(&HashSet::from(["alice".to_string()]))
                .get("alice")
                .copied(),
            Some((expected_records * 7, expected_records * 11))
        );
    }

    #[test]
    fn sharded_recorder_assigns_stable_shards_per_thread() {
        const WRITERS: usize = 8;

        let recorder = std::sync::Arc::new(TrafficRecorder::default());
        let writers = (0..WRITERS)
            .map(|_| {
                let recorder = std::sync::Arc::clone(&recorder);
                std::thread::spawn(move || {
                    let first = recorder.current_thread_shard_index();
                    let second = recorder.current_thread_shard_index();
                    assert_eq!(first, second);
                    first
                })
            })
            .collect::<Vec<_>>();
        let mut indices = writers
            .into_iter()
            .map(|writer| writer.join().expect("traffic writer thread"))
            .collect::<Vec<_>>();
        indices.sort_unstable();
        indices.dedup();

        assert_eq!(indices.len(), WRITERS);
    }

    #[test]
    fn active_connection_plan_and_snapshot_conversion_are_pure() {
        let started_at = SystemTime::UNIX_EPOCH;
        let context = TrafficContext::new("vless")
            .with_identity("alice")
            .with_inbound_tag("edge")
            .with_client_ip("127.0.0.1".parse().expect("loopback ip"));
        let entry = plan_active_connection(&context, started_at);

        assert_eq!(entry.inbound_tag.as_deref(), Some("edge"));
        assert_eq!(entry.identity.as_deref(), Some("alice"));
        assert_eq!(entry.client_ip, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(entry.started_at, started_at);

        let snapshot = ActiveConnectionSnapshot::from(entry);
        assert_eq!(snapshot.inbound_tag.as_deref(), Some("edge"));
        assert_eq!(snapshot.identity.as_deref(), Some("alice"));
        assert_eq!(snapshot.client_ip, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(snapshot.started_at, started_at);
    }
}

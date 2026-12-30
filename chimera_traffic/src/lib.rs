#[cfg(feature = "traffic")]
#[path = "traffic_impl.rs"]
mod traffic_impl;

#[cfg(feature = "traffic")]
pub use traffic_impl::*;

use std::{
    borrow::Borrow,
    collections::HashMap,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use chimera_stream::{AsyncPing, AsyncStream, RawTcpRelayState};

/// Cumulative (upload, download) byte counters exposed by the stats API.
/// User totals span all inbounds and include registered, idle identities.
#[derive(Default)]
pub struct CounterSnapshot {
    pub users: HashMap<String, (u64, u64)>,
    pub inbounds: HashMap<String, (u64, u64)>,
    pub outbounds: HashMap<String, (u64, u64)>,
}

/// Counter queries are empty when traffic recording is disabled.
#[cfg(not(feature = "traffic"))]
pub fn counter_snapshot() -> CounterSnapshot {
    CounterSnapshot::default()
}

#[derive(Clone, Copy)]
pub enum TrafficDirection {
    Upload,
    Download,
}

/// One registration per logical TCP flow, kept through protocol-specific teardown.
/// Readers borrow the resolved context. The protocol still owns its I/O and FINs.
#[must_use]
pub struct MeteredConnection {
    #[cfg(feature = "traffic")]
    context: Option<TrafficContext>,
    _guard: ConnectionGuard,
}

impl MeteredConnection {
    /// Follows the traffic crate's effective feature set after Cargo unification.
    pub const ENABLED: bool = cfg!(feature = "traffic");

    /// Resolve the outbound tag before registering. Dropping this owner unregisters the flow.
    pub fn new(
        mut context: Option<TrafficContext>,
        outbound_tag: Option<String>,
    ) -> Self {
        if let Some(tag) = outbound_tag {
            context = context.map(|ctx| ctx.with_outbound_tag(tag));
        }
        let guard = register_connection(context.as_ref());
        Self {
            #[cfg(feature = "traffic")]
            context,
            _guard: guard,
        }
    }

    /// The same metadata is used for both directions, including manual transfers.
    pub fn context(&self) -> Option<&TrafficContext> {
        #[cfg(feature = "traffic")]
        {
            self.context.as_ref()
        }
        #[cfg(not(feature = "traffic"))]
        {
            None
        }
    }

    /// Account bytes that do not pass through a metered reader.
    pub fn record(&self, upload: u64, download: u64) {
        record_transfer_ref(self.context(), upload, download);
    }

    /// Meter reads from the client.
    pub fn upload<S>(&self, stream: S) -> MeteredStream<S, &TrafficContext> {
        MeteredStream::with_context(stream, self.context(), TrafficDirection::Upload)
    }

    /// Meter reads from the target.
    pub fn download<S>(&self, stream: S) -> MeteredStream<S, &TrafficContext> {
        MeteredStream::with_context(
            stream,
            self.context(),
            TrafficDirection::Download,
        )
    }
}

/// Counts successful reads against either owned or session-borrowed metadata.
pub struct MeteredStream<S, C = TrafficContext> {
    inner: S,
    #[cfg(feature = "traffic")]
    context: Option<C>,
    #[cfg(not(feature = "traffic"))]
    _context: std::marker::PhantomData<fn() -> C>,
    #[cfg(feature = "traffic")]
    direction: TrafficDirection,
}

impl<S> MeteredStream<S> {
    pub fn new(
        inner: S,
        context: Option<TrafficContext>,
        direction: TrafficDirection,
    ) -> Self {
        Self::with_context(inner, context, direction)
    }
}

impl<S, C: Borrow<TrafficContext>> MeteredStream<S, C> {
    /// Accepts a borrowed context so both directions can share one session.
    fn with_context(
        inner: S,
        context: Option<C>,
        direction: TrafficDirection,
    ) -> Self {
        #[cfg(not(feature = "traffic"))]
        let _ = (context, direction);
        Self {
            inner,
            #[cfg(not(feature = "traffic"))]
            _context: std::marker::PhantomData,
            #[cfg(feature = "traffic")]
            context,
            #[cfg(feature = "traffic")]
            direction,
        }
    }
}

impl<S: AsyncRead + Unpin, C: Borrow<TrafficContext> + Unpin> AsyncRead
    for MeteredStream<S, C>
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        #[cfg(feature = "traffic")]
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        #[cfg(feature = "traffic")]
        if let Poll::Ready(Ok(())) = &result {
            let bytes = buf.filled().len().saturating_sub(before) as u64;
            if bytes != 0 {
                let (upload, download) = match self.direction {
                    TrafficDirection::Upload => (bytes, 0),
                    TrafficDirection::Download => (0, bytes),
                };
                record_transfer_ref(
                    self.context.as_ref().map(Borrow::borrow),
                    upload,
                    download,
                );
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin, C: Unpin> AsyncWrite for MeteredStream<S, C> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncPing + Unpin, C: Unpin> AsyncPing for MeteredStream<S, C> {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<bool>> {
        Pin::new(&mut self.inner).poll_write_ping(cx)
    }
}

impl<S: AsyncStream, C: Borrow<TrafficContext> + Unpin + Send> AsyncStream
    for MeteredStream<S, C>
{
    fn raw_tcp_relay_state(&self) -> RawTcpRelayState {
        self.inner.raw_tcp_relay_state()
    }

    #[cfg(unix)]
    fn raw_tcp_fd(&self) -> Option<std::os::fd::RawFd> {
        self.inner.raw_tcp_fd()
    }
}

/// No-op implementations when the "traffic" feature is disabled.
#[cfg(not(feature = "traffic"))]
mod traffic_noop {
    use std::{
        collections::{HashMap, HashSet},
        fmt,
        net::IpAddr,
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

    #[derive(Clone, Default)]
    pub struct TrafficSnapshot {
        pub total: TransferTotals,
        pub per_protocol: HashMap<String, TransferTotals>,
        pub per_identity: HashMap<(String, String), TransferTotals>,
        pub per_inbound: HashMap<String, TransferTotals>,
        pub per_outbound: HashMap<String, TransferTotals>,
        pub per_inbound_user: HashMap<(String, String), TransferTotals>,
        pub known_identities: std::collections::HashSet<String>,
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

    #[derive(Debug)]
    pub struct ConnectionGuard;

    impl ConnectionGuard {
        fn new() -> Self {
            Self
        }
    }

    // Explicit accounting requests are rejected during plan compilation.
    // Logging here would turn every forwarded chunk into a warning.
    #[inline]
    pub fn record_transfer(_: Option<TrafficContext>, _: u64, _: u64) {}

    #[inline]
    pub fn record_transfer_ref(_: Option<&TrafficContext>, _: u64, _: u64) {}

    pub fn register_identity(_: impl Into<String>) {}

    pub fn snapshot() -> TrafficSnapshot {
        TrafficSnapshot::default()
    }

    pub fn user_traffic(_: &str) -> Option<(u64, u64)> {
        None
    }

    pub fn user_traffic_for(_: &HashSet<String>) -> HashMap<String, (u64, u64)> {
        HashMap::new()
    }

    pub fn inbound_traffic(_: &str) -> Option<(u64, u64)> {
        None
    }

    pub fn outbound_traffic(_: &str) -> Option<(u64, u64)> {
        None
    }

    pub fn register_connection(_: Option<&TrafficContext>) -> ConnectionGuard {
        ConnectionGuard::new()
    }

    pub fn active_connections() -> Vec<ActiveConnectionSnapshot> {
        Vec::new()
    }

    pub fn active_connection_ips_for_user(_: &str) -> Vec<IpAddr> {
        Vec::new()
    }

    pub fn active_connection_ips_for_inbound(_: &str) -> Vec<IpAddr> {
        Vec::new()
    }

    pub fn visit_online_connections(
        _: Option<&str>,
        _: Option<&str>,
        _: impl FnMut(Option<&str>, IpAddr, SystemTime),
    ) {
    }

    pub fn active_connection_count() -> usize {
        0
    }
}

#[cfg(not(feature = "traffic"))]
pub use traffic_noop::{
    ActiveConnectionSnapshot, ConnectionGuard, TrafficContext, TrafficSnapshot,
    TransferTotals, active_connection_count, active_connection_ips_for_inbound,
    active_connection_ips_for_user, active_connections, inbound_traffic,
    outbound_traffic, record_transfer, record_transfer_ref, register_connection,
    register_identity, snapshot, user_traffic, user_traffic_for,
    visit_online_connections,
};

#[cfg(test)]
mod redacted_debug_tests {
    use std::collections::{HashMap, HashSet};

    use super::*;

    #[test]
    fn debug_output_redacts_traffic_identities() {
        let secret = "hysteria-password-secret";
        let context = TrafficContext::new("hysteria2")
            .with_identity(secret)
            .with_policy_identity(secret);
        let context_debug = format!("{context:?}");
        assert!(!context_debug.contains(secret));

        let snapshot = TrafficSnapshot {
            per_identity: HashMap::from([(
                ("hysteria2".to_string(), secret.to_string()),
                TransferTotals::default(),
            )]),
            per_inbound_user: HashMap::from([(
                ("hy2-in".to_string(), secret.to_string()),
                TransferTotals::default(),
            )]),
            known_identities: HashSet::from([secret.to_string()]),
            ..TrafficSnapshot::default()
        };
        assert!(!format!("{snapshot:?}").contains(secret));

        let connection = ActiveConnectionSnapshot {
            inbound_tag: Some("hy2-in".to_string()),
            identity: Some(secret.to_string()),
            client_ip: None,
            started_at: std::time::SystemTime::UNIX_EPOCH,
        };
        assert!(!format!("{connection:?}").contains(secret));
    }
}

#[cfg(all(test, feature = "traffic"))]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn both_readers_share_one_registration_until_session_drop() {
        let id = "shared-metered-session";
        let active = || {
            active_connections()
                .iter()
                .filter(|entry| entry.identity.as_deref() == Some(id))
                .count()
        };
        let mut context = TrafficContext::new("test")
            .with_identity(id)
            .with_client_ip("192.0.2.51".parse().unwrap())
            .with_inbound_tag(id)
            .with_outbound_tag("original");
        context.set_user_stats_policy(true, true, true);
        context.set_system_stats_policy(true, true, true, true);
        let session = MeteredConnection::new(Some(context), Some(id.into()));
        {
            let mut upload = session.upload(b"up".as_slice());
            let mut download = session.download(b"down".as_slice());
            assert_eq!(active(), 1);
            assert_eq!(upload.read_to_end(&mut Vec::new()).await.unwrap(), 2);
            assert_eq!(user_traffic(id), Some((2, 0)));
            assert_eq!(active(), 1);
            assert_eq!(download.read_to_end(&mut Vec::new()).await.unwrap(), 4);
        }
        assert_eq!(active(), 1);
        assert_eq!(outbound_traffic(id), Some((2, 4)));
        drop(session);
        assert_eq!(active(), 0);
        assert_eq!(user_traffic(id), Some((2, 4)));
    }

    #[tokio::test]
    async fn metered_stream_records_bytes_before_stream_closes() {
        let tag = "metered-stream-live";
        let context = TrafficContext::new("test")
            .with_inbound_tag(tag)
            .with_outbound_tag(tag)
            .with_identity(tag);
        let (mut writer, reader) = tokio::io::duplex(64);
        let mut reader =
            MeteredStream::new(reader, Some(context), TrafficDirection::Upload);

        writer.write_all(b"live").await.unwrap();
        let mut bytes = [0; 4];
        reader.read_exact(&mut bytes).await.unwrap();

        let totals = snapshot().per_outbound.remove(tag).unwrap();
        assert_eq!(totals.upload_bytes, 4);
        assert_eq!(totals.download_bytes, 0);
    }
}

#[cfg(all(test, not(feature = "traffic")))]
#[test]
fn disabled_metering_stores_only_the_stream() {
    assert_eq!(std::mem::size_of::<MeteredConnection>(), 0);
    assert_eq!(
        std::mem::size_of::<MeteredStream<tokio::io::DuplexStream>>(),
        std::mem::size_of::<tokio::io::DuplexStream>()
    );
}

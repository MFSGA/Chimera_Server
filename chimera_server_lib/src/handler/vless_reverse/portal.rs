use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use rand::RngExt as _;
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;

use crate::{
    address::{Address, NetLocation},
    async_stream::AsyncStream,
};

use super::{
    control::ReverseControl,
    control_session::{PortalControlSession, xray_reverse_control_target},
    mux_frame::{Destination, SessionStatus, TargetNetwork},
    session_core::SessionLimits,
    session_stream::ReverseSessionStream,
    worker::{MuxClientPicker, MuxClientWorker, ReversePacketSession},
};

const CONTROL_HEARTBEAT_TICK: Duration = Duration::from_secs(2);
const CONTROL_ACTIVE_EVERY_TICKS: u8 = 5;

#[derive(Debug, Default)]
struct PortalEntry {
    picker: MuxClientPicker,
}

/// A retired endpoint cannot be confused with a new endpoint of the same
/// name. Weak references avoid retaining a disconnected worker pool.
#[derive(Debug, Clone)]
pub(crate) struct PortalToken {
    entry: std::sync::Weak<PortalEntry>,
    // All reconnects for this one account share a parent. Removing it
    // retires its workers even if a different account still holds the tag.
    workers: CancellationToken,
}

impl PortalToken {
    fn new(entry: &Arc<PortalEntry>) -> Self {
        Self {
            entry: Arc::downgrade(entry),
            workers: CancellationToken::new(),
        }
    }

    fn matches(&self, entry: &Arc<PortalEntry>) -> bool {
        self.entry.ptr_eq(&Arc::downgrade(entry))
    }
}

#[derive(Debug, Default)]
struct RegisteredPortal {
    entry: Arc<PortalEntry>,
    holders: usize,
}

#[derive(Debug)]
pub(crate) struct ReversePortalRegistry {
    entries: Mutex<HashMap<String, RegisteredPortal>>,
    next_worker_id: AtomicU64,
}

impl ReversePortalRegistry {
    pub(crate) fn new<I>(tags: I) -> Self
    where
        I: IntoIterator<Item = String>,
    {
        Self {
            entries: Mutex::new(
                tags.into_iter()
                    .map(|tag| (tag, RegisteredPortal::default()))
                    .collect(),
            ),
            next_worker_id: AtomicU64::new(1),
        }
    }

    #[cfg(test)]
    pub(crate) fn ensure_tag(&self, tag: &str) {
        self.entries
            .lock()
            .expect("Reverse portal registry lock poisoned")
            .entry(tag.to_owned())
            .or_default();
    }

    /// Callers serialize account publication with outbound changes. A
    /// reconnect or another worker on the same account adds no new holder.
    pub(crate) fn retain(
        &self,
        tag: &str,
        previous: Option<&PortalToken>,
    ) -> PortalToken {
        let mut entries = self
            .entries
            .lock()
            .expect("Reverse portal registry lock poisoned");
        if let Some(previous) = previous
            && entries
                .get(tag)
                .is_some_and(|slot| previous.matches(&slot.entry))
        {
            return previous.clone();
        }
        let slot = entries.entry(tag.to_owned()).or_default();
        slot.holders += 1;
        PortalToken::new(&slot.entry)
    }

    /// True only if the last holder retired this exact endpoint generation.
    pub(crate) fn release(&self, tag: &str, token: &PortalToken) -> bool {
        let removed = {
            let mut entries = self
                .entries
                .lock()
                .expect("Reverse portal registry lock poisoned");
            let Some(slot) = entries.get_mut(tag) else {
                return false;
            };
            if !token.matches(&slot.entry)
                || token.workers.is_cancelled()
                || slot.holders == 0
            {
                return false;
            }
            token.workers.cancel();
            slot.holders -= 1;
            if slot.holders != 0 {
                return false;
            }
            entries.remove(tag)
        };
        if let Some(slot) = removed {
            slot.entry.picker.close_all();
            return true;
        }
        false
    }

    pub(crate) fn remove_tag(&self, tag: &str) -> bool {
        let removed = self
            .entries
            .lock()
            .expect("Reverse portal registry lock poisoned")
            .remove(tag);
        if let Some(slot) = removed {
            slot.entry.picker.close_all();
            return true;
        }
        false
    }

    #[cfg(test)]
    pub(crate) fn contains_tag(&self, tag: &str) -> bool {
        self.entries
            .lock()
            .expect("Reverse portal registry lock poisoned")
            .contains_key(tag)
    }

    #[cfg(test)]
    pub(crate) async fn attach_physical(
        &self,
        tag: &str,
        physical: Box<dyn AsyncStream>,
    ) -> std::io::Result<PortalWorkerLease> {
        let token = {
            let entries = self
                .entries
                .lock()
                .expect("Reverse portal registry lock poisoned");
            let entry = entries.get(tag).ok_or_else(retired)?;
            PortalToken::new(&entry.entry)
        };
        self.attach_for(tag, &token, physical, None).await
    }

    pub(crate) async fn attach_for(
        &self,
        tag: &str,
        token: &PortalToken,
        physical: Box<dyn AsyncStream>,
        traffic: Option<crate::traffic::TrafficContext>,
    ) -> std::io::Result<PortalWorkerLease> {
        let entry = token
            .entry
            .upgrade()
            .filter(|_| !token.workers.is_cancelled())
            .ok_or_else(retired)?;
        let worker_id = self.next_worker_id.fetch_add(1, Ordering::Relaxed);
        let worker = Arc::new(MuxClientWorker::for_account(
            worker_id,
            physical,
            SessionLimits::default(),
            token.workers.child_token(),
            traffic,
        ));
        let control_session_id = worker.allocate_internal_session()?;
        let control = Arc::new(PortalControlSession::new(worker.clone()));

        let active = ReverseControl::active(random_control_padding());
        if let Err(error) = send_control_packet(
            &worker,
            control_session_id,
            SessionStatus::New,
            &active,
        )
        .await
        {
            worker.release_internal_session(control_session_id);
            worker.close();
            return Err(error);
        }
        control.on_control_sent(&active)?;
        // An administrative removal may race the initial control write.
        // Revalidate and publish the worker under one registry lock.
        let worker_count = {
            let entries = self
                .entries
                .lock()
                .expect("Reverse portal registry lock poisoned");
            if token.workers.is_cancelled()
                || !entries
                    .get(tag)
                    .is_some_and(|slot| token.matches(&slot.entry))
            {
                worker.close();
                return Err(retired());
            }
            entry.picker.add(worker.clone())
        };
        let (_, active_workers, mux_sessions) = entry.picker.observation();
        tracing::info!(
            event = "vless_reverse_portal_worker_attached",
            reverse_tag = %tag,
            worker_id,
            worker_count,
            active_workers,
            mux_sessions,
            "attached VLESS Reverse Portal worker"
        );

        Ok(PortalWorkerLease {
            worker,
            control,
            control_session_id: Some(control_session_id),
        })
    }

    pub(crate) fn open_udp(
        &self,
        tag: &str,
        target: NetLocation,
        source: SocketAddr,
        local: Option<SocketAddr>,
    ) -> std::io::Result<ReversePacketSession> {
        let entry = self
            .entries
            .lock()
            .expect("Reverse portal registry lock poisoned")
            .get(tag)
            .map(|slot| Arc::clone(&slot.entry))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("VLESS Reverse portal tag {tag} is not configured"),
                )
            })?;
        let worker = entry.picker.pick_available()?;
        let session = worker.open_packet_session(
            Destination {
                network: TargetNetwork::Udp,
                location: target,
            },
            Some(udp_socket_destination(source)),
            local.map(udp_socket_destination),
        )?;
        let (_, active_workers, mux_sessions) = entry.picker.observation();
        tracing::debug!(
            event = "vless_reverse_portal_session_opened",
            reverse_tag = %tag,
            network = "udp",
            worker_id = worker.id(),
            active_workers,
            mux_sessions,
            "opened VLESS Reverse Portal logical session"
        );
        Ok(session)
    }

    pub(crate) fn open_tcp(
        &self,
        tag: &str,
        target: NetLocation,
        source: SocketAddr,
        local: Option<SocketAddr>,
    ) -> std::io::Result<ReverseSessionStream> {
        let entry = self
            .entries
            .lock()
            .expect("Reverse portal registry lock poisoned")
            .get(tag)
            .map(|slot| Arc::clone(&slot.entry))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("VLESS Reverse portal tag {tag} is not configured"),
                )
            })?;
        let worker = entry.picker.pick_available()?;
        let session = worker.open_tcp_session(
            Destination {
                network: TargetNetwork::Tcp,
                location: target,
            },
            Some(socket_destination(source)),
            local.map(socket_destination),
        )?;
        let (_, active_workers, mux_sessions) = entry.picker.observation();
        tracing::debug!(
            event = "vless_reverse_portal_session_opened",
            reverse_tag = %tag,
            network = "tcp",
            worker_id = worker.id(),
            active_workers,
            mux_sessions,
            "opened VLESS Reverse Portal logical session"
        );
        Ok(session)
    }
}

fn retired() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "VLESS Reverse endpoint is not current",
    )
}

pub(crate) struct PortalWorkerLease {
    worker: Arc<MuxClientWorker>,
    control: Arc<PortalControlSession>,
    control_session_id: Option<u16>,
}

impl std::fmt::Debug for PortalWorkerLease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PortalWorkerLease")
            .field("worker_id", &self.worker.id())
            .field("worker_phase", &self.worker.phase())
            .field("control_session_id", &self.control_session_id)
            .finish()
    }
}

impl PortalWorkerLease {
    pub(crate) fn worker_id(&self) -> u64 {
        self.worker.id()
    }

    pub(crate) async fn run(mut self) -> std::io::Result<()> {
        let mut ticks = interval(CONTROL_HEARTBEAT_TICK);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // The initial ACTIVE packet was sent during attach.
        ticks.tick().await;
        let mut counter = 0u8;

        loop {
            tokio::select! {
                biased;
                _ = self.worker.wait_closed() => return Ok(()),
                _ = ticks.tick() => {}
            }

            if self.worker.should_begin_drain() {
                let drain = ReverseControl::drain(random_control_padding());
                self.send_control(SessionStatus::Keep, &drain).await?;
                self.control.on_control_sent(&drain)?;
                self.end_control_session().await?;
                while self.worker.active_connections() != 0 {
                    tokio::select! {
                        biased;
                        _ = self.worker.wait_closed() => return Ok(()),
                        _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                    }
                }
                self.worker.close();
                return Ok(());
            }

            counter = counter.wrapping_add(1) % CONTROL_ACTIVE_EVERY_TICKS;
            if counter == 0 {
                let active = ReverseControl::active(random_control_padding());
                self.send_control(SessionStatus::Keep, &active).await?;
                self.control.on_control_sent(&active)?;
            }
        }
    }

    async fn send_control(
        &self,
        status: SessionStatus,
        control: &ReverseControl,
    ) -> std::io::Result<()> {
        let session_id = self.control_session_id.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "Reverse control session is already closed",
            )
        })?;
        send_control_packet(&self.worker, session_id, status, control).await
    }

    async fn end_control_session(&mut self) -> std::io::Result<()> {
        let Some(session_id) = self.control_session_id.take() else {
            return Ok(());
        };
        let result = self.worker.end_internal_session(session_id).await;
        self.worker.release_internal_session(session_id);
        result
    }
}

impl Drop for PortalWorkerLease {
    fn drop(&mut self) {
        // The picker can outlive this authenticated control task.
        self.worker.close();
        if let Some(session_id) = self.control_session_id.take() {
            self.worker.release_internal_session(session_id);
        }
    }
}

async fn send_control_packet(
    worker: &MuxClientWorker,
    session_id: u16,
    status: SessionStatus,
    control: &ReverseControl,
) -> std::io::Result<()> {
    let payload = Bytes::from(control.encode()?);
    let target = match status {
        SessionStatus::New | SessionStatus::Keep => {
            Some(xray_reverse_control_target())
        }
        SessionStatus::End | SessionStatus::KeepAlive => None,
    };
    worker
        .send_internal_packet(session_id, status, target, payload)
        .await
}

fn random_control_padding() -> Vec<u8> {
    let mut rng = rand::rng();
    let length = rng.random_range(1..=64);
    let mut random = vec![0u8; length];
    rng.fill(&mut random[..]);
    random
}

fn socket_destination(address: SocketAddr) -> Destination {
    socket_destination_with_network(address, TargetNetwork::Tcp)
}

fn udp_socket_destination(address: SocketAddr) -> Destination {
    socket_destination_with_network(address, TargetNetwork::Udp)
}

fn socket_destination_with_network(
    address: SocketAddr,
    network: TargetNetwork,
) -> Destination {
    let net_location = match address {
        SocketAddr::V4(address) => {
            NetLocation::new(Address::Ipv4(*address.ip()), address.port())
        }
        SocketAddr::V6(address) => {
            NetLocation::new(Address::Ipv6(*address.ip()), address.port())
        }
    };
    Destination {
        network,
        location: net_location,
    }
}

#[cfg(test)]
#[path = "portal_tests.rs"]
mod tests;

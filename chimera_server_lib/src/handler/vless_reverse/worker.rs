// Batch D provides the standalone Mux TCP worker. Batch E will attach these
// workers to the Reverse registry/routing owner.
#![allow(dead_code)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use tokio::{
    io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex,
        split,
    },
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

use crate::{
    async_stream::AsyncStream,
    traffic::{MeteredConnection, TrafficContext},
};

use super::{
    control::ControlState,
    mux_frame::{Destination, FrameMetadata, FrameOption, SessionStatus},
    mux_io::{MuxFrame, XRAY_MUX_UDP_PACKET_SIZE, encode_frame, read_frame},
    session_core::{SessionLimits, WorkerCore, WorkerPhase, track_task},
    session_stream::ReverseSessionStream,
};

const SESSION_DUPLEX_CAPACITY: usize = 16 * 1024;
const OUTBOUND_FRAME_CAPACITY: usize = 16;
const INBOUND_FRAME_CAPACITY: usize = 16;
const STREAM_CHUNK_SIZE: usize = 8 * 1024;

// Keep normal data backpressure independent of END capacity. A task can
// be dropped at any await point, so its END must be ordered in the same
// FIFO, without a detached sender, timeout or unbounded queue.
type QueuedFrame = (Bytes, OwnedSemaphorePermit);

#[derive(Clone, Debug)]
struct FrameQueue {
    tx: mpsc::Sender<QueuedFrame>,
    data: Arc<Semaphore>,
    ends: Arc<Semaphore>,
}

impl FrameQueue {
    fn new() -> (Self, mpsc::Receiver<QueuedFrame>) {
        // One possible END per outstanding u16 session, separate
        // from the data budget. Tokio allocates storage on demand.
        let ends = usize::from(u16::MAX);
        let (tx, rx) = mpsc::channel(OUTBOUND_FRAME_CAPACITY + ends);
        (
            Self {
                tx,
                ends: Arc::new(Semaphore::new(ends)),
                data: Arc::new(Semaphore::new(OUTBOUND_FRAME_CAPACITY)),
            },
            rx,
        )
    }

    async fn send(&self, bytes: Bytes) -> Result<(), ()> {
        let permit = self.data.clone().acquire_owned().await.map_err(|_| ())?;
        self.tx.send((bytes, permit)).await.map_err(|_| ())
    }

    fn reserve_end(&self) -> std::io::Result<EndSlot> {
        let permit = self
            .ends
            .clone()
            .try_acquire_owned()
            .map_err(|_| std::io::ErrorKind::WouldBlock)?;
        let slot = self.tx.clone().try_reserve_owned().map_err(|err| {
            let kind = match err {
                mpsc::error::TrySendError::Full(_) => std::io::ErrorKind::WouldBlock,
                mpsc::error::TrySendError::Closed(_) => {
                    std::io::ErrorKind::BrokenPipe
                }
            };
            std::io::Error::new(kind, "Reverse Mux end queue unavailable")
        })?;
        Ok(EndSlot(Some((slot, permit))))
    }
}

#[derive(Debug)]
struct EndSlot(Option<(mpsc::OwnedPermit<QueuedFrame>, OwnedSemaphorePermit)>);

impl EndSlot {
    fn close(&mut self, session_id: u16, interrupted: bool) -> std::io::Result<()> {
        if let Some((slot, permit)) = self.0.take() {
            let end = encode_frame(&MuxFrame {
                metadata: FrameMetadata {
                    session_id,
                    status: SessionStatus::End,
                    option: if interrupted {
                        FrameOption::default().with_error()
                    } else {
                        FrameOption::default()
                    },
                    target: None,
                    source: None,
                    local: None,
                    global_id: None,
                },
                payload: Bytes::new(),
            })?;
            slot.send((end, permit));
        }
        Ok(())
    }
}

#[derive(Debug)]
enum InboundEvent {
    Data {
        payload: Bytes,
        target: Option<Destination>,
    },
    HalfClose,
    End,
}

#[derive(Debug)]
pub(crate) struct ReversePacketSession {
    session_id: u16,
    target: Destination,
    source: Option<Destination>,
    local: Option<Destination>,
    first: bool,
    end: EndSlot,
    inbound: mpsc::Receiver<InboundEvent>,
    cancellation: CancellationToken,
    outbound: FrameQueue,
    sessions: SessionRoutes,
    core: Arc<WorkerCore>,
}

impl ReversePacketSession {
    pub(crate) async fn send(
        &mut self,
        payload: Bytes,
        target: Option<Destination>,
    ) -> std::io::Result<()> {
        if self.end.0.is_none() || self.core.phase() == WorkerPhase::Closed {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "Reverse Mux worker is closed",
            ));
        }
        if self.target.network == super::mux_frame::TargetNetwork::Udp
            && payload.len() > XRAY_MUX_UDP_PACKET_SIZE
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Xray Mux UDP packet size too large: {}", payload.len()),
            ));
        }
        let status = if self.first {
            SessionStatus::New
        } else {
            SessionStatus::Keep
        };
        let frame_target = if self.first {
            Some(self.target.clone())
        } else {
            target
        };
        let source = self.first.then(|| self.source.clone()).flatten();
        let local = self.first.then(|| self.local.clone()).flatten();
        send_stream_frame(
            self.session_id,
            status,
            FrameOption::default().with_data(),
            frame_target,
            source,
            local,
            payload,
            &self.outbound,
        )
        .await?;
        self.first = false;
        Ok(())
    }

    pub(crate) async fn close(&mut self) -> std::io::Result<()> {
        if self.first || self.core.phase() == WorkerPhase::Closed {
            return Ok(());
        }
        self.end.close(self.session_id, false)
    }

    pub(crate) async fn recv(
        &mut self,
    ) -> std::io::Result<Option<(Bytes, Option<Destination>)>> {
        let event = tokio::select! {
            biased;
            _=self.cancellation.cancelled()=>return Ok(None),
            event=self.inbound.recv()=>event,
        };
        match event {
            Some(InboundEvent::Data { payload, target }) => {
                Ok(Some((payload, target)))
            }
            Some(InboundEvent::HalfClose | InboundEvent::End) | None => Ok(None),
        }
    }
}

impl Drop for ReversePacketSession {
    fn drop(&mut self) {
        if !self.first && self.core.phase() != WorkerPhase::Closed {
            let _ = self.end.close(self.session_id, true);
        }
        self.sessions
            .lock()
            .expect("Reverse routes lock poisoned")
            .remove(&self.session_id);
        self.core.release_session(self.session_id);
    }
}

type SessionRoutes = Arc<Mutex<HashMap<u16, mpsc::Sender<InboundEvent>>>>;

pub(crate) struct MuxClientWorker {
    core: Arc<WorkerCore>,
    outbound: FrameQueue,
    sessions: SessionRoutes,
    cancellation: CancellationToken,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for MuxClientWorker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MuxClientWorker")
            .field("id", &self.core.id())
            .field("phase", &self.core.phase())
            .field("active_connections", &self.core.active_connections())
            .field("total_connections", &self.core.total_connections())
            .finish()
    }
}

impl MuxClientWorker {
    #[cfg(test)]
    pub(crate) fn new(
        id: u64,
        physical: Box<dyn AsyncStream>,
        limits: SessionLimits,
    ) -> Self {
        Self::for_account(id, physical, limits, CancellationToken::new(), None)
    }

    pub(crate) fn for_account(
        id: u64,
        physical: Box<dyn AsyncStream>,
        limits: SessionLimits,
        cancellation: CancellationToken,
        traffic: Option<TrafficContext>,
    ) -> Self {
        let core = Arc::new(WorkerCore::new(id, limits));
        let sessions = Arc::new(Mutex::new(HashMap::new()));
        // Xray wraps the decoded Reverse link. Count the Mux bytes
        // (including control), excluding the VLESS and transport headers.
        let meter = Arc::new(MeteredConnection::new(traffic, None));
        let (outbound, outbound_rx) = FrameQueue::new();
        let (reader, writer) = split(physical);

        let reader_task = spawn_physical(
            run_physical_reader(
                reader,
                sessions.clone(),
                outbound.clone(),
                Arc::clone(&meter),
            ),
            core.clone(),
            cancellation.clone(),
        );
        let writer_task = spawn_physical(
            run_physical_writer(writer, outbound_rx, meter),
            core.clone(),
            cancellation.clone(),
        );

        Self {
            core,
            outbound,
            sessions,
            cancellation,
            tasks: Mutex::new(vec![reader_task, writer_task]),
        }
    }

    pub(crate) fn id(&self) -> u64 {
        self.core.id()
    }

    pub(crate) fn phase(&self) -> WorkerPhase {
        if self.cancellation.is_cancelled() {
            WorkerPhase::Closed
        } else {
            self.core.phase()
        }
    }

    pub(crate) fn control_session_became_active(&self) -> std::io::Result<()> {
        self.core.apply_control_state(ControlState::Active)
    }

    pub(crate) fn begin_drain(&self) -> std::io::Result<()> {
        self.core.apply_control_state(ControlState::Drain)
    }

    pub(crate) fn is_selectable(&self) -> bool {
        self.core.is_selectable() && !self.cancellation.is_cancelled()
    }

    pub(crate) fn active_connections(&self) -> usize {
        self.core.active_connections()
    }

    pub(crate) fn total_connections(&self) -> u32 {
        self.core.total_connections()
    }

    pub(crate) fn should_begin_drain(&self) -> bool {
        self.core.should_begin_drain()
    }

    pub(crate) fn allocate_internal_session(&self) -> std::io::Result<u16> {
        self.core.allocate_internal_session()
    }

    pub(crate) fn release_internal_session(&self, session_id: u16) -> bool {
        self.core.release_session(session_id)
    }

    pub(crate) async fn send_internal_packet(
        &self,
        session_id: u16,
        status: SessionStatus,
        target: Option<Destination>,
        payload: Bytes,
    ) -> std::io::Result<()> {
        let option = if payload.is_empty() {
            FrameOption::default()
        } else {
            FrameOption::default().with_data()
        };
        send_stream_frame(
            session_id,
            status,
            option,
            target,
            None,
            None,
            payload,
            &self.outbound,
        )
        .await
    }

    pub(crate) async fn end_internal_session(
        &self,
        session_id: u16,
    ) -> std::io::Result<()> {
        send_end_frame(session_id, &self.outbound).await
    }

    pub(crate) fn open_packet_session(
        &self,
        target: Destination,
        source: Option<Destination>,
        local: Option<Destination>,
    ) -> std::io::Result<ReversePacketSession> {
        if target.network != super::mux_frame::TargetNetwork::Udp {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Reverse packet session requires a UDP target",
            ));
        }
        let end = self.outbound.reserve_end()?;
        let session_id = self.core.allocate_session()?;
        let (inbound_tx, inbound) = mpsc::channel(INBOUND_FRAME_CAPACITY);
        {
            let mut sessions =
                self.sessions.lock().expect("Reverse routes lock poisoned");
            if sessions.insert(session_id, inbound_tx).is_some() {
                self.core.release_session(session_id);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("duplicate Reverse Mux session id: {session_id}"),
                ));
            }
        }
        Ok(ReversePacketSession {
            session_id,
            target,
            source,
            local,
            first: true,
            end,
            inbound,
            cancellation: self.cancellation.clone(),
            outbound: self.outbound.clone(),
            sessions: self.sessions.clone(),
            core: self.core.clone(),
        })
    }

    pub(crate) fn open_tcp_session(
        &self,
        target: Destination,
        source: Option<Destination>,
        local: Option<Destination>,
    ) -> std::io::Result<ReverseSessionStream> {
        let end = self.outbound.reserve_end()?;
        let session_id = self.core.allocate_session()?;
        let (application, worker_side) = duplex(SESSION_DUPLEX_CAPACITY);
        let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_FRAME_CAPACITY);

        {
            let mut sessions =
                self.sessions.lock().expect("Reverse routes lock poisoned");
            if sessions.insert(session_id, inbound_tx).is_some() {
                self.core.release_session(session_id);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("duplicate Reverse Mux session id: {session_id}"),
                ));
            }
        }

        let cancelled = self.cancellation.child_token();
        let task = tokio::spawn(run_tcp_session(
            session_id,
            end,
            #[cfg(feature = "api")]
            crate::session::udp::OWNER.try_with(Arc::clone).ok(),
            worker_side,
            target,
            source,
            local,
            inbound_rx,
            self.outbound.clone(),
            self.sessions.clone(),
            self.core.clone(),
            cancelled.clone(),
        ));
        track_task(&self.tasks, task);

        Ok(ReverseSessionStream::routed(application, cancelled))
    }

    pub(crate) fn close(&self) {
        shutdown_worker(&self.core, &self.cancellation);
    }

    pub(crate) async fn wait_closed(&self) {
        self.cancellation.cancelled().await;
    }
}

impl Drop for MuxClientWorker {
    fn drop(&mut self) {
        shutdown_worker(&self.core, &self.cancellation);
        for task in self
            .tasks
            .lock()
            .expect("Reverse task lock poisoned")
            .drain(..)
        {
            task.abort();
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct MuxClientPicker {
    workers: Mutex<Vec<Arc<MuxClientWorker>>>,
}

impl MuxClientPicker {
    pub(crate) fn close_all(&self) {
        let workers = std::mem::take(
            &mut *self
                .workers
                .lock()
                .expect("Reverse client picker lock poisoned"),
        );
        for worker in workers {
            worker.close();
        }
    }

    pub(crate) fn add(&self, worker: Arc<MuxClientWorker>) -> usize {
        let mut workers = self
            .workers
            .lock()
            .expect("Reverse client picker lock poisoned");
        workers.retain(|worker| worker.phase() != WorkerPhase::Closed);
        workers.push(worker);
        workers.len()
    }

    pub(crate) fn observation(&self) -> (usize, usize, usize) {
        let workers = self
            .workers
            .lock()
            .expect("Reverse client picker lock poisoned");
        let worker_count = workers
            .iter()
            .filter(|worker| worker.phase() != WorkerPhase::Closed)
            .count();
        let active_workers = workers
            .iter()
            .filter(|worker| worker.phase() == WorkerPhase::Active)
            .count();
        let mux_sessions = workers
            .iter()
            .filter(|worker| worker.phase() != WorkerPhase::Closed)
            .map(|worker| worker.active_connections())
            .sum();
        (worker_count, active_workers, mux_sessions)
    }

    pub(crate) fn pick_available(&self) -> std::io::Result<Arc<MuxClientWorker>> {
        let mut workers = self
            .workers
            .lock()
            .expect("Reverse client picker lock poisoned");
        workers.retain(|worker| worker.phase() != WorkerPhase::Closed);

        workers
            .iter()
            .filter(|worker| worker.is_selectable())
            .min_by_key(|worker| worker.active_connections())
            .cloned()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "no ACTIVE Reverse Mux client worker available",
                )
            })
    }
}

/// Cover the entire driver. A worker can be retained by a picker after
/// its control lease exits, including while socket writes, route queues
/// or a transport shutdown are waiting for a peer.
fn spawn_physical(
    io: impl Future<Output = ()> + Send + 'static,
    core: Arc<WorkerCore>,
    cancellation: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        tokio::select! {
            biased;
            _=cancellation.cancelled()=>{}
            _=io=>shutdown_worker(&core,&cancellation),
        }
    })
}

async fn run_physical_writer<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut outbound: mpsc::Receiver<QueuedFrame>,
    meter: Arc<MeteredConnection>,
) {
    while let Some((mut frame, permit)) = outbound.recv().await {
        drop(permit);
        while !frame.is_empty() {
            match writer.write_buf(&mut frame).await {
                Ok(0) | Err(_) => return,
                Ok(n) => meter.record(0, n as u64),
            }
        }
        // Vision can accept the whole frame into its own bounded buffer.
        // A control packet must reach the peer without a following write.
        if writer.flush().await.is_err() {
            return;
        }
    }
    let _ = writer.shutdown().await;
}

async fn run_physical_reader<R: AsyncRead + Unpin>(
    reader: R,
    sessions: SessionRoutes,
    outbound: FrameQueue,
    meter: Arc<MeteredConnection>,
) {
    let mut reader = meter.upload(reader);
    while let Ok(frame) = read_frame(&mut reader).await {
        match frame.metadata.status {
            SessionStatus::Keep => {
                let route = sessions
                    .lock()
                    .expect("Reverse routes lock poisoned")
                    .get(&frame.metadata.session_id)
                    .cloned();
                if let Some(route) = route {
                    if frame.metadata.option.has_data() {
                        // A single route can disappear while this reader
                        // waits for a full channel. Its owner handles END.
                        let _ = route
                            .send(InboundEvent::Data {
                                payload: frame.payload,
                                target: frame.metadata.target,
                            })
                            .await;
                    }
                } else if send_end_frame(frame.metadata.session_id, &outbound)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            SessionStatus::End => {
                if frame.metadata.option.has_half_close() {
                    let route = sessions
                        .lock()
                        .expect("Reverse routes lock poisoned")
                        .get(&frame.metadata.session_id)
                        .cloned();
                    if let Some(route) = route {
                        let _ = route.send(InboundEvent::HalfClose).await;
                    }
                } else {
                    let route = sessions
                        .lock()
                        .expect("Reverse routes lock poisoned")
                        .remove(&frame.metadata.session_id);
                    if let Some(route) = route {
                        let _ = route.send(InboundEvent::End).await;
                    }
                }
            }
            SessionStatus::New | SessionStatus::KeepAlive => {
                // Xray's mux.ClientWorker does not create a local session for
                // response-side NEW/KEEPALIVE frames; optional data is consumed.
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_session(
    session_id: u16,
    mut end: EndSlot,
    #[cfg(feature = "api")] owner: Option<Arc<crate::session::control::Lease>>,
    stream: DuplexStream,
    target: Destination,
    source: Option<Destination>,
    local: Option<Destination>,
    mut inbound: mpsc::Receiver<InboundEvent>,
    outbound: FrameQueue,
    sessions: SessionRoutes,
    core: Arc<WorkerCore>,
    cancellation: CancellationToken,
) {
    let (mut uplink, mut downlink) = split(stream);
    let mut buffer = vec![0u8; STREAM_CHUNK_SIZE];
    let mut first = true;
    // Cover writes blocked on either a slow application or a shared
    // physical writer. A directional FIN still keeps the other half live.
    let cancelled = async {
        #[cfg(feature = "api")]
        if let Some(owner) = &owner {
            return tokio::select! {
                _=owner.interrupted()=>(),
                _=cancellation.cancelled()=>(),
            };
        }
        cancellation.cancelled().await
    };
    let relay = async {
        let mut uplink_open = true;
        let mut downlink_open = true;

        loop {
            tokio::select! {
                biased;
                event = inbound.recv(), if downlink_open => {
                    match event {
                        Some(InboundEvent::Data { payload, .. }) => {
                            if downlink.write_all(&payload).await.is_err() {
                                break;
                            }
                        }
                        Some(InboundEvent::HalfClose) => {
                            let _ = downlink.shutdown().await;
                            downlink_open = false;
                            if !uplink_open {
                                break;
                            }
                        }
                        Some(InboundEvent::End) | None => {
                            let _ = downlink.shutdown().await;
                            break;
                        }
                    }
                }
                read = uplink.read(&mut buffer), if uplink_open => {
                    match read {
                        Ok(0) => {
                            if first
                                && send_stream_frame(
                                    session_id,
                                    SessionStatus::New,
                                    FrameOption::default(),
                                    Some(target.clone()),
                                    source.clone(),
                                    local.clone(),
                                    Bytes::new(),
                                    &outbound,
                                )
                                .await
                                .is_err()
                            {
                                break;
                            }
                            first=false;
                            if send_half_close_frame(session_id, &outbound).await.is_err() {
                                break;
                            }
                            uplink_open = false;
                            if !downlink_open {
                                break;
                            }
                        }
                        Ok(size) => {
                            let status = if first {
                                SessionStatus::New
                            } else {
                                SessionStatus::Keep
                            };
                            let frame_target = first.then(|| target.clone());
                            let frame_source = first.then(|| source.clone()).flatten();
                            let frame_local = first.then(|| local.clone()).flatten();
                            if send_stream_frame(
                                session_id,
                                status,
                                FrameOption::default().with_data(),
                                frame_target,
                                frame_source,
                                frame_local,
                                Bytes::copy_from_slice(&buffer[..size]),
                                &outbound,
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                            first = false;
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    };
    let interrupted = tokio::select! {
        biased;
        _=cancelled=>true,
        _=relay=>false,
    };
    if interrupted && !first && core.phase() != WorkerPhase::Closed {
        let _ = end.close(session_id, true);
    }
    sessions
        .lock()
        .expect("Reverse routes lock poisoned")
        .remove(&session_id);
    core.release_session(session_id);
}

#[allow(clippy::too_many_arguments)]
async fn send_stream_frame(
    session_id: u16,
    status: SessionStatus,
    option: FrameOption,
    target: Option<Destination>,
    source: Option<Destination>,
    local: Option<Destination>,
    payload: Bytes,
    outbound: &FrameQueue,
) -> std::io::Result<()> {
    let encoded = encode_frame(&MuxFrame {
        metadata: FrameMetadata {
            session_id,
            status,
            option,
            target,
            source,
            local,
            global_id: None,
        },
        payload,
    })?;
    outbound.send(encoded).await.map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "Reverse Mux physical writer is closed",
        )
    })
}

async fn send_end_frame(
    session_id: u16,
    outbound: &FrameQueue,
) -> std::io::Result<()> {
    send_stream_frame(
        session_id,
        SessionStatus::End,
        FrameOption::default(),
        None,
        None,
        None,
        Bytes::new(),
        outbound,
    )
    .await
}

async fn send_half_close_frame(
    session_id: u16,
    outbound: &FrameQueue,
) -> std::io::Result<()> {
    send_stream_frame(
        session_id,
        SessionStatus::End,
        FrameOption::default().with_half_close(),
        None,
        None,
        None,
        Bytes::new(),
        outbound,
    )
    .await
}

fn shutdown_worker(core: &WorkerCore, cancellation: &CancellationToken) {
    core.close();
    cancellation.cancel();
}

#[cfg(test)]
#[path = "worker_tests.rs"]
mod tests;

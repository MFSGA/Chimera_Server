use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinHandle,
    time::sleep,
};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{
    address::NetLocation, async_stream::AsyncStream,
    config::server_config::InboundSniffingConfig,
};

use super::{
    bridge_control::BridgeControlState,
    mux_frame::{
        Destination, FrameMetadata, FrameOption, SessionStatus, TargetNetwork,
    },
    mux_io::{MuxFrame, encode_frame, read_frame_with_source_and_local},
    session_core::track_task,
};

const OUTBOUND_FRAME_CAPACITY: usize = 16;
const INBOUND_FRAME_CAPACITY: usize = 16;
const STREAM_CHUNK_SIZE: usize = 8 * 1024;
// Xray common/mux.ServerWorker checks for an idle server-side Mux once per minute.
const XRAY_SERVER_IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug)]
enum InboundEvent {
    Data {
        payload: Bytes,
        target: Option<NetLocation>,
    },
    HalfClose,
}

pub(crate) struct BridgeUdpRequest {
    pub(crate) payload: Bytes,
    pub(crate) target: NetLocation,
}

pub(crate) struct BridgeUdpResponse {
    pub(crate) payload: Bytes,
    pub(crate) source: SocketAddr,
}

pub(crate) struct BridgeUdpSession {
    pub(crate) requests: mpsc::Sender<BridgeUdpRequest>,
    pub(crate) responses: mpsc::Receiver<BridgeUdpResponse>,
}

#[derive(Clone, Default)]
pub(crate) struct BridgeDispatchContext {
    pub(crate) sniffing: Option<InboundSniffingConfig>,
    pub(crate) routing_user: String,
    pub(crate) policy_identity: String,
    pub(crate) user_level: u32,
    pub(crate) site_to_site: Option<super::site_policy::SiteToSitePolicy>,
}

type SessionRoutes = Arc<Mutex<HashMap<u16, BridgeRoute>>>;

#[derive(Clone)]
struct BridgeRoute {
    tx: mpsc::Sender<InboundEvent>,
    stop: CancellationToken,
}

#[async_trait]
pub(crate) trait BridgeTcpDispatcher: Send + Sync {
    async fn open_tcp(
        &self,
        reverse_tag: &str,
        target: NetLocation,
        source: Option<SocketAddr>,
        local: Option<SocketAddr>,
        context: BridgeDispatchContext,
    ) -> std::io::Result<Box<dyn AsyncStream>>;

    async fn open_udp(
        &self,
        reverse_tag: &str,
        source: Option<SocketAddr>,
        local: Option<SocketAddr>,
        context: BridgeDispatchContext,
    ) -> std::io::Result<BridgeUdpSession>;
}

pub(crate) struct MuxServerWorker {
    control: Arc<BridgeControlState>,
    sessions: SessionRoutes,
    cancellation: CancellationToken,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl MuxServerWorker {
    #[cfg(test)]
    pub(crate) fn new(
        physical: Box<dyn AsyncStream>,
        reverse_tag: String,
        dispatcher: Arc<dyn BridgeTcpDispatcher>,
    ) -> Self {
        Self::new_with_context(
            physical,
            reverse_tag,
            dispatcher,
            BridgeDispatchContext::default(),
        )
    }

    #[cfg(test)]
    pub(crate) fn new_with_context(
        physical: Box<dyn AsyncStream>,
        reverse_tag: String,
        dispatcher: Arc<dyn BridgeTcpDispatcher>,
        context: BridgeDispatchContext,
    ) -> Self {
        Self::new_with_context_and_session_slots(
            physical,
            reverse_tag,
            dispatcher,
            context,
            None,
        )
    }

    pub(crate) fn new_with_context_and_session_slots(
        physical: Box<dyn AsyncStream>,
        reverse_tag: String,
        dispatcher: Arc<dyn BridgeTcpDispatcher>,
        context: BridgeDispatchContext,
        session_slots: Option<Arc<Semaphore>>,
    ) -> Self {
        let control = Arc::new(BridgeControlState::new());
        let sessions = Arc::new(Mutex::new(HashMap::new()));
        let cancellation = CancellationToken::new();
        let tasks = Arc::new(Mutex::new(Vec::new()));
        let session_count = Arc::new(AtomicU64::new(0));
        let (outbound, outbound_rx) = mpsc::channel(OUTBOUND_FRAME_CAPACITY);
        let (reader, writer) = split(physical);

        let reader_task = tokio::spawn(run_physical_reader(
            reader,
            reverse_tag,
            dispatcher,
            sessions.clone(),
            outbound.clone(),
            control.clone(),
            cancellation.clone(),
            tasks.clone(),
            session_count.clone(),
            context,
            session_slots,
        ));
        let writer_task = tokio::spawn(run_physical_writer(
            writer,
            outbound_rx,
            control.clone(),
            cancellation.clone(),
        ));
        let monitor_task = tokio::spawn(run_idle_monitor(
            sessions.clone(),
            session_count,
            cancellation.clone(),
        ));
        tasks
            .lock()
            .expect("Reverse Bridge task lock poisoned")
            .extend([reader_task, writer_task, monitor_task]);

        Self {
            control,
            sessions,
            cancellation,
            tasks,
        }
    }

    pub(crate) fn is_active(&self) -> bool {
        self.control.is_active() && !self.closed()
    }

    pub(crate) fn active_connections(&self) -> usize {
        self.sessions
            .lock()
            .expect("Reverse Bridge routes lock poisoned")
            .len()
    }

    pub(crate) fn closed(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    pub(crate) fn close(&self) {
        self.control.close();
        self.cancellation.cancel();
    }

    #[cfg(test)]
    pub(crate) async fn wait_closed(&self) {
        self.cancellation.cancelled().await;
    }
}

impl Drop for MuxServerWorker {
    fn drop(&mut self) {
        self.close();
        for task in self
            .tasks
            .lock()
            .expect("Reverse Bridge task lock poisoned")
            .drain(..)
        {
            task.abort();
        }
    }
}

// The portal queues at most 16 normal frames. Keep a bounded lookahead
// while a logical DATA/FIN dispatch waits for space. An error END may
// overtake its own undelivered data but never a normal END or a new grant
// reusing that ID. A slow peer otherwise keeps ordinary TCP backpressure.
const BRIDGE_LOOKAHEAD: usize = 32;

fn take_abort(queued: &mut VecDeque<MuxFrame>, session_id: u16) -> bool {
    let boundary = queued.iter().position(|frame| {
        let meta = &frame.metadata;
        meta.session_id == session_id
            && (meta.status == SessionStatus::New
                || (meta.status == SessionStatus::End
                    && (!meta.option.has_half_close() || meta.option.has_error())))
    });
    if let Some(index) = boundary
        && queued[index].metadata.status == SessionStatus::End
        && queued[index].metadata.option.has_error()
    {
        for position in (0..=index).rev() {
            if queued[position].metadata.session_id == session_id {
                queued.remove(position);
            }
        }
        return true;
    }
    false
}

async fn deliver_with_lookahead(
    delivery: impl Future<Output = std::io::Result<()>>,
    session_id: u16,
    sessions: &SessionRoutes,
    queued: &mut VecDeque<MuxFrame>,
    read_error: &mut Option<std::io::Error>,
    source: &mut (impl Stream<Item = std::io::Result<MuxFrame>> + Unpin),
    cancellation: &CancellationToken,
) -> std::io::Result<()> {
    tokio::pin!(delivery);
    loop {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Err(std::io::ErrorKind::Interrupted.into()),
            result = &mut delivery => return result,
            frame = source.next(), if read_error.is_none() && queued.len()<BRIDGE_LOOKAHEAD => {
                // EOF and malformed frames are ordered behind every complete
                // frame already accepted. Never poll the failed reader again.
                match frame {
                    Some(Ok(frame)) => queued.push_back(frame),
                    Some(Err(error)) => *read_error=Some(error),
                    None => *read_error=Some(std::io::ErrorKind::UnexpectedEof.into()),
                }
            }
        }
        if take_abort(queued, session_id) {
            end_session(session_id, sessions, true);
            return Ok(());
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_physical_reader<R>(
    reader: R,
    reverse_tag: String,
    dispatcher: Arc<dyn BridgeTcpDispatcher>,
    sessions: SessionRoutes,
    outbound: mpsc::Sender<Bytes>,
    control: Arc<BridgeControlState>,
    cancellation: CancellationToken,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    session_count: Arc<AtomicU64>,
    context: BridgeDispatchContext,
    session_slots: Option<Arc<Semaphore>>,
) where
    R: AsyncRead + Unpin,
{
    // Keep a partially read frame alive when a pending delivery becomes writable.
    let source = futures::stream::unfold(reader, |mut reader| async move {
        let frame = read_frame_with_source_and_local(&mut reader, true).await;
        Some((frame, reader))
    });
    futures::pin_mut!(source);
    let mut queued = VecDeque::new();
    let mut read_error = None;
    while !cancellation.is_cancelled() {
        let frame = if let Some(frame) = queued.pop_front() {
            Ok(frame)
        } else if let Some(error) = read_error.take() {
            Err(error)
        } else {
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => break,
                frame = source.next() => frame.expect("frame stream is infinite"),
            }
        };
        let frame = match frame {
            Ok(frame) => frame,
            Err(error) => {
                debug!(
                    reverse_tag = %reverse_tag,
                    error = %error,
                    "VLESS Reverse Bridge failed to read Mux frame"
                );
                break;
            }
        };
        match control.handle_frame(&frame) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(error) => {
                debug!(
                    reverse_tag = %reverse_tag,
                    session_id = frame.metadata.session_id,
                    error = %error,
                    "VLESS Reverse Bridge rejected control frame"
                );
                break;
            }
        }

        let session_id = frame.metadata.session_id;
        let frame_status = frame.metadata.status;
        let has_data = frame.metadata.option.has_data();
        let half_close = frame.metadata.option.has_half_close();
        let directional_end = frame_status == SessionStatus::End
            && half_close
            && !frame.metadata.option.has_error();
        if (frame_status == SessionStatus::Keep || directional_end)
            && take_abort(&mut queued, session_id)
        {
            end_session(session_id, &sessions, true);
            continue;
        }
        let result = match frame.metadata.status {
            SessionStatus::New => {
                handle_new_tcp(
                    frame,
                    &reverse_tag,
                    dispatcher.clone(),
                    sessions.clone(),
                    outbound.clone(),
                    cancellation.clone(),
                    tasks.clone(),
                    session_count.clone(),
                    context.clone(),
                    session_slots.clone(),
                )
                .await
            }
            SessionStatus::End if !directional_end => {
                end_session(
                    session_id,
                    &sessions,
                    frame.metadata.option.has_error(),
                );
                Ok(())
            }
            SessionStatus::Keep | SessionStatus::End => {
                let delivery = async {
                    if directional_end {
                        half_close_session(session_id, &sessions, &outbound).await
                    } else {
                        forward_keep(frame, &sessions, &outbound).await
                    }
                };
                deliver_with_lookahead(
                    delivery,
                    session_id,
                    &sessions,
                    &mut queued,
                    &mut read_error,
                    &mut source,
                    &cancellation,
                )
                .await
            }
            SessionStatus::KeepAlive => Ok(()),
        };
        if let Err(error) = result {
            debug!(
                reverse_tag = %reverse_tag,
                session_id,
                status = ?frame_status,
                has_data,
                half_close,
                error = %error,
                "VLESS Reverse Bridge failed to handle Mux session frame"
            );
            break;
        }
    }
    control.close();
    cancellation.cancel();
}

#[allow(clippy::too_many_arguments)]
async fn handle_new_tcp(
    frame: MuxFrame,
    reverse_tag: &str,
    dispatcher: Arc<dyn BridgeTcpDispatcher>,
    sessions: SessionRoutes,
    outbound: mpsc::Sender<Bytes>,
    cancellation: CancellationToken,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    session_count: Arc<AtomicU64>,
    context: BridgeDispatchContext,
    session_slots: Option<Arc<Semaphore>>,
) -> std::io::Result<()> {
    let target = frame.metadata.target.as_ref().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Reverse Mux NEW frame is missing its target",
        )
    })?;
    if target.network == TargetNetwork::Udp {
        if frame.metadata.global_id.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "VLESS Reverse Bridge XUDP reattachment is not implemented yet",
            ));
        }
        return handle_new_udp(
            frame,
            reverse_tag,
            dispatcher,
            sessions,
            outbound,
            cancellation,
            tasks,
            session_count,
            context,
            session_slots,
        )
        .await;
    }
    if sessions
        .lock()
        .expect("Reverse Bridge routes lock poisoned")
        .contains_key(&frame.metadata.session_id)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "duplicate Reverse Mux session id: {}",
                frame.metadata.session_id
            ),
        ));
    }
    let session_permit = match try_acquire_session_slot(&session_slots) {
        Ok(permit) => permit,
        Err(_) => {
            debug!(
                event = "vless_reverse_bridge_session_limit_reached",
                reverse_tag = %reverse_tag,
                session_id = frame.metadata.session_id,
                network = "tcp",
                "rejecting VLESS Reverse session at configured active-session limit"
            );
            send_end_frame(frame.metadata.session_id, true, &outbound).await?;
            return Ok(());
        }
    };

    let source = frame
        .metadata
        .source
        .as_ref()
        .and_then(destination_socket_addr);
    let local = frame
        .metadata
        .local
        .as_ref()
        .and_then(destination_socket_addr);
    let target = if let Some(policy) = context.site_to_site.as_ref() {
        match policy.map_tcp_target(&target.location) {
            Ok(target) => target,
            Err(_) => {
                send_end_frame(frame.metadata.session_id, true, &outbound).await?;
                return Ok(());
            }
        }
    } else {
        target.location.clone()
    };
    debug!(
        reverse_tag = %reverse_tag,
        session_id = frame.metadata.session_id,
        target = %target,
        initial_payload_bytes = frame.payload.len(),
        "dispatching VLESS Reverse TCP session"
    );
    let stream = dispatcher
        .open_tcp(reverse_tag, target, source, local, context)
        .await?;

    let cancellation = cancellation.child_token();
    let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_FRAME_CAPACITY);
    let route = inbound_tx.downgrade();
    sessions
        .lock()
        .expect("Reverse Bridge routes lock poisoned")
        .insert(
            frame.metadata.session_id,
            BridgeRoute {
                tx: inbound_tx,
                stop: cancellation.clone(),
            },
        );
    session_count.fetch_add(1, Ordering::Relaxed);
    let task = tokio::spawn(run_tcp_session(
        frame.metadata.session_id,
        stream,
        frame.payload,
        inbound_rx,
        route,
        outbound,
        sessions,
        cancellation,
        session_permit,
    ));
    track_task(&tasks, task);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_new_udp(
    frame: MuxFrame,
    reverse_tag: &str,
    dispatcher: Arc<dyn BridgeTcpDispatcher>,
    sessions: SessionRoutes,
    outbound: mpsc::Sender<Bytes>,
    cancellation: CancellationToken,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    session_count: Arc<AtomicU64>,
    context: BridgeDispatchContext,
    session_slots: Option<Arc<Semaphore>>,
) -> std::io::Result<()> {
    let target = frame.metadata.target.as_ref().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Reverse Mux UDP NEW frame is missing its target",
        )
    })?;
    let site_to_site = context.site_to_site.clone();
    if let Some(policy) = site_to_site.as_ref()
        && policy.map_udp_target(&target.location).is_err()
    {
        send_end_frame(frame.metadata.session_id, true, &outbound).await?;
        return Ok(());
    }
    if sessions
        .lock()
        .expect("Reverse Bridge routes lock poisoned")
        .contains_key(&frame.metadata.session_id)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "duplicate Reverse Mux session id: {}",
                frame.metadata.session_id
            ),
        ));
    }
    let session_permit = match try_acquire_session_slot(&session_slots) {
        Ok(permit) => permit,
        Err(_) => {
            debug!(
                event = "vless_reverse_bridge_session_limit_reached",
                reverse_tag = %reverse_tag,
                session_id = frame.metadata.session_id,
                network = "udp",
                "rejecting VLESS Reverse session at configured active-session limit"
            );
            send_end_frame(frame.metadata.session_id, true, &outbound).await?;
            return Ok(());
        }
    };

    let source = frame
        .metadata
        .source
        .as_ref()
        .and_then(destination_socket_addr);
    let local = frame
        .metadata
        .local
        .as_ref()
        .and_then(destination_socket_addr);
    let session = dispatcher
        .open_udp(reverse_tag, source, local, context)
        .await?;
    let cancellation = cancellation.child_token();
    let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_FRAME_CAPACITY);
    let route = inbound_tx.downgrade();
    sessions
        .lock()
        .expect("Reverse Bridge routes lock poisoned")
        .insert(
            frame.metadata.session_id,
            BridgeRoute {
                tx: inbound_tx,
                stop: cancellation.clone(),
            },
        );
    session_count.fetch_add(1, Ordering::Relaxed);
    let session_id = frame.metadata.session_id;
    let relay = run_udp_session(
        session_id,
        target.location.clone(),
        frame.payload,
        session,
        inbound_rx,
        outbound,
        site_to_site,
        session_permit,
    );
    let task = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => {}
            _ = relay => {}
        }
        remove_current_route(session_id, &sessions, route);
    });
    track_task(&tasks, task);
    Ok(())
}

fn try_acquire_session_slot(
    session_slots: &Option<Arc<Semaphore>>,
) -> Result<Option<OwnedSemaphorePermit>, tokio::sync::TryAcquireError> {
    match session_slots {
        Some(session_slots) => session_slots.clone().try_acquire_owned().map(Some),
        None => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_session(
    session_id: u16,
    mut target: NetLocation,
    initial_payload: Bytes,
    mut session: BridgeUdpSession,
    mut inbound: mpsc::Receiver<InboundEvent>,
    outbound: mpsc::Sender<Bytes>,
    site_to_site: Option<super::site_policy::SiteToSitePolicy>,
    _session_permit: Option<OwnedSemaphorePermit>,
) {
    if !initial_payload.is_empty() {
        let request_target = match site_to_site.as_ref() {
            Some(policy) => match policy.map_udp_target(&target) {
                Ok(target) => target,
                Err(_) => {
                    let _ = send_end_frame(session_id, true, &outbound).await;
                    return;
                }
            },
            None => target.clone(),
        };
        if session
            .requests
            .send(BridgeUdpRequest {
                payload: initial_payload,
                target: request_target,
            })
            .await
            .is_err()
        {
            let _ = send_end_frame(session_id, true, &outbound).await;
            return;
        }
    }

    loop {
        tokio::select! {
            biased;
            event = inbound.recv() => {
                match event {
                    Some(InboundEvent::Data { payload, target: override_target }) => {
                        if let Some(override_target) = override_target {
                            target = override_target;
                        }
                        let request_target = match site_to_site.as_ref() {
                            Some(policy) => match policy.map_udp_target(&target) {
                                Ok(target) => target,
                                Err(_) => {
                                    let _ = send_end_frame(session_id, true, &outbound).await;
                                    break;
                                }
                            },
                            None => target.clone(),
                        };
                        if session
                            .requests
                            .send(BridgeUdpRequest {
                                payload,
                                target: request_target,
                            })
                            .await
                            .is_err()
                        {
                            let _ = send_end_frame(session_id, true, &outbound).await;
                            break;
                        }
                    }
                    Some(InboundEvent::HalfClose) | None => break,
                }
            }
            response = session.responses.recv() => {
                let Some(response) = response else {
                    let _ = send_end_frame(session_id, false, &outbound).await;
                    break;
                };
                let source = match site_to_site.as_ref() {
                    Some(policy) => match policy.map_response_source(response.source) {
                        Ok(source) => source,
                        Err(_) => {
                            let _ = send_end_frame(session_id, true, &outbound).await;
                            break;
                        }
                    },
                    None => response.source,
                };
                let response_target = Destination {
                    network: TargetNetwork::Udp,
                    location: NetLocation::from_ip_addr(
                        source.ip(),
                        source.port(),
                    ),
                };
                if send_frame(
                    session_id,
                    SessionStatus::Keep,
                    FrameOption::default().with_data(),
                    Some(response_target),
                    response.payload,
                    &outbound,
                )
                .await
                .is_err()
                {
                    break;
                }
            }
        }
    }
}

async fn run_idle_monitor(
    sessions: SessionRoutes,
    session_count: Arc<AtomicU64>,
    cancellation: CancellationToken,
) {
    loop {
        let check_size = sessions
            .lock()
            .expect("Reverse Bridge routes lock poisoned")
            .len();
        let check_count = session_count.load(Ordering::Relaxed);
        tokio::select! {
            _ = cancellation.cancelled() => return,
            _ = sleep(XRAY_SERVER_IDLE_CHECK_INTERVAL) => {}
        }
        let current_size = sessions
            .lock()
            .expect("Reverse Bridge routes lock poisoned")
            .len();
        let current_count = session_count.load(Ordering::Relaxed);
        if idle_snapshot_is_unchanged(
            check_size,
            check_count,
            current_size,
            current_count,
        ) {
            cancellation.cancel();
            return;
        }
    }
}

fn idle_snapshot_is_unchanged(
    check_size: usize,
    check_count: u64,
    current_size: usize,
    current_count: u64,
) -> bool {
    current_size == 0 && check_size == 0 && current_count == check_count
}

async fn forward_keep(
    frame: MuxFrame,
    sessions: &SessionRoutes,
    outbound: &mpsc::Sender<Bytes>,
) -> std::io::Result<()> {
    let session_id = frame.metadata.session_id;
    let route = sessions
        .lock()
        .expect("Reverse Bridge routes lock poisoned")
        .get(&session_id)
        .cloned();
    match route {
        Some(route) => {
            if frame.metadata.option.has_data()
                && route
                    .tx
                    .send(InboundEvent::Data {
                        payload: frame.payload,
                        target: frame.metadata.target.map(|target| target.location),
                    })
                    .await
                    .is_err()
            {
                // The per-session task can remove its route after this reader
                // clones the sender. Close that logical session like Xray does
                // for a missing KEEP route; keep unrelated Mux sessions alive.
                return send_end_frame(session_id, false, outbound).await;
            }
            Ok(())
        }
        None => send_end_frame(session_id, false, outbound).await,
    }
}

fn end_session(session_id: u16, sessions: &SessionRoutes, interrupted: bool) {
    let route = sessions
        .lock()
        .expect("Reverse Bridge routes lock poisoned")
        .remove(&session_id);
    // Normal END drops the last sender. The receiver then drains every
    // preceding NEW/KEEP before EOF, even if not scheduled yet. Only
    // an error END is allowed to interrupt a blocked target write.
    if let Some(route) = route
        && interrupted
    {
        route.stop.cancel();
    }
}

async fn half_close_session(
    session_id: u16,
    sessions: &SessionRoutes,
    outbound: &mpsc::Sender<Bytes>,
) -> std::io::Result<()> {
    let route = sessions
        .lock()
        .expect("Reverse Bridge routes lock poisoned")
        .get(&session_id)
        .cloned();
    if let Some(route) = route
        && route.tx.send(InboundEvent::HalfClose).await.is_err()
    {
        // The task ended between route lookup and delivery. Treat the late
        // directional close as a per-session close, never a physical-link
        // failure.
        return send_end_frame(session_id, false, outbound).await;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_session(
    session_id: u16,
    stream: Box<dyn AsyncStream>,
    initial_payload: Bytes,
    mut inbound: mpsc::Receiver<InboundEvent>,
    route: mpsc::WeakSender<InboundEvent>,
    outbound: mpsc::Sender<Bytes>,
    sessions: SessionRoutes,
    cancellation: CancellationToken,
    _session_permit: Option<OwnedSemaphorePermit>,
) {
    let initial_payload_bytes = initial_payload.len();
    let (mut remote_read, mut remote_write) = split(stream);
    debug!(
        session_id,
        initial_payload_bytes, "started VLESS Reverse TCP relay"
    );

    // As in Xray's Freedom request/response copies, a blocked target write
    // must not stop reads. This includes the initial NEW frame. Keep both
    // directions in the session task so cancellation also covers blocked I/O.
    let to_target = async move {
        remote_write.write_all(&initial_payload).await?;
        let mut first_keep_logged = false;
        loop {
            match inbound.recv().await {
                Some(InboundEvent::Data { payload, .. }) => {
                    if !first_keep_logged {
                        debug!(
                            session_id,
                            payload_bytes = payload.len(),
                            "received first VLESS Reverse TCP data frame"
                        );
                        first_keep_logged = true;
                    }
                    remote_write.write_all(&payload).await?;
                }
                Some(InboundEvent::HalfClose) => {
                    remote_write.shutdown().await?;
                    return Ok::<_, std::io::Error>(Some(inbound));
                }
                None => {
                    let _ = remote_write.shutdown().await;
                    return Ok(None);
                }
            }
        }
    };
    let from_target = async {
        let mut buffer = vec![0u8; STREAM_CHUNK_SIZE];
        loop {
            let size = remote_read.read(&mut buffer).await?;
            if size == 0 {
                return send_half_close_frame(session_id, &outbound).await;
            }
            send_keep_frame(
                session_id,
                Bytes::copy_from_slice(&buffer[..size]),
                &outbound,
            )
            .await?;
        }
    };

    let relay = async {
        tokio::pin!(to_target, from_target);
        tokio::select! {
            result = &mut from_target => {
                result?;
                to_target.await.map(drop)
            }
            result = &mut to_target => {
                let Some(mut remaining) = result? else { return Ok(()) };
                // A later full END still cancels the outstanding response.
                // Duplicate FINs must not close the other direction.
                loop {
                    tokio::select! {
                        result = &mut from_target => return result,
                        event = remaining.recv() => match event {
                            Some(InboundEvent::HalfClose) => continue,
                            None => return Ok(()),
                            Some(InboundEvent::Data { .. }) => return Err(
                                std::io::ErrorKind::InvalidData.into()
                            ),
                        }
                    }
                }
            }
        }
    };
    let finish = async {
        if let Err(error) = relay.await {
            debug!(session_id, kind = ?error.kind(), "VLESS Reverse TCP relay failed");
            let _ = send_end_frame(session_id, true, &outbound).await;
        }
    };
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => {}
        _ = finish => {}
    }
    remove_current_route(session_id, &sessions, route);
}

fn remove_current_route(
    session_id: u16,
    sessions: &SessionRoutes,
    route: mpsc::WeakSender<InboundEvent>,
) {
    // END removes the old route immediately. The peer can already have
    // reused the same logical ID while this task was finishing.
    let mut routes = sessions
        .lock()
        .expect("Reverse Bridge routes lock poisoned");
    if routes.get(&session_id).is_some_and(|tx| {
        route.upgrade().is_some_and(|old| old.same_channel(&tx.tx))
    }) {
        routes.remove(&session_id);
    }
}

fn destination_socket_addr(destination: &Destination) -> Option<SocketAddr> {
    destination.location.to_socket_addr_nonblocking()
}

async fn run_physical_writer<W>(
    mut writer: W,
    mut outbound: mpsc::Receiver<Bytes>,
    control: Arc<BridgeControlState>,
    cancellation: CancellationToken,
) where
    W: AsyncWrite + Unpin,
{
    loop {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => break,
            frame = outbound.recv() => {
                let Some(frame) = frame else {
                    break;
                };
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = writer.shutdown().await;
    control.close();
    cancellation.cancel();
}

async fn send_keep_frame(
    session_id: u16,
    payload: Bytes,
    outbound: &mpsc::Sender<Bytes>,
) -> std::io::Result<()> {
    send_frame(
        session_id,
        SessionStatus::Keep,
        FrameOption::default().with_data(),
        None,
        payload,
        outbound,
    )
    .await
}

async fn send_end_frame(
    session_id: u16,
    has_error: bool,
    outbound: &mpsc::Sender<Bytes>,
) -> std::io::Result<()> {
    let option = if has_error {
        FrameOption::default().with_error()
    } else {
        FrameOption::default()
    };
    send_frame(
        session_id,
        SessionStatus::End,
        option,
        None,
        Bytes::new(),
        outbound,
    )
    .await
}

async fn send_half_close_frame(
    session_id: u16,
    outbound: &mpsc::Sender<Bytes>,
) -> std::io::Result<()> {
    send_frame(
        session_id,
        SessionStatus::End,
        FrameOption::default().with_half_close(),
        None,
        Bytes::new(),
        outbound,
    )
    .await
}

async fn send_frame(
    session_id: u16,
    status: SessionStatus,
    option: FrameOption,
    target: Option<Destination>,
    payload: Bytes,
    outbound: &mpsc::Sender<Bytes>,
) -> std::io::Result<()> {
    let encoded = encode_frame(&MuxFrame {
        metadata: FrameMetadata {
            session_id,
            status,
            option,
            target,
            source: None,
            local: None,
            global_id: None,
        },
        payload,
    })?;
    outbound.send(encoded).await.map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "Reverse Bridge physical writer is closed",
        )
    })
}

#[cfg(test)]
#[path = "bridge_worker_tests.rs"]
mod tests;

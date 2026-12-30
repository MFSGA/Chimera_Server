//! TCP children of an authenticated VLESS Multiplex carrier. The carrier
//! owns the session IDs and is the only writer to the physical stream.
use std::{
    collections::HashMap,
    future::poll_fn,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker, ready},
};

use bytes::{Buf, Bytes};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::{AbortHandle, JoinSet},
};
use tokio_util::sync::PollSender;

use crate::{
    address::NetLocation,
    async_stream::{AsyncPing, AsyncSessionMessageStream, AsyncStream},
    config::server_config::InboundSniffingConfig,
    runtime::DataPlaneRuntime,
    traffic::TrafficContext,
};

use super::{
    dispatcher::TcpForward,
    policy_stream::RelayShutdown,
    udp::{SessionUdpEvent, owned_worker},
};

const MAX_CHILDREN: usize = 64;
const MAX_PENDING_BYTES: usize = 8 * 1024 * 1024;
const INPUT_FRAMES: usize = 64;
const OUTPUT_CHUNK: usize = 8192;

type Input = (Bytes, OwnedSemaphorePermit);

/// A new incarnation of the same wire ID invalidates both data and END
/// already queued by a previously admitted task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    id: u16,
    generation: u64,
}

pub(crate) struct Response {
    key: Key,
    event: Output,
}
enum Output {
    Data(Bytes),
    End { failed: bool },
}

struct Child {
    key: Key,
    sender: mpsc::Sender<Input>,
    abort: AbortHandle,
}

#[derive(Default)]
pub(super) struct TcpChildren {
    live: HashMap<u16, Child>,
    next: u64,
    tasks: JoinSet<()>,
    budget: Option<Arc<Semaphore>>,
    pending: Option<(Key, futures::future::BoxFuture<'static, ()>)>,
}

pub(super) struct Route<'a> {
    pub vless_route: u32,
    pub runtime: &'a DataPlaneRuntime,
    pub traffic: &'a Option<TrafficContext>,
    pub peer: SocketAddr,
    pub local: Option<SocketAddr>,
    pub sniffing: &'a Option<InboundSniffingConfig>,
}

impl TcpChildren {
    /// A peer END closes input after already accepted bytes. Responses from
    /// this incarnation can no longer enter the carrier.
    pub(super) fn seal(&mut self, id: u16) {
        self.live.remove(&id);
    }

    pub(super) fn active(&self) -> usize {
        self.live.len()
    }

    pub(super) fn close(&mut self, id: u16) {
        if let Some(child) = self.live.remove(&id) {
            child.abort.abort();
        }
    }

    pub(super) async fn shutdown(&mut self) {
        self.tasks.shutdown().await;
        self.live.clear();
    }

    fn open(
        &mut self,
        id: u16,
        target: NetLocation,
        route: Route<'_>,
        responses: &mpsc::Sender<SessionUdpEvent>,
    ) -> bool {
        self.close(id);
        while let Some(result) = self.tasks.try_join_next() {
            if let Err(error) = result
                && error.is_panic()
            {
                tracing::error!(%error, "Mux child failed");
            }
        }
        // Limit both admitted children and unfinished aborts. A flood of
        // repeated NEW frames cannot accumulate unpolled tasks.
        if self.live.len() >= MAX_CHILDREN || self.tasks.len() >= MAX_CHILDREN * 2 {
            return false;
        }
        self.next = self.next.wrapping_add(1);
        let key = Key {
            id,
            generation: self.next,
        };
        let (sender, input) = mpsc::channel(INPUT_FRAMES);
        let stream = ChildStream {
            key,
            input,
            reading: None,
            reader: None,
            closed: false,
            output: PollSender::new(responses.clone()),
        };
        let forward = TcpForward {
            vless_route: route.vless_route,
            stream: Box::new(stream),
            remote_location: target,
            traffic_context: route.traffic.clone(),
            connection_success_response: None,
            resolver: route.runtime.resolver(),
            runtime: route.runtime.clone(),
            peer_addr: route.peer,
            local_addr: route.local,
            sniffing: route.sniffing.clone(),
            shutdown_policy: RelayShutdown::Propagate,
        };
        let responses = responses.clone();
        let task = async move {
            let result = forward.run().await;
            if let Err(ref error) = result {
                tracing::debug!(
                    session_id = id,
                    error_kind = ?error.kind(),
                    "Mux TCP child stopped"
                );
            }
            let event = Output::End {
                failed: result.is_err(),
            };
            let _ = responses
                .send(SessionUdpEvent::Tcp(Response { key, event }))
                .await;
        };
        let abort = self.tasks.spawn(owned_worker(task));
        self.live.insert(id, Child { key, sender, abort });
        true
    }

    /// Apply bounded backpressure to further input while the single carrier
    /// writer is free to make progress. Keep the waiting send across select!
    /// cancellation, including the bytes and the queue reservation.
    pub(super) async fn ready(&mut self) {
        if let Some((_, pending)) = self.pending.as_mut() {
            pending.await;
            self.pending = None;
        }
    }

    pub(super) fn receive(
        &mut self,
        id: u16,
        target: Option<NetLocation>,
        payload: Bytes,
        route: Route<'_>,
        responses: &mpsc::Sender<SessionUdpEvent>,
    ) -> bool {
        if let Some(target) = target
            && !self.open(id, target, route, responses)
        {
            return false;
        }
        let Some(child) = self.live.get(&id) else {
            return false;
        };
        if payload.is_empty() {
            return true;
        }
        let budget = self
            .budget
            .get_or_insert_with(|| Arc::new(Semaphore::new(MAX_PENDING_BYTES)));
        let size = payload.len() as u32;
        let payload = match Arc::clone(budget).try_acquire_many_owned(size) {
            Ok(permit) => match child.sender.try_send((payload, permit)) {
                Ok(()) => return true,
                // The task has already closed its input. Its final DATA
                // and END are ordered on the carrier's response queue.
                Err(mpsc::error::TrySendError::Closed(_)) => return true,
                Err(mpsc::error::TrySendError::Full((data, _))) => data,
            },
            Err(_) => payload,
        };
        let sender = child.sender.clone();
        let budget = Arc::clone(budget);
        self.pending = Some((
            child.key,
            Box::pin(async move {
                if let Ok(permit) = budget.acquire_many_owned(size).await {
                    let _ = sender.send((payload, permit)).await;
                }
            }),
        ));
        true
    }

    pub(super) async fn respond(
        &mut self,
        stream: &mut dyn AsyncSessionMessageStream,
        response: Response,
    ) -> io::Result<()> {
        let Response { key, event } = response;
        if self.live.get(&key.id).is_none_or(|c| c.key != key) {
            return Ok(());
        }
        match event {
            Output::Data(payload) => {
                poll_fn(|cx| {
                    Pin::new(&mut *stream)
                        .poll_write_tcp_message(cx, key.id, &payload)
                })
                .await?;
            }
            Output::End { failed } => {
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|(pending, _)| *pending == key)
                {
                    self.pending = None;
                }
                self.live.remove(&key.id);
                poll_fn(|cx| {
                    Pin::new(&mut *stream).poll_write_session_end(cx, key.id, failed)
                })
                .await?;
            }
        }
        poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx)).await
    }
}

/// The same relay, timeout, sniffing and accounting path as ordinary TCP.
/// Mux has a terminal END rather than independent read/write FINs.
struct ChildStream {
    key: Key,
    input: mpsc::Receiver<Input>,
    reading: Option<Input>,
    reader: Option<Waker>,
    closed: bool,
    output: PollSender<SessionUdpEvent>,
}
impl AsyncRead for ChildStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.closed || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.reading.is_none() {
            this.reader = Some(cx.waker().clone());
            this.reading = ready!(this.input.poll_recv(cx));
            this.reader = None;
        }
        if let Some((data, _)) = this.reading.as_mut() {
            let n = data.len().min(buf.remaining());
            buf.put_slice(&data[..n]);
            data.advance(n);
            if data.is_empty() {
                this.reading = None;
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for ChildStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Dropping the sole sender seals input and makes future backend
        // writes fail, including after a peer END followed by ID reuse.
        if this.closed || this.input.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.output.poll_reserve(cx))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        let n = OUTPUT_CHUNK.min(data.len());
        let event = Output::Data(Bytes::copy_from_slice(&data[..n]));
        this.output
            .send_item(SessionUdpEvent::Tcp(Response {
                key: this.key,
                event,
            }))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.closed = true;
        if let Some(waker) = self.reader.take() {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncPing for ChildStream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}
impl AsyncStream for ChildStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn peer_end_drains_accepted_input_and_stops_downlink() {
        let (sender, input) = mpsc::channel(1);
        let (output, mut events) = mpsc::channel(1);
        let mut child = ChildStream {
            key: Key {
                id: 3,
                generation: 1,
            },
            input,
            reading: None,
            reader: None,
            closed: false,
            output: PollSender::new(output),
        };
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        sender
            .send((Bytes::from_static(b"x"), permit))
            .await
            .unwrap();
        drop(sender);
        assert_eq!(child.read_u8().await.unwrap(), b'x');
        assert_eq!(child.read(&mut [0]).await.unwrap(), 0);
        let error = child.write_all(b"must not be metered").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn late_keep_cannot_replace_normal_end_with_an_error() {
        let (sender, receiver) = mpsc::channel(1);
        drop(receiver);
        let (responses, _) = mpsc::channel(1);
        let mut tcp = TcpChildren::default();
        let key = Key {
            id: 7,
            generation: 1,
        };
        let abort = tcp.tasks.spawn(async {});
        tcp.live.insert(key.id, Child { key, sender, abort });
        let runtime =
            crate::runtime::RuntimeState::new(Vec::new(), Vec::new()).data_plane();
        let route = Route {
            vless_route: 0,
            runtime: &runtime,
            traffic: &None,
            peer: "127.0.0.1:1".parse().unwrap(),
            local: None,
            sniffing: &None,
        };
        assert!(tcp.receive(
            7,
            None,
            Bytes::from_static(b"late"),
            route,
            &responses
        ));
        assert_eq!(tcp.live[&7].key, key);
    }
}

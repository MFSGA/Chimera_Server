//! Bounded UDP bursts for one authenticated flow and one resolved target.
//! Never wait to fill a batch. Policy and accounting remain per message.

use std::{io, net::SocketAddr};
#[cfg(any(test, not(target_os = "linux")))]
use tokio::net::UdpSocket;
#[cfg(target_os = "linux")]
mod probe;
#[cfg(target_os = "linux")]
pub(super) use probe::Batch;
#[cfg(not(target_os = "linux"))]
#[derive(Clone, Default)]
pub(super) struct Batch {}

#[cfg(target_os = "linux")]
use tokio::io::{Interest, unix::AsyncFd};
use tsubasa_wire::transport::Datagram;

use crate::{
    outbound::UdpRoute,
    traffic::{TrafficContext, record_transfer_ref},
};

pub(super) const BURST: usize = 16;
const FULL_DATAGRAM: usize = 65_536;
pub(super) const RESPONSE_CAPACITY: usize = FULL_DATAGRAM + (BURST - 1) * 2048;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Event<T> {
    Upload,
    Reply(T),
    Idle,
}

pub(super) struct Turns {
    reply_first: bool,
}

impl Turns {
    // The first upload is received before entering the relay loop.
    pub(super) fn after_upload() -> Self {
        Self { reply_first: true }
    }

    // Rotate only when a direction actually ran. A lone ready direction
    // never waits for its counterpart or for the next timer tick.
    pub(super) async fn wait<T>(
        &mut self,
        idle: std::pin::Pin<&mut tokio::time::Sleep>,
        upload: impl Future<Output = io::Result<usize>>,
        reply: impl Future<Output = io::Result<T>>,
    ) -> io::Result<Event<T>> {
        let event = if self.reply_first {
            tokio::select! {
                biased;
                _ = idle => return Ok(Event::Idle),
                result = reply => result.map(Event::Reply),
                result = upload => result.map(|_| Event::Upload),
            }
        } else {
            tokio::select! {
                biased;
                _ = idle => return Ok(Event::Idle),
                result = upload => result.map(|_| Event::Upload),
                result = reply => result.map(Event::Reply),
            }
        }?;
        self.reply_first = matches!(event, Event::Upload);
        Ok(event)
    }
}

// A flow owns its readiness snapshot until the response has been
// accounted or cancelled. The shared batch never sees application data.
pub(super) struct Reader {
    #[cfg(target_os = "linux")]
    probes: Batch,
    #[cfg(target_os = "linux")]
    slot: probe::Slot,
    #[cfg(target_os = "linux")]
    burst: bool,
}

#[cfg(target_os = "linux")]
pub(super) type Read<'a> = probe::Read<'a>;
#[cfg(not(target_os = "linux"))]
pub(super) type Read<'a> = ();

impl Reader {
    pub(super) fn new(probes: Batch) -> Self {
        #[cfg(not(target_os = "linux"))]
        let _ = probes;
        Self {
            #[cfg(target_os = "linux")]
            probes,
            #[cfg(target_os = "linux")]
            slot: probe::Slot::default(),
            #[cfg(target_os = "linux")]
            burst: false,
        }
    }

    // A queued upload burst often comes back as a burst on the same
    // socket. Prefer an immediate bounded drain for that next reply.
    #[cfg(target_os = "linux")]
    pub(super) fn expect_burst(&mut self) {
        self.burst = true;
    }

    pub(super) async fn receive<'a>(
        upstream: &'a Upstream,
        response: &mut Vec<u8>,
    ) -> io::Result<Read<'a>> {
        response.clear();
        #[cfg(target_os = "linux")]
        {
            probe::recv(&upstream.socket, response).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            upstream.socket.recv_buf(response).await?;
            Ok(())
        }
    }

    pub(super) async fn reply(
        &mut self,
        upstream: &Upstream,
        read: Read<'_>,
        response: &mut Vec<u8>,
        packets: &mut Datagram,
        route: &impl Fn(Option<String>) -> io::Result<UdpRoute>,
        traffic: &mut TrafficContext,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        let ticket = if self.burst {
            None
        } else {
            self.probes.join(&mut self.slot, read)
        };
        #[cfg(target_os = "linux")]
        let drain = ticket.is_none();
        #[cfg(not(target_os = "linux"))]
        let drain = {
            let () = read;
            true
        };
        let _count = upstream
            .reply(response, packets, route, traffic, drain)
            .await?;
        // A second datagram or a pending error keeps the flow on the
        // bounded burst path for its next turn. Never wait for a peer.
        #[cfg(target_os = "linux")]
        {
            self.burst = _count > 1 || ticket.is_some_and(|t| t.finish());
        }
        Ok(())
    }
}

pub(super) struct Upstream {
    #[cfg(not(target_os = "linux"))]
    socket: UdpSocket,
    #[cfg(target_os = "linux")]
    socket: AsyncFd<std::net::UdpSocket>,
    #[cfg(target_os = "linux")]
    segmentation: bool,
}

impl Upstream {
    async fn connect(address: SocketAddr) -> io::Result<Self> {
        let local = if address.is_ipv6() {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0u8; 4], 0))
        };
        #[cfg(not(target_os = "linux"))]
        let socket = {
            let socket = UdpSocket::bind(local).await?;
            socket.connect(address).await?;
            socket
        };
        #[cfg(target_os = "linux")]
        let socket = {
            let socket = std::net::UdpSocket::bind(local)?;
            socket.set_nonblocking(true)?;
            socket.connect(address)?;
            // SAFETY: the descriptor is owned by this socket and is neither
            // closed nor replaced while registered with the reactor.
            unsafe { AsyncFd::register(socket) }?
        };
        Ok(Self {
            socket,
            #[cfg(target_os = "linux")]
            segmentation: true,
        })
    }

    // Retain the first reply and append only while there is room for a
    // full datagram. A zero-length read is a real message, not EOF.
    async fn reply(
        &self,
        response: &mut Vec<u8>,
        packets: &mut Datagram,
        route: &impl Fn(Option<String>) -> io::Result<UdpRoute>,
        traffic: &mut TrafficContext,
        drain: bool,
    ) -> io::Result<usize> {
        let mut ends = [0; BURST];
        ends[0] = response.len();
        let mut count = 1;
        let mut failure = None;
        while drain
            && count < BURST
            && response.capacity() - response.len() >= FULL_DATAGRAM
        {
            #[cfg(target_os = "linux")]
            let result = self
                .socket
                .try_io(Interest::READABLE, |s| probe::append(s, response));
            #[cfg(not(target_os = "linux"))]
            let result = self.socket.try_recv_buf(response);
            match result {
                Ok(_) => {
                    ends[count] = response.len();
                    count += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        if count == 1 {
            if let UdpRoute::Forward { tag, .. } =
                route(traffic.outbound_tag.take())?
            {
                // Another flow may dispatch this packet before we resume.
                // Account on acceptance even if this task is then cancelled.
                let bytes = response.len() as u64;
                packets
                    .send_coalesced_buffer_if_fits(response, || {
                        traffic.outbound_tag = tag;
                        record_transfer_ref(Some(traffic), 0, bytes);
                    })
                    .await?;
            }
        } else {
            send_replies(packets, response, &ends[..count], route, traffic)?;
        }
        failure.map_or(Ok(count), Err)
    }
}

fn send_replies(
    packets: &Datagram,
    response: &[u8],
    ends: &[usize],
    route: &impl Fn(Option<String>) -> io::Result<UdpRoute>,
    traffic: &mut TrafficContext,
) -> io::Result<()> {
    let mut ready: [&[u8]; BURST] = [&[]; BURST];
    let mut tags = [const { None }; BURST];
    let mut accepted = [false; BURST];
    let mut count = 0;
    let mut start = 0;
    let mut failure = None;
    for &end in ends {
        match route(traffic.outbound_tag.take()) {
            Ok(UdpRoute::Forward { tag, .. }) => {
                ready[count] = &response[start..end];
                tags[count] = tag;
                count += 1;
            }
            Ok(UdpRoute::Blackhole { .. }) => {}
            Err(e) => {
                failure = Some(e);
                break;
            }
        }
        start = end;
    }
    // A terminal write can follow an accepted prefix. Charge that prefix
    // once, excluding size rejections, before propagating either error.
    let result = packets.send_batch_tracked(&ready[..count], &mut accepted[..count]);
    for i in 0..count {
        if accepted[i] {
            traffic.outbound_tag = tags[i].take();
            record_transfer_ref(Some(traffic), 0, ready[i].len() as u64);
        }
    }
    result?;
    failure.map_or(Ok(()), Err)
}

pub(super) async fn upload(
    upstream: &mut Option<Upstream>,
    mut messages: &[Vec<u8>],
    route: &impl Fn(Option<String>) -> io::Result<UdpRoute>,
    traffic: &mut TrafficContext,
) -> io::Result<()> {
    // Looking at the next datagram may reveal a policy change. Keep its
    // decision for that datagram alone so observers see one event per input.
    let mut next: Option<io::Result<UdpRoute>> = None;
    while let Some(first) = messages.first() {
        // The previous charge has completed. Reuse its label if the
        // next independently selected route has the exact same tag.
        match next
            .take()
            .unwrap_or_else(|| route(traffic.outbound_tag.take()))?
        {
            UdpRoute::Blackhole { tag } => {
                traffic.outbound_tag = Some(tag);
                record_transfer_ref(Some(traffic), first.len() as u64, 0);
                messages = &messages[1..];
            }
            UdpRoute::Forward { address, tag } => {
                traffic.outbound_tag = tag;
                let outbound = match upstream {
                    Some(s) => s,
                    None => upstream.insert(Upstream::connect(address).await?),
                };
                #[cfg(target_os = "linux")]
                let count = if outbound.segmentation && messages.len() > 1 {
                    segment_count(
                        messages,
                        address,
                        &traffic.outbound_tag,
                        route,
                        &mut next,
                    )
                } else {
                    1
                };
                #[cfg(not(target_os = "linux"))]
                let count = 1;
                let (run, rest) = messages.split_at(count);
                #[cfg(target_os = "linux")]
                if count > 1 && outbound.try_segmented(run)? {
                    for message in run {
                        record_transfer_ref(Some(traffic), message.len() as u64, 0);
                    }
                    messages = rest;
                    continue;
                }
                for message in run {
                    #[cfg(target_os = "linux")]
                    let len = match outbound.socket.get_ref().send(message) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            outbound
                                .socket
                                .async_io(Interest::WRITABLE, |s| s.send(message))
                                .await?
                        }
                        result => result?,
                    };
                    #[cfg(not(target_os = "linux"))]
                    let len = outbound.socket.send(message).await?;
                    record_transfer_ref(Some(traffic), len as u64, 0);
                }
                messages = rest;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn segment_count(
    messages: &[Vec<u8>],
    address: SocketAddr,
    tag: &Option<String>,
    route: &impl Fn(Option<String>) -> io::Result<UdpRoute>,
    next: &mut Option<io::Result<UdpRoute>>,
) -> usize {
    // UDP_SEGMENT uses the first length as its stride. A shorter
    // nonempty datagram can only end a run. Empty sends stay separate.
    let size = messages[0].len();
    let mut count = 1;
    if size == 0 {
        return count;
    }
    for message in &messages[1..] {
        let len = message.len();
        if len == 0 || len > size || count * size + len > 65_507 {
            break;
        }
        // The current tag is still needed for this unsent segment.
        let decision = route(None);
        if !matches!(&decision, Ok(UdpRoute::Forward { address: addr, tag: t }) if *addr == address && t == tag)
        {
            *next = Some(decision);
            break;
        }
        count += 1;
        if len < size {
            break;
        }
    }
    count
}

#[cfg(target_os = "linux")]
impl Upstream {
    fn try_segmented(&mut self, run: &[Vec<u8>]) -> io::Result<bool> {
        use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
        use std::{io::IoSlice, os::fd::AsRawFd};
        let mut slices = [IoSlice::new(&[]); BURST];
        let mut total = 0;
        for (dst, message) in slices.iter_mut().zip(run) {
            total += message.len();
            *dst = IoSlice::new(message);
        }
        let stride = run[0].len() as u16;
        let result = sendmsg::<()>(
            self.socket.as_raw_fd(),
            &slices[..run.len()],
            &[ControlMessage::UdpGsoSegments(&stride)],
            MsgFlags::MSG_DONTWAIT,
            None,
        );
        segment_result(result, total, &mut self.segmentation)
    }
}

#[cfg(target_os = "linux")]
fn segment_result(
    result: nix::Result<usize>,
    expected: usize,
    enabled: &mut bool,
) -> io::Result<bool> {
    use nix::errno::Errno;
    match result {
        Ok(n) if n == expected => Ok(true),
        // A UDP write is atomic. Never replay an unexpected short write.
        Ok(_) => Err(io::ErrorKind::WriteZero.into()),
        Err(Errno::EAGAIN | Errno::EMSGSIZE | Errno::ENOBUFS) => Ok(false),
        Err(
            Errno::EIO
            | Errno::EINVAL
            | Errno::ENOPROTOOPT
            | Errno::EOPNOTSUPP
            | Errno::ENOSYS,
        ) => {
            *enabled = false;
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests;

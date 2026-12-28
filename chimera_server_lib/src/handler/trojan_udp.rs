use std::{
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncWrite, AsyncWriteExt, ReadBuf, WriteHalf, split},
    sync::mpsc,
    task::JoinHandle,
};

use crate::{
    address::NetLocation,
    async_stream::{
        AsyncFlushMessage, AsyncPing, AsyncReadTargetedMessage,
        AsyncShutdownMessage, AsyncStream, AsyncTargetedMessageStream,
        AsyncWriteSourcedMessage,
    },
};

pub(crate) use chimera_trojan_udp_wire::encode_location_packet;
use chimera_trojan_udp_wire::read_packet;

type PacketResult = std::io::Result<(NetLocation, Vec<u8>)>;

pub(crate) struct TrojanUdpStream {
    receiver: mpsc::Receiver<PacketResult>,
    writer: WriteHalf<Box<dyn AsyncStream>>,
    pending_write: Vec<u8>,
    pending_write_offset: usize,
    reader_task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for TrojanUdpStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TrojanUdpStream")
            .field("pending_write_len", &self.pending_write.len())
            .field("pending_write_offset", &self.pending_write_offset)
            .finish_non_exhaustive()
    }
}

impl TrojanUdpStream {
    pub(crate) fn new(stream: Box<dyn AsyncStream>) -> Self {
        let (mut reader, writer) = split(stream);
        let (sender, receiver) = mpsc::channel(16);
        let reader_task = tokio::spawn(async move {
            loop {
                let packet = read_packet(&mut reader).await;
                let is_terminal = packet.is_err();
                if sender.send(packet).await.is_err() || is_terminal {
                    break;
                }
            }
        });

        Self {
            receiver,
            writer,
            pending_write: Vec::new(),
            pending_write_offset: 0,
            reader_task: Some(reader_task),
        }
    }

    pub(crate) async fn send_to(
        &mut self,
        target: &NetLocation,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let packet = encode_location_packet(target, payload)?;
        self.writer.write_all(&packet).await?;
        self.writer.flush().await
    }

    fn poll_reader_task_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let finished = match self.reader_task.as_mut() {
            Some(task) => {
                task.abort();
                std::future::Future::poll(Pin::new(task), cx).is_ready()
            }
            None => true,
        };
        if finished {
            self.reader_task = None;
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    pub(crate) async fn recv_from(
        &mut self,
        buffer: &mut [u8],
    ) -> std::io::Result<(NetLocation, usize)> {
        match self.receiver.recv().await {
            Some(Ok((source, payload))) => {
                if payload.len() > buffer.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "trojan udp payload exceeds receive buffer: {} > {}",
                            payload.len(),
                            buffer.len()
                        ),
                    ));
                }
                buffer[..payload.len()].copy_from_slice(&payload);
                Ok((source, payload.len()))
            }
            Some(Err(error)) => Err(error),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "trojan udp stream closed",
            )),
        }
    }
}

impl Drop for TrojanUdpStream {
    fn drop(&mut self) {
        if let Some(task) = self.reader_task.as_ref() {
            task.abort();
        }
    }
}

impl AsyncReadTargetedMessage for TrojanUdpStream {
    fn poll_read_targeted_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<NetLocation>> {
        let this = self.get_mut();
        match Pin::new(&mut this.receiver).poll_recv(cx) {
            Poll::Ready(Some(Ok((target, payload)))) => {
                if payload.len() > buffer.remaining() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "trojan udp payload exceeds receive buffer: {} > {}",
                            payload.len(),
                            buffer.remaining()
                        ),
                    )));
                }
                buffer.put_slice(&payload);
                Poll::Ready(Ok(target))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Err(error)),
            Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "trojan udp stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWriteSourcedMessage for TrojanUdpStream {
    fn poll_write_sourced_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        payload: &[u8],
        source: &SocketAddr,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pending_write.is_empty() {
            this.pending_write = encode_packet(source, payload)?;
            this.pending_write_offset = 0;
        }

        while this.pending_write_offset < this.pending_write.len() {
            match Pin::new(&mut this.writer)
                .poll_write(cx, &this.pending_write[this.pending_write_offset..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "trojan udp stream closed while writing packet",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    this.pending_write_offset += written;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }

        this.pending_write.clear();
        this.pending_write_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for TrojanUdpStream {
    fn poll_flush_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }
}

impl AsyncShutdownMessage for TrojanUdpStream {
    fn poll_shutdown_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.poll_reader_task_shutdown(cx).is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.writer).poll_shutdown(cx)
    }
}

impl AsyncPing for TrojanUdpStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncTargetedMessageStream for TrojanUdpStream {}

fn encode_packet(source: &SocketAddr, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    encode_location_packet(
        &NetLocation::from_ip_addr(source.ip(), source.port()),
        payload,
    )
}

#[cfg(test)]
mod tests {
    use std::{
        future::poll_fn,
        net::{Ipv4Addr, Ipv6Addr},
    };

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn stream_rejects_payload_larger_than_caller_buffer() {
        let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let packet = encode_packet(&source, b"too-large")
            .expect("encode Trojan UDP caller-buffer fixture");
        let (mut client, server) = duplex(128);
        client
            .write_all(&packet)
            .await
            .expect("write Trojan UDP caller-buffer fixture");
        let mut stream = TrojanUdpStream::new(Box::new(TestStream(server)));
        let mut output = [0u8; 4];

        let error = poll_fn(|cx| {
            let mut buffer = ReadBuf::new(&mut output);
            Pin::new(&mut stream).poll_read_targeted_message(cx, &mut buffer)
        })
        .await
        .expect_err("Trojan UDP payload larger than caller buffer must fail");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("exceeds receive buffer"));
        assert_eq!(output, [0; 4]);
    }

    struct TestStream(tokio::io::DuplexStream);

    impl AsyncRead for TestStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buffer)
        }
    }

    impl AsyncWrite for TestStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buffer)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl AsyncPing for TestStream {
        fn supports_ping(&self) -> bool {
            false
        }

        fn poll_write_ping(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<bool>> {
            Poll::Ready(Ok(false))
        }
    }

    impl AsyncStream for TestStream {}

    #[tokio::test]
    async fn partial_writes_do_not_duplicate_packet_bytes() {
        let source_a = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53));
        let source_b = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
        let expected_a = encode_packet(&source_a, b"first")
            .expect("encode first partial-write Trojan UDP packet");
        let expected_b = encode_packet(&source_b, b"second")
            .expect("encode second partial-write Trojan UDP packet");
        let (mut client, server) = duplex(1);
        let writer_task = tokio::spawn(async move {
            let mut stream = TrojanUdpStream::new(Box::new(TestStream(server)));
            for (payload, source) in [
                (b"first".as_slice(), source_a),
                (b"second".as_slice(), source_b),
            ] {
                poll_fn(|cx| {
                    Pin::new(&mut stream)
                        .poll_write_sourced_message(cx, payload, &source)
                })
                .await
                .expect("write Trojan UDP packet through one-byte transport");
            }
            poll_fn(|cx| Pin::new(&mut stream).poll_shutdown_message(cx))
                .await
                .expect("shutdown Trojan UDP partial writer");
            assert!(
                stream.reader_task.is_none(),
                "explicit Trojan UDP shutdown must await the reader task"
            );
        });

        let mut actual = Vec::new();
        client
            .read_to_end(&mut actual)
            .await
            .expect("read partial-write Trojan UDP packets");
        writer_task.await.expect("Trojan UDP partial writer task");

        let expected = [expected_a, expected_b].concat();
        assert_eq!(actual, expected);
    }
}

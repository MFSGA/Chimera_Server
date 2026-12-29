use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::{address::NetLocation, async_stream::AsyncStream};

// Xray v26.9.9's MultiLengthPacketWriter skips empty payloads and packets
// whose payload plus the two-byte frame header exceeds common/buf.Size (8192).
const XRAY_VLESS_UDP_MAX_WRITE_LENGTH: usize = 8 * 1024 - 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VlessUdpSendOutcome {
    Written,
    Skipped,
}

pub(crate) struct VlessUdpOutboundStream {
    stream: Box<dyn AsyncStream>,
    target: NetLocation,
    // recv_from can lose a select! race to another outbound packet.
    // Keep partial header and body bytes in the stream, not in its future.
    incoming: bytes::BytesMut,
}

impl VlessUdpOutboundStream {
    pub(crate) fn new(stream: Box<dyn AsyncStream>, target: NetLocation) -> Self {
        Self {
            stream,
            target,
            incoming: bytes::BytesMut::new(),
        }
    }

    pub(crate) async fn send_to(
        &mut self,
        target: &NetLocation,
        payload: &[u8],
    ) -> std::io::Result<VlessUdpSendOutcome> {
        if target != &self.target {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "VLESS UDP session cannot change its target",
            ));
        }
        if payload.is_empty() || payload.len() > XRAY_VLESS_UDP_MAX_WRITE_LENGTH {
            return Ok(VlessUdpSendOutcome::Skipped);
        }

        self.stream.write_u16(payload.len() as u16).await?;
        self.stream.write_all(payload).await?;
        self.stream.flush().await?;
        Ok(VlessUdpSendOutcome::Written)
    }

    async fn fill(&mut self, length: usize) -> std::io::Result<()> {
        while self.incoming.len() < length {
            let remaining = length - self.incoming.len();
            self.incoming.reserve(remaining);
            if (&mut self.stream)
                .take(remaining as u64)
                .read_buf(&mut self.incoming)
                .await?
                == 0
            {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
        Ok(())
    }

    pub(crate) async fn recv_from(
        &mut self,
        buffer: &mut [u8],
    ) -> std::io::Result<(NetLocation, usize)> {
        loop {
            use bytes::Buf;
            self.fill(2).await?;
            let payload_length =
                u16::from_be_bytes([self.incoming[0], self.incoming[1]]) as usize;
            if payload_length == 0 {
                self.incoming.advance(2);
                // Xray's packet writer never emits empty datagrams.
                continue;
            }
            if payload_length > buffer.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "VLESS UDP payload exceeds receive buffer: {payload_length} > {}",
                        buffer.len()
                    ),
                ));
            }
            self.fill(2 + payload_length).await?;
            self.incoming.advance(2);
            self.incoming.copy_to_slice(&mut buffer[..payload_length]);
            return Ok((self.target.clone(), payload_length));
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::async_stream::test_support::duplex;

    use super::*;

    #[tokio::test]
    async fn alternating_uplink_preserves_partial_lengths_and_bodies() {
        let target = NetLocation::from_str("192.0.2.8:53", None).unwrap();
        let (client, mut server) = duplex(64);
        let mut stream =
            VlessUdpOutboundStream::new(Box::new(client), target.clone());
        for split in 1..6 {
            let frame = [0, 4, 1, 2, 3, 4];
            server.write_all(&frame[..split]).await.unwrap();
            let mut buffer = [0; 16];
            {
                let pending = stream.recv_from(&mut buffer);
                tokio::pin!(pending);
                assert!(futures::poll!(&mut pending).is_pending());
            }
            stream.send_to(&target, b"up").await.unwrap();
            let mut upload = [0; 4];
            server.read_exact(&mut upload).await.unwrap();
            assert_eq!(&upload, b"\0\x02up");
            server.write_all(&frame[split..]).await.unwrap();
            let mut next = [0; 16];
            let (_, n) = stream.recv_from(&mut next).await.unwrap();
            assert_eq!(&next[..n], &frame[2..]);
        }
    }

    #[tokio::test]
    async fn vless_udp_outbound_frames_packets_without_a_response_header() {
        let target =
            NetLocation::from_str("192.0.2.8:53", None).expect("parse UDP target");
        let (client, mut server) = duplex(64);
        let mut stream =
            VlessUdpOutboundStream::new(Box::new(client), target.clone());

        stream
            .send_to(&target, b"query")
            .await
            .expect("write VLESS UDP packet");
        let length = server.read_u16().await.expect("read VLESS UDP length");
        assert_eq!(length, 5);
        let mut payload = [0u8; 5];
        server
            .read_exact(&mut payload)
            .await
            .expect("read VLESS UDP payload");
        assert_eq!(&payload, b"query");

        server
            .write_all(&[0, 4, b'p', b'o', b'n', b'g'])
            .await
            .expect("write VLESS UDP response");
        let mut response = [0u8; 16];
        let (source, length) = stream
            .recv_from(&mut response)
            .await
            .expect("read VLESS UDP response");
        assert_eq!(source, target);
        assert_eq!(&response[..length], b"pong");
    }

    #[tokio::test]
    async fn vless_udp_skips_empty_and_oversized_packets_without_closing_stream() {
        let target =
            NetLocation::from_str("192.0.2.8:53", None).expect("parse UDP target");
        let (client, mut server) = duplex(16 * 1024);
        let mut stream =
            VlessUdpOutboundStream::new(Box::new(client), target.clone());

        let max_payload = vec![0x5a; XRAY_VLESS_UDP_MAX_WRITE_LENGTH];
        assert_eq!(
            stream
                .send_to(&target, &max_payload)
                .await
                .expect("write maximum Xray VLESS UDP packet"),
            VlessUdpSendOutcome::Written
        );
        assert_eq!(
            server.read_u16().await.expect("read maximum packet length") as usize,
            XRAY_VLESS_UDP_MAX_WRITE_LENGTH
        );
        let mut received = vec![0; XRAY_VLESS_UDP_MAX_WRITE_LENGTH];
        server
            .read_exact(&mut received)
            .await
            .expect("read maximum packet payload");
        assert_eq!(received, max_payload);

        assert_eq!(
            stream
                .send_to(&target, &[])
                .await
                .expect("skip empty VLESS UDP packet"),
            VlessUdpSendOutcome::Skipped
        );
        assert_eq!(
            stream
                .send_to(&target, b"x")
                .await
                .expect("write packet after empty packet"),
            VlessUdpSendOutcome::Written
        );
        assert_eq!(server.read_u16().await.expect("read packet length"), 1);
        assert_eq!(server.read_u8().await.expect("read packet payload"), b'x');

        let oversized = vec![0u8; XRAY_VLESS_UDP_MAX_WRITE_LENGTH + 1];
        assert_eq!(
            stream
                .send_to(&target, &oversized)
                .await
                .expect("skip packet above Xray's writer limit"),
            VlessUdpSendOutcome::Skipped
        );
        assert_eq!(
            stream
                .send_to(&target, b"after oversized")
                .await
                .expect("write packet after oversized packet"),
            VlessUdpSendOutcome::Written
        );
        let packet_length =
            server.read_u16().await.expect("read later packet length");
        assert_eq!(packet_length as usize, b"after oversized".len());
        let mut packet = vec![0; packet_length as usize];
        server
            .read_exact(&mut packet)
            .await
            .expect("read packet after oversized packet");
        assert_eq!(packet, b"after oversized");
    }

    #[tokio::test]
    async fn vless_udp_outbound_rejects_truncated_response_payload() {
        let target =
            NetLocation::from_str("192.0.2.8:53", None).expect("parse UDP target");
        let (client, mut server) = duplex(16);
        let mut stream = VlessUdpOutboundStream::new(Box::new(client), target);
        server
            .write_all(&[0, 5, b'a', b'b'])
            .await
            .expect("write truncated VLESS UDP frame");
        server
            .shutdown()
            .await
            .expect("close truncated VLESS UDP frame");

        let error = stream
            .recv_from(&mut [0u8; 8])
            .await
            .expect_err("reject truncated VLESS UDP packet");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn vless_udp_outbound_rejects_a_changed_target() {
        let target =
            NetLocation::from_str("192.0.2.8:53", None).expect("parse UDP target");
        let changed = NetLocation::from_str("192.0.2.9:53", None)
            .expect("parse changed UDP target");
        let (client, _server) = duplex(16);
        let mut stream = VlessUdpOutboundStream::new(Box::new(client), target);

        let error = stream
            .send_to(&changed, b"query")
            .await
            .expect_err("reject target change in a fixed-target session");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
}

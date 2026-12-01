use std::{io, net::SocketAddr, sync::Arc};

use tokio::net::UdpSocket;

use crate::{
    address::BindLocation,
    config::{MkcpTransportConfig, server_config::TcpSocketPolicy},
};

use super::udp::{bind_location_to_socket_addr, create_udp_listener};

pub(crate) mod server;

pub(crate) use chimera_mkcp::{
    COMMAND_TERMINATE, MkcpByteStream, MkcpConnectionPhase, MkcpConnectionRuntime,
    MkcpSegment, MkcpSessionKey, encode_packet, parse_packet,
};

pub(crate) struct PreparedMkcpListener {
    socket: Arc<UdpSocket>,
    mtu: usize,
}

impl PreparedMkcpListener {
    pub(crate) fn bind(
        bind_location: &BindLocation,
        socket_policy: Option<&TcpSocketPolicy>,
        config: MkcpTransportConfig,
    ) -> io::Result<Self> {
        let bind_addr = bind_location_to_socket_addr(bind_location)?;
        let socket = create_udp_listener(bind_addr, socket_policy, false)?;
        Ok(Self {
            socket,
            mtu: config.mtu as usize,
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) async fn recv_packet(
        &self,
        buffer: &mut [u8],
    ) -> io::Result<(SocketAddr, Vec<MkcpSegment>)> {
        let (length, source) = self.socket.recv_from(buffer).await?;
        Ok((source, parse_packet(&buffer[..length])))
    }

    pub(crate) async fn send_packet(
        &self,
        destination: SocketAddr,
        segments: &[MkcpSegment],
    ) -> io::Result<usize> {
        let packet = encode_packet(segments)?;
        if packet.len() > self.mtu {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "mKCP packet length {} exceeds configured MTU {}",
                    packet.len(),
                    self.mtu
                ),
            ));
        }
        self.socket.send_to(&packet, destination).await
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::address::NetLocation;

    fn ping(conversation: u16) -> MkcpSegment {
        MkcpSegment::Command {
            conversation,
            command: 3,
            option: 1,
            sending_next: 11,
            receiving_next: 13,
            peer_rto: 15,
        }
    }

    #[tokio::test]
    async fn prepared_listener_owns_udp_socket_and_round_trips_kcp_packets() {
        let bind = BindLocation::Address(NetLocation::from_ip_addr(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
        ));
        let listener =
            PreparedMkcpListener::bind(&bind, None, MkcpTransportConfig::default())
                .expect("bind prepared mKCP listener");
        let listener_addr = listener.local_addr().expect("listener address");
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind UDP client");
        let outbound = encode_packet(&[ping(42)]).expect("encode ping");
        client
            .send_to(&outbound, listener_addr)
            .await
            .expect("send mKCP packet");

        let mut buffer = [0u8; 2048];
        let (source, segments) = listener
            .recv_packet(&mut buffer)
            .await
            .expect("receive prepared mKCP packet");
        assert_eq!(source, client.local_addr().expect("client address"));
        assert_eq!(segments, vec![ping(42)]);

        listener
            .send_packet(source, &segments)
            .await
            .expect("send mKCP response packet");
        let (length, response_source) = client
            .recv_from(&mut buffer)
            .await
            .expect("receive mKCP response");
        assert_eq!(response_source, listener_addr);
        assert_eq!(parse_packet(&buffer[..length]), segments);
    }
}

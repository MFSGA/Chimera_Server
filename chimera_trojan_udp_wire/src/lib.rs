//! Trojan UDP-over-stream packet framing.
//!
//! Connection, task, buffering, authentication, and session ownership remain
//! with the caller.

use std::net::{Ipv4Addr, Ipv6Addr};

use chimera_address::{Address, NetLocation};
use tokio::io::{AsyncRead, AsyncReadExt};

const ADDR_TYPE_IPV4: u8 = 0x01;
const ADDR_TYPE_DOMAIN_NAME: u8 = 0x03;
const ADDR_TYPE_IPV6: u8 = 0x04;
const MAX_PACKET_LENGTH: usize = 8192;
const CRLF: [u8; 2] = [0x0d, 0x0a];

/// Reads one Trojan UDP packet, validating its address, length, and CRLF.
///
/// Payloads larger than 8192 bytes are rejected. This future is not
/// cancellation-safe: cancellation may leave the reader partway through a
/// packet. The caller must discard the reader or independently account for
/// any bytes already consumed before resuming.
pub async fn read_packet<R>(
    reader: &mut R,
) -> std::io::Result<(NetLocation, Vec<u8>)>
where
    R: AsyncRead + Unpin,
{
    let target = read_location(reader).await?;
    let payload_length = reader.read_u16().await? as usize;
    if payload_length > MAX_PACKET_LENGTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("trojan udp payload exceeds {MAX_PACKET_LENGTH} bytes"),
        ));
    }

    let mut suffix = [0u8; 2];
    reader.read_exact(&mut suffix).await?;
    if suffix != CRLF {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid trojan udp packet suffix",
        ));
    }

    let mut payload = vec![0u8; payload_length];
    reader.read_exact(&mut payload).await?;
    Ok((target, payload))
}

async fn read_location<R>(reader: &mut R) -> std::io::Result<NetLocation>
where
    R: AsyncRead + Unpin,
{
    let address = match reader.read_u8().await? {
        ADDR_TYPE_IPV4 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            Address::Ipv4(Ipv4Addr::from(octets))
        }
        ADDR_TYPE_IPV6 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            Address::Ipv6(Ipv6Addr::from(octets))
        }
        ADDR_TYPE_DOMAIN_NAME => {
            let length = reader.read_u8().await? as usize;
            if length == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "trojan udp domain is empty",
                ));
            }
            let mut domain = vec![0u8; length];
            reader.read_exact(&mut domain).await?;
            let domain = std::str::from_utf8(&domain).map_err(|error| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid trojan udp domain: {error}"),
                )
            })?;
            Address::from(domain)?
        }
        address_type => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unknown trojan udp address type: {address_type}"),
            ));
        }
    };
    let port = reader.read_u16().await?;
    Ok(NetLocation::new(address, port))
}

/// Encodes one Trojan UDP packet for the supplied target and payload.
///
/// Payloads larger than 8192 bytes and domains outside 1–255 bytes are rejected.
pub fn encode_location_packet(
    target: &NetLocation,
    payload: &[u8],
) -> std::io::Result<Vec<u8>> {
    if payload.len() > MAX_PACKET_LENGTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("trojan udp payload exceeds {MAX_PACKET_LENGTH} bytes"),
        ));
    }

    let mut packet = Vec::with_capacity(1 + 16 + 2 + 2 + 2 + payload.len());
    match target.address() {
        Address::Ipv4(address) => {
            packet.push(ADDR_TYPE_IPV4);
            packet.extend_from_slice(&address.octets());
        }
        Address::Ipv6(address) => {
            packet.push(ADDR_TYPE_IPV6);
            packet.extend_from_slice(&address.octets());
        }
        Address::Hostname(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "trojan udp target domain must contain 1..=255 bytes",
                ));
            }
            packet.push(ADDR_TYPE_DOMAIN_NAME);
            packet.push(bytes.len() as u8);
            packet.extend_from_slice(bytes);
        }
    }
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    packet.extend_from_slice(&CRLF);
    packet.extend_from_slice(payload);
    Ok(packet)
}

#[cfg(test)]
mod tests;

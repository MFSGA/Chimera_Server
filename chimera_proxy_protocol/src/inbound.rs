use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use tokio::io::{AsyncRead, AsyncReadExt};

/// IP endpoints described by one physical PROXY protocol header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyEndpoints {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

/// Source-only compatibility API for standalone HTTP transport handlers.
pub async fn read_proxy_protocol<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> io::Result<Option<SocketAddr>> {
    Ok(read_proxy_endpoints(stream).await?.map(|p| p.source))
}

/// Read exactly one v1/v2 header. UNKNOWN, LOCAL and UNIX descriptions do
/// not replace IP endpoints. The transport owner applies the read deadline.
/// Limits and valid family/transport pairs follow go-proxyproto v0.16.0.
pub async fn read_proxy_endpoints<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> io::Result<Option<ProxyEndpoints>> {
    const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
    let mut prefix = [0u8; 12];
    stream.read_exact(&mut prefix).await?;
    if &prefix == V2_SIGNATURE {
        return read_v2(stream).await;
    }
    if !prefix.starts_with(b"PROXY ") {
        return Err(invalid("missing required PROXY protocol header"));
    }
    let mut line = prefix.to_vec();
    while !line.ends_with(b"\n") {
        if line.len() >= 107 {
            return Err(invalid("PROXY protocol v1 header is too long"));
        }
        line.push(stream.read_u8().await?);
    }
    let body = line
        .strip_suffix(b"\r\n")
        .ok_or_else(|| invalid("invalid PROXY v1 terminator"))?;
    if body.contains(&b'\n') || body.contains(&b'\r') {
        return Err(invalid("invalid PROXY v1 line"));
    }
    parse_v1(body)
}

fn parse_v1(line: &[u8]) -> io::Result<Option<ProxyEndpoints>> {
    // UNKNOWN may carry arbitrary additional data which must be ignored.
    let mut fields = line.split(|&b| b == b' ');
    if fields.next() != Some(b"PROXY".as_slice()) {
        return Err(invalid("missing required PROXY protocol header"));
    }
    let ipv4 = match fields.next().unwrap_or_default() {
        b"UNKNOWN" => return Ok(None),
        b"TCP4" => true,
        b"TCP6" => false,
        _ => return Err(invalid("unsupported PROXY protocol v1 family")),
    };
    let mut next = || {
        std::str::from_utf8(fields.next().unwrap_or_default())
            .map_err(|_| invalid("invalid PROXY v1 field encoding"))
    };
    let ip = |s: &str| {
        s.parse::<IpAddr>()
            .ok()
            .filter(|ip| ip.is_ipv4() == ipv4)
            .ok_or_else(|| invalid("invalid PROXY protocol v1 address family"))
    };
    let port = |s: &str| {
        if (s.len() > 1 && s.starts_with('0'))
            || !s.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(invalid("invalid PROXY protocol v1 port"));
        }
        s.parse::<u16>()
            .map_err(|_| invalid("invalid PROXY protocol v1 port"))
    };
    let source = ip(next()?)?;
    let destination = ip(next()?)?;
    let source = SocketAddr::new(source.to_canonical(), port(next()?)?);
    let destination = SocketAddr::new(destination.to_canonical(), port(next()?)?);
    if fields.next().is_some() {
        return Err(invalid("invalid PROXY protocol v1 field count"));
    }
    Ok(Some(ProxyEndpoints {
        source,
        destination,
    }))
}

async fn read_v2<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> io::Result<Option<ProxyEndpoints>> {
    let mut fixed = [0; 4];
    stream.read_exact(&mut fixed).await?;
    let local = match fixed[0] {
        0x20 => true,
        0x21 => false,
        _ => return Err(invalid("invalid PROXY protocol v2 version or command")),
    };
    let len = usize::from(u16::from_be_bytes([fixed[2], fixed[3]]));
    if len > 4096 {
        return Err(invalid("PROXY protocol v2 payload exceeds 4096 bytes"));
    }
    let minimum = match fixed[1] {
        0x00 if local => 0,
        0x11 | 0x12 => 12,
        0x21 | 0x22 => 36,
        0x31 | 0x32 => 216,
        _ => return Err(invalid("unsupported PROXY protocol v2 address family")),
    };
    if !local && len < minimum {
        return Err(invalid("truncated PROXY protocol v2 address block"));
    }
    // Bound the allocation before reading the payload, including optional TLVs.
    // A LOCAL header may have an opaque payload shorter than an address.
    let mut payload = vec![0; len];
    stream.read_exact(&mut payload).await?;
    if local || minimum == 216 {
        return Ok(None);
    }
    let (source, destination, offset) = if minimum == 12 {
        let ip = |i: usize| {
            IpAddr::V4(Ipv4Addr::new(
                payload[i],
                payload[i + 1],
                payload[i + 2],
                payload[i + 3],
            ))
        };
        (ip(0), ip(4), 8)
    } else {
        let ip = |i: usize| {
            let mut bytes = [0; 16];
            bytes.copy_from_slice(&payload[i..i + 16]);
            IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
        };
        (ip(0), ip(16), 32)
    };
    let port = |i: usize| u16::from_be_bytes([payload[i], payload[i + 1]]);
    Ok(Some(ProxyEndpoints {
        source: SocketAddr::new(source, port(offset)),
        destination: SocketAddr::new(destination, port(offset + 2)),
    }))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

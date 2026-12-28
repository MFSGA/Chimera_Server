use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use super::build_proxy_protocol_header;

#[test]
fn proxy_protocol_v1_encodes_ipv4_addresses_and_ports() {
    let source: SocketAddr = "192.0.2.10:12345".parse().unwrap();
    let destination: SocketAddr = "198.51.100.20:443".parse().unwrap();
    let header = build_proxy_protocol_header(1, source, Some(destination))
        .expect("build PROXY v1 header");
    assert_eq!(header, b"PROXY TCP4 192.0.2.10 198.51.100.20 12345 443\r\n");
}

#[test]
fn proxy_protocol_v2_encodes_ipv4_addresses_and_ports() {
    let source: SocketAddr = "192.0.2.10:12345".parse().unwrap();
    let destination: SocketAddr = "198.51.100.20:443".parse().unwrap();
    let header = build_proxy_protocol_header(2, source, Some(destination))
        .expect("build PROXY v2 header");
    let mut expected = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    expected.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
    expected.extend_from_slice(&[192, 0, 2, 10]);
    expected.extend_from_slice(&[198, 51, 100, 20]);
    expected.extend_from_slice(&12345u16.to_be_bytes());
    expected.extend_from_slice(&443u16.to_be_bytes());
    assert_eq!(header, expected);
}

#[test]
fn proxy_protocol_uses_unknown_or_local_for_mixed_families() {
    let source = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 12345);
    let destination = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443);
    assert_eq!(
        build_proxy_protocol_header(1, source, Some(destination)).unwrap(),
        b"PROXY UNKNOWN\r\n"
    );
    let mut expected = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    expected.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
    assert_eq!(
        build_proxy_protocol_header(2, source, Some(destination)).unwrap(),
        expected
    );
}

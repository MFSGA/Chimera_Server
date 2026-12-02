use std::{
    io::Cursor,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

use tokio::io::{AsyncWriteExt, duplex};

use super::*;

fn encode_packet(source: &SocketAddr, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    encode_location_packet(
        &NetLocation::from_ip_addr(source.ip(), source.port()),
        payload,
    )
}

#[tokio::test]
async fn domain_packet_matches_wire_fixture() {
    let target = NetLocation::new(Address::from("example.com").unwrap(), 443);
    let expected = [
        3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 1,
        187, 0, 4, b'\r', b'\n', b't', b'e', b's', b't',
    ];

    assert_eq!(encode_location_packet(&target, b"test").unwrap(), expected);
    let (decoded_target, payload) =
        read_packet(&mut Cursor::new(expected)).await.unwrap();
    assert_eq!(decoded_target, target);
    assert_eq!(payload, b"test");
}

#[tokio::test]
async fn read_packet_rejects_invalid_crlf() {
    let (mut client, mut server) = duplex(64);
    client
        .write_all(&[
            ADDR_TYPE_IPV4,
            127,
            0,
            0,
            1,
            0,
            53,
            0,
            1,
            b'\n',
            b'\n',
            b'x',
        ])
        .await
        .expect("write malformed Trojan UDP packet");

    let error = read_packet(&mut server)
        .await
        .expect_err("invalid CRLF must be rejected");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("packet suffix"));
}

#[tokio::test]
async fn read_packet_truncated_at_each_prefix_returns_unexpected_eof() {
    let source = SocketAddr::from((Ipv6Addr::LOCALHOST, 53));
    let packet = encode_packet(&source, b"payload")
        .expect("encode Trojan UDP truncation fixture");

    for prefix_length in 0..packet.len() {
        let mut input = Cursor::new(packet[..prefix_length].to_vec());
        let error = read_packet(&mut input)
            .await
            .expect_err("truncated Trojan UDP packet must fail");
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::UnexpectedEof,
            "prefix length {prefix_length}"
        );
    }
}

#[tokio::test]
async fn read_packet_roundtrips_consecutive_ipv4_and_ipv6_packets() {
    let ipv4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
    let ipv6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
    let mut encoded =
        encode_packet(&ipv4, b"first").expect("encode first Trojan UDP packet");
    encoded.extend_from_slice(
        &encode_packet(&ipv6, b"second").expect("encode second Trojan UDP packet"),
    );
    let mut input = Cursor::new(encoded);

    let (first_target, first_payload) = read_packet(&mut input)
        .await
        .expect("read first Trojan UDP packet");
    let (second_target, second_payload) = read_packet(&mut input)
        .await
        .expect("read second Trojan UDP packet");

    assert_eq!(
        first_target,
        NetLocation::from_ip_addr(ipv4.ip(), ipv4.port())
    );
    assert_eq!(first_payload, b"first");
    assert_eq!(
        second_target,
        NetLocation::from_ip_addr(ipv6.ip(), ipv6.port())
    );
    assert_eq!(second_payload, b"second");
}

#[tokio::test]
async fn zero_and_maximum_payload_lengths_roundtrip() {
    let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
    for payload in [Vec::new(), vec![0x5a; MAX_PACKET_LENGTH]] {
        let packet = encode_packet(&source, &payload)
            .expect("encode bounded Trojan UDP payload");
        let mut input = Cursor::new(packet);
        let (target, decoded_payload) = read_packet(&mut input)
            .await
            .expect("read bounded Trojan UDP payload");
        assert_eq!(
            target,
            NetLocation::from_ip_addr(source.ip(), source.port())
        );
        assert_eq!(decoded_payload, payload);
    }
}

#[tokio::test]
async fn read_packet_rejects_invalid_domain_and_address_type() {
    for (description, packet) in [
        ("empty domain", vec![ADDR_TYPE_DOMAIN_NAME, 0]),
        ("invalid UTF-8 domain", vec![ADDR_TYPE_DOMAIN_NAME, 1, 0xff]),
        ("unknown address type", vec![0xff]),
    ] {
        let mut input = Cursor::new(packet);
        let error = read_packet(&mut input)
            .await
            .expect_err("invalid Trojan UDP address must fail");
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::InvalidData,
            "{description}"
        );
    }
}

#[tokio::test]
async fn read_packet_rejects_oversized_declared_payload_before_body() {
    let mut packet = vec![ADDR_TYPE_IPV4, 127, 0, 0, 1, 0, 53];
    packet.extend_from_slice(&((MAX_PACKET_LENGTH + 1) as u16).to_be_bytes());
    let mut input = Cursor::new(packet);

    let error = read_packet(&mut input)
        .await
        .expect_err("oversized declared Trojan UDP payload must fail");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("8192"));
}

#[test]
fn encode_packet_rejects_oversized_payload() {
    let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
    let error = encode_packet(&source, &vec![0u8; MAX_PACKET_LENGTH + 1])
        .expect_err("oversized Trojan UDP payload must be rejected");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("8192"));
}

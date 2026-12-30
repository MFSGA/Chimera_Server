pub(crate) use chimera_proxy_protocol::read_proxy_endpoints;
#[cfg(any(feature = "ws", feature = "httpupgrade"))]
pub(crate) use chimera_proxy_protocol::read_proxy_protocol;

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn v2_length_is_limited_before_waiting_for_the_payload() {
        let signature = b"\r\n\r\n\0\r\nQUIT\n";
        for command in [0x20, 0x21] {
            for len in [4097u16, u16::MAX] {
                let mut frame = signature.to_vec();
                frame.extend_from_slice(&[command, 0x11]);
                frame.extend_from_slice(&len.to_be_bytes());
                // A read past the fixed header would return UnexpectedEof.
                let err = read_proxy_endpoints(&mut frame.as_slice())
                    .await
                    .unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
            }
            let mut frame = signature.to_vec();
            frame.extend_from_slice(&[command, 0x11, 0x10, 0]);
            frame.resize(16 + 4096, 0);
            frame.extend_from_slice(b"payload");
            let mut rest = frame.as_slice();
            assert_eq!(
                read_proxy_endpoints(&mut rest).await.unwrap().is_some(),
                command == 0x21
            );
            assert_eq!(rest, b"payload");
        }
    }

    #[tokio::test]
    async fn v1_and_v2_keep_both_addresses_and_leave_the_body_untouched() {
        for (source, destination) in [
            ("192.0.2.2:1001", "198.51.100.1:443"),
            ("[2001:db8::1]:1001", "[2001:db8::2]:80"),
        ] {
            let source = source.parse().unwrap();
            let destination = destination.parse().unwrap();
            for version in [1, 2] {
                let mut frame = chimera_proxy_protocol::build_proxy_protocol_header(
                    version,
                    source,
                    Some(destination),
                )
                .unwrap();
                frame.extend_from_slice(b"payload");
                let mut rest = frame.as_slice();
                let endpoints =
                    read_proxy_endpoints(&mut rest).await.unwrap().unwrap();
                assert_eq!(
                    (endpoints.source, endpoints.destination),
                    (source, destination)
                );
                assert_eq!(rest, b"payload");
            }
        }
    }
}

use std::time::Duration;

use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::{Instant, timeout_at},
};

use crate::{
    async_stream::AsyncStream, config::server_config::VlessFallback,
    handler::tcp::tcp_handler::TcpServerSetupResult,
    util::prefixed_stream::PrefixedStream,
};

const AUTH_PREFIX_LEN: usize = 17;
const PATH_INSPECTION_LIMIT: usize = 64;
const PATH_READ_GRACE: Duration = Duration::from_millis(20);

use super::{
    CompiledVlessUsers,
    protocol::{
        ParsedVlessHeader, read_request_header, read_request_header_after_auth,
    },
};

pub(super) enum Entry {
    Request(ParsedVlessHeader),
    Unauthenticated(Vec<u8>),
}

/// Read at most one credential. A nonzero version is immediately eligible
/// for fallback. A fragmented VLESS ID must still be checked before deciding
/// whether any bytes may be forwarded to the unauthenticated target.
pub(super) async fn read_entry<S: AsyncRead + Unpin>(
    stream: &mut S,
    users: &CompiledVlessUsers,
    fallbacks: &[VlessFallback],
) -> std::io::Result<Entry> {
    if fallbacks.is_empty() {
        return read_request_header(stream).await.map(Entry::Request);
    }
    let mut bytes = [0; AUTH_PREFIX_LEN];
    let mut n = stream.read(&mut bytes).await?;
    if n == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    if bytes[0] == 0 {
        while n < bytes.len() {
            let read = stream.read(&mut bytes[n..]).await?;
            if read == 0 {
                return Ok(Entry::Unauthenticated(bytes[..n].to_vec()));
            }
            n += read;
        }
        let mut id = [0; 16];
        id.copy_from_slice(&bytes[1..]);
        if users.find(&id).is_some() {
            // After authentication, a malformed header must never be replayed.
            return read_request_header_after_auth(stream, id)
                .await
                .map(Entry::Request);
        }
    }
    let mut prefix = bytes[..n].to_vec();
    extend_prefix_for_path(stream, &mut prefix, fallbacks).await?;
    Ok(Entry::Unauthenticated(prefix))
}

async fn extend_prefix_for_path<S: AsyncRead + Unpin>(
    stream: &mut S,
    prefix: &mut Vec<u8>,
    fallbacks: &[VlessFallback],
) -> std::io::Result<()> {
    if prefix.len() >= PATH_INSPECTION_LIMIT
        || prefix.first() == Some(&0)
        || !fallbacks.iter().any(|fallback| !fallback.path.is_empty())
    {
        return Ok(());
    }
    // Inspect at most the same 64 bytes as Xray. A short first flight must
    // still be relayed if the client is waiting for a response.
    let mut buffer = [0; PATH_INSPECTION_LIMIT];
    let deadline = Instant::now() + PATH_READ_GRACE;
    while prefix.len() < PATH_INSPECTION_LIMIT && extract_http_path(prefix).is_none()
    {
        // A short request line may end exactly at the 17-byte
        // credential boundary, before path detection is enabled.
        if (prefix.len() >= 18
            && (prefix.contains(&b'\r') || prefix.contains(&b'\n')))
            || prefix.get(4) == Some(&b'*')
        {
            break;
        }
        let remaining = PATH_INSPECTION_LIMIT - prefix.len();
        let Ok(result) =
            timeout_at(deadline, stream.read(&mut buffer[..remaining])).await
        else {
            break;
        };
        let n = result?;
        if n == 0 {
            break;
        }
        prefix.extend_from_slice(&buffer[..n]);
    }
    Ok(())
}

pub(super) fn matched<'a>(
    fallbacks: &'a [VlessFallback],
    server_name: &str,
    alpn: &str,
    prefix: &[u8],
) -> std::io::Result<&'a VlessFallback> {
    select_vless_fallback(fallbacks, server_name, alpn, prefix).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no VLESS fallback matched the unauthenticated request",
        )
    })
}

fn select_vless_fallback<'a>(
    fallbacks: &'a [VlessFallback],
    server_name: &str,
    alpn: &str,
    prefix: &[u8],
) -> Option<&'a VlessFallback> {
    // Match Xray's effective name -> ALPN -> path maps without forming a
    // Cartesian product of their defaults. Once a name is selected there is
    // no retry on shorter matching names.
    let server_name = server_name.to_ascii_lowercase();
    let name = fallbacks
        .iter()
        .map(|f| f.name.as_str())
        .filter(|n| server_name.contains(n))
        .max_by_key(|n| n.len())?;
    let alpn = alpn.to_ascii_lowercase();
    let alpn = if fallbacks
        .iter()
        .any(|f| (f.name == name || f.name.is_empty()) && f.alpn == alpn)
    {
        alpn.as_str()
    } else {
        ""
    };
    let global_bucket = fallbacks
        .iter()
        .any(|f| f.name.is_empty() && f.alpn == alpn);
    let path = extract_http_path(prefix).unwrap_or_default();
    fallbacks
        .iter()
        .filter(|f| {
            (f.name == name || (global_bucket && f.name.is_empty()))
                && (f.alpn == alpn || f.alpn.is_empty())
                && (f.path == path || f.path.is_empty())
        })
        .max_by_key(|f| {
            // An exact path wins over a default path even when inherited.
            // Within a path, name-local defaults precede the global ALPN.
            // max_by_key keeps the last duplicate, as does the Go map.
            (!f.path.is_empty(), !f.name.is_empty(), !f.alpn.is_empty())
        })
}

pub(crate) fn vless_fallback_result(
    fallback: &VlessFallback,
    prefix: Vec<u8>,
    stream: Box<dyn AsyncStream>,
) -> TcpServerSetupResult {
    use crate::config::server_config::VlessFallbackTarget;
    let stream: Box<dyn AsyncStream> = Box::new(PrefixedStream::new(prefix, stream));
    match &fallback.dest {
        VlessFallbackTarget::Tcp(dest) => TcpServerSetupResult::TcpFallback {
            remote_location: dest.clone(),
            stream,
            proxy_protocol_version: fallback.xver,
            traffic_context: None,
        },
        #[cfg(unix)]
        VlessFallbackTarget::Unix { address, .. } => {
            TcpServerSetupResult::UnixFallback {
                address: address.clone(),
                stream,
                proxy_protocol_version: fallback.xver,
            }
        }
    }
}

fn extract_http_path(prefix: &[u8]) -> Option<&str> {
    let bytes = &prefix[..prefix.len().min(PATH_INSPECTION_LIMIT)];
    if bytes.len() < 18 || bytes[4] == b'*' {
        return None;
    }
    let start = (4..=8).find(|&i| bytes[i] == b'/' && bytes[i - 1] == b' ')?;
    for end in start + 1..bytes.len() {
        match bytes[end] {
            b'?' | b' ' => return std::str::from_utf8(&bytes[start..end]).ok(),
            b'\r' | b'\n' => return None,
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::{
        address::{Address, NetLocation},
        config::server_config::VlessFallback,
    };

    use super::{extract_http_path, select_vless_fallback};

    fn fallback(name: &str, alpn: &str, path: &str, port: u16) -> VlessFallback {
        VlessFallback {
            name: name.into(),
            alpn: alpn.into(),
            path: path.into(),
            dest: NetLocation::new(
                Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                port,
            )
            .into(),
            xver: 0,
        }
    }

    #[tokio::test]
    async fn short_fallback_paths_do_not_stop_at_the_credential_boundary() {
        use tokio::io::AsyncReadExt;
        for path in ["/", "/a", "/ab", "/abc"] {
            let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n");
            let rules = [fallback("", "", "", 1), fallback("", "", path, 2)];
            for boundary in 0..=request.len() {
                let (head, tail) = request.as_bytes().split_at(boundary);
                let mut stream = head.chain(tail);
                let super::Entry::Unauthenticated(mut prefix) =
                    super::read_entry(&mut stream, &Default::default(), &rules)
                        .await
                        .unwrap()
                else {
                    panic!("not a VLESS request")
                };
                let rule = super::matched(&rules, "", "", &prefix).unwrap();
                assert_eq!(rule.path, path, "split at {boundary}");
                stream.read_to_end(&mut prefix).await.unwrap();
                assert_eq!(&prefix, request.as_bytes());
            }
        }
    }

    #[tokio::test]
    async fn fragmented_fallback_path_is_replayed_once_with_one_deadline() {
        use tokio::io::AsyncReadExt;
        let rules = [fallback("", "", "", 1), fallback("", "", "/api", 2)];
        let mut stream = (&b"GET "[..])
            .chain(&b"/api"[..])
            .chain(&b" HTTP/1.1\r\nHost: test\r\n\r\n"[..]);
        let super::Entry::Unauthenticated(mut prefix) =
            super::read_entry(&mut stream, &Default::default(), &rules)
                .await
                .unwrap()
        else {
            panic!("not a VLESS request")
        };
        let selected = super::matched(&rules, "", "", &prefix).unwrap();
        assert_eq!(selected.dest.to_string(), "127.0.0.1:2");
        stream.read_to_end(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"GET /api HTTP/1.1\r\nHost: test\r\n\r\n");
    }

    #[test]
    fn fallback_inheritance_precedes_starting_over_on_another_name() {
        let rules = [
            fallback("", "", "/only-global-default", 1),
            fallback("", "h2", "/global", 2),
            fallback("host", "", "/other", 3),
            fallback("localhost", "", "/local", 4),
            fallback("localhost", "h2", "", 5),
            fallback("localhost", "h2", "/repeat", 6),
            fallback("localhost", "h2", "/repeat", 7),
            fallback("localhost", "custom", "", 8),
        ];
        for (alpn, path, port) in [
            ("h2", "/global", 2),
            ("h2", "/local", 4),
            ("h2", "/repeat", 7),
            ("h2", "/only-global-default", 1),
            ("h2", "/other", 5),
            ("custom", "/only-global-default", 8),
        ] {
            let payload = format!("GET {path} HTTP/1.1\r\n");
            let result = select_vless_fallback(
                &rules,
                "sub.LOCALHOST",
                alpn,
                payload.as_bytes(),
            )
            .unwrap();
            assert_eq!(result.dest.to_string(), format!("127.0.0.1:{port}"));
        }
        assert!(
            select_vless_fallback(
                &rules,
                "localhost",
                "http/1.1",
                b"GET /other HTTP/1.1\r\n"
            )
            .is_none()
        );
    }

    #[test]
    fn fallback_path_stops_at_byte_64_and_preserves_literal_fragments() {
        assert_eq!(extract_http_path(b"GET /a#b?x HTTP/1.1\r\n"), Some("/a#b"));
        assert_eq!(extract_http_path(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), None);
        assert_eq!(extract_http_path(b"GET /a\r bogus input body"), None);
        let limit = format!("GET /{} HTTP/1.1", "a".repeat(58));
        assert_eq!(extract_http_path(limit.as_bytes()).map(str::len), Some(59));
        let over = format!("GET /{} HTTP/1.1", "a".repeat(59));
        assert_eq!(extract_http_path(over.as_bytes()), None);
    }

    #[test]
    fn does_not_treat_partial_request_line_as_complete_path() {
        assert_eq!(extract_http_path(b"GET /vision-fallb"), None);
    }

    #[test]
    fn extracts_http_path_without_query() {
        assert_eq!(
            extract_http_path(b"GET /api?q=1 HTTP/1.1\r\n"),
            Some("/api")
        );
    }

    #[test]
    fn selection_prefers_name_then_alpn_then_path() {
        let fallbacks = vec![
            fallback("", "", "", 8000),
            fallback("example.com", "", "", 8001),
            fallback("example.com", "h2", "", 8002),
            fallback("example.com", "h2", "/api", 8003),
        ];
        let selected = select_vless_fallback(
            &fallbacks,
            "edge.example.com",
            "h2",
            b"GET /api HTTP/1.1\r\n",
        )
        .expect("matching fallback");
        assert_eq!(selected.dest.to_string(), "127.0.0.1:8003");
    }

    #[test]
    fn selection_uses_default_when_specific_rule_does_not_match() {
        let fallbacks = vec![
            fallback("", "", "", 8000),
            fallback("example.com", "h2", "/api", 8001),
        ];
        let selected = select_vless_fallback(
            &fallbacks,
            "other.test",
            "http/1.1",
            b"GET /other HTTP/1.1\r\n",
        )
        .expect("default fallback");
        assert_eq!(selected.dest.to_string(), "127.0.0.1:8000");
    }
}

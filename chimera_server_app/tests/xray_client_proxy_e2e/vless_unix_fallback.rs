use super::*;
use tokio::net::UnixListener;

async fn verify_unix_target(
    listener: UnixListener,
    dest: String,
    version: u8,
    half_close: bool,
) {
    let work = create_test_dir(&format!("vless-unix-{version}-{half_close}"));
    let port = free_localhost_port();
    let config = work.join("config.json");
    write_json(
        &config,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1", "port": port, "protocol": "vless", "tag": "fallback",
                "settings": {
                    "clients": [{"id":TEST_UUID}], "decryption":"none",
                    "fallbacks": [{"dest": dest, "xver": version}]
                }
            }],
            "outbounds":[{"protocol":"freedom","tag":"direct"}]
        }),
    );
    let mut child = start_chimera(&workspace_root(), &work, &config);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    wait_for_tcp(addr);
    child.assert_running();
    tokio::time::timeout(IO_TIMEOUT, async {
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let source = client.local_addr().unwrap().port();
        let data = b"GET /unix HTTP/1.1\r\nHost: example.test\r\n\r\n";
        client.write_all(data).await.unwrap();
        if half_close {
            client.shutdown().await.unwrap();
        }
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut expected = match version {
            0 => Vec::new(),
            1 => format!("PROXY TCP4 127.0.0.1 127.0.0.1 {source} {port}\r\n")
                .into_bytes(),
            2 => {
                let mut header =
                    b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x7f\0\0\x01\x7f\0\0\x01"
                        .to_vec();
                header.extend_from_slice(&source.to_be_bytes());
                header.extend_from_slice(&port.to_be_bytes());
                header
            }
            _ => unreachable!(),
        };
        expected.extend_from_slice(data);
        let mut received = vec![0; expected.len()];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected, "original bytes with PROXY v{version}");
        if half_close {
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
        peer.write_all(b"response after EOF").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut response = [0; 18];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"response after EOF");
    })
    .await
    .expect("Unix fallback relayed both directions");
}

#[tokio::test]
#[ignore = "runs a local server and Unix socket"]
async fn unauthenticated_traffic_reaches_vless_unix_fallback() {
    let path = create_test_dir("uf1").join("s");
    let listener = UnixListener::bind(&path).unwrap();
    verify_unix_target(listener, path.to_str().unwrap().to_owned(), 1, false).await;
    fs::remove_file(path).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
#[ignore = "runs a local server and abstract Unix sockets"]
async fn unauthenticated_traffic_reaches_vless_abstract_fallback() {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt as _;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt as _;
    for (prefix, version) in [("@", 0), ("@@", 2)] {
        let name = format!("chimera-{}-{}", std::process::id(), version);
        let mut bytes = name.as_bytes().to_vec();
        if version == 2 {
            bytes.resize(107, 0);
        }
        let addr =
            std::os::unix::net::SocketAddr::from_abstract_name(bytes).unwrap();
        let listener = std::os::unix::net::UnixListener::bind_addr(&addr).unwrap();
        listener.set_nonblocking(true).unwrap();
        verify_unix_target(
            UnixListener::from_std(listener).unwrap(),
            format!("{prefix}{name}"),
            version,
            false,
        )
        .await;
    }
}

// Xray v26.12.22 closes the entire Unix socket on upload EOF. Chimera
// keeps the downlink available within the configured downlink-only timeout.
#[tokio::test]
#[ignore = "Chimera half-close extension over Unix fallback"]
async fn chimera_unix_fallback_keeps_downlink_after_upload_eof() {
    let path = create_test_dir("uf2").join("s");
    let listener = UnixListener::bind(&path).unwrap();
    verify_unix_target(listener, path.to_str().unwrap().to_owned(), 2, true).await;
    fs::remove_file(path).unwrap();
}

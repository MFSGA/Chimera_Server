mod xhttp_support;

use std::{
    fs::File,
    io::BufReader,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Arc, Once},
    time::Duration,
};

use bytes::Bytes;
use h2::{Reason, client};
use http::Request;
use rustls::{
    ClientConfig, RootCertStore, crypto::CryptoProvider, pki_types::ServerName,
};
use rustls_pemfile::certs;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;
use xhttp_support::{
    TEST_UUID, create_test_dir, free_localhost_port, serial_xray_guard_async,
    start_chimera, start_tcp_half_close_server, start_xray, wait_for_tcp,
    workspace_root, write_json, xray_binary,
};

const XHTTP_PATH: &str = "/xhttp-v1/";
const HALF_CLOSE_PAYLOAD: &[u8] = b"raw-h2-half-close";
const STREAMING_RESPONSE_BYTES: usize = 128 * 1024;
const REQUEST_PADDING: &str = "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
static RUSTLS_PROVIDER: Once = Once::new();

struct AbortTaskOnDrop(tokio::task::AbortHandle);

impl Drop for AbortTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn streaming_response_payload() -> Vec<u8> {
    (0..STREAMING_RESPONSE_BYTES)
        .map(|index| (index % 251) as u8)
        .collect()
}

async fn compare_servers(
    name: &str,
    downlink_only: u32,
    check: impl AsyncFn(SocketAddr, &Path),
) {
    let workspace = workspace_root();
    let xray = xray_binary(&workspace);
    if !xray.is_file() {
        eprintln!(
            "skipping {name} because {} is unavailable; set XRAY_BIN to enable it",
            xray.display()
        );
        return;
    }
    install_rustls_provider();
    let _serial = serial_xray_guard_async().await;
    let work_dir = create_test_dir(name);
    let (cert, key) = generate_test_certificate(&work_dir);
    for reference in [true, false] {
        let port = free_localhost_port();
        let config = work_dir.join(if reference {
            "xray.json"
        } else {
            "chimera.json"
        });
        write_xhttp_config(&config, port, &cert, &key, downlink_only);
        let mut server = if reference {
            start_xray(&workspace, &work_dir, &config)
        } else {
            start_chimera(&workspace, &work_dir, &config)
        };
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        wait_for_tcp(addr);
        eprintln!(
            "checking {name} with {}",
            if reference { "Xray" } else { "Chimera" }
        );
        timeout(Duration::from_secs(20), check(addr, &cert))
            .await
            .expect("half-close check timed out");
        server.assert_running();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_tls_h2_half_close_matches_xray() {
    compare_servers("raw-h2-half-close", 1, async |addr, cert| {
        let response =
            raw_h2_half_close(addr, start_tcp_half_close_server(), cert).await;
        assert!(response.is_empty());
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_tls_h2_streaming_response_survives_upload_eof_like_xray() {
    compare_servers("raw-h2-streaming-half-close", 1, async |addr, cert| {
        for early in [true, false] {
            let received = raw_h2_streaming_half_close(addr, cert, early).await;
            assert_eq!(
                received.len(),
                STREAMING_RESPONSE_BYTES,
                "before_response={early}"
            );
            assert!(
                received == streaming_response_payload(),
                "response content mismatch"
            );
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_tls_h2_stream_one_reset_after_end_stream_closes_target_like_xray() {
    // The reset must close the target in 2 s, well before the 10 s policy timer.
    compare_servers("raw-h2-request-reset", 10, raw_h2_reset_after_end_stream).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_tls_h2_upload_continues_after_target_fin_like_xray() {
    compare_servers("raw-h2-upload-after-fin", 1, raw_h2_upload_after_fin).await;
}

async fn open_request(
    server_addr: SocketAddr,
    cert_path: &Path,
) -> (
    client::ResponseFuture,
    h2::SendStream<Bytes>,
    AbortTaskOnDrop,
) {
    let tcp = TcpStream::connect(server_addr)
        .await
        .expect("connect raw XHTTP/2 client");
    let connector = TlsConnector::from(Arc::new(tls_client_config(cert_path)));
    let server_name = ServerName::try_from("localhost")
        .expect("raw XHTTP/2 server name")
        .to_owned();
    let tls = connector
        .connect(server_name, tcp)
        .await
        .expect("complete raw XHTTP/2 TLS handshake");
    let (mut sender, connection) = client::handshake(tls)
        .await
        .expect("complete raw XHTTP/2 handshake");
    let connection_task = tokio::spawn(connection);
    let guard = AbortTaskOnDrop(connection_task.abort_handle());
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "https://localhost{XHTTP_PATH}?x_padding={REQUEST_PADDING}"
        ))
        .body(())
        .expect("build raw XHTTP/2 request");
    let (response_future, request_body) = sender
        .send_request(request, false)
        .expect("send XHTTP/2 request headers");
    (response_future, request_body, guard)
}

async fn raw_h2_upload_after_fin(server_addr: SocketAddr, cert_path: &Path) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (response, mut request, _guard) = open_request(server_addr, cert_path).await;
    let mut trigger = build_vless_request(addr);
    trigger.push(0x42);
    request.send_data(Bytes::from(trigger), false).unwrap();

    let (mut target, _) = listener.accept().await.unwrap();
    assert_eq!(target.read_u8().await.unwrap(), 0x42);
    target.write_all(b"ready").await.unwrap();
    target.shutdown().await.unwrap();
    let mut response = response.await.unwrap().into_body();
    let mut head = Vec::new();
    while head.len() < 7 {
        let chunk = response.data().await.expect("premature EOF").unwrap();
        response
            .flow_control()
            .release_capacity(chunk.len())
            .unwrap();
        head.extend_from_slice(&chunk);
    }
    assert_eq!(&head, b"\0\0ready");
    // The remote FIN only closes its write half. Keep the upload active
    // for longer than the default one-second uplinkOnly interval.
    for i in 0..12 {
        sleep(Duration::from_millis(110)).await;
        request
            .send_data(Bytes::from(vec![i; 1024]), i == 11)
            .unwrap();
        let mut block = [0; 1024];
        timeout(Duration::from_secs(2), target.read_exact(&mut block))
            .await
            .expect("waiting for continued upload")
            .expect("upload closed early");
        assert_eq!(block, [i; 1024]);
    }
    assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
}

async fn raw_h2_streaming_half_close(
    server_addr: SocketAddr,
    cert_path: &Path,
    close_before_response: bool,
) -> Vec<u8> {
    let payload = streaming_response_payload();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind streaming half-close target");
    let target_addr = listener.local_addr().expect("target address");
    let (ready_tx, ready_rx) = oneshot::channel();
    let (start_tx, start_rx) = oneshot::channel();
    let (continue_tx, continue_rx) = oneshot::channel();
    let mut continue_tx = Some(continue_tx);
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept target");
        let mut trigger = [0u8; 1];
        stream.read_exact(&mut trigger).await.expect("read trigger");
        assert_eq!(trigger, [0x42]);
        let _ = ready_tx.send(());
        let _ = start_rx.await;
        if stream.write_all(&payload[..4 * 1024]).await.is_err() {
            return;
        }
        if close_before_response {
            sleep(Duration::from_millis(1200)).await;
        }
        let _ = continue_rx.await;
        for chunk in payload[4 * 1024..].chunks(1024) {
            if stream.write_all(chunk).await.is_err() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        let _ = stream.shutdown().await;
    });
    let _target_task_guard = AbortTaskOnDrop(target_task.abort_handle());

    let (response_future, mut request_body, _connection) =
        open_request(server_addr, cert_path).await;
    let mut request = build_vless_request(target_addr);
    request.push(0x42);
    request_body
        .send_data(Bytes::from(request), false)
        .expect("send VLESS header and trigger");
    timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("target readiness timeout")
        .expect("target stopped before readiness");

    if close_before_response {
        request_body
            .send_data(Bytes::new(), true)
            .expect("end upload before target sends");
        // Give the server body pump time to observe END_STREAM before the
        // target is released. HTTP/2 PING ordering does not prove body polling.
        sleep(Duration::from_millis(100)).await;
    }
    let _ = start_tx.send(());
    let response = timeout(Duration::from_secs(5), response_future)
        .await
        .expect("streaming response timeout")
        .expect("receive streaming response");
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut response_body = response.into_body();
    let mut received = Vec::new();
    let mut upload_closed = close_before_response;
    while let Some(chunk) = timeout(Duration::from_secs(5), response_body.data())
        .await
        .expect("streaming response body timeout")
    {
        let chunk = chunk.expect("read streaming response body");
        response_body
            .flow_control()
            .release_capacity(chunk.len())
            .expect("release response capacity");
        received.extend_from_slice(&chunk);
        if received.len() >= 2 + 4 * 1024 {
            if !upload_closed {
                request_body
                    .send_data(Bytes::new(), true)
                    .expect("end upload while target is sending");
                upload_closed = true;
            }
            if let Some(continue_tx) = continue_tx.take() {
                let _ = continue_tx.send(());
            }
        }
    }
    assert!(upload_closed, "upload was never closed");
    timeout(Duration::from_secs(5), target_task)
        .await
        .expect("target task timeout")
        .expect("target task panicked");
    assert!(
        received.starts_with(&[0, 0]),
        "missing VLESS response header"
    );
    received.split_off(2)
}

async fn raw_h2_reset_after_end_stream(server_addr: SocketAddr, cert_path: &Path) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind reset target");
    let target_addr = listener.local_addr().expect("reset target address");
    let (ready_tx, ready_rx) = oneshot::channel();
    let (closed_tx, closed_rx) = oneshot::channel();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept reset target");
        let mut trigger = [0u8; 1];
        stream.read_exact(&mut trigger).await.expect("read trigger");
        assert_eq!(trigger, [0x42]);
        let _ = ready_tx.send(());
        let mut byte = [0u8; 1];
        let result = timeout(Duration::from_secs(3), stream.read(&mut byte))
            .await
            .expect("target remained open after stream cancellation");
        assert_eq!(result.expect("read target closure"), 0);
        let _ = closed_tx.send(());
    });
    let _target_task_guard = AbortTaskOnDrop(target_task.abort_handle());

    let (response_future, mut request_body, _connection) =
        open_request(server_addr, cert_path).await;
    let mut request = build_vless_request(target_addr);
    request.push(0x42);
    request_body
        .send_data(Bytes::from(request), false)
        .expect("send VLESS header and trigger");
    timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("target readiness timeout")
        .expect("target stopped before readiness");

    let response = timeout(Duration::from_secs(5), response_future)
        .await
        .expect("streaming response timeout")
        .expect("receive streaming response");
    assert_eq!(response.status(), http::StatusCode::OK);
    let response_body = response.into_body();
    request_body
        .send_data(Bytes::new(), true)
        .expect("end request body before reset");
    sleep(Duration::from_millis(100)).await;
    let mut target_closed = closed_rx;
    assert!(
        timeout(Duration::from_millis(20), &mut target_closed)
            .await
            .is_err(),
        "clean END_STREAM must not close the destination write side"
    );

    request_body.send_reset(Reason::CANCEL);
    timeout(Duration::from_secs(2), &mut target_closed)
        .await
        .expect("request reset did not close target connection")
        .expect("target close notification was dropped");
    drop(response_body);
    timeout(Duration::from_secs(1), target_task)
        .await
        .expect("target task timeout")
        .expect("target task panicked");
}

async fn raw_h2_half_close(
    server_addr: SocketAddr,
    target_addr: SocketAddr,
    cert_path: &Path,
) -> Vec<u8> {
    let (response_future, mut request_body, _connection) =
        open_request(server_addr, cert_path).await;
    request_body
        .send_data(Bytes::from(build_vless_request(target_addr)), false)
        .expect("send raw VLESS request header");
    request_body
        .send_data(Bytes::from_static(HALF_CLOSE_PAYLOAD), true)
        .expect("send raw XHTTP/2 END_STREAM");

    let response = timeout(Duration::from_secs(5), response_future)
        .await
        .expect("raw XHTTP/2 response timeout")
        .expect("receive raw XHTTP/2 response");
    assert_eq!(response.status(), http::StatusCode::OK);

    let mut response_body = response.into_body();
    let mut received = Vec::new();
    while let Some(chunk) = timeout(Duration::from_secs(5), response_body.data())
        .await
        .expect("raw XHTTP/2 response body timeout")
    {
        let chunk = chunk.expect("read raw XHTTP/2 response body");
        response_body
            .flow_control()
            .release_capacity(chunk.len())
            .expect("release raw XHTTP/2 response capacity");
        received.extend_from_slice(&chunk);
    }

    assert!(
        received.starts_with(&[0, 0]),
        "missing VLESS response header"
    );
    received.split_off(2)
}

fn build_vless_request(target_addr: SocketAddr) -> Vec<u8> {
    let target_ip = match target_addr.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => panic!("raw XHTTP/2 test uses an IPv4 target"),
    };
    let mut request = Vec::with_capacity(64);
    request.push(0);
    request.extend_from_slice(&parse_uuid(TEST_UUID));
    request.push(0);
    request.push(1);
    request.extend_from_slice(&target_addr.port().to_be_bytes());
    request.push(1);
    request.extend_from_slice(&target_ip.octets());
    request
}

fn parse_uuid(value: &str) -> [u8; 16] {
    let compact = value
        .bytes()
        .filter(|byte| *byte != b'-')
        .collect::<Vec<_>>();
    assert_eq!(compact.len(), 32, "test UUID must contain 32 hex digits");
    let mut parsed = [0u8; 16];
    let (pairs, remainder) = compact.as_chunks::<2>();
    assert!(
        remainder.is_empty(),
        "test UUID must contain complete bytes"
    );
    for (index, pair) in pairs.iter().enumerate() {
        parsed[index] = (hex(pair[0]) << 4) | hex(pair[1]);
    }
    parsed
}

fn hex(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid test UUID hex digit"),
    }
}

fn write_xhttp_config(
    path: &Path,
    port: u16,
    cert_path: &Path,
    key_path: &Path,
    downlink_only: u32,
) {
    write_json(
        path,
        json!({
            "policy": {"levels": {"0": {"downlinkOnly": downlink_only}}},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "tag": "raw-h2-half-close",
                "settings": {
                    "clients": [{"id": TEST_UUID}],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "xhttpSettings": {
                        "path": XHTTP_PATH,
                        "mode": "stream-one",
                        "noGRPCHeader": false,
                        "noSSEHeader": false
                    },
                    "tlsSettings": {
                        "serverName": "localhost",
                        "alpn": ["h2"],
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "finalRules": [{
                        "action": "allow",
                        "network": ["tcp"],
                        "ip": ["127.0.0.0/8"]
                    }]
                }
            }]
        }),
    );
}

fn generate_test_certificate(
    work_dir: &Path,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256)
        .expect("generate raw XHTTP/2 RSA key");
    let cert = rcgen::CertificateParams::new(["localhost".to_string()])
        .expect("build raw XHTTP/2 certificate params")
        .self_signed(&signing_key)
        .expect("generate raw XHTTP/2 test certificate");
    let cert_path = work_dir.join("cert.pem");
    let key_path = work_dir.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).expect("write raw XHTTP/2 certificate");
    std::fs::write(&key_path, signing_key.serialize_pem())
        .expect("write raw XHTTP/2 private key");
    (cert_path, key_path)
}

fn tls_client_config(cert_path: &Path) -> ClientConfig {
    let cert_file = File::open(cert_path).expect("open raw XHTTP/2 certificate");
    let mut roots = RootCertStore::empty();
    for certificate in certs(&mut BufReader::new(cert_file)) {
        roots
            .add(certificate.expect("parse raw XHTTP/2 certificate"))
            .expect("add raw XHTTP/2 certificate root");
    }
    let mut config = ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("default TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    config
}

fn install_rustls_provider() {
    RUSTLS_PROVIDER.call_once(|| {
        let _ = CryptoProvider::install_default(
            rustls::crypto::aws_lc_rs::default_provider(),
        );
    });
}

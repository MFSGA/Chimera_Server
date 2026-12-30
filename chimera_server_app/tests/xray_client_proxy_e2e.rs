#[path = "vless_support/ipv6.rs"]
mod ipv6;
mod tls_test_support;
#[path = "xray_client_proxy_e2e/vless_dynamic.rs"]
mod vless_dynamic;
#[path = "xray_client_proxy_e2e/vless_encryption.rs"]
mod vless_encryption;
#[path = "vless_support/encryption.rs"]
mod vless_fixture;
#[path = "xray_client_proxy_e2e/vless_route.rs"]
mod vless_route;
#[cfg(unix)]
#[path = "xray_client_proxy_e2e/vless_unix_fallback.rs"]
mod vless_unix_fallback;

use std::{
    env,
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Once,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(target_os = "linux")]
use std::collections::HashMap;

use aws_lc_rs::digest::{SHA256, digest};
use prost::Message;
use rustls::{
    ClientConfig as RustlsClientConfig, DigitallySignedStruct, Error as RustlsError,
    SignatureScheme,
    client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    },
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use rustls_pemfile::certs;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener as TokioTcpListener, UdpSocket as TokioUdpSocket},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tonic::{
    Request, Status,
    codegen::http::uri::PathAndQuery,
    transport::{Channel, Endpoint},
};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(50);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const TEST_UUID: &str = "3ac9b383-75a1-431c-8184-106c80eb2273";
const WRONG_TEST_UUID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const REALITY_PRIVATE_KEY: &str = "dnprBfWdJgo5yaGClSaZ12TZW-SiD988YmjDKOhXLKI";
const REALITY_PUBLIC_KEY: &str = "lpaMu0U01fKbRO9mgkSiOArWZz4V0TRW7pR543Pm9Xg";
const REALITY_SHORT_ID: &str = "4ac97aaf8b9b0356";
const REALITY_SERVER_NAME: &str = "www.apple.com";
const HYSTERIA_AUTH: &str = "hysteria-auth-token";
const PATH_USER_DOMAIN_APPLY_POLICY: &str =
    "/chimera.app.userdomain.command.UserDomainAccessService/ApplyPolicy";
static RUSTLS_PROVIDER: Once = Once::new();

#[derive(Debug)]
struct AcceptTestServerCert;

impl ServerCertVerifier for AcceptTestServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

#[derive(Debug)]
struct ChildGuard {
    name: &'static str,
    child: Child,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl ChildGuard {
    fn spawn(
        name: &'static str,
        command: &Path,
        args: &[&str],
        work_dir: &Path,
    ) -> io::Result<Self> {
        Self::spawn_with_env(name, command, args, work_dir, &[])
    }

    fn spawn_with_env(
        name: &'static str,
        command: &Path,
        args: &[&str],
        work_dir: &Path,
        envs: &[(&str, &str)],
    ) -> io::Result<Self> {
        let stdout_path = work_dir.join(format!("{name}.stdout.log"));
        let stderr_path = work_dir.join(format!("{name}.stderr.log"));
        let child = Command::new(command)
            .args(args)
            .envs(envs.iter().copied())
            .stdout(Stdio::from(File::create(&stdout_path)?))
            .stderr(Stdio::from(File::create(&stderr_path)?))
            .spawn()?;
        Ok(Self {
            name,
            child,
            stdout_path,
            stderr_path,
        })
    }

    fn assert_running(&mut self) {
        match self.child.try_wait() {
            Ok(Some(status)) => panic!(
                "{} exited early with {status}; stdout={} stderr={}",
                self.name,
                read_lossy(&self.stdout_path),
                read_lossy(&self.stderr_path)
            ),
            Ok(None) => {}
            Err(err) => panic!("failed to poll {}: {err}", self.name),
        }
    }

    #[cfg(target_os = "linux")]
    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for tcp+reality+vision"]
async fn xray_client_can_proxy_tcp_through_chimera_reality_vision() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("reality-vision");
    let echo_addr = start_tcp_echo_server();
    let udp_echo = start_udp_echo_server().await;
    let domain_echo_addr = start_tcp_echo_server_v6();
    let tls_echo_addr = start_tls_echo_server().await;
    let reality_dest_addr = start_tls13_dest().await;
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();

    let chimera_config_path = work_dir.join("chimera-reality-vision.json");
    let xray_config_path = work_dir.join("xray-reality-vision-client.json");
    let mut loopback_rules = vec![
        json!({"action":"allow","network":"udp","port":udp_echo.port(),"ip":"127.0.0.1/32"}),
        json!({
            "action": "allow",
            "network": "tcp",
            "port": echo_addr.port(),
            "ip": "127.0.0.1/32"
        }),
        json!({
            "action": "allow",
            "network": "tcp",
            "port": tls_echo_addr.port(),
            "ip": "127.0.0.1/32"
        }),
    ];
    if let Some(domain_echo_addr) = domain_echo_addr {
        loopback_rules.push(json!({
            "action": "allow",
            "network": "tcp",
            "port": domain_echo_addr.port(),
            "ip": "::1/128"
        }));
    }

    // Do not rely on the host's localhost entry matching a v6-only listener.
    write_json(
        &chimera_config_path,
        json!({
            "dns": {"hosts": {
                "vision-v4.example.test": "127.0.0.1",
                "vision-v6.example.test": "::1"
            }},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-reality-vision",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "flow": "xtls-rprx-vision",
                        "email": "vision@example.test"
                    }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "dest": format!("127.0.0.1:{}", reality_dest_addr.port()),
                        "serverNames": [REALITY_SERVER_NAME],
                        "privateKey": REALITY_PRIVATE_KEY,
                        "shortIds": [REALITY_SHORT_ID],
                        "maxTimeDiff": 0
                    }
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"finalRules": loopback_rules}
            }]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "tag": "socks-in",
                "settings": {"auth": "noauth","udp": true}
            }],
            "outbounds": [{
                "tag": "to-chimera",
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none",
                    "flow": "xtls-rprx-vision"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": REALITY_SERVER_NAME,
                        "fingerprint": "chrome",
                        "publicKey": REALITY_PUBLIC_KEY,
                        "shortId": REALITY_SHORT_ID
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)));
    xray.assert_running();

    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    assert_socks5_echo(socks_addr, echo_addr, b"reality-vision through xray client");
    assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(64 * 1024));
    assert_socks5_domain_echo(
        socks_addr,
        "vision-v4.example.test",
        echo_addr.port(),
        b"reality-vision IPv4 domain target",
    );
    if let Some(domain_echo_addr) = domain_echo_addr {
        assert_socks5_echo(
            socks_addr,
            domain_echo_addr,
            b"reality-vision IPv6 literal",
        );
        assert_socks5_domain_echo(
            socks_addr,
            "vision-v6.example.test",
            domain_echo_addr.port(),
            b"reality-vision IPv6 domain target",
        );
    }
    assert_tls_echo_through_socks(
        socks_addr,
        tls_echo_addr,
        b"real tls application data through reality vision",
    )
    .await;
    assert_socks5_udp_sequence(socks_addr, udp_echo, 16).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and verifies unauthenticated VLESS fallback replay"]
async fn unauthenticated_plain_tcp_reaches_vless_fallback() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-fallback");
    let default_fallback_addr = start_tcp_marker_echo_server(b"default:");
    let path_fallback_addr = start_tcp_marker_echo_server(b"path:");
    let proxy_v1_addr = start_proxy_protocol_marker_echo_server(1, b"proxy-v1:");
    let proxy_v2_addr = start_proxy_protocol_marker_echo_server(2, b"proxy-v2:");
    let chimera_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera-vless-fallback.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-fallback",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "email": "fallback@example.test"
                    }],
                    "decryption": "none",
                    "fallbacks": [{
                        "dest": default_fallback_addr.to_string()
                    }, {
                        "path": "/fallback",
                        "dest": path_fallback_addr.to_string()
                    }, {
                        "path": "/ab",
                        "dest": path_fallback_addr.to_string()
                    }, {
                        "path": "/proxy-v1",
                        "dest": proxy_v1_addr.to_string(),
                        "xver": 1
                    }, {
                        "path": "/proxy-v2",
                        "dest": proxy_v2_addr.to_string(),
                        "xver": 2
                    }]
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom"
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    let chimera_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port));
    wait_for_tcp(chimera_addr);
    chimera.assert_running();

    // An unauthenticated peer that sends a short, non-VLESS first
    // flight must receive the fallback response without a half-close.
    let mut short = TcpStream::connect(chimera_addr).unwrap();
    short.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    short.write_all(b"ping").unwrap();
    let mut echo = [0; 12];
    short.read_exact(&mut echo).expect("short fallback");
    assert_eq!(&echo, b"default:ping");
    drop(short);

    for (path, marker) in [
        ("/fallback?query=1", b"path:".as_slice()),
        ("/ab", b"path:".as_slice()),
        ("/proxy-v1", b"proxy-v1:".as_slice()),
        ("/proxy-v2", b"proxy-v2:".as_slice()),
        ("/other", b"default:".as_slice()),
    ] {
        let payload = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let mut stream =
            TcpStream::connect(chimera_addr).expect("connect VLESS fallback");
        stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .expect("set fallback read timeout");
        stream
            .write_all(payload.as_bytes())
            .expect("write fallback payload");
        let mut response = vec![0u8; marker.len() + payload.len()];
        stream
            .read_exact(&mut response)
            .expect("read fallback marker and replay response");
        let mut expected = marker.to_vec();
        expected.extend_from_slice(payload.as_bytes());
        assert_eq!(response, expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and verifies TLS Vision VLESS fallback replay"]
async fn unauthenticated_tls_payload_reaches_vless_vision_fallback() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-tls-vision-fallback");
    let default_fallback_addr = start_tcp_marker_echo_server(b"default:");
    let name_fallback_addr = start_tcp_marker_echo_server(b"name:");
    let alpn_fallback_addr = start_tcp_marker_echo_server(b"alpn:");
    let path_fallback_addr = start_tcp_marker_echo_server(b"path:");
    let global_path = start_tcp_marker_echo_server(b"global:");
    let inherited_path = start_tcp_marker_echo_server(b"inherited:");
    let chimera_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let chimera_config_path =
        work_dir.join("chimera-vless-tls-vision-fallback.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-tls-vision-fallback",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "email": "vision-fallback@example.test",
                        "flow": "xtls-rprx-vision"
                    }],
                    "decryption": "none",
                    "fallbacks": [{
                        "dest": default_fallback_addr.to_string()
                    }, {
                        "name": "localhost",
                        "dest": name_fallback_addr.to_string()
                    }, {
                        "name": "localhost",
                        "alpn": "h2",
                        "dest": alpn_fallback_addr.to_string()
                    }, {
                        "name": "localhost",
                        "alpn": "h2",
                        "path": "/vision-fallback",
                        "dest": path_fallback_addr.to_string()
                    }, {
                        "alpn": "h2",
                        "path": "/global",
                        "dest": global_path.to_string()
                    }, {
                        "name": "localhost",
                        "path": "/inherited",
                        "dest": inherited_path.to_string()
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "alpn": ["h2", "http/1.1"],
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom"
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    let chimera_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port));
    wait_for_tcp(chimera_addr);
    chimera.assert_running();

    for (server_name, use_h2, path, marker) in [
        (
            "localhost",
            true,
            "/vision-fallback?query=1",
            b"path:".as_slice(),
        ),
        ("localhost", true, "/other", b"alpn:".as_slice()),
        ("localhost", true, "/inherited", b"inherited:".as_slice()),
        ("localhost", true, "/global", b"global:".as_slice()),
        ("sub.localhost", true, "/global", b"global:".as_slice()),
        ("localhost", false, "/other", b"name:".as_slice()),
        ("other.test", false, "/other", b"default:".as_slice()),
    ] {
        let mut client_config = tls_test_client_config();
        if use_h2 {
            client_config.alpn_protocols = vec![b"h2".to_vec()];
        }
        let connector = TlsConnector::from(Arc::new(client_config));
        let tcp = tokio::net::TcpStream::connect(chimera_addr)
            .await
            .expect("connect TLS VLESS fallback");
        let server_name = ServerName::try_from(server_name).unwrap();
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .expect("establish outer TLS");
        let payload = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        tls.write_all(payload.as_bytes())
            .await
            .expect("write fallback request");
        tls.flush().await.expect("flush fallback request");
        let mut response = vec![0u8; marker.len() + payload.len()];
        tls.read_exact(&mut response)
            .await
            .expect("read TLS fallback marker and replay response");
        let mut expected = marker.to_vec();
        expected.extend_from_slice(payload.as_bytes());
        assert_eq!(response, expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and verifies Trojan TLS fallback selection"]
async fn unauthenticated_tls_payload_reaches_trojan_fallback_rules() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("trojan-tls-fallback");
    let default_addr = start_tcp_marker_echo_server(b"default:");
    let name_addr = start_tcp_marker_echo_server(b"name:");
    let alpn_addr = start_proxy_protocol_marker_echo_server(1, b"alpn-v1:");
    let path_addr = start_proxy_protocol_marker_echo_server(2, b"path-v2:");
    let chimera_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let config_path = work_dir.join("chimera-trojan-tls-fallback.json");

    write_json(
        &config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "trojan",
                "tag": "chimera-trojan-tls-fallback",
                "settings": {
                    "clients": [{
                        "password": "trojan-fallback-password",
                        "email": "trojan-fallback@example.test"
                    }],
                    "fallbacks": [{
                        "dest": default_addr.to_string()
                    }, {
                        "name": "localhost",
                        "dest": name_addr.to_string()
                    }, {
                        "name": "localhost",
                        "alpn": "h2",
                        "dest": alpn_addr.to_string(),
                        "xver": 1
                    }, {
                        "name": "localhost",
                        "alpn": "h2",
                        "path": "/trojan-fallback",
                        "dest": path_addr.to_string(),
                        "xver": 2
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "alpn": ["h2", "http/1.1"],
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom"
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &config_path);
    let chimera_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port));
    wait_for_tcp(chimera_addr);
    chimera.assert_running();

    for (server_name, use_h2, path, marker) in [
        (
            "localhost",
            true,
            "/trojan-fallback?query=1",
            b"path-v2:".as_slice(),
        ),
        ("localhost", true, "/other", b"alpn-v1:".as_slice()),
        ("localhost", false, "/other", b"name:".as_slice()),
        ("other.test", false, "/other", b"default:".as_slice()),
    ] {
        let mut client_config = tls_test_client_config();
        if use_h2 {
            client_config.alpn_protocols = vec![b"h2".to_vec()];
        }
        let connector = TlsConnector::from(Arc::new(client_config));
        let tcp = tokio::net::TcpStream::connect(chimera_addr)
            .await
            .expect("connect Trojan TLS fallback");
        let server_name = ServerName::try_from(server_name).unwrap();
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .expect("establish Trojan outer TLS");
        let payload = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        tls.write_all(payload.as_bytes())
            .await
            .expect("write Trojan fallback request");
        tls.flush().await.expect("flush Trojan fallback request");
        let mut response = vec![0u8; marker.len() + payload.len()];
        tls.read_exact(&mut response)
            .await
            .expect("read Trojan fallback marker and replay response");
        let mut expected = marker.to_vec();
        expected.extend_from_slice(payload.as_bytes());
        assert_eq!(response, expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for tcp+tls+vision"]
async fn xray_client_can_proxy_tcp_through_chimera_tls_vision() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("tls-vision");
    let echo_addr = start_tcp_echo_server();
    let udp_echo = start_udp_echo_server().await;
    let tls_echo_addr = start_tls_echo_server().await;
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);

    let chimera_config_path = work_dir.join("chimera-tls-vision.json");
    let xray_config_path = work_dir.join("xray-tls-vision-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-tls-vision",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "flow": "xtls-rprx-vision",
                        "email": "tls-vision@example.test"
                    }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "outbounds": [loopback_freedom_outbound([("tcp",echo_addr.port()),("tcp",tls_echo_addr.port()),("udp",udp_echo.port())])]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "tag": "socks-in",
                "settings": {"auth": "noauth","udp": true}
            }],
            "outbounds": [{
                "tag": "to-chimera",
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none",
                    "flow": "xtls-rprx-vision"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)));
    xray.assert_running();

    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    assert_socks5_echo(socks_addr, echo_addr, b"tls-vision through xray client");
    assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(64 * 1024));
    assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(1024 * 1024));
    assert_tls_echo_through_socks(
        socks_addr,
        tls_echo_addr,
        b"real tls application data through tls vision direct",
    )
    .await;
    assert_socks5_udp_sequence(socks_addr, udp_echo, 16).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client with wrong VLESS UUID over tcp+tls+vision"]
async fn xray_client_with_wrong_uuid_cannot_proxy_through_chimera_tls_vision() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("tls-vision-wrong-uuid");
    let (echo_addr, target_accepts) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let valid_socks_port = loop {
        let port = free_localhost_port();
        if port != xray_socks_port
            && port != chimera_port
            && port != echo_addr.port()
        {
            break port;
        }
    };
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);
    let chimera_config_path = work_dir.join("chimera-tls-vision-wrong-uuid.json");
    let xray_config_path = work_dir.join("xray-tls-vision-wrong-uuid-client.json");
    let valid_config_path = work_dir.join("xray-tls-vision-valid-uuid-client.json");
    let valid_work_dir = work_dir.join("valid-client");
    fs::create_dir_all(&valid_work_dir).expect("create valid client log directory");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-tls-vision-wrong-uuid",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "flow": "xtls-rprx-vision",
                        "email": "tls-vision@example.test"
                    }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])]
        }),
    );
    let mut xray_config = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": xray_socks_port,
            "protocol": "socks",
            "tag": "socks-in",
            "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "tag": "to-chimera",
            "protocol": "vless",
            "settings": {
                "address": "127.0.0.1",
                "port": chimera_port,
                "id": WRONG_TEST_UUID,
                "encryption": "none",
                "flow": "xtls-rprx-vision"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "localhost",
                    "pinnedPeerCertSha256": pinned_peer_cert_sha256
                }
            }
        }]
    });
    write_json(&xray_config_path, xray_config.clone());
    xray_config["inbounds"][0]["port"] = json!(valid_socks_port);
    xray_config["outbounds"][0]["settings"]["id"] = json!(TEST_UUID);
    write_json(&valid_config_path, xray_config);

    let mut chimera = start_chimera_with_env(
        &workspace,
        &work_dir,
        &chimera_config_path,
        &[("RUST_LOG", "error")],
    );
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)));
    xray.assert_running();

    let mut valid_xray = start_xray(&workspace, &valid_work_dir, &valid_config_path);
    let valid_socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, valid_socks_port));
    wait_for_tcp(valid_socks_addr);
    valid_xray.assert_running();
    assert_socks5_echo(
        valid_socks_addr,
        echo_addr,
        b"valid UUID through TLS Vision",
    );
    wait_for_counter(&target_accepts, 1);

    assert_socks5_echo_does_not_succeed(
        SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)),
        echo_addr,
    );
    let deadline = Instant::now() + IO_TIMEOUT;
    while !read_lossy(&chimera.stderr_path).contains("invalid VLESS user id") {
        assert!(
            Instant::now() < deadline,
            "Chimera must report the VLESS authentication rejection"
        );
        thread::sleep(CONNECT_RETRY_INTERVAL);
    }
    assert_eq!(
        target_accepts.load(Ordering::SeqCst),
        1,
        "wrong VLESS UUID must be rejected before Chimera dials the requested target"
    );
    chimera.assert_running();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera, sends truncated VLESS requests across TLS Vision header boundaries, then verifies Xray recovery"]
async fn truncated_vless_request_over_tls_vision_does_not_dial_target() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("tls-vision-truncated-request");
    let (echo_addr, target_accepts) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);
    let chimera_config_path =
        work_dir.join("chimera-tls-vision-truncated-request.json");
    let xray_config_path = work_dir.join("xray-tls-vision-recovery-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-tls-vision-truncated-request",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "flow": "xtls-rprx-vision",
                        "email": "tls-vision@example.test"
                    }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "tag": "socks-in",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "tag": "to-chimera",
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none",
                    "flow": "xtls-rprx-vision"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    let chimera_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port));
    wait_for_tcp(chimera_addr);
    chimera.assert_running();

    let authenticated_prefix = [
        0x00, 0x3a, 0xc9, 0xb3, 0x83, 0x75, 0xa1, 0x43, 0x1c, 0x81, 0x84, 0x10,
        0x6c, 0x80, 0xeb, 0x22, 0x73,
    ];
    let vision_addon = b"\x0a\x10xtls-rprx-vision";
    let truncated_requests = [
        ("before addon length", authenticated_prefix.to_vec()),
        (
            "inside addon payload",
            [
                authenticated_prefix.as_slice(),
                &[vision_addon.len() as u8],
                &vision_addon[..5],
            ]
            .concat(),
        ),
        (
            "before command",
            [
                authenticated_prefix.as_slice(),
                &[vision_addon.len() as u8],
                vision_addon,
            ]
            .concat(),
        ),
        (
            "inside address",
            [
                authenticated_prefix.as_slice(),
                &[vision_addon.len() as u8],
                vision_addon,
                &[0x01, 0x00, 0x50, 0x01, 127, 0],
            ]
            .concat(),
        ),
    ];

    for (boundary, request) in truncated_requests {
        let connector = TlsConnector::from(Arc::new(tls_test_client_config()));
        let tcp = tokio::net::TcpStream::connect(chimera_addr)
            .await
            .unwrap_or_else(|error| {
                panic!("connect truncated VLESS TLS client at {boundary}: {error}")
            });
        let server_name =
            ServerName::try_from("localhost").expect("valid TLS server name");
        let mut tls =
            connector
                .connect(server_name, tcp)
                .await
                .unwrap_or_else(|error| {
                    panic!("complete TLS handshake at {boundary}: {error}")
                });
        tls.write_all(&request).await.unwrap_or_else(|error| {
            panic!("write truncated VLESS request at {boundary}: {error}")
        });
        tls.shutdown().await.unwrap_or_else(|error| {
            panic!("truncate VLESS request at {boundary}: {error}")
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            target_accepts.load(Ordering::SeqCst),
            0,
            "truncated VLESS request at {boundary} must fail before Chimera dials the requested target"
        );
        chimera.assert_running();
    }

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)));
    xray.assert_running();
    assert_socks5_echo(
        SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)),
        echo_addr,
        b"valid TLS Vision request after truncated peer",
    );
    assert_eq!(
        target_accepts.load(Ordering::SeqCst),
        1,
        "only the valid recovery request should reach the target"
    );
    chimera.assert_running();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and a plain TLS client for REALITY fallback"]
async fn plain_tls_client_falls_back_to_reality_dest_on_sni_mismatch() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("reality-fallback-sni");
    let reality_dest_addr = start_tls13_dest().await;
    let chimera_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera-reality-fallback-sni.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-reality-fallback-sni",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "email": "fallback@example.test"
                    }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "dest": format!("127.0.0.1:{}", reality_dest_addr.port()),
                        "serverNames": [REALITY_SERVER_NAME],
                        "privateKey": REALITY_PRIVATE_KEY,
                        "shortIds": [REALITY_SHORT_ID],
                        "maxTimeDiff": 0
                    }
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom"
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();

    assert_tls_handshake_to_localhost(
        &workspace,
        SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client with wrong REALITY shortId"]
async fn xray_client_with_wrong_reality_short_id_falls_back_to_dest() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("reality-fallback-shortid");
    let (reality_dest_addr, dest_accepts) = start_tls13_dest_with_counter().await;
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera-reality-fallback-shortid.json");
    let xray_config_path = work_dir.join("xray-reality-wrong-shortid-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-reality-fallback-shortid",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "email": "fallback-shortid@example.test"
                    }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "dest": format!("127.0.0.1:{}", reality_dest_addr.port()),
                        "serverNames": [REALITY_SERVER_NAME],
                        "privateKey": REALITY_PRIVATE_KEY,
                        "shortIds": [REALITY_SHORT_ID],
                        "maxTimeDiff": 0
                    }
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom"
            }]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "tag": "socks-in",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "tag": "to-chimera",
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": REALITY_SERVER_NAME,
                        "fingerprint": "chrome",
                        "publicKey": REALITY_PUBLIC_KEY,
                        "shortId": "1111111111111111"
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)));
    xray.assert_running();

    assert_socks5_echo_does_not_succeed(
        SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port())),
    );
    wait_for_counter(&dest_accepts, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client with wrong REALITY SNI"]
async fn xray_client_with_wrong_reality_sni_falls_back_to_dest() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("reality-fallback-sni-xray");
    let (reality_dest_addr, dest_accepts) = start_tls13_dest_with_counter().await;
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path =
        work_dir.join("chimera-reality-fallback-sni-xray.json");
    let xray_config_path = work_dir.join("xray-reality-wrong-sni-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-reality-fallback-sni-xray",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "email": "fallback-sni@example.test"
                    }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "dest": format!("127.0.0.1:{}", reality_dest_addr.port()),
                        "serverNames": [REALITY_SERVER_NAME],
                        "privateKey": REALITY_PRIVATE_KEY,
                        "shortIds": [REALITY_SHORT_ID],
                        "maxTimeDiff": 0
                    }
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom"
            }]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "tag": "socks-in",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "tag": "to-chimera",
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "wrong.example.test",
                        "fingerprint": "chrome",
                        "publicKey": REALITY_PUBLIC_KEY,
                        "shortId": REALITY_SHORT_ID
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)));
    xray.assert_running();

    assert_socks5_echo_does_not_succeed(
        SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port())),
    );
    wait_for_counter(&dest_accepts, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera HTTP and Mixed inbounds"]
async fn http_and_mixed_inbounds_proxy_tcp() {
    let workspace = workspace_root();
    let echo_addr = start_tcp_echo_server();
    let (absolute_target, absolute_request) = start_http_capture_server();
    let (transparent_target, transparent_request) = start_http_capture_server();

    let http_work_dir = create_test_dir("http-inbound");
    let http_port = free_localhost_port();
    let transparent_http_port = free_localhost_port();
    let http_config_path = http_work_dir.join("chimera-http.json");
    write_json(
        &http_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": http_port,
                "protocol": "http",
                "tag": "http-in",
                "settings": {
                    "accounts": [{
                        "user": "alice",
                        "pass": "secret"
                    }]
                }
            }, {
                "listen": "127.0.0.1",
                "port": transparent_http_port,
                "protocol": "http",
                "tag": "http-transparent-in",
                "settings": {
                    "allowTransparent": true
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom"
            }]
        }),
    );
    let mut http = start_chimera(&workspace, &http_work_dir, &http_config_path);
    let http_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, http_port));
    let transparent_http_addr =
        SocketAddr::from((Ipv4Addr::LOCALHOST, transparent_http_port));
    wait_for_tcp(http_addr);
    wait_for_tcp(transparent_http_addr);
    http.assert_running();
    assert_http_connect_echo(
        http_addr,
        echo_addr,
        Some("YWxpY2U6c2VjcmV0"),
        b"HTTP CONNECT through Chimera",
    );
    assert_http_forward_response(
        http_addr,
        &format!(
            "GET http://{absolute_target}/absolute?q=1 HTTP/1.1\r\n\
             Host: {absolute_target}\r\n\
             Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\
             Proxy-Connection: keep-alive\r\n\r\n"
        ),
    );
    let absolute_request = absolute_request
        .recv_timeout(IO_TIMEOUT)
        .expect("capture absolute-form forwarded request");
    assert!(absolute_request.starts_with("GET /absolute?q=1 HTTP/1.1\r\n"));
    assert!(!absolute_request.to_ascii_lowercase().contains("proxy-"));
    assert!(absolute_request.contains("Connection: close\r\n"));

    assert_http_forward_response(
        transparent_http_addr,
        &format!("GET /transparent HTTP/1.1\r\nHost: {transparent_target}\r\n\r\n"),
    );
    let transparent_request = transparent_request
        .recv_timeout(IO_TIMEOUT)
        .expect("capture transparent forwarded request");
    assert!(transparent_request.starts_with("GET /transparent HTTP/1.1\r\n"));
    assert!(
        transparent_request.contains(&format!("Host: {transparent_target}\r\n"))
    );
    drop(http);

    let mixed_work_dir = create_test_dir("mixed-inbound");
    let mixed_port = free_localhost_port();
    let mixed_config_path = mixed_work_dir.join("chimera-mixed.json");
    write_json(
        &mixed_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": mixed_port,
                "protocol": "mixed",
                "tag": "mixed-in",
                "settings": {
                    "auth": "noauth",
                    "udp": false
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom"
            }]
        }),
    );
    let mut mixed = start_chimera(&workspace, &mixed_work_dir, &mixed_config_path);
    let mixed_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, mixed_port));
    wait_for_tcp(mixed_addr);
    mixed.assert_running();
    assert_http_connect_echo(
        mixed_addr,
        echo_addr,
        None,
        b"HTTP through mixed inbound",
    );
    assert_socks5_echo(mixed_addr, echo_addr, b"SOCKS5 through mixed inbound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera HTTP inbound and ./xray as client"]
async fn xray_client_can_proxy_tcp_through_chimera_http() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("http-xray-client");
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let bad_xray_socks_port = free_localhost_port();

    let chimera_config_path = work_dir.join("chimera-http.json");
    let xray_config_path = work_dir.join("xray-http-client.json");
    let bad_xray_config_path = work_dir.join("xray-http-client-bad-auth.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "http",
                "tag": "chimera-http",
                "settings": {
                    "accounts": [{
                        "user": "alice",
                        "pass": "secret"
                    }]
                },
                "streamSettings": {
                    "network": "tcp"
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom"
            }]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "tag": "socks-in",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "tag": "to-chimera",
                "protocol": "http",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "user": "alice",
                    "pass": "secret"
                }
            }]
        }),
    );
    write_json(
        &bad_xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": bad_xray_socks_port,
                "protocol": "socks",
                "tag": "socks-in",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "tag": "to-chimera",
                "protocol": "http",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "user": "alice",
                    "pass": "wrong-password"
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)));
    xray.assert_running();

    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    assert_socks5_echo(socks_addr, echo_addr, b"HTTP CONNECT through Xray client");
    drop(xray);

    let mut bad_xray = start_xray(&workspace, &work_dir, &bad_xray_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, bad_xray_socks_port)));
    bad_xray.assert_running();
    assert_socks5_echo_does_not_succeed(
        SocketAddr::from((Ipv4Addr::LOCALHOST, bad_xray_socks_port)),
        echo_addr,
    );
    chimera.assert_running();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray for legacy Shadowsocks AEAD TCP"]
async fn xray_client_can_proxy_tcp_through_chimera_shadowsocks() {
    let workspace = workspace_root();
    let echo_addr = start_tcp_echo_server();
    let udp_echo_addr = start_udp_echo_server().await;

    for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
        let work_dir = create_test_dir(&format!("shadowsocks-{method}"));
        let chimera_port = free_localhost_port();
        let xray_socks_port = free_localhost_port();
        let chimera_config_path = work_dir.join("chimera-shadowsocks.json");
        let xray_config_path = work_dir.join("xray-shadowsocks-client.json");

        write_json(
            &chimera_config_path,
            json!({
                "inbounds": [{
                    "listen": "127.0.0.1",
                    "port": chimera_port,
                    "protocol": "shadowsocks",
                    "tag": format!("chimera-ss-{method}"),
                    "settings": {
                        "method": method,
                        "password": "chimera-shadow-password",
                        "email": format!("{method}@example.test"),
                        "network": "tcp,udp"
                    }
                }],
                "outbounds": [loopback_freedom_outbound([
                    ("tcp", echo_addr.port()),
                    ("udp", udp_echo_addr.port()),
                ])]
            }),
        );
        write_json(
            &xray_config_path,
            json!({
                "log": {"loglevel": "warning"},
                "inbounds": [{
                    "listen": "127.0.0.1",
                    "port": xray_socks_port,
                    "protocol": "socks",
                    "tag": "socks-in",
                    "settings": {"auth": "noauth", "udp": true}
                }],
                "outbounds": [{
                    "tag": "to-chimera",
                    "protocol": "shadowsocks",
                    "settings": xray_shadowsocks_settings(
                        chimera_port, method, "chimera-shadow-password"
                    ),
                    "streamSettings": {
                        "network": "tcp",
                        "security": "none"
                    }
                }]
            }),
        );

        let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
        wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
        chimera.assert_running();
        let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
        wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)));
        xray.assert_running();

        let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
        assert_socks5_echo(
            socks_addr,
            echo_addr,
            format!("Shadowsocks {method} through Xray").as_bytes(),
        );
        assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(64 * 1024));
        assert_socks5_udp_echo(
            socks_addr,
            udp_echo_addr,
            format!("Shadowsocks UDP {method}").as_bytes(),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts one multi-user Chimera Shadowsocks inbound and two Xray clients"]
async fn xray_clients_can_use_multiple_legacy_shadowsocks_users() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("shadowsocks-multi-user");
    let echo_addr = start_tcp_echo_server();
    let udp_echo_addr = start_udp_echo_server().await;
    let chimera_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera-shadowsocks-multi.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "shadowsocks",
                "tag": "chimera-ss-multi",
                "settings": {
                    "clients": [{
                        "method": "aes-128-gcm",
                        "password": "multi-user-aes-password",
                        "email": "aes-user@example.test"
                    }, {
                        "method": "chacha20-ietf-poly1305",
                        "password": "multi-user-chacha-password",
                        "email": "chacha-user@example.test"
                    }],
                    "network": "tcp,udp"
                }
            }],
            "outbounds": [loopback_freedom_outbound([
                ("tcp", echo_addr.port()),
                ("udp", udp_echo_addr.port()),
            ])]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();

    for (method, password) in [
        ("aes-128-gcm", "multi-user-aes-password"),
        ("chacha20-ietf-poly1305", "multi-user-chacha-password"),
    ] {
        let client_dir = create_test_dir(&format!("ss-multi-client-{method}"));
        let xray_socks_port = free_localhost_port();
        let xray_config_path = client_dir.join("xray-client.json");
        write_json(
            &xray_config_path,
            json!({
                "log": {"loglevel": "warning"},
                "inbounds": [{
                    "listen": "127.0.0.1",
                    "port": xray_socks_port,
                    "protocol": "socks",
                    "tag": "socks-in",
                    "settings": {"auth": "noauth", "udp": true}
                }],
                "outbounds": [{
                    "tag": "to-chimera",
                    "protocol": "shadowsocks",
                    "settings": xray_shadowsocks_settings(
                        chimera_port, method, password
                    )
                }]
            }),
        );

        let mut xray = start_xray(&workspace, &client_dir, &xray_config_path);
        let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
        wait_for_tcp(socks_addr);
        xray.assert_running();
        assert_socks5_echo(
            socks_addr,
            echo_addr,
            format!("multi-user {method}").as_bytes(),
        );
        assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(64 * 1024));
        assert_socks5_udp_echo(
            socks_addr,
            udp_echo_addr,
            format!("multi-user UDP {method}").as_bytes(),
        )
        .await;
        drop(xray);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts one multi-user Shadowsocks 2022 EIH inbound and two Xray clients"]
async fn xray_clients_can_use_shadowsocks_2022_eih_users() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("shadowsocks-2022-eih");
    let echo_addr = start_tcp_echo_server();
    let udp_echo_addr = start_udp_echo_server().await;
    let chimera_port = free_localhost_port();
    let server_psk = "AAECAwQFBgcICQoLDA0ODw==";
    let users = [
        ("EBESExQVFhcYGRobHB0eHw==", "eih-a@example.test"),
        ("ICEiIyQlJicoKSorLC0uLw==", "eih-b@example.test"),
    ];
    let chimera_config_path = work_dir.join("chimera-shadowsocks-eih.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "shadowsocks",
                "tag": "chimera-ss-2022-eih",
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "password": server_psk,
                    "clients": users
                        .iter()
                        .map(|(password, email)| json!({
                            "password": password,
                            "email": email
                        }))
                        .collect::<Vec<_>>(),
                    "network": "tcp,udp"
                }
            }],
            "outbounds": [loopback_freedom_outbound([
                ("tcp", echo_addr.port()),
                ("udp", udp_echo_addr.port()),
            ])]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();

    for (index, (user_psk, _email)) in users.iter().enumerate() {
        let client_dir = create_test_dir(&format!("ss-2022-eih-client-{index}"));
        let xray_socks_port = free_localhost_port();
        let xray_config_path = client_dir.join("xray-client.json");
        write_json(
            &xray_config_path,
            json!({
                "log": {"loglevel": "warning"},
                "inbounds": [{
                    "listen": "127.0.0.1",
                    "port": xray_socks_port,
                    "protocol": "socks",
                    "tag": "socks-in",
                    "settings": {"auth": "noauth", "udp": true}
                }],
                "outbounds": [{
                    "tag": "to-chimera",
                    "protocol": "shadowsocks",
                    "settings": xray_shadowsocks_settings(
                        chimera_port, "2022-blake3-aes-128-gcm", &format!("{server_psk}:{user_psk}")
                    )
                }]
            }),
        );

        let mut xray = start_xray(&workspace, &client_dir, &xray_config_path);
        let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
        wait_for_tcp(socks_addr);
        xray.assert_running();
        assert_socks5_echo(
            socks_addr,
            echo_addr,
            format!("EIH TCP user {index}").as_bytes(),
        );
        assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(64 * 1024));
        assert_socks5_udp_echo(
            socks_addr,
            udp_echo_addr,
            format!("EIH UDP user {index}").as_bytes(),
        )
        .await;
        drop(xray);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray for Shadowsocks 2022 TCP and AES UDP"]
async fn xray_client_can_proxy_tcp_and_aes_udp_through_chimera_shadowsocks_2022() {
    let workspace = workspace_root();
    let echo_addr = start_tcp_echo_server();
    let udp_echo_addr = start_udp_echo_server().await;

    for (method, key) in [
        ("2022-blake3-aes-128-gcm", "AAECAwQFBgcICQoLDA0ODw=="),
        (
            "2022-blake3-aes-256-gcm",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        (
            "2022-blake3-chacha20-poly1305",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
    ] {
        let supports_udp = true;
        let network = "tcp,udp";
        let work_dir = create_test_dir(&format!("shadowsocks-2022-{method}"));
        let chimera_port = free_localhost_port();
        let xray_socks_port = free_localhost_port();
        let chimera_config_path = work_dir.join("chimera-shadowsocks-2022.json");
        let xray_config_path = work_dir.join("xray-shadowsocks-2022-client.json");

        write_json(
            &chimera_config_path,
            json!({
                "inbounds": [{
                    "listen": "127.0.0.1",
                    "port": chimera_port,
                    "protocol": "shadowsocks",
                    "tag": format!("chimera-ss-2022-{method}"),
                    "settings": {
                        "method": method,
                        "password": key,
                        "email": format!("{method}@example.test"),
                        "network": network
                    }
                }],
                "outbounds": [loopback_freedom_outbound([
                    ("tcp", echo_addr.port()),
                    ("udp", udp_echo_addr.port()),
                ])]
            }),
        );
        write_json(
            &xray_config_path,
            json!({
                "log": {"loglevel": "warning"},
                "inbounds": [{
                    "listen": "127.0.0.1",
                    "port": xray_socks_port,
                    "protocol": "socks",
                    "tag": "socks-in",
                    "settings": {"auth": "noauth", "udp": true}
                }],
                "outbounds": [{
                    "tag": "to-chimera",
                    "protocol": "shadowsocks",
                    "settings": xray_shadowsocks_settings(
                        chimera_port, method, key
                    ),
                    "streamSettings": {
                        "network": "tcp",
                        "security": "none"
                    }
                }]
            }),
        );

        let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
        wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
        chimera.assert_running();
        let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
        wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)));
        xray.assert_running();

        let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
        assert_socks5_echo(
            socks_addr,
            echo_addr,
            format!("Shadowsocks 2022 {method} through Xray").as_bytes(),
        );
        assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(64 * 1024));
        if supports_udp {
            assert_socks5_udp_echo(
                socks_addr,
                udp_echo_addr,
                format!("Shadowsocks 2022 UDP {method}").as_bytes(),
            )
            .await;
        }
    }
}

#[derive(Clone, Copy)]
enum VlessTransportCase {
    Tcp,
    WebSocket,
    WebSocketTls,
}

impl VlessTransportCase {
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp-none",
            Self::WebSocket => "ws-none",
            Self::WebSocketTls => "ws-tls",
        }
    }
}

async fn run_xray_client_vless_transport_case(
    case: VlessTransportCase,
    multiplex: bool,
) {
    let workspace = workspace_root();
    let work_dir = create_test_dir(&format!(
        "vless-{}",
        if multiplex {
            "tcp-multiplex"
        } else {
            case.name()
        }
    ));
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");

    let (chimera_stream, xray_stream) = match case {
        VlessTransportCase::Tcp => (
            json!({"network": "tcp", "security": "none"}),
            json!({"network": "tcp", "security": "none"}),
        ),
        VlessTransportCase::WebSocket => (
            json!({
                "network": "ws",
                "security": "none",
                "wsSettings": {"host": "localhost", "path": "/vless-ws"}
            }),
            json!({
                "network": "ws",
                "security": "none",
                "wsSettings": {"host": "localhost", "path": "/vless-ws"}
            }),
        ),
        VlessTransportCase::WebSocketTls => {
            let (cert_path, key_path) = generate_test_certificate(&work_dir);
            let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);
            (
                json!({
                    "network": "ws",
                    "security": "tls",
                    "wsSettings": {"host": "localhost", "path": "/vless-wss"},
                    "tlsSettings": {
                        "serverName": "localhost",
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }),
                json!({
                    "network": "ws",
                    "security": "tls",
                    "wsSettings": {"host": "localhost", "path": "/vless-wss"},
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256
                    }
                }),
            )
        }
    };

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": format!("chimera-vless-{}", case.name()),
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "vless-transport@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": chimera_stream
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "finalRules": [{
                        "action": "allow",
                        "network": "tcp",
                        "port": echo_addr.port(),
                        "ip": "127.0.0.1/32"
                    }]
                }
            }]
        }),
    );
    let mut client = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": xray_socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "address": "127.0.0.1",
                "port": chimera_port,
                "id": TEST_UUID,
                "encryption": "none"
            },
            "streamSettings": xray_stream
        }]
    });
    if multiplex {
        client["outbounds"][0]["settings"]["multiplex"] =
            json!({"maxInnerConns": 4});
    }
    write_json(&xray_config_path, client);
    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();
    if multiplex {
        tokio::time::timeout(Duration::from_secs(20), async {
            let mut first = connect_socks5_tcp(socks_addr, echo_addr).await;
            let mut second = connect_socks5_tcp(socks_addr, echo_addr).await;
            let a = deterministic_payload(4 * 1024 * 1024);
            let b = vec![0x6d; 128 * 1024];
            async fn round_trip(stream: &mut tokio::net::TcpStream, data: &[u8]) {
                let (mut reader, mut writer) = stream.split();
                let mut result = vec![0; data.len()];
                tokio::try_join!(
                    writer.write_all(data),
                    reader.read_exact(&mut result)
                )
                .expect("multiplex round trip");
                assert!(
                    result == data,
                    "multiplex crossed logical stream boundaries"
                );
            }
            tokio::join!(round_trip(&mut first, &a), round_trip(&mut second, &b));
            drop(first);
            round_trip(&mut second, b"survives sibling closure").await;
        })
        .await
        .expect("independent TCP streams must make progress");
    }
    assert_socks5_echo(
        socks_addr,
        echo_addr,
        format!("VLESS {} through Xray", case.name()).as_bytes(),
    );
    assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(64 * 1024));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for plain VLESS TCP"]
async fn xray_client_can_proxy_tcp_through_chimera_vless_tcp() {
    run_xray_client_vless_transport_case(VlessTransportCase::Tcp, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts a versioned Xray client with VLESS settings.multiplex"]
async fn xray_client_vless_tcp_multiplex() {
    run_xray_client_vless_transport_case(VlessTransportCase::Tcp, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and a versioned Xray client to verify Freedom finalRules"]
async fn xray_client_vless_freedom_final_rules_allow_and_block_tcp_targets() {
    check_vless_freedom_targets("clients", "finalRules");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and a versioned Xray client to verify users and firewall"]
async fn xray_client_vless_users_and_freedom_firewall_allow_and_block_tcp_targets() {
    check_vless_freedom_targets("users", "firewall");
}

fn check_vless_freedom_targets(user_field: &str, rule_field: &str) {
    let workspace = workspace_root();
    let work_dir = create_test_dir(&format!("vless-freedom-{rule_field}"));
    let (allowed_addr, allowed_connections) = start_tcp_echo_server_with_counter();
    let (blocked_addr, blocked_connections) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "vless-final-rules-in",
                "settings": {
                    (user_field): [{"id": TEST_UUID, "email": "final-rules@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    (rule_field): [{
                        "action": "allow",
                        "network": "tcp",
                        "port": allowed_addr.port(),
                        "ip": ["127.0.0.1/32"]
                    }]
                }
            }]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_echo(socks_addr, allowed_addr, b"freedom allowed target");
    assert_eq!(allowed_connections.load(Ordering::SeqCst), 1);
    assert_socks5_echo_does_not_succeed(socks_addr, blocked_addr);
    assert_eq!(blocked_connections.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify per-user domain allow/reject"]
async fn xray_client_domain_access_policy_allows_and_rejects_vless_target() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-domain-access-policy");
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = echo_addr.ip().to_string();

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-domain-access",
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "domain-access@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])],
            "dns": {
                "hosts": {
                    "allowed.example": echo_ip,
                    "blocked.example": echo_ip
                }
            },
            "userDomainAccess": signed_vless_domain_access_policy(
                TEST_UUID,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "dns": {
                "hosts": {
                    "allowed.example": echo_ip,
                    "blocked.example": echo_ip
                }
            },
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }]
        }),
    );

    let mut chimera = start_chimera_with_env(
        &workspace,
        &work_dir,
        &chimera_config_path,
        &[("RUST_LOG", "info")],
    );
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_domain_echo(
        socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"allowed domain through Xray",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        echo_addr.port(),
    );
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    assert_socks5_echo(
        socks_addr,
        echo_addr,
        b"direct IP remains allowed and audited",
    );
    wait_for_counter(&accepted, 2);
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        let logs = read_lossy(&chimera.stderr_path);
        if logs.contains("user_domain_access_unknown_target") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "missing unknown-target audit event; logs={logs}"
        );
        thread::sleep(CONNECT_RETRY_INTERVAL);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify XHTTP user-domain policy"]
async fn xray_client_xhttp_domain_access_policy_allows_and_rejects_target() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-xhttp-domain-access-policy");
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = echo_addr.ip().to_string();

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-xhttp-domain-access",
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "xhttp-domain-access@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "none",
                    "xhttpSettings": {
                        "path": "/xhttp",
                        "mode": "packet-up",
                        "noGRPCHeader": true,
                        "noSSEHeader": true,
                        "sessionIDPlacement": "header",
                        "sessionIDKey": "X-Session",
                        "seqPlacement": "header",
                        "seqKey": "X-Seq",
                        "uplinkDataPlacement": "body"
                    }
                }
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "userDomainAccess": signed_vless_domain_access_policy(
                TEST_UUID,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "none",
                    "xhttpSettings": {
                        "path": "/xhttp",
                        "mode": "packet-up",
                        "noGRPCHeader": true,
                        "sessionPlacement": "header",
                        "sessionKey": "X-Session",
                        "sessionIDPlacement": "header",
                        "sessionIDKey": "X-Session",
                        "seqPlacement": "header",
                        "seqKey": "X-Seq",
                        "uplinkDataPlacement": "body"
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_domain_echo(
        socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"allowed XHTTP domain",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        echo_addr.port(),
    );
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify XHTTP TLS user-domain policy"]
async fn xray_client_xhttp_tls_domain_access_policy_allows_and_rejects_target() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-xhttp-tls-domain-access-policy");
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = echo_addr.ip().to_string();

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-xhttp-tls-domain-access",
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "xhttp-tls-domain-access@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    },
                    "xhttpSettings": {
                        "path": "/xhttp",
                        "mode": "packet-up",
                        "noGRPCHeader": true,
                        "noSSEHeader": true,
                        "sessionIDPlacement": "header",
                        "sessionIDKey": "X-Session",
                        "seqPlacement": "header",
                        "seqKey": "X-Seq",
                        "uplinkDataPlacement": "body"
                    }
                }
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "userDomainAccess": signed_vless_domain_access_policy(
                TEST_UUID,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256
                    },
                    "xhttpSettings": {
                        "path": "/xhttp",
                        "mode": "packet-up",
                        "noGRPCHeader": true,
                        "sessionPlacement": "header",
                        "sessionKey": "X-Session",
                        "sessionIDPlacement": "header",
                        "sessionIDKey": "X-Session",
                        "seqPlacement": "header",
                        "seqKey": "X-Seq",
                        "uplinkDataPlacement": "body"
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_domain_echo(
        socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"allowed XHTTP TLS domain",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        echo_addr.port(),
    );
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify XHTTP/3 user-domain policy"]
async fn xray_client_xhttp_http3_domain_access_policy_allows_and_rejects_target() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-xhttp-http3-domain-access-policy");
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = echo_addr.ip().to_string();

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-xhttp-http3-domain-access",
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "xhttp-http3-domain-access@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "xhttpSettings": {
                        "path": "/xhttp",
                        "mode": "stream-one",
                        "noGRPCHeader": true,
                        "sessionIDPlacement": "header",
                        "sessionIDKey": "X-Session",
                        "seqPlacement": "query",
                        "seqKey": "x_seq",
                        "uplinkDataPlacement": "body"
                    },
                    "finalmask": {
                        "quicParams": {
                            "maxIdleTimeout": 45,
                            "maxIncomingStreams": 64,
                            "initStreamReceiveWindow": 32768,
                            "maxStreamReceiveWindow": 65536,
                            "initConnectionReceiveWindow": 131072,
                            "maxConnectionReceiveWindow": 262144,
                            "disablePathMTUDiscovery": true
                        }
                    },
                    "tlsSettings": {
                        "serverName": "localhost",
                        "alpn": ["h3"],
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "userDomainAccess": signed_vless_domain_access_policy(
                TEST_UUID,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256,
                        "alpn": ["h3"]
                    },
                    "xhttpSettings": {
                        "path": "/xhttp",
                        "mode": "stream-one",
                        "noGRPCHeader": true,
                        "sessionPlacement": "header",
                        "sessionKey": "X-Session",
                        "sessionIDPlacement": "header",
                        "sessionIDKey": "X-Session",
                        "seqPlacement": "query",
                        "seqKey": "x_seq",
                        "uplinkDataPlacement": "body"
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera_with_env(
        &workspace,
        &work_dir,
        &chimera_config_path,
        &[("RUST_LOG", "info")],
    );
    thread::sleep(Duration::from_millis(250));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_domain_echo(
        socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"allowed XHTTP HTTP/3 domain",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        echo_addr.port(),
    );
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    assert_socks5_echo(
        socks_addr,
        echo_addr,
        b"direct IP remains allowed and audited through XHTTP HTTP/3",
    );
    wait_for_counter(&accepted, 2);
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        let logs = read_lossy(&chimera.stderr_path);
        if logs.contains("user_domain_access_unknown_target") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "missing unknown-target audit event; logs={logs}"
        );
        thread::sleep(CONNECT_RETRY_INTERVAL);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify XHTTP REALITY user-domain policy"]
async fn xray_client_xhttp_reality_domain_access_policy_allows_and_rejects_target() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-xhttp-reality-domain-access-policy");
    let reality_dest_addr = start_tls13_dest().await;
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = echo_addr.ip().to_string();

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-xhttp-reality-domain-access",
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "xhttp-reality-domain-access@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "xhttpSettings": {
                        "path": "/xhttp",
                        "mode": "stream-up",
                        "noGRPCHeader": true,
                        "noSSEHeader": false,
                        "scMinPostsIntervalMs": {"from": 1, "to": 1},
                        "sessionIDPlacement": "header",
                        "sessionIDKey": "X-Session",
                        "seqPlacement": "query",
                        "seqKey": "x_seq",
                        "uplinkDataPlacement": "body"
                    },
                    "realitySettings": {
                        "dest": reality_dest_addr.to_string(),
                        "serverNames": [REALITY_SERVER_NAME],
                        "privateKey": REALITY_PRIVATE_KEY,
                        "shortIds": [REALITY_SHORT_ID],
                        "maxTimeDiff": 0,
                        "minClientVer": "26.2.6"
                    }
                }
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "userDomainAccess": signed_vless_domain_access_policy(
                TEST_UUID,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "xhttpSettings": {
                        "path": "/xhttp",
                        "mode": "stream-up",
                        "noGRPCHeader": true,
                        "sessionPlacement": "header",
                        "sessionKey": "X-Session",
                        "sessionIDPlacement": "header",
                        "sessionIDKey": "X-Session",
                        "seqPlacement": "query",
                        "seqKey": "x_seq",
                        "uplinkDataPlacement": "body"
                    },
                    "realitySettings": {
                        "serverName": REALITY_SERVER_NAME,
                        "fingerprint": "chrome",
                        "publicKey": REALITY_PUBLIC_KEY,
                        "shortId": REALITY_SHORT_ID
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera_with_env(
        &workspace,
        &work_dir,
        &chimera_config_path,
        &[("RUST_LOG", "info")],
    );
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_domain_echo(
        socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"allowed XHTTP REALITY domain",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        echo_addr.port(),
    );
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    assert_socks5_echo(
        socks_addr,
        echo_addr,
        b"direct IP remains allowed and audited through XHTTP REALITY",
    );
    wait_for_counter(&accepted, 2);
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        let logs = read_lossy(&chimera.stderr_path);
        if logs.contains("user_domain_access_unknown_target") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "missing unknown-target audit event; logs={logs}"
        );
        thread::sleep(CONNECT_RETRY_INTERVAL);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify Socks5 user-domain policy"]
async fn xray_client_socks5_username_domain_access_policy_allows_and_rejects_target()
{
    let workspace = workspace_root();
    let work_dir = create_test_dir("socks5-username-domain-access-policy");
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let udp_echo_addr = start_udp_echo_server().await;
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = echo_addr.ip().to_string();
    let username = "socks5-domain-access-user";
    let password = "socks5-domain-access-password";

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "socks",
                "tag": "chimera-socks5-domain-access",
                "settings": {
                    "auth": "password",
                    "accounts": [{"user": username, "pass": password}],
                    "udp": true
                },
                "streamSettings": {"network": "tcp"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "userDomainAccess": signed_socks_domain_access_policy(
                username,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": true}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "socks",
                "settings": {
                    "servers": [{
                        "address": "127.0.0.1",
                        "port": chimera_port,
                        "users": [{"user": username, "pass": password}]
                    }]
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_domain_echo(
        socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"allowed Socks5 username domain",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_udp_domain_echo(
        socks_addr,
        "allowed.example",
        udp_echo_addr.port(),
        b"allowed Socks5 UDP username domain",
    )
    .await;
    assert_socks5_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        echo_addr.port(),
    );
    assert_socks5_udp_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        udp_echo_addr.port(),
    )
    .await;
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify Shadowsocks email user-domain policy"]
async fn xray_client_shadowsocks_email_domain_access_policy_allows_and_rejects_target()
 {
    let workspace = workspace_root();
    let work_dir = create_test_dir("shadowsocks-email-domain-access-policy");
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = echo_addr.ip().to_string();
    let email = "shadowsocks-domain-access@example.test";
    let password = "shadowsocks-domain-access-password";

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "shadowsocks",
                "tag": "chimera-shadowsocks-domain-access",
                "settings": {
                    "method": "aes-128-gcm",
                    "password": password,
                    "email": email,
                    "network": "tcp"
                }
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "userDomainAccess": signed_shadowsocks_domain_access_policy(
                email,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "shadowsocks",
                "settings": xray_shadowsocks_settings(
                    chimera_port, "aes-128-gcm", password
                )
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_domain_echo(
        socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"allowed Shadowsocks email domain",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        echo_addr.port(),
    );
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify Shadowsocks UDP email user-domain policy"]
async fn xray_client_shadowsocks_udp_email_domain_access_policy_allows_and_rejects_target()
 {
    let workspace = workspace_root();
    let work_dir = create_test_dir("shadowsocks-udp-email-domain-access-policy");
    let udp_echo_addr = start_udp_echo_server().await;
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = udp_echo_addr.ip().to_string();
    let email = "shadowsocks-udp-domain-access@example.test";
    let password = "shadowsocks-udp-domain-access-password";

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "shadowsocks",
                "tag": "chimera-shadowsocks-udp-domain-access",
                "settings": {
                    "method": "aes-128-gcm",
                    "password": password,
                    "email": email,
                    "network": "tcp,udp"
                }
            }],
            "outbounds": [loopback_freedom_outbound([("udp", udp_echo_addr.port())])],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "userDomainAccess": signed_shadowsocks_domain_access_policy(
                email,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": true}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "shadowsocks",
                "settings": xray_shadowsocks_settings(
                    chimera_port, "aes-128-gcm", password
                )
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_udp_domain_echo(
        socks_addr,
        "allowed.example",
        udp_echo_addr.port(),
        b"allowed Shadowsocks UDP email domain",
    )
    .await;
    assert_socks5_udp_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        udp_echo_addr.port(),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify Shadowsocks 2022 EIH UDP email user-domain policy"]
async fn xray_client_shadowsocks_2022_eih_udp_email_domain_access_policy_allows_and_rejects_target()
 {
    let workspace = workspace_root();
    let work_dir =
        create_test_dir("shadowsocks-2022-eih-udp-email-domain-access-policy");
    let udp_echo_addr = start_udp_echo_server().await;
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = udp_echo_addr.ip().to_string();
    let server_psk = "AAECAwQFBgcICQoLDA0ODw==";
    let user_psk = "EBESExQVFhcYGRobHB0eHw==";
    let email = "shadowsocks-2022-eih-domain-access@example.test";

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "shadowsocks",
                "tag": "chimera-shadowsocks-2022-eih-domain-access",
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "password": server_psk,
                    "clients": [{"password": user_psk, "email": email}],
                    "network": "tcp,udp"
                }
            }],
            "outbounds": [loopback_freedom_outbound([("udp", udp_echo_addr.port())])],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "userDomainAccess": signed_shadowsocks_domain_access_policy(
                email,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": true}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "shadowsocks",
                "settings": xray_shadowsocks_settings(
                    chimera_port, "2022-blake3-aes-128-gcm", &format!("{server_psk}:{user_psk}")
                )
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_udp_domain_echo(
        socks_addr,
        "allowed.example",
        udp_echo_addr.port(),
        b"allowed Shadowsocks 2022 EIH email domain",
    )
    .await;
    assert_socks5_udp_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        udp_echo_addr.port(),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify route-only HTTP domain routing"]
async fn xray_client_route_only_sniffed_domain_reaches_user_policy() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-route-only-sniffing-domain-policy");
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-route-only-domain-policy",
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "route-only@example.test"}],
                    "decryption": "none"
                },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http"],
                    "routeOnly": true
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])],
            "userDomainAccess": signed_vless_domain_access_policy(
                TEST_UUID,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_ip_http_host_echo(
        socks_addr,
        echo_addr,
        "allowed.example",
        b"allowed route-only domain",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_ip_http_host_echo_does_not_succeed(
        socks_addr,
        echo_addr,
        "blocked.example",
        b"blocked route-only domain",
    );
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "route-only policy rejection must not dial the target"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify native routing user/domain matching"]
async fn xray_client_native_routing_user_domain_rule_allows_and_rejects_target() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-native-routing-user-domain");
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = echo_addr.ip().to_string();
    let routing_user = "native-routing@example.test";

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-native-routing",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "email": routing_user
                    }],
                    "decryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [
                loopback_tcp_freedom_outbound(&[echo_addr.port()]),
                {"tag": "blocked", "protocol": "blackhole"}
            ],
            "routing": {
                "rules": [{
                    "type": "field",
                    "user": [routing_user],
                    "domain": ["full:blocked.example"],
                    "outboundTag": "blocked"
                }]
            },
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }}
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_domain_echo(
        socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"allowed native routing domain through Xray",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        echo_addr.port(),
    );
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify VMess per-user domain allow/reject"]
async fn xray_client_vmess_domain_access_policy_allows_and_rejects_target() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vmess-domain-access-policy");
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = echo_addr.ip().to_string();

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vmess",
                "tag": "chimera-vmess-domain-access",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "email": "vmess-domain-access@example.test",
                        "security": "auto"
                    }]
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "userDomainAccess": signed_vmess_domain_access_policy(
                TEST_UUID,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "vmess",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "security": "auto"
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_domain_echo(
        socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"allowed VMess domain through Xray",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        echo_addr.port(),
    );
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify Trojan per-user domain allow/reject"]
async fn xray_client_trojan_domain_access_policy_allows_and_rejects_target() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("trojan-domain-access-policy");
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let udp_echo_addr = start_udp_echo_server().await;
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = echo_addr.ip().to_string();
    let password = "trojan-domain-password";

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "trojan",
                "tag": "chimera-trojan-domain-access",
                "settings": {
                    "clients": [{
                        "password": password,
                        "email": "trojan-domain-access@example.test"
                    }]
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [loopback_freedom_outbound([
                ("tcp", echo_addr.port()),
                ("udp", udp_echo_addr.port()),
            ])],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "userDomainAccess": signed_trojan_domain_access_policy(
                password,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": true}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "trojan",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "password": password
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_domain_echo(
        socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"allowed Trojan domain through Xray",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_udp_domain_echo(
        socks_addr,
        "allowed.example",
        udp_echo_addr.port(),
        b"allowed Trojan UDP domain through Xray",
    )
    .await;
    assert_socks5_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        echo_addr.port(),
    );
    assert_socks5_udp_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        udp_echo_addr.port(),
    )
    .await;
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify Hysteria2 per-user domain allow/reject"]
async fn xray_client_hysteria2_domain_access_policy_allows_and_rejects_target() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("hysteria2-domain-access-policy");
    let (echo_addr, accepted) = start_tcp_echo_server_with_counter();
    let udp_echo_addr = start_udp_echo_server().await;
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);
    let chimera_config_path = work_dir.join("chimera-hysteria2.json");
    let xray_config_path = work_dir.join("xray-hysteria2-client.json");
    let echo_ip = echo_addr.ip().to_string();

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "hysteria",
                "tag": "chimera-hysteria2-domain-access",
                "settings": {
                    "version": 2,
                    "clients": [{
                        "auth": HYSTERIA_AUTH,
                        "email": "hysteria2-domain-access@example.test"
                    }]
                },
                "streamSettings": {
                    "network": "quic",
                    "security": "tls",
                    "hysteriaSettings": {"version": 2},
                    "tlsSettings": {
                        "alpn": ["h3"],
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
                "settings": {"finalRules": [
                    {
                        "action": "allow",
                        "network": "tcp",
                        "port": echo_addr.port(),
                        "ip": "127.0.0.1/32"
                    },
                    {
                        "action": "allow",
                        "network": "udp",
                        "port": udp_echo_addr.port(),
                        "ip": "127.0.0.1/32"
                    }
                ]}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "userDomainAccess": signed_hysteria2_domain_access_policy(
                HYSTERIA_AUTH,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": true}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": "127.0.0.1",
                    "port": chimera_port
                },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256,
                        "alpn": ["h3"]
                    },
                    "hysteriaSettings": {
                        "version": 2,
                        "auth": HYSTERIA_AUTH
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_domain_echo(
        socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"allowed Hysteria2 domain through Xray",
    );
    wait_for_counter(&accepted, 1);
    assert_socks5_udp_domain_echo(
        socks_addr,
        "allowed.example",
        udp_echo_addr.port(),
        b"allowed Hysteria2 UDP domain through Xray",
    )
    .await;
    assert_socks5_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        echo_addr.port(),
    );
    assert_socks5_udp_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        udp_echo_addr.port(),
    )
    .await;
    thread::sleep(CONNECT_RETRY_INTERVAL * 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray to verify per-user XUDP domain allow/reject"]
async fn xray_client_xudp_domain_access_policy_allows_and_rejects_target() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-xudp-domain-access-policy");
    let udp_echo_addr = start_udp_echo_server().await;
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = udp_echo_addr.ip().to_string();

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-xudp-domain-access",
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "xudp-domain@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"finalRules": [{
                    "action": "allow",
                    "network": "udp",
                    "port": udp_echo_addr.port(),
                    "ip": "127.0.0.1/32"
                }]}
            }],
            "dns": {
                "hosts": {
                    "allowed.example": echo_ip,
                    "blocked.example": echo_ip
                }
            },
            "userDomainAccess": signed_vless_domain_access_policy(
                TEST_UUID,
                "blocked.example"
            )
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": true}
            }],
            "dns": {
                "hosts": {
                    "allowed.example": echo_ip,
                    "blocked.example": echo_ip
                }
            },
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"},
                "mux": {"enabled": true, "concurrency": 4, "xudpConcurrency": 1}
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_udp_domain_echo(
        socks_addr,
        "allowed.example",
        udp_echo_addr.port(),
        b"allowed XUDP domain through Xray",
    )
    .await;
    assert_socks5_udp_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        udp_echo_addr.port(),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and Xray, then updates user-domain policy through gRPC"]
async fn xray_client_remote_policy_update_reaches_new_xudp_session() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-xudp-remote-policy-update");
    let udp_echo_addr = start_udp_echo_server().await;
    let chimera_port = free_localhost_port();
    let grpc_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let echo_ip = udp_echo_addr.ip().to_string();

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-xudp-remote-policy",
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "xudp-remote@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"finalRules": [{
                    "action": "allow",
                    "network": "udp",
                    "port": udp_echo_addr.port(),
                    "ip": "127.0.0.1/32"
                }]}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "api": {
                "listen": format!("127.0.0.1:{grpc_port}"),
                "services": ["UserDomainAccessService"]
            }
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": true}
            }],
            "dns": {"hosts": {
                "allowed.example": echo_ip,
                "blocked.example": echo_ip
            }},
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"},
                "mux": {"enabled": true, "concurrency": 4, "xudpConcurrency": 1}
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, grpc_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_udp_domain_echo(
        socks_addr,
        "allowed.example",
        udp_echo_addr.port(),
        b"allowed before remote policy update",
    )
    .await;

    let channel =
        connect_grpc_channel(SocketAddr::from((Ipv4Addr::LOCALHOST, grpc_port)))
            .await;
    let response: UserDomainApplyPolicyResponse = grpc_unary(
        channel,
        PATH_USER_DOMAIN_APPLY_POLICY,
        UserDomainApplyPolicyRequest {
            json_config: signed_vless_domain_access_policy(
                TEST_UUID,
                "blocked.example",
            )
            .to_string(),
        },
    )
    .await
    .expect("remote ApplyPolicy should succeed");
    assert_eq!(response.revision.expect("applied revision").version, 1);

    assert_socks5_udp_domain_echo_does_not_succeed(
        socks_addr,
        "blocked.example",
        udp_echo_addr.port(),
    )
    .await;
}

// This manual benchmark is Linux-only because process CPU and RSS are sampled from /proc.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual Xray VLESS XUDP end-to-end throughput and latency probe"]
async fn xray_client_global_xudp_end_to_end_perf_probe() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-global-xudp-perf");
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");
    let xray_version = xray_version_triplet(&workspace);
    let sessions = xudp_perf_env("CHIMERA_XUDP_E2E_SESSIONS", 16);
    let packets_per_session =
        xudp_perf_env("CHIMERA_XUDP_E2E_PACKETS_PER_SESSION", 2048);
    let datagram_size = xudp_perf_env("CHIMERA_XUDP_E2E_DATAGRAM_SIZE", 1200);
    let inflight_window = xudp_perf_env("CHIMERA_XUDP_E2E_INFLIGHT_WINDOW", 4);
    let warmup_packets = xudp_perf_env("CHIMERA_XUDP_E2E_WARMUP_PACKETS", 16);
    let runs = xudp_perf_env("CHIMERA_XUDP_E2E_RUNS", 5);

    assert!((1..=128).contains(&sessions), "sessions must be 1..=128");
    assert!(packets_per_session > 0, "packet count must be nonzero");
    assert!(packets_per_session <= u32::MAX as usize);
    assert!(
        (8..=4096).contains(&datagram_size),
        "datagram size must be 8..=4096"
    );
    assert!((1..=256).contains(&inflight_window));
    assert!(runs > 0 && runs <= 20, "runs must be 1..=20");
    let (udp_echo_addr, echo_counters) =
        start_xudp_perf_echo_server(sessions, runs).await;

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-global-xudp-perf",
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "xudp-perf@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"finalRules": [{
                    "action": "allow",
                    "network": "udp",
                    "port": udp_echo_addr.port(),
                    "ip": "127.0.0.1/32"
                }]}
            }]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": true}
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {"network": "tcp", "security": "none"},
                "mux": {"enabled": true, "concurrency": 4, "xudpConcurrency": 4}
            }]
        }),
    );

    let chimera_binary = env::var_os("CHIMERA_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace.join("target/release/chimera_server_app"));
    assert!(
        chimera_binary.is_file(),
        "release server binary not found at {}; build it with `cargo build --release -p chimera_server_app` or set CHIMERA_BIN",
        chimera_binary.display()
    );
    let mut chimera = ChildGuard::spawn(
        "chimera",
        &chimera_binary,
        &[
            "--config",
            chimera_config_path.to_str().expect("config utf8"),
            "--format",
            "json",
        ],
        &work_dir,
    )
    .expect("start release Chimera server");
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    // Reuse the same client associations across runs so measurements reflect
    // steady-state GlobalID sessions instead of repeated setup and expiry.
    let mut associations = Vec::with_capacity(sessions);
    for _ in 0..sessions {
        associations.push(open_xray_socks_udp_association(socks_addr).await);
    }
    for (session_id, association) in associations.iter().enumerate() {
        let warmup = run_xudp_perf_session(
            Arc::clone(&association.udp),
            association.relay_addr,
            XudpPerfSessionConfig {
                target_addr: udp_echo_addr,
                session_id: 0x8000_0000 | session_id as u32,
                packet_count: warmup_packets,
                datagram_size,
                inflight_window,
                stale_session_ids: &[],
            },
        )
        .await
        .unwrap_or_else(|error| {
            panic!("XUDP warmup session {session_id} failed: {error}")
        });
        assert_eq!(warmup.sent_packets, warmup_packets);
        assert_eq!(warmup.received_packets, warmup_packets);
        assert_eq!(warmup.response_timeout_packets, 0);
        assert_eq!(warmup.not_sent_packets, 0);
    }

    println!(
        "xudp_e2e_environment={{\"xray_version\":\"{}.{}.{}\",\"chimera_binary\":\"release\",\"sessions\":{sessions},\"packets_per_session\":{packets_per_session},\"datagram_size\":{datagram_size},\"inflight_window\":{inflight_window},\"warmup_packets\":{warmup_packets},\"runs\":{runs},\"xudp_concurrency\":4}}",
        xray_version.0, xray_version.1, xray_version.2
    );

    for (run, echo_run_counters) in echo_counters.by_run.iter().enumerate() {
        let server_before = linux_process_snapshot(chimera.pid())
            .expect("read Chimera process metrics before run");
        let xray_before = linux_process_snapshot(xray.pid())
            .expect("read Xray process metrics before run");
        let start_barrier = Arc::new(tokio::sync::Barrier::new(sessions + 1));
        let mut tasks = tokio::task::JoinSet::new();
        for (session_id, association) in associations.iter().enumerate() {
            let udp = Arc::clone(&association.udp);
            let relay_addr = association.relay_addr;
            let barrier = Arc::clone(&start_barrier);
            let stale_session_ids = (0..run)
                .map(|previous_run| (previous_run * sessions + session_id) as u32)
                .collect::<Vec<_>>();
            tasks.spawn(async move {
                barrier.wait().await;
                let result = run_xudp_perf_session(
                    udp,
                    relay_addr,
                    XudpPerfSessionConfig {
                        target_addr: udp_echo_addr,
                        session_id: (run * sessions + session_id) as u32,
                        packet_count: packets_per_session,
                        datagram_size,
                        inflight_window,
                        stale_session_ids: &stale_session_ids,
                    },
                )
                .await;
                (session_id, result)
            });
        }

        let wall_started = tokio::time::Instant::now();
        start_barrier.wait().await;
        let mut session_samples = Vec::with_capacity(sessions);
        while let Some(result) = tasks.join_next().await {
            let (session_id, result) = result.expect("XUDP load task panicked");
            let sample = result.unwrap_or_else(|error| {
                panic!("XUDP load session {session_id} failed: {error}")
            });
            session_samples.push(sample);
        }
        let elapsed = wall_started.elapsed();
        let server_after = linux_process_snapshot(chimera.pid())
            .expect("read Chimera process metrics after run");
        let xray_after = linux_process_snapshot(xray.pid())
            .expect("read Xray process metrics after run");
        let echo_received =
            echo_run_counters.datagrams_received.load(Ordering::Relaxed);
        let echo_echoed = echo_run_counters.datagrams_echoed.load(Ordering::Relaxed);
        chimera.assert_running();
        xray.assert_running();

        let offered_packets = sessions * packets_per_session;
        let sent_packets = session_samples
            .iter()
            .map(|sample| sample.sent_packets)
            .sum::<usize>();
        let received_packets = session_samples
            .iter()
            .map(|sample| sample.received_packets)
            .sum::<usize>();
        let response_timeout_packets = session_samples
            .iter()
            .map(|sample| sample.response_timeout_packets)
            .sum::<usize>();
        let not_sent_packets = session_samples
            .iter()
            .map(|sample| sample.not_sent_packets)
            .sum::<usize>();
        let stale_response_packets = session_samples
            .iter()
            .map(|sample| sample.stale_response_packets)
            .sum::<usize>();
        let first_send_at = session_samples
            .iter()
            .filter_map(|sample| sample.first_send_at)
            .min();
        let last_response_at = session_samples
            .iter()
            .filter_map(|sample| sample.last_response_at)
            .max();
        let response_span_seconds = match (first_send_at, last_response_at) {
            (Some(first_send), Some(last_response)) => {
                last_response.duration_since(first_send).as_secs_f64()
            }
            _ => 0.0,
        };
        let mut sorted_latencies = session_samples
            .iter()
            .flat_map(|sample| sample.latencies_microseconds.iter().copied())
            .collect::<Vec<_>>();
        let (p50_us, p99_us) = if sorted_latencies.is_empty() {
            (0, 0)
        } else {
            (
                percentile_microseconds(&mut sorted_latencies, 50, 100),
                percentile_microseconds(&mut sorted_latencies, 99, 100),
            )
        };
        let elapsed_seconds = elapsed.as_secs_f64();
        let active_packet_rate = if response_span_seconds == 0.0 {
            0.0
        } else {
            received_packets as f64 / response_span_seconds
        };
        let wall_packet_rate = received_packets as f64 / elapsed_seconds;
        let server_cpu_seconds =
            server_after.cpu_seconds - server_before.cpu_seconds;
        let xray_cpu_seconds = xray_after.cpu_seconds - xray_before.cpu_seconds;

        println!(
            "{}",
            json!({
                "record_type": "xray-client-global-xudp-e2e",
                "run": run + 1,
                "xray_version": format!("{}.{}.{}", xray_version.0, xray_version.1, xray_version.2),
                "sessions": sessions,
                "offered_packets": offered_packets,
                "sent_packets": sent_packets,
                "received_packets": received_packets,
                "echo_target_received_packets": echo_received,
                "echo_target_echoed_packets": echo_echoed,
                "response_timeout_packets": response_timeout_packets,
                "not_sent_packets": not_sent_packets,
                "stale_response_packets": stale_response_packets,
                "datagram_size": datagram_size,
                "inflight_window": inflight_window,
                "elapsed_seconds": elapsed_seconds,
                "response_span_seconds": response_span_seconds,
                "received_roundtrips_per_active_second": active_packet_rate,
                "wall_received_roundtrips_per_second": wall_packet_rate,
                "rtt_p50_microseconds": p50_us,
                "rtt_p99_microseconds": p99_us,
                "chimera_cpu_seconds": server_cpu_seconds,
                "chimera_cpu_per_million_received_packets": if received_packets == 0 { 0.0 } else { server_cpu_seconds * 1_000_000.0 / received_packets as f64 },
                "chimera_cpu_one_core_percent": server_cpu_seconds * 100.0 / elapsed_seconds,
                "chimera_rss_start_kib": server_before.rss_kib,
                "chimera_rss_end_kib": server_after.rss_kib,
                "chimera_peak_rss_kib": server_after.peak_rss_kib,
                "xray_cpu_seconds": xray_cpu_seconds,
                "xray_cpu_per_million_received_packets": if received_packets == 0 { 0.0 } else { xray_cpu_seconds * 1_000_000.0 / received_packets as f64 },
                "xray_cpu_one_core_percent": xray_cpu_seconds * 100.0 / elapsed_seconds,
                "xray_rss_start_kib": xray_before.rss_kib,
                "xray_rss_end_kib": xray_after.rss_kib,
                "xray_peak_rss_kib": xray_after.peak_rss_kib
            })
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for VLESS WebSocket"]
async fn xray_client_can_proxy_tcp_through_chimera_vless_ws() {
    run_xray_client_vless_transport_case(VlessTransportCase::WebSocket, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for VLESS WebSocket over TLS"]
async fn xray_client_can_proxy_tcp_through_chimera_vless_wss() {
    run_xray_client_vless_transport_case(VlessTransportCase::WebSocketTls, false)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for VLESS over mKCP"]
async fn xray_client_can_proxy_tcp_through_chimera_vless_mkcp() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-mkcp-none");
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_udp_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-mkcp-none",
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "vless-mkcp@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": {"network": "kcp", "security": "none"}
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"finalRules": [{
                    "action": "allow",
                    "network": "tcp",
                    "port": echo_addr.port(),
                    "ip": "127.0.0.1/32"
                }]}
            }]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {"network": "kcp", "security": "none"}
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    thread::sleep(CONNECT_RETRY_INTERVAL);
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_echo(socks_addr, echo_addr, b"VLESS mKCP through Xray");
    assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(64 * 1024));
    assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(256 * 1024));
    chimera.assert_running();
    xray.assert_running();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Xray VLESS over mKCP through deterministic UDP loss and reordering"]
async fn xray_client_vless_mkcp_recovers_from_loss_and_reordering() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("vless-mkcp-fault-proxy");
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_udp_port();
    let xray_socks_port = free_localhost_port();
    let chimera_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port));
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-vless-mkcp-faults",
                "settings": {
                    "clients": [{"id": TEST_UUID, "email": "vless-mkcp-faults@example.test"}],
                    "decryption": "none"
                },
                "streamSettings": {"network": "kcp", "security": "none"}
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    thread::sleep(CONNECT_RETRY_INTERVAL);
    chimera.assert_running();
    let proxy = start_mkcp_fault_proxy(chimera_addr).await;

    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": proxy.addr.port(),
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {"network": "kcp", "security": "none"}
            }]
        }),
    );

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_echo_async_with_timeout(
        socks_addr,
        echo_addr,
        &deterministic_payload(256 * 1024),
        Duration::from_secs(30),
    )
    .await;
    proxy.assert_bidirectional_faults_exercised();
    chimera.assert_running();
    xray.assert_running();
}

async fn run_xray_client_vmess_transport_case(case: VlessTransportCase) {
    let workspace = workspace_root();
    let work_dir = create_test_dir(&format!("vmess-{}", case.name()));
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");

    let (chimera_stream, xray_stream) = match case {
        VlessTransportCase::Tcp => (
            json!({"network": "tcp", "security": "none"}),
            json!({"network": "tcp", "security": "none"}),
        ),
        VlessTransportCase::WebSocket => (
            json!({
                "network": "ws",
                "security": "none",
                "wsSettings": {"host": "localhost", "path": "/vmess-ws"}
            }),
            json!({
                "network": "ws",
                "security": "none",
                "wsSettings": {"host": "localhost", "path": "/vmess-ws"}
            }),
        ),
        VlessTransportCase::WebSocketTls => (
            json!({
                "network": "ws",
                "security": "tls",
                "wsSettings": {"host": "localhost", "path": "/vmess-wss"},
                "tlsSettings": {
                    "serverName": "localhost",
                    "certificates": [{
                        "certificateFile": cert_path,
                        "keyFile": key_path
                    }]
                }
            }),
            json!({
                "network": "ws",
                "security": "tls",
                "wsSettings": {"host": "localhost", "path": "/vmess-wss"},
                "tlsSettings": {
                    "serverName": "localhost",
                    "pinnedPeerCertSha256": pinned_peer_cert_sha256
                }
            }),
        ),
    };

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vmess",
                "tag": format!("chimera-vmess-{}", case.name()),
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "email": "vmess-transport@example.test",
                        "security": "auto"
                    }]
                },
                "streamSettings": chimera_stream
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "vmess",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "security": "auto"
                },
                "streamSettings": xray_stream
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();
    assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(64 * 1024));
    assert_socks5_echo(
        socks_addr,
        echo_addr,
        format!("VMess {} through Xray", case.name()).as_bytes(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for VMess TCP"]
async fn xray_client_can_proxy_tcp_through_chimera_vmess_tcp() {
    run_xray_client_vmess_transport_case(VlessTransportCase::Tcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for VMess WebSocket"]
async fn xray_client_can_proxy_tcp_through_chimera_vmess_ws() {
    run_xray_client_vmess_transport_case(VlessTransportCase::WebSocket).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for VMess WebSocket over TLS"]
async fn xray_client_can_proxy_tcp_through_chimera_vmess_wss() {
    run_xray_client_vmess_transport_case(VlessTransportCase::WebSocketTls).await;
}

#[derive(Clone, Copy)]
enum TrojanTransportCase {
    Tcp,
    TcpTls,
    WebSocketTls,
}

impl TrojanTransportCase {
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp-none",
            Self::TcpTls => "tcp-tls",
            Self::WebSocketTls => "ws-tls",
        }
    }
}

async fn run_xray_client_trojan_transport_case(case: TrojanTransportCase) {
    let workspace = workspace_root();
    let work_dir = create_test_dir(&format!("trojan-{}", case.name()));
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);
    let chimera_config_path = work_dir.join("chimera.json");
    let xray_config_path = work_dir.join("xray-client.json");

    let (chimera_stream, xray_stream) = match case {
        TrojanTransportCase::Tcp => (
            json!({"network": "tcp", "security": "none"}),
            json!({"network": "tcp", "security": "none"}),
        ),
        TrojanTransportCase::TcpTls => (
            json!({
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "localhost",
                    "certificates": [{
                        "certificateFile": cert_path,
                        "keyFile": key_path
                    }]
                }
            }),
            json!({
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "localhost",
                    "pinnedPeerCertSha256": pinned_peer_cert_sha256
                }
            }),
        ),
        TrojanTransportCase::WebSocketTls => (
            json!({
                "network": "ws",
                "security": "tls",
                "wsSettings": {"host": "localhost", "path": "/trojan-wss"},
                "tlsSettings": {
                    "serverName": "localhost",
                    "certificates": [{
                        "certificateFile": cert_path,
                        "keyFile": key_path
                    }]
                }
            }),
            json!({
                "network": "ws",
                "security": "tls",
                "wsSettings": {"host": "localhost", "path": "/trojan-wss"},
                "tlsSettings": {
                    "serverName": "localhost",
                    "pinnedPeerCertSha256": pinned_peer_cert_sha256
                }
            }),
        ),
    };

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "trojan",
                "tag": format!("chimera-trojan-{}", case.name()),
                "settings": {
                    "clients": [{
                        "password": "trojan-password",
                        "email": "trojan-transport@example.test"
                    }]
                },
                "streamSettings": chimera_stream
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "trojan",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "password": "trojan-password"
                },
                "streamSettings": xray_stream
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();
    let first_payload = format!("Trojan {} through Xray", case.name()).into_bytes();
    let large_payload = deterministic_payload(64 * 1024);
    // Xray 26.2.6 buffers the first Trojan payload before disabling its
    // outbound buffer. A single 64 KiB first write overflows that Xray-owned
    // buffer, so establish the tunnel with a small payload and exercise the
    // 64 KiB data plane on the same authenticated connection.
    assert_socks5_echo_sequence(
        socks_addr,
        echo_addr,
        &[first_payload.as_slice(), large_payload.as_slice()],
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for Trojan TCP"]
async fn xray_client_can_proxy_tcp_through_chimera_trojan_tcp() {
    run_xray_client_trojan_transport_case(TrojanTransportCase::Tcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for Trojan TCP over TLS"]
async fn xray_client_can_proxy_tcp_through_chimera_trojan_tls() {
    run_xray_client_trojan_transport_case(TrojanTransportCase::TcpTls).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for Trojan WebSocket over TLS"]
async fn xray_client_can_proxy_tcp_through_chimera_trojan_wss() {
    run_xray_client_trojan_transport_case(TrojanTransportCase::WebSocketTls).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray for VLESS gRPC h2c"]
async fn xray_client_can_proxy_tcp_through_chimera_grpc() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("grpc-vless");
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera-grpc.json");
    let xray_config_path = work_dir.join("xray-grpc-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-grpc-vless",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "email": "grpc@example.test"
                    }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "grpc",
                    "security": "none",
                    "grpcSettings": {
                        "serviceName": "chimera.GunService"
                    }
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "finalRules": [{
                        "action": "allow",
                        "network": "tcp",
                        "port": echo_addr.port(),
                        "ip": "127.0.0.1/32"
                    }]
                }
            }]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "tag": "socks-in",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "tag": "to-chimera",
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {
                    "network": "grpc",
                    "security": "none",
                    "grpcSettings": {
                        "serviceName": "chimera.GunService"
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();
    assert_socks5_echo(socks_addr, echo_addr, b"VLESS gRPC h2c through Xray");
    assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(64 * 1024));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera and ./xray for VLESS HTTPUpgrade"]
async fn xray_client_can_proxy_tcp_through_chimera_httpupgrade() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("httpupgrade-vless");
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let chimera_config_path = work_dir.join("chimera-httpupgrade.json");
    let xray_config_path = work_dir.join("xray-httpupgrade-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "vless",
                "tag": "chimera-httpupgrade-vless",
                "settings": {
                    "clients": [{
                        "id": TEST_UUID,
                        "email": "httpupgrade@example.test"
                    }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "httpupgrade",
                    "security": "none",
                    "httpupgradeSettings": {
                        "host": "localhost",
                        "path": "/upgrade"
                    }
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "finalRules": [{
                        "action": "allow",
                        "network": "tcp",
                        "port": echo_addr.port(),
                        "ip": "127.0.0.1/32"
                    }]
                }
            }]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "tag": "socks-in",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "tag": "to-chimera",
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": chimera_port,
                    "id": TEST_UUID,
                    "encryption": "none"
                },
                "streamSettings": {
                    "network": "httpupgrade",
                    "security": "none",
                    "httpupgradeSettings": {
                        "host": "localhost",
                        "path": "/upgrade"
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)));
    chimera.assert_running();
    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();
    assert_socks5_echo(socks_addr, echo_addr, b"VLESS HTTPUpgrade through Xray");
    assert_socks5_echo(socks_addr, echo_addr, &deterministic_payload(64 * 1024));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts Chimera as server and ./xray as client for hysteria2"]
async fn xray_client_can_proxy_tcp_and_udp_through_chimera_hysteria2_with_xray_defaults()
 {
    let workspace = workspace_root();
    let work_dir = create_test_dir("hysteria2");
    let echo_addr = start_tcp_echo_server();
    let udp_echo_addr = start_udp_echo_server().await;
    let denied = TokioUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let denied_port = denied.local_addr().unwrap().port();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);

    let chimera_config_path = work_dir.join("chimera-hysteria2.json");
    let xray_config_path = work_dir.join("xray-hysteria2-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "hysteria",
                "tag": "chimera-hysteria2",
                "settings": {
                    "version": 2,
                    "clients": [{
                        "auth": HYSTERIA_AUTH,
                        "email": "hy@example.test"
                    }]
                },
                "streamSettings": {
                    "network": "quic",
                    "security": "tls",
                    "hysteriaSettings": {
                        "version": 2,
                        "up": "10 mbps",
                        "down": "10 mbps",
                        "masquerade": {"type": "404"}
                    },
                    "tlsSettings": {
                        "alpn": ["h3"],
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "dns": {"hosts": {"udp-check.example": "127.0.0.1"}},
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"finalRules": [
                    {"action": "block", "network": "udp", "port": denied_port},
                    {"action": "allow", "network": "udp", "port": denied_port, "ip": "127.0.0.1/32"},
                    {
                        "action": "allow",
                        "network": "tcp",
                        "port": echo_addr.port(),
                        "ip": "127.0.0.1/32"
                    },
                    {
                        "action": "allow",
                        "network": "udp",
                        "port": udp_echo_addr.port(),
                        "ip": "127.0.0.1/32"
                    }
                ]}
            }]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "tag": "socks-in",
                "settings": {"auth": "noauth", "udp": true}
            }],
            "outbounds": [{
                "tag": "to-chimera",
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": "127.0.0.1",
                    "port": chimera_port
                },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256,
                        "alpn": ["h3"]
                    },
                    "hysteriaSettings": {
                        "version": 2,
                        "auth": HYSTERIA_AUTH
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)));
    xray.assert_running();

    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    assert_socks5_echo_async(
        socks_addr,
        echo_addr,
        b"hysteria2 through xray client",
    )
    .await;
    assert_socks5_echo_async(socks_addr, echo_addr, b"hysteria2 second roundtrip")
        .await;
    assert_socks5_echo_async(
        socks_addr,
        echo_addr,
        &deterministic_payload(32 * 1024),
    )
    .await;
    assert_socks5_udp_echo(
        socks_addr,
        udp_echo_addr,
        b"hysteria2 UDP through xray client",
    )
    .await;
    assert_socks5_udp_echo(
        socks_addr,
        udp_echo_addr,
        &deterministic_payload(hysteria_udp_interop_payload_size(&workspace)),
    )
    .await;
    assert_socks5_udp_domain_echo(
        socks_addr,
        "udp-check.example",
        udp_echo_addr.port(),
        b"hysteria2 UDP domain through xray client",
    )
    .await;
    // Assert non-delivery at the target, even if the client sees no reply.
    assert_socks5_udp_domain_echo_does_not_succeed(
        socks_addr,
        "udp-check.example",
        denied_port,
    )
    .await;
    let mut buf = [0; 512];
    assert!(
        tokio::time::timeout(Duration::from_millis(200), denied.recv_from(&mut buf))
            .await
            .is_err()
    );
    assert_socks5_udp_echo(socks_addr, udp_echo_addr, b"allowed after block").await;
}

#[cfg(feature = "brutal-ack-batch-trace")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmarks real Xray Hysteria2 ACK batch sizes through Chimera Brutal"]
async fn xray_hysteria2_brutal_ack_batch_trace() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("hysteria2-brutal-ack-batch-trace");
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);

    let chimera_config_path = work_dir.join("chimera-hysteria2-ack-trace.json");
    let xray_config_path = work_dir.join("xray-hysteria2-ack-trace-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "hysteria",
                "tag": "chimera-hysteria2-ack-trace",
                "settings": {
                    "version": 2,
                    "clients": [{
                        "auth": HYSTERIA_AUTH,
                        "email": "hy-trace@example.test"
                    }]
                },
                "streamSettings": {
                    "network": "quic",
                    "security": "tls",
                    "hysteriaSettings": {"version": 2},
                    "finalmask": {
                        "quicParams": {
                            "congestion": "force-brutal",
                            "brutalUp": "100 mbps"
                        }
                    },
                    "tlsSettings": {
                        "alpn": ["h3"],
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": "127.0.0.1",
                    "port": chimera_port
                },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256,
                        "alpn": ["h3"]
                    },
                    "hysteriaSettings": {
                        "version": 2,
                        "auth": HYSTERIA_AUTH
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera_with_env(
        &workspace,
        &work_dir,
        &chimera_config_path,
        &[
            ("HYSTERIA_BRUTAL_DEBUG", "true"),
            (
                "RUST_LOG",
                "chimera_server_lib::handler::hysteria2::congestion=debug",
            ),
        ],
    );
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_echo_async_with_timeout(
        socks_addr,
        echo_addr,
        &deterministic_payload(256 * 1024),
        Duration::from_secs(20),
    )
    .await;

    tokio::time::sleep(Duration::from_millis(100)).await;
    let stderr = read_lossy(&chimera.stderr_path);
    let last_trace = stderr
        .lines()
        .rev()
        .find(|line| line.contains("brutal ack batch trace"))
        .unwrap_or_else(|| {
            panic!("missing Brutal ACK batch trace; stderr={stderr}")
        });
    println!("{last_trace}");
}

#[cfg(feature = "brutal-pacing-trace")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "profiles real Brutal pacing publication policies through a lossy Xray Hysteria2 path"]
async fn xray_hysteria2_brutal_pacing_publication_trace() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("hysteria2-brutal-pacing-trace");
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);
    let proxy =
        start_lossy_udp_proxy(SocketAddr::from((Ipv4Addr::LOCALHOST, chimera_port)))
            .await;

    let chimera_config_path = work_dir.join("chimera-hysteria2-pacing-trace.json");
    let xray_config_path = work_dir.join("xray-hysteria2-pacing-trace-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "hysteria",
                "tag": "chimera-hysteria2-pacing-trace",
                "settings": {
                    "version": 2,
                    "clients": [{
                        "auth": HYSTERIA_AUTH,
                        "email": "hy-pacing-trace@example.test"
                    }]
                },
                "streamSettings": {
                    "network": "quic",
                    "security": "tls",
                    "hysteriaSettings": {"version": 2},
                    "finalmask": {
                        "quicParams": {
                            "congestion": "force-brutal",
                            "brutalUp": "100 mbps"
                        }
                    },
                    "tlsSettings": {
                        "alpn": ["h3"],
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "outbounds": [loopback_tcp_freedom_outbound(&[echo_addr.port()])]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": "127.0.0.1",
                    "port": proxy.addr.port()
                },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256,
                        "alpn": ["h3"]
                    },
                    "hysteriaSettings": {
                        "version": 2,
                        "auth": HYSTERIA_AUTH
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera_with_env(
        &workspace,
        &work_dir,
        &chimera_config_path,
        &[
            ("HYSTERIA_BRUTAL_DEBUG", "true"),
            (
                "RUST_LOG",
                "chimera_server_lib::handler::hysteria2::congestion=debug",
            ),
        ],
    );
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_echo_async_with_timeout(
        socks_addr,
        echo_addr,
        &deterministic_payload(64 * 1024),
        Duration::from_secs(20),
    )
    .await;

    for (drop_every, payload_bytes) in [
        (20, 384 * 1024),
        (10, 512 * 1024),
        (6, 640 * 1024),
        (0, 1024 * 1024),
    ] {
        proxy.set_drop_every(drop_every);
        assert_socks5_echo_async_with_timeout(
            socks_addr,
            echo_addr,
            &deterministic_payload(payload_bytes),
            Duration::from_secs(30),
        )
        .await;
    }

    tokio::time::sleep(Duration::from_millis(200)).await;
    let stderr = read_lossy(&chimera.stderr_path);
    let last_trace = stderr
        .lines()
        .rev()
        .find(|line| line.contains("brutal pacing publication trace"))
        .unwrap_or_else(|| {
            panic!("missing Brutal pacing publication trace; stderr={stderr}")
        });
    assert!(
        proxy.dropped_server_packets() > 0,
        "loss phase did not drop server packets"
    );
    println!(
        "lossy proxy server_packets={} dropped_server_packets={} {last_trace}",
        proxy.server_packets(),
        proxy.dropped_server_packets(),
    );
}

#[test]
#[ignore = "starts Chimera and ./xray to validate Xray Hysteria2 empty user auth"]
fn xray_hysteria2_empty_user_auth_can_proxy_tcp() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("hysteria2-empty-auth");
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);

    let chimera_config_path = work_dir.join("chimera-hysteria2-empty-auth.json");
    let xray_config_path = work_dir.join("xray-hysteria2-empty-auth-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "hysteria",
                "tag": "chimera-hysteria2-empty-auth",
                "settings": {
                    "version": 2,
                    "clients": [{
                        "auth": "",
                        "email": "empty-auth@example.test"
                    }]
                },
                "streamSettings": {
                    "network": "quic",
                    "security": "tls",
                    "hysteriaSettings": {"version": 2},
                    "tlsSettings": {
                        "alpn": ["h3"],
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
                "settings": {"finalRules": [{
                    "action": "allow",
                    "network": "tcp",
                    "port": echo_addr.port(),
                    "ip": "127.0.0.1/32"
                }]}
            }]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": "127.0.0.1",
                    "port": chimera_port
                },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256,
                        "alpn": ["h3"]
                    },
                    "hysteriaSettings": {
                        "version": 2,
                        "auth": ""
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();
    assert_socks5_echo(
        socks_addr,
        echo_addr,
        b"empty Hysteria2 auth through Xray client",
    );
}

#[test]
#[ignore = "starts Chimera and ./xray to validate Hysteria2 UUID route auth"]
fn xray_hysteria2_uuid_auth_routes_by_embedded_vless_route() {
    const BASE_AUTH: &str = "00112233-4455-6677-8899-aabbccddeeff";
    const ROUTED_AUTH: &str = "00112233-4455-abcd-8899-aabbccddeeff";

    let workspace = workspace_root();
    let work_dir = create_test_dir("hysteria2-uuid-route");
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);

    let chimera_config_path = work_dir.join("chimera-hysteria2-uuid-route.json");
    let xray_config_path = work_dir.join("xray-hysteria2-uuid-route-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "hysteria",
                "tag": "chimera-hysteria2-uuid-route",
                "settings": {
                    "version": 2,
                    "clients": [{
                        "auth": BASE_AUTH,
                        "email": "uuid-route@example.test"
                    }]
                },
                "streamSettings": {
                    "network": "quic",
                    "security": "tls",
                    "hysteriaSettings": {"version": 2},
                    "tlsSettings": {
                        "alpn": ["h3"],
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "outbounds": [
                {"tag": "blocked", "protocol": "blackhole"},
                {
                    "tag": "direct",
                    "protocol": "freedom",
                    "settings": {"finalRules": [{
                        "action": "allow",
                        "network": "tcp",
                        "port": echo_addr.port(),
                        "ip": "127.0.0.1/32"
                    }]}
                }
            ],
            "routing": {
                "rules": [{
                    "type": "field",
                    "vlessRoute": 43981,
                    "outboundTag": "direct"
                }]
            }
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": "127.0.0.1",
                    "port": chimera_port
                },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256,
                        "alpn": ["h3"]
                    },
                    "hysteriaSettings": {
                        "version": 2,
                        "auth": ROUTED_AUTH
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port));
    wait_for_tcp(socks_addr);
    xray.assert_running();

    assert_socks5_echo(socks_addr, echo_addr, b"hysteria2 UUID route through Xray");
}

#[test]
#[ignore = "starts Chimera as server and ./xray with invalid hysteria2 auth"]
fn xray_client_rejects_invalid_hysteria2_auth_without_tunnel() {
    let workspace = workspace_root();
    let work_dir = create_test_dir("hysteria2-auth-reject");
    let echo_addr = start_tcp_echo_server();
    let chimera_port = free_localhost_port();
    let xray_socks_port = free_localhost_port();
    let (cert_path, key_path) = generate_test_certificate(&work_dir);
    let pinned_peer_cert_sha256 = first_cert_sha256_hex(&cert_path);

    let chimera_config_path = work_dir.join("chimera-hysteria2-auth-reject.json");
    let xray_config_path = work_dir.join("xray-hysteria2-auth-reject-client.json");

    write_json(
        &chimera_config_path,
        json!({
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": chimera_port,
                "protocol": "hysteria",
                "tag": "chimera-hysteria2-auth-reject",
                "settings": {
                    "version": 2,
                    "clients": [{"auth": HYSTERIA_AUTH}]
                },
                "streamSettings": {
                    "network": "quic",
                    "security": "tls",
                    "hysteriaSettings": {
                        "version": 2,
                        "up": "10 mbps",
                        "down": "10 mbps"
                    },
                    "tlsSettings": {
                        "alpn": ["h3"],
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                }
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }),
    );
    write_json(
        &xray_config_path,
        json!({
            "log": {"loglevel": "debug"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": xray_socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": "127.0.0.1",
                    "port": chimera_port
                },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned_peer_cert_sha256,
                        "alpn": ["h3"]
                    },
                    "hysteriaSettings": {
                        "version": 2,
                        "auth": "wrong-hysteria-auth-token"
                    }
                }
            }]
        }),
    );

    let mut chimera = start_chimera(&workspace, &work_dir, &chimera_config_path);
    chimera.assert_running();

    let mut xray = start_xray(&workspace, &work_dir, &xray_config_path);
    wait_for_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)));
    xray.assert_running();

    assert_socks5_echo_does_not_succeed(
        SocketAddr::from((Ipv4Addr::LOCALHOST, xray_socks_port)),
        echo_addr,
    );

    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        let logs = format!(
            "{}\n{}",
            read_lossy(&xray.stdout_path),
            read_lossy(&xray.stderr_path)
        );
        if logs.contains("proxy/hysteria: failed to find an available destination")
            && logs.contains("transport/internet/hysteria: auth failed")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Xray did not report Hysteria2 authentication failure; logs={logs}"
        );
        thread::sleep(CONNECT_RETRY_INTERVAL);
    }
}

fn workspace_root() -> PathBuf {
    for ancestor in Path::new(env!("CARGO_MANIFEST_DIR")).ancestors() {
        if ancestor.join("Cargo.toml").is_file()
            && ancestor.join("chimera_server_lib").is_dir()
        {
            return ancestor.to_path_buf();
        }
    }
    panic!(
        "failed to find Chimera workspace root from {}",
        env!("CARGO_MANIFEST_DIR")
    );
}

fn generate_test_certificate(work_dir: &Path) -> (PathBuf, PathBuf) {
    let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256)
        .expect("generate interop RSA key");
    let cert = rcgen::CertificateParams::new(["localhost".to_string()])
        .expect("build interop certificate params")
        .self_signed(&signing_key)
        .expect("generate interop certificate");
    let cert_path = work_dir.join("cert.pem");
    let key_path = work_dir.join("key.pem");
    fs::write(&cert_path, cert.pem()).expect("write interop certificate");
    fs::write(&key_path, signing_key.serialize_pem())
        .expect("write interop private key");
    (cert_path, key_path)
}

fn create_test_dir(name: &str) -> PathBuf {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_millis();
    let dir = env::temp_dir().join(format!(
        "chimera-xray-client-{name}-{}-{now}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create test directory");
    dir
}

fn write_json(path: &Path, value: serde_json::Value) {
    let content = serde_json::to_string_pretty(&value).expect("serialize json");
    fs::write(path, content).expect("write json config");
}

fn xray_shadowsocks_settings(port: u16, method: &str, password: &str) -> Value {
    json!({
        "address": "127.0.0.1",
        "port": port,
        "method": method,
        "password": password
    })
}

fn loopback_tcp_freedom_outbound(ports: &[u16]) -> Value {
    loopback_freedom_outbound(ports.iter().map(|&port| ("tcp", port)))
}

fn loopback_freedom_outbound(
    targets: impl IntoIterator<Item = (&'static str, u16)>,
) -> Value {
    let rules: Vec<_> = targets
        .into_iter()
        .map(|(network, port)| {
            json!({
                "action": "allow",
                "network": network,
                "port": port,
                "ip": "127.0.0.1/32"
            })
        })
        .collect();
    json!({
        "tag": "direct",
        "protocol": "freedom",
        "settings": {"finalRules": rules}
    })
}

#[derive(Clone, PartialEq, Message)]
struct UserDomainApplyPolicyRequest {
    #[prost(string, tag = "1")]
    json_config: String,
}

#[derive(Clone, PartialEq, Message)]
struct UserDomainApplyPolicyResponse {
    #[prost(message, optional, tag = "1")]
    revision: Option<UserDomainRevisionInfo>,
}

#[derive(Clone, PartialEq, Message)]
struct UserDomainRevisionInfo {
    #[prost(uint64, tag = "1")]
    version: u64,
}

fn signed_vless_domain_access_policy(uuid: &str, blocked_domain: &str) -> Value {
    let mut value = json!({
        "version": 1,
        "generatedAt": "2026-01-01T00:00:00.000Z",
        "sourceBackendVersion": "xray-client-e2e",
        "targetNodeUuid": "node-1",
        "defaultAction": "allow",
        "users": [{
            "userUuid": "xray-vless-domain-user",
            "protocolIdentity": {
                "vlessUuid": uuid,
                "vmessUuid": "",
                "tuicUuid": "",
                "hysteria2Password": "",
                "trojanPassword": "",
                "httpUsername": "",
                "socksUsername": ""
            },
            "mode": "denylist",
            "unknownTargetAction": "allow",
            "rules": [{
                "id": "blocked-domain",
                "domain": blocked_domain,
                "match": "exact",
                "action": "reject"
            }]
        }]
    });
    let checksum =
        to_lower_hex(digest(&SHA256, canonical_json(&value).as_bytes()).as_ref());
    value["checksum"] = Value::String(format!("sha256:{checksum}"));
    value
}

fn signed_vmess_domain_access_policy(uuid: &str, blocked_domain: &str) -> Value {
    let mut value = signed_vless_domain_access_policy(uuid, blocked_domain);
    value["users"][0]["protocolIdentity"]["vlessUuid"] =
        Value::String(String::new());
    value["users"][0]["protocolIdentity"]["vmessUuid"] =
        Value::String(uuid.to_string());
    value
        .as_object_mut()
        .expect("signed policy must be an object")
        .remove("checksum");
    value["checksum"] = Value::String(format!(
        "sha256:{}",
        to_lower_hex(digest(&SHA256, canonical_json(&value).as_bytes()).as_ref())
    ));
    value
}

fn signed_shadowsocks_domain_access_policy(
    email: &str,
    blocked_domain: &str,
) -> Value {
    let mut value = signed_vless_domain_access_policy("", blocked_domain);
    value["users"][0]["protocolIdentity"]["shadowsocksEmail"] =
        Value::String(email.to_string());
    value
        .as_object_mut()
        .expect("signed policy must be an object")
        .remove("checksum");
    value["checksum"] = Value::String(format!(
        "sha256:{}",
        to_lower_hex(digest(&SHA256, canonical_json(&value).as_bytes()).as_ref())
    ));
    value
}

fn signed_trojan_domain_access_policy(
    password: &str,
    blocked_domain: &str,
) -> Value {
    let mut value = signed_vless_domain_access_policy("", blocked_domain);
    value["users"][0]["protocolIdentity"]["vlessUuid"] =
        Value::String(String::new());
    value["users"][0]["protocolIdentity"]["trojanPassword"] =
        Value::String(password.to_string());
    value
        .as_object_mut()
        .expect("signed policy must be an object")
        .remove("checksum");
    value["checksum"] = Value::String(format!(
        "sha256:{}",
        to_lower_hex(digest(&SHA256, canonical_json(&value).as_bytes()).as_ref())
    ));
    value
}

fn signed_socks_domain_access_policy(username: &str, blocked_domain: &str) -> Value {
    let mut value = signed_vless_domain_access_policy("", blocked_domain);
    value["users"][0]["protocolIdentity"]["socksUsername"] =
        Value::String(username.to_string());
    value
        .as_object_mut()
        .expect("signed policy must be an object")
        .remove("checksum");
    value["checksum"] = Value::String(format!(
        "sha256:{}",
        to_lower_hex(digest(&SHA256, canonical_json(&value).as_bytes()).as_ref())
    ));
    value
}

fn signed_hysteria2_domain_access_policy(
    password: &str,
    blocked_domain: &str,
) -> Value {
    let mut value = signed_vless_domain_access_policy("", blocked_domain);
    value["users"][0]["protocolIdentity"]["vlessUuid"] =
        Value::String(String::new());
    value["users"][0]["protocolIdentity"]["hysteria2Password"] =
        Value::String(password.to_string());
    value
        .as_object_mut()
        .expect("signed policy must be an object")
        .remove("checksum");
    value["checksum"] = Value::String(format!(
        "sha256:{}",
        to_lower_hex(digest(&SHA256, canonical_json(&value).as_bytes()).as_ref())
    ));
    value
}

fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => serde_json::to_string(value).unwrap(),
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(values) => {
            let mut keys = values.keys().collect::<Vec<_>>();
            keys.sort();
            format!(
                "{{{}}}",
                keys.into_iter()
                    .map(|key| {
                        format!(
                            "{}:{}",
                            serde_json::to_string(key).unwrap(),
                            canonical_json(&values[key])
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}

fn first_cert_sha256_hex(cert_path: &Path) -> String {
    let cert_file = File::open(cert_path).expect("open pinned cert");
    let first_cert = certs(&mut BufReader::new(cert_file))
        .next()
        .expect("at least one cert in pem")
        .expect("parse first cert");
    to_lower_hex(digest(&SHA256, first_cert.as_ref()).as_ref())
}

fn to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut out, "{byte:02x}").expect("write hex");
    }
    out
}

fn install_rustls_provider() {
    RUSTLS_PROVIDER.call_once(|| {
        let _ = CryptoProvider::install_default(
            rustls::crypto::aws_lc_rs::default_provider(),
        );
    });
}

fn start_chimera(workspace: &Path, work_dir: &Path, config: &Path) -> ChildGuard {
    start_chimera_with_env(workspace, work_dir, config, &[])
}

fn start_chimera_with_env(
    workspace: &Path,
    work_dir: &Path,
    config: &Path,
    envs: &[(&str, &str)],
) -> ChildGuard {
    // Allow the same interoperability fixtures to exercise a dedicated
    // server binary. The ordinary app remains the default test subject.
    let binary = env::var_os("CHIMERA_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_chimera_server_app")));
    ChildGuard::spawn_with_env(
        "chimera",
        &binary,
        &[
            "--config",
            config.to_str().expect("config utf8"),
            "--format",
            "json",
        ],
        work_dir,
        envs,
    )
    .unwrap_or_else(|err| {
        panic!(
            "failed to start chimera from {} in {}: {err}",
            binary.display(),
            workspace.display()
        )
    })
}

fn xray_binary(workspace: &Path) -> PathBuf {
    env::var_os("XRAY_BIN")
        .map(PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                workspace.join(path)
            }
        })
        .unwrap_or_else(|| workspace.join("xray"))
}

fn xray_version_triplet(workspace: &Path) -> (u32, u32, u32) {
    let binary = xray_binary(workspace);
    let output = Command::new(&binary)
        .arg("version")
        .output()
        .unwrap_or_else(|err| {
            panic!(
                "failed to query Xray version from {}: {err}",
                binary.display()
            )
        });
    assert!(
        output.status.success(),
        "Xray version command failed for {}: {}",
        binary.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let version = stdout
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or_else(|| panic!("unexpected Xray version output: {stdout}"));
    let mut parts = version.split('.').map(|part| {
        part.parse::<u32>()
            .unwrap_or_else(|err| panic!("invalid Xray version {version:?}: {err}"))
    });
    let triplet = (
        parts.next().expect("Xray version major"),
        parts.next().expect("Xray version minor"),
        parts.next().expect("Xray version patch"),
    );
    assert!(
        parts.next().is_none(),
        "unexpected Xray version {version:?}"
    );
    triplet
}

fn hysteria_udp_interop_payload_size(workspace: &Path) -> usize {
    // Xray before v26.5.3 allocated exactly MaxUDPSize (4096 bytes) for the
    // complete Hysteria UDPMessage. A 4096-byte UDP payload plus its Hysteria
    // header therefore overflowed that client-side serialization buffer and was
    // silently dropped before QUIC fragmentation. 1d62941b, first released in
    // v26.5.3, switched the writer to the regular 8192-byte buffer.
    if xray_version_triplet(workspace) >= (26, 5, 3) {
        4 * 1024
    } else {
        4000
    }
}

fn start_xray(workspace: &Path, work_dir: &Path, config: &Path) -> ChildGuard {
    let binary = xray_binary(workspace);
    ChildGuard::spawn(
        "xray",
        &binary,
        &["run", "-c", config.to_str().expect("config utf8")],
        work_dir,
    )
    .unwrap_or_else(|err| {
        panic!("failed to start xray from {}: {err}", binary.display())
    })
}

fn start_tcp_echo_server() -> SocketAddr {
    start_tcp_echo_server_on(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        0,
    )))
}

fn start_tcp_echo_server_v6() -> Option<SocketAddr> {
    ipv6::loopback(try_start_tcp_echo_server_on(SocketAddr::from((
        Ipv6Addr::LOCALHOST,
        0,
    ))))
}

fn start_tcp_echo_server_with_counter() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind echo server");
    let addr = listener.local_addr().expect("echo addr");
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_task = accepted.clone();
    thread::spawn(move || {
        for stream in listener.incoming().take(16) {
            let Ok(mut stream) = stream else {
                continue;
            };
            accepted_task.fetch_add(1, Ordering::SeqCst);
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    (addr, accepted)
}

fn start_http_capture_server() -> (SocketAddr, mpsc::Receiver<String>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind HTTP capture server");
    let addr = listener.local_addr().expect("HTTP capture addr");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        let mut request = Vec::with_capacity(1024);
        while !request.ends_with(b"\r\n\r\n") && request.len() < 32 * 1024 {
            let mut byte = [0u8; 1];
            if stream.read_exact(&mut byte).is_err() {
                return;
            }
            request.push(byte[0]);
        }
        let request = String::from_utf8_lossy(&request).into_owned();
        let _ = sender.send(request);
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
    });
    (addr, receiver)
}

fn start_tcp_marker_echo_server(marker: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind marker echo server");
    let addr = listener.local_addr().expect("marker echo addr");
    thread::spawn(move || {
        for stream in listener.incoming().take(16) {
            let Ok(mut stream) = stream else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            thread::spawn(move || {
                let mut first = true;
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if first {
                                first = false;
                                if stream.write_all(marker).is_err() {
                                    break;
                                }
                            }
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    addr
}

fn start_proxy_protocol_marker_echo_server(
    version: u8,
    marker: &'static [u8],
) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind PROXY protocol echo server");
    let addr = listener.local_addr().expect("PROXY protocol echo addr");
    thread::spawn(move || {
        for stream in listener.incoming().take(16) {
            let Ok(mut stream) = stream else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            thread::spawn(move || {
                match version {
                    1 => {
                        let mut header = Vec::with_capacity(96);
                        while header.len() < 108 {
                            let mut byte = [0u8; 1];
                            if stream.read_exact(&mut byte).is_err() {
                                return;
                            }
                            header.push(byte[0]);
                            if header.ends_with(b"\r\n") {
                                break;
                            }
                        }
                        let Ok(header) = std::str::from_utf8(&header) else {
                            return;
                        };
                        assert!(
                            header.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 ")
                        );
                    }
                    2 => {
                        let mut header = [0u8; 16];
                        if stream.read_exact(&mut header).is_err() {
                            return;
                        }
                        assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n");
                        assert_eq!(header[12], 0x21);
                        assert_eq!(header[13], 0x11);
                        let address_len =
                            u16::from_be_bytes([header[14], header[15]]) as usize;
                        let mut address = vec![0u8; address_len];
                        if stream.read_exact(&mut address).is_err() {
                            return;
                        }
                        assert_eq!(address_len, 12);
                        assert_eq!(&address[..4], &[127, 0, 0, 1]);
                        assert_eq!(&address[4..8], &[127, 0, 0, 1]);
                    }
                    other => {
                        panic!("unsupported test PROXY protocol version {other}")
                    }
                }

                let mut first = true;
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if first {
                                first = false;
                                if stream.write_all(marker).is_err() {
                                    break;
                                }
                            }
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    addr
}

fn start_tcp_echo_server_on(bind_addr: SocketAddr) -> SocketAddr {
    try_start_tcp_echo_server_on(bind_addr).expect("bind echo server")
}

fn try_start_tcp_echo_server_on(bind_addr: SocketAddr) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(bind_addr)?;
    let addr = listener.local_addr().expect("echo addr");
    thread::spawn(move || {
        for stream in listener.incoming().take(16) {
            let Ok(mut stream) = stream else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    Ok(addr)
}

#[cfg(target_os = "linux")]
struct XudpPerfEchoCounters {
    sessions_per_run: usize,
    by_run: Vec<XudpPerfEchoRunCounters>,
}

#[cfg(target_os = "linux")]
struct XudpPerfEchoRunCounters {
    datagrams_received: AtomicUsize,
    datagrams_echoed: AtomicUsize,
}

#[cfg(target_os = "linux")]
async fn start_xudp_perf_echo_server(
    sessions_per_run: usize,
    runs: usize,
) -> (SocketAddr, Arc<XudpPerfEchoCounters>) {
    let socket = TokioUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind XUDP performance echo server");
    let addr = socket.local_addr().expect("XUDP performance echo address");
    let counters = Arc::new(XudpPerfEchoCounters {
        sessions_per_run,
        by_run: (0..runs)
            .map(|_| XudpPerfEchoRunCounters {
                datagrams_received: AtomicUsize::new(0),
                datagrams_echoed: AtomicUsize::new(0),
            })
            .collect(),
    });
    let task_counters = Arc::clone(&counters);
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let run_counters = (len >= 4)
                .then(|| u32::from_be_bytes(buf[..4].try_into().unwrap()))
                .and_then(|session_id| task_counters.for_session(session_id));
            if let Some(run_counters) = run_counters {
                run_counters
                    .datagrams_received
                    .fetch_add(1, Ordering::Relaxed);
            }
            match socket.send_to(&buf[..len], peer).await {
                Ok(sent) if sent == len => {
                    if let Some(run_counters) = run_counters {
                        run_counters
                            .datagrams_echoed
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                _ => break,
            }
        }
    });
    (addr, counters)
}

#[cfg(target_os = "linux")]
impl XudpPerfEchoCounters {
    fn for_session(&self, session_id: u32) -> Option<&XudpPerfEchoRunCounters> {
        if session_id & 0x8000_0000 != 0 {
            return None;
        }
        self.by_run.get(session_id as usize / self.sessions_per_run)
    }
}

async fn start_udp_echo_server() -> SocketAddr {
    let socket = TokioUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind UDP echo server");
    let addr = socket.local_addr().expect("UDP echo addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            if socket.send_to(&buf[..len], peer).await.is_err() {
                break;
            }
        }
    });
    addr
}

#[derive(Default)]
struct MkcpFaultStats {
    client_to_server_dropped: AtomicUsize,
    server_to_client_dropped: AtomicUsize,
    client_to_server_reordered: AtomicUsize,
    server_to_client_reordered: AtomicUsize,
}

struct MkcpFaultProxy {
    addr: SocketAddr,
    stats: Arc<MkcpFaultStats>,
}

impl MkcpFaultProxy {
    fn assert_bidirectional_faults_exercised(&self) {
        for (label, counter) in [
            (
                "client-to-server drops",
                &self.stats.client_to_server_dropped,
            ),
            (
                "server-to-client drops",
                &self.stats.server_to_client_dropped,
            ),
            (
                "client-to-server reorders",
                &self.stats.client_to_server_reordered,
            ),
            (
                "server-to-client reorders",
                &self.stats.server_to_client_reordered,
            ),
        ] {
            assert!(
                counter.load(Ordering::Relaxed) > 0,
                "mKCP fault proxy did not exercise {label}"
            );
        }
    }
}

async fn forward_mkcp_fault_packet(
    socket: &TokioUdpSocket,
    target: SocketAddr,
    packet: &[u8],
    packet_index: usize,
    held: &mut Option<Vec<u8>>,
    dropped: &AtomicUsize,
    reordered: &AtomicUsize,
) -> io::Result<()> {
    const DROP_EVERY: usize = 17;
    const REORDER_EVERY: usize = 13;

    if packet_index.is_multiple_of(DROP_EVERY) {
        dropped.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    if let Some(held_packet) = held.take() {
        socket.send_to(packet, target).await?;
        socket.send_to(&held_packet, target).await?;
        reordered.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    if packet_index.is_multiple_of(REORDER_EVERY) {
        *held = Some(packet.to_vec());
        return Ok(());
    }
    socket.send_to(packet, target).await?;
    Ok(())
}

async fn start_mkcp_fault_proxy(server_addr: SocketAddr) -> MkcpFaultProxy {
    let socket = TokioUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mKCP fault proxy");
    let addr = socket.local_addr().expect("mKCP fault proxy addr");
    let stats = Arc::new(MkcpFaultStats::default());
    let task_stats = stats.clone();

    tokio::spawn(async move {
        let mut client_addr = None;
        let mut client_packet_index = 0usize;
        let mut server_packet_index = 0usize;
        let mut held_to_server = None;
        let mut held_to_client = None;
        let mut buf = [0u8; 65_535];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let result = if peer == server_addr {
                let Some(client_addr) = client_addr else {
                    continue;
                };
                server_packet_index += 1;
                forward_mkcp_fault_packet(
                    &socket,
                    client_addr,
                    &buf[..len],
                    server_packet_index,
                    &mut held_to_client,
                    &task_stats.server_to_client_dropped,
                    &task_stats.server_to_client_reordered,
                )
                .await
            } else {
                client_addr = Some(peer);
                client_packet_index += 1;
                forward_mkcp_fault_packet(
                    &socket,
                    server_addr,
                    &buf[..len],
                    client_packet_index,
                    &mut held_to_server,
                    &task_stats.client_to_server_dropped,
                    &task_stats.client_to_server_reordered,
                )
                .await
            };
            if result.is_err() {
                break;
            }
        }
    });

    MkcpFaultProxy { addr, stats }
}

#[cfg(feature = "brutal-pacing-trace")]
struct LossyUdpProxy {
    addr: SocketAddr,
    drop_every: Arc<AtomicUsize>,
    server_packets: Arc<AtomicUsize>,
    dropped_server_packets: Arc<AtomicUsize>,
}

#[cfg(feature = "brutal-pacing-trace")]
impl LossyUdpProxy {
    fn set_drop_every(&self, every: usize) {
        self.drop_every.store(every, Ordering::Relaxed);
    }

    fn server_packets(&self) -> usize {
        self.server_packets.load(Ordering::Relaxed)
    }

    fn dropped_server_packets(&self) -> usize {
        self.dropped_server_packets.load(Ordering::Relaxed)
    }
}

#[cfg(feature = "brutal-pacing-trace")]
async fn start_lossy_udp_proxy(server_addr: SocketAddr) -> LossyUdpProxy {
    let socket = TokioUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind lossy Hysteria UDP proxy");
    let addr = socket.local_addr().expect("lossy Hysteria UDP proxy addr");
    let drop_every = Arc::new(AtomicUsize::new(0));
    let server_packets = Arc::new(AtomicUsize::new(0));
    let dropped_server_packets = Arc::new(AtomicUsize::new(0));
    let task_drop_every = drop_every.clone();
    let task_server_packets = server_packets.clone();
    let task_dropped_server_packets = dropped_server_packets.clone();

    tokio::spawn(async move {
        let mut client_addr = None;
        let mut buf = [0u8; 65_535];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            if peer == server_addr {
                let Some(client_addr) = client_addr else {
                    continue;
                };
                let packet_index =
                    task_server_packets.fetch_add(1, Ordering::Relaxed) + 1;
                let every = task_drop_every.load(Ordering::Relaxed);
                if every > 0 && packet_index.is_multiple_of(every) {
                    task_dropped_server_packets.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if socket.send_to(&buf[..len], client_addr).await.is_err() {
                    break;
                }
            } else {
                client_addr = Some(peer);
                if socket.send_to(&buf[..len], server_addr).await.is_err() {
                    break;
                }
            }
        }
    });

    LossyUdpProxy {
        addr,
        drop_every,
        server_packets,
        dropped_server_packets,
    }
}

async fn assert_tls_handshake_to_localhost(_workspace: &Path, addr: SocketAddr) {
    let connector = TlsConnector::from(Arc::new(tls_test_client_config()));
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect fallback target through chimera");
    let server_name =
        ServerName::try_from("localhost").expect("valid fallback server name");
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("fallback TLS handshake should complete");
    tls.shutdown().await.expect("shutdown fallback TLS stream");
}

async fn start_tls13_dest() -> SocketAddr {
    start_tls13_dest_with_counter().await.0
}

async fn start_tls_echo_server() -> SocketAddr {
    install_rustls_provider();
    let acceptor =
        TlsAcceptor::from(Arc::new(tls_test_support::tls_server_config()));
    let listener =
        TokioTcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind tls echo server");
    let addr = listener.local_addr().expect("tls echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if tls.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            if tls.flush().await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    addr
}

async fn start_tls13_dest_with_counter() -> (SocketAddr, Arc<AtomicUsize>) {
    install_rustls_provider();
    tls_test_support::start_reality_destination().await
}

fn tls_test_client_config() -> RustlsClientConfig {
    install_rustls_provider();
    RustlsClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("default TLS versions")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptTestServerCert))
    .with_no_client_auth()
}

async fn assert_socks5_echo_async(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    payload: &[u8],
) {
    assert_socks5_echo_async_with_timeout(
        socks_addr,
        target_addr,
        payload,
        IO_TIMEOUT,
    )
    .await;
}

async fn assert_socks5_echo_async_with_timeout(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    payload: &[u8],
    timeout: Duration,
) {
    let mut stream = connect_socks5_tcp(socks_addr, target_addr).await;
    stream
        .write_all(payload)
        .await
        .expect("write async tunneled payload");
    stream.flush().await.expect("flush async tunneled payload");
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(timeout, stream.read_exact(&mut echoed))
        .await
        .expect("async tunneled echo timeout")
        .expect("read async tunneled echo response");
    assert_eq!(echoed, payload);
}

async fn assert_socks5_udp_echo(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    payload: &[u8],
) {
    assert_socks5_udp_packets(socks_addr, target_addr, [payload]).await;
}

async fn assert_socks5_udp_sequence(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    count: u8,
) {
    // Stay on one association past the Vision padding transition.
    let packets = (1..=count)
        .map(|n| vec![n; usize::from(n) * 73])
        .collect::<Vec<_>>();
    assert_socks5_udp_packets(
        socks_addr,
        target_addr,
        packets.iter().map(Vec::as_slice),
    )
    .await;
}

async fn assert_socks5_udp_packets<'a>(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    packets: impl IntoIterator<Item = &'a [u8]>,
) {
    let mut control = tokio::net::TcpStream::connect(socks_addr)
        .await
        .expect("connect xray SOCKS UDP control");
    control
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("SOCKS UDP hello");
    let mut hello = [0u8; 2];
    control
        .read_exact(&mut hello)
        .await
        .expect("SOCKS UDP hello response");
    assert_eq!(hello, [0x05, 0x00]);

    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .expect("SOCKS UDP associate request");
    let mut header = [0u8; 4];
    control
        .read_exact(&mut header)
        .await
        .expect("SOCKS UDP associate response");
    assert_eq!(header[1], 0x00, "SOCKS UDP associate failed");
    let mut relay_addr =
        read_async_socks_bound_address(&mut control, header[3]).await;
    if relay_addr.ip().is_unspecified() {
        relay_addr.set_ip(socks_addr.ip());
    }

    let udp = TokioUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind SOCKS UDP client");
    let target_ip = match target_addr.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => panic!("SOCKS UDP E2E target must be IPv4"),
    };
    let mut request = vec![0x00, 0x00, 0x00, 0x01];
    request.extend_from_slice(&target_ip.octets());
    request.extend_from_slice(&target_addr.port().to_be_bytes());
    let header_len = request.len();
    for payload in packets {
        request.truncate(header_len);
        request.extend_from_slice(payload);
        udp.send_to(&request, relay_addr)
            .await
            .expect("send SOCKS UDP payload");

        let mut response = vec![0u8; payload.len() + 64];
        let (len, _) =
            tokio::time::timeout(IO_TIMEOUT, udp.recv_from(&mut response))
                .await
                .expect("SOCKS UDP echo timeout")
                .expect("receive SOCKS UDP echo");
        let payload_offset = socks_udp_payload_offset(&response[..len]);
        assert_eq!(
            len - payload_offset,
            payload.len(),
            "SOCKS UDP echo length mismatch: received {}, expected {}",
            len - payload_offset,
            payload.len()
        );
        assert_eq!(&response[payload_offset..len], payload);
    }
}

#[cfg(target_os = "linux")]
struct XraySocksUdpAssociation {
    _control: tokio::net::TcpStream,
    udp: Arc<TokioUdpSocket>,
    relay_addr: SocketAddr,
}

#[cfg(target_os = "linux")]
struct XudpPerfSessionSample {
    latencies_microseconds: Vec<u64>,
    sent_packets: usize,
    received_packets: usize,
    response_timeout_packets: usize,
    not_sent_packets: usize,
    stale_response_packets: usize,
    first_send_at: Option<tokio::time::Instant>,
    last_response_at: Option<tokio::time::Instant>,
}

#[cfg(target_os = "linux")]
struct XudpPerfSessionConfig<'a> {
    target_addr: SocketAddr,
    session_id: u32,
    packet_count: usize,
    datagram_size: usize,
    inflight_window: usize,
    stale_session_ids: &'a [u32],
}

#[cfg(target_os = "linux")]
const XUDP_PERF_RESPONSE_TIMEOUT: Duration = Duration::from_secs(1);

#[cfg(target_os = "linux")]
async fn open_xray_socks_udp_association(
    socks_addr: SocketAddr,
) -> XraySocksUdpAssociation {
    let mut control = tokio::net::TcpStream::connect(socks_addr)
        .await
        .expect("connect Xray SOCKS UDP control");
    control
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("write Xray SOCKS UDP greeting");
    let mut greeting = [0u8; 2];
    control
        .read_exact(&mut greeting)
        .await
        .expect("read Xray SOCKS UDP greeting");
    assert_eq!(greeting, [0x05, 0x00]);

    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .expect("request Xray SOCKS UDP association");
    let mut response = [0u8; 4];
    control
        .read_exact(&mut response)
        .await
        .expect("read Xray SOCKS UDP association response");
    assert_eq!(response[0], 0x05);
    assert_eq!(response[1], 0x00, "Xray SOCKS UDP association failed");
    let mut relay_addr =
        read_async_socks_bound_address(&mut control, response[3]).await;
    if relay_addr.ip().is_unspecified() {
        relay_addr.set_ip(socks_addr.ip());
    }

    let udp = TokioUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind Xray SOCKS UDP client socket");
    XraySocksUdpAssociation {
        _control: control,
        udp: Arc::new(udp),
        relay_addr,
    }
}

#[cfg(target_os = "linux")]
async fn run_xudp_perf_session(
    udp: Arc<TokioUdpSocket>,
    relay_addr: SocketAddr,
    config: XudpPerfSessionConfig<'_>,
) -> io::Result<XudpPerfSessionSample> {
    let XudpPerfSessionConfig {
        target_addr,
        session_id,
        packet_count,
        datagram_size,
        inflight_window,
        stale_session_ids,
    } = config;
    let target_ip = match target_addr.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "XUDP performance target must be IPv4",
            ));
        }
    };
    let mut request = vec![0; datagram_size + 10];
    request[..4].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    request[4..8].copy_from_slice(&target_ip.octets());
    request[8..10].copy_from_slice(&target_addr.port().to_be_bytes());
    let mut response = vec![0; datagram_size + 64];
    let mut pending = HashMap::with_capacity(inflight_window);
    let mut latencies = Vec::with_capacity(packet_count);
    let mut next_sequence = 0usize;
    let mut stale_response_packets = 0usize;
    let mut first_send_at = None;
    let mut last_response_at = None;

    while next_sequence < packet_count || !pending.is_empty() {
        while next_sequence < packet_count && pending.len() < inflight_window {
            let sequence = next_sequence as u32;
            let marker = session_id.wrapping_mul(31).wrapping_add(sequence) as u8;
            request[10..14].copy_from_slice(&session_id.to_be_bytes());
            request[14..18].copy_from_slice(&sequence.to_be_bytes());
            request[18..].fill(marker);
            let sent_at = tokio::time::Instant::now();
            udp.send_to(&request, relay_addr).await?;
            first_send_at.get_or_insert_with(tokio::time::Instant::now);
            pending.insert(sequence, sent_at);
            next_sequence += 1;
        }

        let (length, source) = match tokio::time::timeout(
            XUDP_PERF_RESPONSE_TIMEOUT,
            udp.recv_from(&mut response),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => break,
        };
        if source != relay_addr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Xray SOCKS UDP response came from unexpected source {source}"
                ),
            ));
        }
        let payload_offset = socks_udp_payload_offset(&response[..length]);
        let Some(payload_length) = length.checked_sub(payload_offset) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Xray SOCKS UDP response address header was truncated",
            ));
        };
        if payload_length != datagram_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Xray SOCKS UDP response payload length was {payload_length}, expected {datagram_size}"
                ),
            ));
        }
        let payload = &response[payload_offset..length];
        let response_session = u32::from_be_bytes(payload[..4].try_into().unwrap());
        let sequence = u32::from_be_bytes(payload[4..8].try_into().unwrap());
        let marker =
            (response_session.wrapping_mul(31).wrapping_add(sequence)) as u8;
        if payload[8..].iter().any(|byte| *byte != marker) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("XUDP response payload changed for sequence {sequence}"),
            ));
        }
        if response_session != session_id {
            if stale_session_ids.contains(&response_session) {
                stale_response_packets += 1;
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "XUDP response was routed to session {response_session}, expected {session_id}"
                ),
            ));
        }
        let Some(sent_at) = pending.remove(&sequence) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duplicate or unexpected XUDP response sequence {sequence}"),
            ));
        };
        let received_at = tokio::time::Instant::now();
        latencies.push(received_at.duration_since(sent_at).as_micros() as u64);
        last_response_at = Some(received_at);
    }

    let received_packets = latencies.len();
    Ok(XudpPerfSessionSample {
        latencies_microseconds: latencies,
        sent_packets: next_sequence,
        received_packets,
        response_timeout_packets: next_sequence - received_packets,
        not_sent_packets: packet_count - next_sequence,
        stale_response_packets,
        first_send_at,
        last_response_at,
    })
}

#[cfg(target_os = "linux")]
fn xudp_perf_env(name: &str, default: usize) -> usize {
    env::var(name)
        .ok()
        .map(|value| {
            value
                .parse::<usize>()
                .unwrap_or_else(|error| panic!("{name} must be an integer: {error}"))
        })
        .unwrap_or(default)
}

#[cfg(target_os = "linux")]
fn percentile_microseconds(
    samples: &mut [u64],
    numerator: usize,
    denominator: usize,
) -> u64 {
    assert!(!samples.is_empty());
    samples.sort_unstable();
    let rank = samples
        .len()
        .saturating_mul(numerator)
        .div_ceil(denominator);
    samples[rank.saturating_sub(1).min(samples.len() - 1)]
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct LinuxProcessSnapshot {
    cpu_seconds: f64,
    rss_kib: u64,
    peak_rss_kib: u64,
}

#[cfg(target_os = "linux")]
fn linux_process_snapshot(pid: u32) -> io::Result<LinuxProcessSnapshot> {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    let status = fs::read_to_string(proc_dir.join("status"))?;
    let rss_kib = linux_status_kib(&status, "VmRSS:")?;
    let peak_rss_kib = linux_status_kib(&status, "VmHWM:")?;
    let stat = fs::read_to_string(proc_dir.join("stat"))?;
    let command_end = stat.rfind(')').ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid Linux process stat")
    })?;
    let fields = stat[command_end + 1..]
        .split_whitespace()
        .collect::<Vec<_>>();
    let user_ticks = fields
        .get(11)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing process utime")
        })?
        .parse::<u64>()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let system_ticks = fields
        .get(12)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing process stime")
        })?
        .parse::<u64>()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    // SAFETY: sysconf reads no pointers; _SC_CLK_TCK is a valid Linux selector.
    let ticks_per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks_per_second <= 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(LinuxProcessSnapshot {
        cpu_seconds: (user_ticks + system_ticks) as f64 / ticks_per_second as f64,
        rss_kib,
        peak_rss_kib,
    })
}

#[cfg(target_os = "linux")]
fn linux_status_kib(status: &str, name: &str) -> io::Result<u64> {
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix(name)
                .and_then(|value| value.split_whitespace().next())
                .and_then(|value| value.parse::<u64>().ok())
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("missing {name} in Linux process status"),
            )
        })
}

async fn assert_socks5_udp_domain_echo(
    socks_addr: SocketAddr,
    target_domain: &str,
    target_port: u16,
    payload: &[u8],
) {
    let mut control = tokio::net::TcpStream::connect(socks_addr)
        .await
        .expect("connect xray SOCKS UDP domain control");
    control
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("SOCKS UDP domain hello");
    let mut hello = [0u8; 2];
    control
        .read_exact(&mut hello)
        .await
        .expect("SOCKS UDP domain hello response");
    assert_eq!(hello, [0x05, 0x00]);

    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .expect("SOCKS UDP domain associate request");
    let mut header = [0u8; 4];
    control
        .read_exact(&mut header)
        .await
        .expect("SOCKS UDP domain associate response");
    assert_eq!(header[1], 0x00, "SOCKS UDP domain associate failed");
    let mut relay_addr =
        read_async_socks_bound_address(&mut control, header[3]).await;
    if relay_addr.ip().is_unspecified() {
        relay_addr.set_ip(socks_addr.ip());
    }

    let udp = TokioUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind SOCKS UDP domain client");
    let domain_bytes = target_domain.as_bytes();
    let domain_len = u8::try_from(domain_bytes.len()).expect("SOCKS domain length");
    let mut request = vec![0x00, 0x00, 0x00, 0x03, domain_len];
    request.extend_from_slice(domain_bytes);
    request.extend_from_slice(&target_port.to_be_bytes());
    request.extend_from_slice(payload);
    udp.send_to(&request, relay_addr)
        .await
        .expect("send SOCKS UDP domain payload");

    let mut response = vec![0u8; payload.len() + domain_bytes.len() + 64];
    let (len, _) = tokio::time::timeout(IO_TIMEOUT, udp.recv_from(&mut response))
        .await
        .expect("SOCKS UDP domain echo timeout")
        .expect("receive SOCKS UDP domain echo");
    let payload_offset = socks_udp_payload_offset(&response[..len]);
    assert!(payload_offset >= 2, "SOCKS UDP response missing port");
    let port_start = payload_offset - 2;
    assert_eq!(
        u16::from_be_bytes([response[port_start], response[port_start + 1]]),
        target_port
    );
    assert_eq!(&response[port_start + 2..len], payload);
}

async fn assert_socks5_udp_domain_echo_does_not_succeed(
    socks_addr: SocketAddr,
    target_domain: &str,
    target_port: u16,
) {
    let mut control = tokio::net::TcpStream::connect(socks_addr)
        .await
        .expect("connect xray SOCKS UDP rejected-domain control");
    control
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("SOCKS UDP rejected-domain hello");
    let mut hello = [0u8; 2];
    control
        .read_exact(&mut hello)
        .await
        .expect("SOCKS UDP rejected-domain hello response");
    assert_eq!(hello, [0x05, 0x00]);

    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .expect("SOCKS UDP rejected-domain associate request");
    let mut header = [0u8; 4];
    control
        .read_exact(&mut header)
        .await
        .expect("SOCKS UDP rejected-domain associate response");
    assert_eq!(header[1], 0x00, "SOCKS UDP associate failed");
    let mut relay_addr =
        read_async_socks_bound_address(&mut control, header[3]).await;
    if relay_addr.ip().is_unspecified() {
        relay_addr.set_ip(socks_addr.ip());
    }

    let udp = TokioUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind SOCKS UDP rejected-domain client");
    let domain_bytes = target_domain.as_bytes();
    let domain_len = u8::try_from(domain_bytes.len()).expect("SOCKS domain length");
    let mut request = vec![0x00, 0x00, 0x00, 0x03, domain_len];
    request.extend_from_slice(domain_bytes);
    request.extend_from_slice(&target_port.to_be_bytes());
    request.extend_from_slice(b"blocked XUDP payload");
    udp.send_to(&request, relay_addr)
        .await
        .expect("send SOCKS UDP rejected-domain payload");

    let mut response = vec![0u8; 256];
    if let Ok(Ok((len, _))) =
        tokio::time::timeout(IO_TIMEOUT, udp.recv_from(&mut response)).await
    {
        let payload_offset = socks_udp_payload_offset(&response[..len]);
        assert_ne!(
            &response[payload_offset..len],
            b"blocked XUDP payload",
            "unexpected successful XUDP domain policy echo"
        );
    }
}

async fn connect_grpc_channel(addr: SocketAddr) -> Channel {
    let endpoint = Endpoint::from_shared(format!("http://{addr}"))
        .expect("valid gRPC endpoint")
        .connect_timeout(IO_TIMEOUT)
        .timeout(IO_TIMEOUT);
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        match endpoint.clone().connect().await {
            Ok(channel) => return channel,
            Err(error) if Instant::now() < deadline => {
                tokio::time::sleep(CONNECT_RETRY_INTERVAL).await;
                drop(error);
            }
            Err(error) => panic!(
                "timed out connecting to Chimera gRPC endpoint {addr}: {error}"
            ),
        }
    }
}

async fn grpc_unary<Req, Resp>(
    channel: Channel,
    path: &'static str,
    request: Req,
) -> Result<Resp, Status>
where
    Req: Message + Default + Send + Sync + 'static,
    Resp: Message + Default + Send + Sync + 'static,
{
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready().await.map_err(|error| {
        Status::unknown(format!("gRPC service not ready: {error}"))
    })?;
    let response = grpc
        .unary(
            Request::new(request),
            PathAndQuery::from_static(path),
            tonic_prost::ProstCodec::default(),
        )
        .await?;
    Ok(response.into_inner())
}

async fn assert_tls_echo_through_socks(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    payload: &[u8],
) {
    let tcp = connect_socks5_tcp(socks_addr, target_addr).await;
    let connector = TlsConnector::from(Arc::new(tls_test_client_config()));
    let server_name =
        ServerName::try_from("localhost").expect("valid TLS echo server name");
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("TLS echo handshake through socks");
    tls.write_all(payload)
        .await
        .expect("write TLS echo payload");
    tls.flush().await.expect("flush TLS echo payload");
    let mut echoed = vec![0u8; payload.len()];
    tls.read_exact(&mut echoed)
        .await
        .expect("read TLS echo payload");
    assert_eq!(echoed, payload);
    tls.shutdown().await.expect("shutdown TLS echo stream");
}

async fn connect_socks5_tcp(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
) -> tokio::net::TcpStream {
    let mut stream = tokio::net::TcpStream::connect(socks_addr)
        .await
        .expect("connect xray socks inbound");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("socks hello");
    let mut hello = [0u8; 2];
    stream
        .read_exact(&mut hello)
        .await
        .expect("socks hello response");
    assert_eq!(hello, [0x05, 0x00], "SOCKS no-auth negotiation failed");

    let mut request = vec![0x05, 0x01, 0x00];
    match target_addr.ip() {
        std::net::IpAddr::V4(ip) => {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        }
    }
    request.extend_from_slice(&target_addr.port().to_be_bytes());
    stream
        .write_all(&request)
        .await
        .expect("socks connect request");

    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .expect("socks connect response header");
    assert_eq!(header[0], 0x05);
    assert_eq!(header[1], 0x00, "SOCKS connect failed: {header:02x?}");
    let _ = read_async_socks_bound_address(&mut stream, header[3]).await;
    stream
}

async fn read_async_socks_bound_address(
    stream: &mut tokio::net::TcpStream,
    atyp: u8,
) -> SocketAddr {
    let ip = match atyp {
        0x01 => {
            let mut bytes = [0u8; 4];
            stream.read_exact(&mut bytes).await.expect("socks ipv4");
            std::net::IpAddr::V4(Ipv4Addr::from(bytes))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.expect("socks domain len");
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await.expect("socks domain");
            let domain = String::from_utf8(domain).expect("socks domain utf8");
            tokio::net::lookup_host((domain.as_str(), 0))
                .await
                .expect("resolve socks bound domain")
                .next()
                .expect("socks bound domain address")
                .ip()
        }
        0x04 => {
            let mut bytes = [0u8; 16];
            stream.read_exact(&mut bytes).await.expect("socks ipv6");
            std::net::IpAddr::V6(Ipv6Addr::from(bytes))
        }
        atyp => panic!("unsupported SOCKS address type {atyp:#x}"),
    };
    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .await
        .expect("socks bound port");
    SocketAddr::new(ip, u16::from_be_bytes(port))
}

fn socks_udp_payload_offset(packet: &[u8]) -> usize {
    assert!(packet.len() >= 4, "SOCKS UDP packet too short");
    assert_eq!(&packet[..3], &[0x00, 0x00, 0x00]);
    match packet[3] {
        0x01 => 10,
        0x03 => 7 + packet.get(4).copied().unwrap_or_default() as usize,
        0x04 => 22,
        atyp => panic!("unsupported SOCKS UDP address type {atyp:#x}"),
    }
}

fn assert_http_forward_response(proxy_addr: SocketAddr, request: &str) {
    let mut stream = TcpStream::connect_timeout(&proxy_addr, IO_TIMEOUT)
        .expect("connect HTTP forward proxy inbound");
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .expect("set HTTP forward read timeout");
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .expect("set HTTP forward write timeout");
    stream
        .write_all(request.as_bytes())
        .expect("write HTTP forward request");
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        stream
            .read_exact(&mut byte)
            .expect("read HTTP forward response header");
        response.push(byte[0]);
    }
    let header = String::from_utf8_lossy(&response);
    assert!(header.starts_with("HTTP/1.1 200 OK"), "{header}");
    let content_length = header
        .lines()
        .find_map(|line| {
            line.strip_prefix("Content-Length:")
                .and_then(|value| value.trim().parse::<usize>().ok())
        })
        .expect("HTTP forward response Content-Length");
    let mut body = vec![0u8; content_length];
    stream
        .read_exact(&mut body)
        .expect("read HTTP forward response body");
    assert_eq!(body, b"ok");
}

fn assert_http_connect_echo(
    proxy_addr: SocketAddr,
    target_addr: SocketAddr,
    proxy_authorization: Option<&str>,
    payload: &[u8],
) {
    let mut stream = TcpStream::connect_timeout(&proxy_addr, IO_TIMEOUT)
        .expect("connect HTTP proxy inbound");
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .expect("set HTTP proxy read timeout");
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .expect("set HTTP proxy write timeout");

    let mut request =
        format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n");
    if let Some(value) = proxy_authorization {
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .expect("write HTTP CONNECT request");

    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        stream
            .read_exact(&mut byte)
            .expect("read HTTP CONNECT response");
        response.push(byte[0]);
        assert!(response.len() <= 4096, "HTTP CONNECT response too large");
    }
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 200") || response.starts_with("HTTP/1.0 200"),
        "unexpected HTTP CONNECT response: {response}"
    );

    stream
        .write_all(payload)
        .expect("write HTTP CONNECT tunnel payload");
    let mut echoed = vec![0u8; payload.len()];
    stream
        .read_exact(&mut echoed)
        .expect("read HTTP CONNECT tunnel echo");
    assert_eq!(echoed, payload);
}

fn assert_socks5_echo(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    payload: &[u8],
) {
    assert_socks5_echo_sequence(socks_addr, target_addr, &[payload]);
}

fn assert_socks5_echo_sequence(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    payloads: &[&[u8]],
) {
    let mut request = vec![0x05, 0x01, 0x00];
    match target_addr.ip() {
        std::net::IpAddr::V4(ip) => {
            let port = target_addr.port().to_be_bytes();
            request.extend_from_slice(&[
                0x05,
                0x01,
                0x00,
                0x01,
                ip.octets()[0],
                ip.octets()[1],
                ip.octets()[2],
                ip.octets()[3],
                port[0],
                port[1],
            ]);
        }
        std::net::IpAddr::V6(ip) => {
            let port = target_addr.port().to_be_bytes();
            request.extend_from_slice(&[0x05, 0x01, 0x00, 0x04]);
            request.extend_from_slice(&ip.octets());
            request.extend_from_slice(&port);
        }
    }

    let mut stream = TcpStream::connect_timeout(&socks_addr, IO_TIMEOUT)
        .expect("connect xray socks inbound");
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .expect("set write timeout");
    stream.write_all(&request[..3]).expect("socks hello");
    let mut hello = [0u8; 2];
    stream.read_exact(&mut hello).expect("socks hello response");
    assert_eq!(hello, [0x05, 0x00], "SOCKS no-auth negotiation failed");
    stream
        .write_all(&request[3..])
        .expect("socks connect request");
    read_socks_connect_response(&mut stream).expect("socks connect response");

    for payload in payloads {
        stream.write_all(payload).expect("write tunneled payload");
        let mut echoed = vec![0u8; payload.len()];
        read_exact_with_deadline(&mut stream, &mut echoed)
            .expect("read tunneled echo response");
        assert_eq!(echoed.as_slice(), *payload);
    }
}

fn assert_socks5_echo_does_not_succeed(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
) {
    let mut stream = TcpStream::connect_timeout(&socks_addr, IO_TIMEOUT)
        .expect("connect xray socks inbound");
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .expect("set write timeout");

    stream.write_all(&[0x05, 0x01, 0x00]).expect("socks hello");
    let mut hello = [0u8; 2];
    stream.read_exact(&mut hello).expect("socks hello response");
    assert_eq!(hello, [0x05, 0x00], "SOCKS no-auth negotiation failed");

    let ip = match target_addr.ip() {
        std::net::IpAddr::V4(ip) => ip.octets(),
        std::net::IpAddr::V6(_) => panic!("test only uses ipv4 target"),
    };
    let port = target_addr.port().to_be_bytes();
    stream
        .write_all(&[
            0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], port[0], port[1],
        ])
        .expect("socks connect request");

    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .expect("socks response header");
    assert_eq!(header[0], 0x05);
    if header[1] != 0x00 {
        return;
    }
    read_socks_bound_address_tail(&mut stream, header[3])
        .expect("socks success response tail");

    let payload = b"wrong short id must not echo";
    stream.write_all(payload).expect("write tunneled payload");
    let mut echoed = vec![0u8; payload.len()];
    if let Ok(()) = stream.read_exact(&mut echoed) {
        assert_ne!(echoed, payload, "unexpected successful tunneled echo");
    }
}

fn assert_socks5_domain_echo(
    socks_addr: SocketAddr,
    domain: &str,
    port: u16,
    payload: &[u8],
) {
    let domain = domain.as_bytes();
    assert!(domain.len() <= u8::MAX as usize);
    let mut request =
        vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    request.extend_from_slice(domain);
    request.extend_from_slice(&port.to_be_bytes());
    assert_socks5_request_echo(socks_addr, &request, payload);
}

fn assert_socks5_ip_http_host_echo(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    host: &str,
    body: &[u8],
) {
    let request = socks5_ip_connect_request(target_addr);
    let http_request = format!(
        "POST /route-only HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        String::from_utf8_lossy(body)
    );
    assert_socks5_request_echo(socks_addr, &request, http_request.as_bytes());
}

fn assert_socks5_ip_http_host_echo_does_not_succeed(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    host: &str,
    body: &[u8],
) {
    let request = socks5_ip_connect_request(target_addr);
    let http_request = format!(
        "POST /route-only HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        String::from_utf8_lossy(body)
    );
    assert_socks5_request_does_not_succeed(
        socks_addr,
        &request,
        http_request.as_bytes(),
    );
}

fn socks5_ip_connect_request(target_addr: SocketAddr) -> Vec<u8> {
    let mut request = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01];
    match target_addr.ip() {
        std::net::IpAddr::V4(ip) => request.extend_from_slice(&ip.octets()),
        std::net::IpAddr::V6(ip) => {
            request[6] = 0x04;
            request.extend_from_slice(&ip.octets());
        }
    }
    request.extend_from_slice(&target_addr.port().to_be_bytes());
    request
}

fn assert_socks5_request_does_not_succeed(
    socks_addr: SocketAddr,
    request: &[u8],
    payload: &[u8],
) {
    let mut stream = TcpStream::connect_timeout(&socks_addr, IO_TIMEOUT)
        .expect("connect xray socks inbound");
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .expect("set write timeout");
    stream.write_all(&request[..3]).expect("socks hello");
    let mut hello = [0u8; 2];
    stream.read_exact(&mut hello).expect("socks hello response");
    assert_eq!(hello, [0x05, 0x00], "SOCKS no-auth negotiation failed");
    stream
        .write_all(&request[3..])
        .expect("socks connect request");

    let mut response = [0u8; 4];
    if stream.read_exact(&mut response).is_err() {
        return;
    }
    assert_eq!(response[0], 0x05);
    if response[1] != 0x00 {
        return;
    }
    read_socks_bound_address_tail(&mut stream, response[3])
        .expect("read successful SOCKS response tail");

    stream.write_all(payload).expect("write blocked payload");
    let mut echoed = vec![0u8; payload.len()];
    if stream.read_exact(&mut echoed).is_ok() {
        assert_ne!(echoed, payload, "unexpected successful policy echo");
    }
}

fn assert_socks5_domain_echo_does_not_succeed(
    socks_addr: SocketAddr,
    domain: &str,
    port: u16,
) {
    let domain = domain.as_bytes();
    assert!(domain.len() <= u8::MAX as usize);
    let mut stream = TcpStream::connect_timeout(&socks_addr, IO_TIMEOUT)
        .expect("connect xray socks inbound");
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .expect("set write timeout");
    stream.write_all(&[0x05, 0x01, 0x00]).expect("socks hello");
    let mut hello = [0u8; 2];
    stream.read_exact(&mut hello).expect("socks hello response");
    assert_eq!(hello, [0x05, 0x00], "SOCKS no-auth negotiation failed");

    let mut request = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    request.extend_from_slice(domain);
    request.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&request)
        .expect("socks domain connect request");

    let mut response = [0u8; 4];
    if stream.read_exact(&mut response).is_err() {
        return;
    }
    assert_eq!(response[0], 0x05);
    if response[1] != 0x00 {
        return;
    }
    read_socks_bound_address_tail(&mut stream, response[3])
        .expect("read successful SOCKS domain response tail");

    let payload = b"blocked domain must not echo";
    stream.write_all(payload).expect("write blocked payload");
    let mut echoed = vec![0u8; payload.len()];
    if stream.read_exact(&mut echoed).is_ok() {
        assert_ne!(echoed, payload, "unexpected successful domain policy echo");
    }
}

fn assert_socks5_request_echo(
    socks_addr: SocketAddr,
    request: &[u8],
    payload: &[u8],
) {
    let mut stream = TcpStream::connect_timeout(&socks_addr, IO_TIMEOUT)
        .expect("connect xray socks inbound");
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .expect("set write timeout");

    stream.write_all(&request[..3]).expect("socks hello");
    let mut hello = [0u8; 2];
    stream.read_exact(&mut hello).expect("socks hello response");
    assert_eq!(hello, [0x05, 0x00], "SOCKS no-auth negotiation failed");

    stream
        .write_all(&request[3..])
        .expect("socks connect request");
    read_socks_connect_response(&mut stream).expect("socks connect response");

    stream.write_all(payload).expect("write tunneled payload");
    let mut echoed = vec![0u8; payload.len()];
    read_exact_with_deadline(&mut stream, &mut echoed)
        .expect("read tunneled echo response");
    assert_eq!(echoed, payload);
}

fn read_exact_with_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
) -> io::Result<()> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut read = 0;
    while read < buf.len() {
        match stream.read(&mut buf[read..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading tunneled data",
                ));
            }
            Ok(n) => read += n,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && Instant::now() < deadline =>
            {
                thread::sleep(CONNECT_RETRY_INTERVAL);
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn deterministic_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|idx| (idx.wrapping_mul(31).wrapping_add(17) % 251) as u8)
        .collect()
}

fn read_socks_connect_response(stream: &mut TcpStream) -> io::Result<()> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    if header[0] != 0x05 || header[1] != 0x00 {
        return Err(io::Error::other(format!(
            "SOCKS connect failed: header={header:02x?}"
        )));
    }
    read_socks_bound_address_tail(stream, header[3])
}

fn read_socks_bound_address_tail(
    stream: &mut TcpStream,
    atyp: u8,
) -> io::Result<()> {
    match atyp {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest)?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest)?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest)?;
        }
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS address type {atyp:#x}"),
            ));
        }
    }
    Ok(())
}

fn wait_for_tcp(addr: SocketAddr) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, CONNECT_RETRY_INTERVAL).is_ok() {
            return;
        }
        thread::sleep(CONNECT_RETRY_INTERVAL);
    }
    panic!("timed out waiting for TCP listener at {addr}");
}

fn wait_for_counter(counter: &AtomicUsize, expected: usize) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    while Instant::now() < deadline {
        if counter.load(Ordering::SeqCst) >= expected {
            return;
        }
        thread::sleep(CONNECT_RETRY_INTERVAL);
    }
    panic!(
        "timed out waiting for counter to reach {expected}; got {}",
        counter.load(Ordering::SeqCst)
    );
}

fn free_localhost_port() -> u16 {
    TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .expect("bind ephemeral port")
        .local_addr()
        .expect("ephemeral local addr")
        .port()
}

fn free_localhost_udp_port() -> u16 {
    std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .expect("bind ephemeral UDP port")
        .local_addr()
        .expect("ephemeral UDP local addr")
        .port()
}

fn read_lossy(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|err| format!("<failed to read {}: {err}>", path.display()))
}

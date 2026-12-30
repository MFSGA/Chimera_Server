//! Local-only fixtures. Never emit `vlessenc` output or serialized keys.
use super::*;

use super::vless_fixture::{Fixture, key_pair};

fn start_with_deadline(
    handshake: u32,
    dir: &Path,
    secret: &str,
    flow: &str,
    targets: &[(&'static str, u16)],
) -> (ChildGuard, SocketAddr) {
    let port = free_localhost_port();
    let config = dir.join("server.json");
    write_json(
        &config,
        json!({
            "policy":{"levels":{"0":{"handshake":handshake}}},
            "inbounds":[{"listen":"127.0.0.1","port":port,"tag":"encrypted","protocol":"vless",
                "settings":{"decryption":secret,"flow":flow,"testseed":[800,400,800,128],
                    "users":[{"id":TEST_UUID,"email":"echo@example.test"}]}}],
            "outbounds":[loopback_freedom_outbound(targets.iter().copied())]
        }),
    );
    let mut server = start_chimera(&workspace_root(), dir, &config);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    wait_for_tcp(addr);
    assert!(
        server.child.try_wait().unwrap().is_none(),
        "server failed to start"
    );
    (server, addr)
}

fn start_client(
    dir: &Path,
    port: u16,
    encryption: &str,
    flow: &str,
    user: &str,
) -> (ChildGuard, SocketAddr) {
    let socks = free_localhost_port();
    let config = dir.join("client.json");
    write_json(
        &config,
        json!({
            "log":{"loglevel":"warning"},
            "inbounds":[{"listen":"127.0.0.1","port":socks,"protocol":"socks","settings":{"auth":"noauth","udp":true}}],
            "outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":port,"id":user,"encryption":encryption,"flow":flow}}]
        }),
    );
    let mut client = start_xray(&workspace_root(), dir, &config);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks));
    wait_for_tcp(addr);
    assert!(
        client.child.try_wait().unwrap().is_none(),
        "client failed to start"
    );
    (client, addr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "uses XRAY_BIN for VLESS Encryption, Vision Direct, XUDP and chained relay authentication"]
async fn xray_client_vless_encryption_matrix() {
    let echo = start_tcp_echo_server();
    let tls = start_tls_echo_server().await;
    let udp = start_udp_echo_server().await;
    for (mode, kind, zero_rtt, vision) in [
        ("native", "x25519", false, false),
        ("xorpub", "mlkem", true, false),
        ("random", "chain", true, true),
        ("native", "mlkem", false, true),
    ] {
        eprintln!(
            "VLESS Encryption {mode} {kind} resumed-mode={zero_rtt} vision={vision}"
        );
        let fixture = Fixture::new("vless-encryption");
        let (private, public) = key_pair(kind);
        let prefix = format!("mlkem768x25519plus.{mode}");
        let (time, rtt) = if zero_rtt {
            ("300-600s", "0rtt")
        } else {
            ("0s", "1rtt")
        };
        let flow = if vision { "xtls-rprx-vision" } else { "" };
        let padding = if kind == "chain" {
            "100-120-120.100-1-1.100-80-80."
        } else {
            ""
        };
        let (_server, server) = start_with_deadline(
            60,
            &fixture.0,
            &format!("{prefix}.{time}.{padding}{private}"),
            flow,
            &[
                ("tcp", echo.port()),
                ("tcp", tls.port()),
                ("udp", udp.port()),
            ],
        );
        let (_client, socks) = start_client(
            &fixture.0,
            server.port(),
            &format!("{prefix}.{rtt}.{padding}{public}"),
            flow,
            TEST_UUID,
        );
        assert_socks5_echo_async(socks, echo, b"encrypted").await;
        assert_socks5_echo_async(socks, echo, &deterministic_payload(256 * 1024))
            .await;
        assert_socks5_udp_sequence(socks, udp, 12).await;
        if vision {
            tokio::time::timeout(
                Duration::from_secs(15),
                assert_tls_echo_through_socks(
                    socks,
                    tls,
                    &deterministic_payload(96 * 1024),
                ),
            )
            .await
            .expect("Vision inner TLS timed out");
        }
    }
}

// A transparent loopback relay records just this fixture's first flight
// in memory. Its size distinguishes ticket use from a second full exchange.
async fn observe_handshake(
    listener: &TokioTcpListener,
    server: SocketAddr,
) -> io::Result<Vec<u8>> {
    let (mut client, _) = listener.accept().await?;
    let mut dest = tokio::net::TcpStream::connect(server).await?;
    let mut from_client = [0; 257];
    let mut from_server = [0; 257];
    let mut first = Vec::new();
    loop {
        tokio::select! {
            n=client.read(&mut from_client)=>{
                let n=n?;
                if n==0 || first.len()+n>65536 {return Err(io::ErrorKind::InvalidData.into())}
                first.extend_from_slice(&from_client[..n]);
                dest.write_all(&from_client[..n]).await?;
            }
            n=dest.read(&mut from_server)=>{
                let n=n?;
                if n==0 {return Err(io::ErrorKind::UnexpectedEof.into())}
                client.write_all(&from_server[..n]).await?;
                break;
            }
        }
    }
    // The test closes the SOCKS stream after the echo. A half-closed
    // connection may linger on some platforms; finish this peer explicitly.
    let (mut client_read, mut client_write) = client.split();
    let (mut dest_read, mut dest_write) = dest.split();
    tokio::select! {
        result=tokio::io::copy(&mut client_read,&mut dest_write)=>{result?;}
        result=tokio::io::copy(&mut dest_read,&mut client_write)=>{result?;}
    }
    Ok(first)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "uses XRAY_BIN for VLESS Encryption ticket resumption and replay rejection"]
async fn xray_client_vless_encryption_replay_and_authentication() {
    let fixture = Fixture::new("vless-encryption");
    let (private, public) = key_pair("x25519");
    let (target, counter) = start_tcp_echo_server_with_counter();
    let (_server, server) = start_with_deadline(
        60,
        &fixture.0,
        &format!("mlkem768x25519plus.native.600s.{private}"),
        "",
        &[("tcp", target.port())],
    );
    let proxy = TokioTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let encryption = format!("mlkem768x25519plus.native.0rtt.{public}");
    let (client, socks) = start_client(
        &fixture.0,
        proxy.local_addr().unwrap().port(),
        &encryption,
        "",
        TEST_UUID,
    );
    let mut captures = Vec::new();
    for _ in 0..2 {
        let (first, ()) = tokio::time::timeout(Duration::from_secs(12), async {
            tokio::join!(
                observe_handshake(&proxy, server),
                assert_socks5_echo_async(socks, target, b"resumption")
            )
        })
        .await
        .expect("client did not finish the encrypted exchange");
        captures.push(first.unwrap());
    }
    drop(client);
    assert!(captures[0].len() > 1200, "expected ML-KEM full handshake");
    let mut replay = captures.pop().unwrap();
    assert!(
        (99..1024).contains(&replay.len()),
        "expected resumed first flight"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    // The same resumed flight must not cause a second dial or deliver data.
    for len in [replay.len(), 97, 16] {
        let mut conn = tokio::net::TcpStream::connect(server).await.unwrap();
        conn.write_all(&replay[..len]).await.unwrap();
        let _ = conn.shutdown().await;
        let mut response = [0; 1];
        let read = tokio::time::timeout(IO_TIMEOUT, conn.read(&mut response))
            .await
            .expect("malformed exchange did not terminate");
        assert!(
            matches!(read, Ok(0))
                || read.is_err_and(|e| matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                )),
            "unexpected response"
        );
        replay[48] ^= 1;
    }
    for (id, settings) in [
        (WRONG_TEST_UUID, encryption),
        (
            TEST_UUID,
            format!("mlkem768x25519plus.native.1rtt.{}", key_pair("x25519").1),
        ),
        (TEST_UUID, String::from("none")),
    ] {
        let (_client, socks) =
            start_client(&fixture.0, server.port(), &settings, "", id);
        assert_socks5_echo_does_not_succeed(socks, target);
    }
    assert_eq!(counter.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "uses XRAY_BIN to resume while the original exchange still awaits client padding"]
async fn xray_client_vless_encryption_early_resumption() {
    let fixture = Fixture::new("vless-encryption");
    let (private, public) = key_pair("x25519");
    let target = start_tcp_echo_server();
    let (_server, server) = start_with_deadline(
        60,
        &fixture.0,
        &format!("mlkem768x25519plus.native.600s.100-120-120.{private}"),
        "",
        &[("tcp", target.port())],
    );
    let proxy = TokioTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let (_client, socks) = start_client(
        &fixture.0,
        proxy.local_addr().unwrap().port(),
        &format!("mlkem768x25519plus.native.0rtt.100-120-120.{public}"),
        "",
        TEST_UUID,
    );
    let original = async {
        // Leave client padding in the relay. The server has already sent
        // its complete ticket and the client can publish it immediately.
        let (mut client, _) = proxy.accept().await.unwrap();
        let mut dest = tokio::net::TcpStream::connect(server).await.unwrap();
        let mut hello = [0; 16 + 32 + 18 + 1184 + 32 + 16];
        client.read_exact(&mut hello).await.unwrap();
        dest.write_all(&hello).await.unwrap();
        let mut server_hello = [0; 1088 + 32 + 16 + 32 + 120];
        dest.read_exact(&mut server_hello).await.unwrap();
        client.write_all(&server_hello).await.unwrap();
        let mut pending = [0; 120 + 5];
        // Wait for an encrypted VLESS record, not a timer or a guess
        // about how quickly the client publishes the ticket.
        client.read_exact(&mut pending).await.unwrap();
        let (second, ()) = tokio::join!(
            observe_handshake(&proxy, server),
            assert_socks5_echo_async(socks, target, b"early resumption"),
        );
        assert!(
            second.unwrap().len() < 1024,
            "second connection used a full exchange"
        );
        dest.write_all(&pending).await.unwrap();
        let (mut cr, mut cw) = client.split();
        let (mut dr, mut dw) = dest.split();
        tokio::select! {
            result=tokio::io::copy(&mut cr,&mut dw)=>{result.unwrap();}
            result=tokio::io::copy(&mut dr,&mut cw)=>{result.unwrap();}
        }
    };
    tokio::time::timeout(Duration::from_secs(12), async {
        tokio::join!(
            original,
            assert_socks5_echo_async(socks, target, b"original")
        );
    })
    .await
    .expect("parallel resumption blocked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "uses XRAY_BIN to verify Xray starts its VLESS deadline after encrypted exchange"]
async fn xray_client_vless_encryption_deadline_starts_after_padding() {
    let fixture = Fixture::new("vless-encryption");
    let (private, public) = key_pair("x25519");
    let target = start_tcp_echo_server();
    let (_server, server) = start_with_deadline(
        1,
        &fixture.0,
        &format!(
            "mlkem768x25519plus.native.0s.100-120-120.100-1300-1300.100-40-40.{private}"
        ),
        "",
        &[("tcp", target.port())],
    );
    let (_client, socks) = start_client(
        &fixture.0,
        server.port(),
        &format!("mlkem768x25519plus.native.1rtt.{public}"),
        "",
        TEST_UUID,
    );
    assert_socks5_echo_async(socks, target, b"long server padding gap").await;
}

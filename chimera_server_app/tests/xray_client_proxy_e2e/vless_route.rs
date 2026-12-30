//! Xray's routing bytes are part of the wire UUID, not the stored account.
use super::*;

const ROUTED_ID: &str = "3ac9b383-75a1-abcd-8184-106c80eb2273";
const LABEL: &str = "route-user@example.test";
const ROUTE: u16 = 0xabcd;

async fn route_case(vision: bool, multiplex: bool) {
    let workspace = workspace_root();
    let dir = create_test_dir("vless-route");
    let (tcp, accepted) = start_tcp_echo_server_with_counter();
    let udp = start_udp_echo_server().await;
    let port = free_localhost_port();
    let mut server_stream = json!({"network":"tcp"});
    let mut client_stream = server_stream.clone();
    let mut flow = "";
    if vision {
        flow = "xtls-rprx-vision";
        let (cert, key) = generate_test_certificate(&dir);
        let pin = first_cert_sha256_hex(&cert);
        server_stream = json!({"network":"tcp","security":"tls","tlsSettings":{
            "serverName":"localhost","certificates":[{"certificateFile":cert,"keyFile":key}]
        }});
        client_stream = json!({"network":"tcp","security":"tls","tlsSettings":{
            "serverName":"localhost","pinnedPeerCertSha256":pin
        }});
    }
    let config = dir.join("server.json");
    write_json(
        &config,
        json!({
            "inbounds":[{"listen":"127.0.0.1","port":port,"tag":"routes","protocol":"vless",
                "settings":{"decryption":"none","clients":[{"id":TEST_UUID,"email":LABEL,"flow":flow}]},
                "streamSettings":server_stream}],
            "outbounds":[{"tag":"block","protocol":"blackhole"},
                loopback_freedom_outbound([("tcp",tcp.port()),("udp",udp.port())])],
            "routing":{"rules":[{"type":"field","inboundTag":["routes"],"user":[LABEL],"vlessRoute":ROUTE,"outboundTag":"direct"}]}
        }),
    );
    let mut server = start_chimera(&workspace, &dir, &config);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    wait_for_tcp(addr);
    let client = |id: &str| {
        let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
        let config = dir.join("client.json");
        let mut settings = json!({"address":"127.0.0.1","port":port,"id":id,"flow":flow,"encryption":"none"});
        if multiplex {
            settings["multiplex"] = json!({"maxInnerConns":4,"xudpMaxInnerConns":4});
        }
        write_json(
            &config,
            json!({
                "inbounds":[{"listen":"127.0.0.1","port":socks.port(),"protocol":"socks","settings":{"auth":"noauth","udp":true}}],
                "outbounds":[{"protocol":"vless","settings":settings,"streamSettings":client_stream}]
            }),
        );
        let mut client = start_xray(&workspace, &dir, &config);
        wait_for_tcp(socks);
        client.assert_running();
        (client, socks)
    };
    {
        let (_client, socks) = client(ROUTED_ID);
        assert_socks5_echo(socks, tcp, b"routed to the original account");
        assert_socks5_udp_echo(socks, udp, b"same route over XUDP").await;
    }
    assert_eq!(accepted.load(Ordering::Relaxed), 1);
    if !vision && !multiplex {
        // Stable Xray uses XUDP for this target port. Exercise the native
        // datagram command separately, including the two-byte reply header.
        let mut direct = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut request = vec![
            0, 0x3a, 0xc9, 0xb3, 0x83, 0x75, 0xa1, 0xab, 0xcd, 0x81, 0x84, 0x10,
            0x6c, 0x80, 0xeb, 0x22, 0x73, 0, 2,
        ];
        request.extend(udp.port().to_be_bytes());
        request.extend([1, 127, 0, 0, 1, 0, 2, 37, 42]);
        direct.write_all(&request).await.unwrap();
        let mut reply = [0u8; 6];
        tokio::time::timeout(IO_TIMEOUT, direct.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, [0, 0, 0, 2, 37, 42]);
        // The account's configured bytes select the blocked default. A
        // change outside [6,8) must not authenticate with the allowed route.
        for id in [TEST_UUID, "3ac9b383-75a1-abcd-8184-106c80eb2274"] {
            let (_client, socks) = client(id);
            assert_socks5_echo_does_not_succeed(socks, tcp);
            assert_eq!(accepted.load(Ordering::Relaxed), 1);
        }
    }
    server.assert_running();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "runs real Xray VLESS, native UDP and XUDP routing"]
async fn xray_client_vless_route_tcp_udp() {
    route_case(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "runs real Xray VLESS multiplex route inheritance"]
async fn xray_client_vless_route_multiplex() {
    route_case(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "runs real Xray TLS Vision using the transmitted UUID for padding"]
async fn xray_client_vless_route_vision() {
    route_case(true, false).await;
}

#[derive(Clone, PartialEq, Message)]
struct CounterName {
    #[prost(string, tag = "1")]
    name: String,
}

#[derive(Clone, PartialEq, Message)]
struct CounterReply {
    #[prost(message, optional, tag = "1")]
    stat: Option<Counter>,
}

#[derive(Clone, PartialEq, Message)]
struct Counter {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(int64, tag = "2")]
    value: i64,
}

async fn counter(channel: &Channel, direction: &str) -> i64 {
    let name = format!("user>>>{LABEL}>>>traffic>>>{direction}");
    let reply: CounterReply = grpc_unary(
        channel.clone(),
        "/xray.app.stats.command.StatsService/GetStats",
        CounterName { name: name.clone() },
    )
    .await
    .expect("read configured account counter");
    let stat = reply.stat.expect("registered user");
    assert_eq!(stat.name, name);
    stat.value
}

async fn raw_request(server: SocketAddr, port: u16, route: u16) -> bool {
    let mut stream = tokio::net::TcpStream::connect(server).await.unwrap();
    let mut request = vec![0, 0x3a, 0xc9, 0xb3, 0x83, 0x75, 0xa1];
    request.extend(route.to_be_bytes());
    request.extend([0x81, 0x84, 0x10, 0x6c, 0x80, 0xeb, 0x22, 0x73, 0, 1]);
    request.extend(port.to_be_bytes());
    request.extend([1, 127, 0, 0, 1]);
    request.extend(b"routed");
    stream.write_all(&request).await.unwrap();
    let mut response = [0; 8];
    matches!(
        tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut response)).await,
        Ok(Ok(_))
    ) && &response == b"\0\0routed"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "runs versioned VLESS routing and stats services"]
async fn xray_client_vless_route_explicit_zero_and_billing() {
    let dir = create_test_dir("vless-route-billing");
    let api = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
    let server = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
    let (allowed, hits) = start_tcp_echo_server_with_counter();
    let (denied, misses) = start_tcp_echo_server_with_counter();
    let (reversed, backwards) = start_tcp_echo_server_with_counter();
    let config = dir.join("server.json");
    write_json(
        &config,
        json!({
            "api":{"tag":"api","listen":api.to_string(),"services":["StatsService"]},
            "stats":{},"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}},
            "inbounds":[{"listen":"127.0.0.1","port":server.port(),"tag":"routes","protocol":"vless",
                "settings":{"decryption":"none","clients":[{"id":TEST_UUID,"email":LABEL}]}}],
            "outbounds":[{"tag":"block","protocol":"blackhole"},
                loopback_tcp_freedom_outbound(&[allowed.port(), denied.port(), reversed.port()])],
            "routing":{"rules":[
                {"type":"field","port":denied.port(),"inboundTag":["routes"],"vlessRoute":0,"outboundTag":"direct"},
                {"type":"field","port":reversed.port(),"inboundTag":["routes"],"vlessRoute":"43982-43981","outboundTag":"direct"},
                {"type":"field","port":allowed.port(),"inboundTag":["routes"],"vlessRoute":"0, 43981-43982","outboundTag":"direct"}
            ]}
        }),
    );
    let mut child = start_chimera(&workspace_root(), &dir, &config);
    wait_for_tcp(server);
    let channel = connect_grpc_channel(api).await;
    for (index, word) in [0, ROUTE].into_iter().enumerate() {
        assert!(raw_request(server, allowed.port(), word).await);
        let expected = (index as i64 + 1) * 6;
        for direction in ["uplink", "downlink"] {
            let deadline = Instant::now() + IO_TIMEOUT;
            loop {
                let value = counter(&channel, direction).await;
                if value == expected {
                    break;
                }
                assert!(
                    value < expected && Instant::now() < deadline,
                    "{direction}: expected {expected} bytes after {word}, got {value}"
                );
                tokio::time::sleep(CONNECT_RETRY_INTERVAL).await;
            }
        }
    }
    assert!(!raw_request(server, denied.port(), 0).await);
    assert!(!raw_request(server, reversed.port(), ROUTE).await);
    assert_eq!(hits.load(Ordering::Relaxed), 2);
    assert_eq!(misses.load(Ordering::Relaxed), 0);
    assert_eq!(backwards.load(Ordering::Relaxed), 0);
    child.assert_running();
}

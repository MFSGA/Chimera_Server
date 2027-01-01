use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};
use tsubasa_wire::transport::Client;

use super::*;
use crate::{
    beginning::start_bound_servers,
    config::{
        def::{InboudItem, PolicyConfig, PolicyLevelConfig, SystemPolicyConfig},
        rule::{PortListConfig, PortRangeConfig, RoutingConfig, RuleConfig},
        server_config::ServerProxyConfig,
    },
    outbound::freedom_outbound_allow_loopback,
    routing_state::RoutingState,
    runtime::{OutboundSummary, RuntimeState},
};

const TAG: &str = "tsubasa-relay-test";
const USER: &str = "tsubasa-verified-user";
const DIRECT: &str = "tsubasa-local-only";

#[test]
fn tsubasa_checks_the_untrusted_target_before_resolution() {
    let host = "example.test:80";
    assert_eq!(destination(host).unwrap().to_string(), host);
    for valid in ["127.0.0.1:53", "[::1]:65535"] {
        assert_eq!(
            destination(valid).unwrap().to_socket_addr_nonblocking(),
            Some(valid.parse().unwrap())
        );
    }
    for invalid in [
        ":53",
        "example.test",
        "a:0",
        "[::1]:0",
        "host:65536",
        "a\n:1",
        "a b:12",
        "user@host:22",
        "one/two:53",
        "a:80:22",
        "[bad]:22",
    ] {
        assert!(destination(invalid).is_err(), "{invalid:?}");
    }
}

fn runtime(config: &ServerConfig) -> RuntimeState {
    let blocked = OutboundSummary {
        tag: "blocked-tsubasa".into(),
        protocol: "blackhole".into(),
        proxy_settings_type: None,
        proxy_settings_value: None,
        sender_settings_type: None,
        sender_settings_value: None,
    };
    let runtime = RuntimeState::new(
        vec![config.clone()],
        vec![blocked, freedom_outbound_allow_loopback(DIRECT)],
    );
    runtime.replace_policy(Some(&PolicyConfig {
        levels: std::collections::HashMap::from([(
            0,
            Some(PolicyLevelConfig {
                stats_user_uplink: true,
                stats_user_downlink: true,
                stats_user_online: true,
                ..Default::default()
            }),
        )]),
        system: Some(SystemPolicyConfig {
            stats_inbound_uplink: true,
            stats_inbound_downlink: true,
            stats_outbound_uplink: true,
            stats_outbound_downlink: true,
        }),
    }));
    authorize(&runtime, USER);
    runtime
}

fn authorize(runtime: &RuntimeState, name: &str) {
    runtime.replace_routing(
        RoutingState::from_config(Some(&RoutingConfig {
            rules: vec![RuleConfig {
                inbound_tag: vec![TAG.to_owned()],
                user: vec![name.to_owned()],
                outbound_tag: Some(DIRECT.to_owned()),
                ..Default::default()
            }],
            ..Default::default()
        }))
        .unwrap(),
    );
}

fn block_listener(runtime: &RuntimeState, bind: SocketAddr) {
    let port = bind.port();
    runtime.replace_routing(
        RoutingState::from_config(Some(&RoutingConfig {
            rules: vec![
                RuleConfig {
                    local_ip: vec![bind.ip().to_string()],
                    local_port: PortListConfig(vec![PortRangeConfig {
                        from: port,
                        to: port,
                    }]),
                    outbound_tag: Some("blocked-tsubasa".into()),
                    ..Default::default()
                },
                RuleConfig {
                    inbound_tag: vec![TAG.to_owned()],
                    outbound_tag: Some(DIRECT.to_owned()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }))
        .unwrap(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tsubasa_auth_routing_accounting_and_listener_lifetime() {
    timeout(Duration::from_secs(40), async {
        let occupied = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bind = occupied.local_addr().unwrap();
        let item: InboudItem = serde_json::from_value(serde_json::json!({
            "tag":TAG, "listen":"127.0.0.1", "port":bind.port(), "protocol":"tsubasa",
            "settings":{"users":{ (USER):"local-test-only" }}
        })).unwrap();
        let config = ServerConfig::try_from(item).unwrap();
        let runtime = runtime(&config);
        let ServerProxyConfig::Tsubasa { config: settings } = &config.protocol else {
            panic!("expected Tsubasa");
        };
        let mut users = settings.derive_users().await.unwrap();
        let key = users.pop().unwrap().key;
        assert!(start_bound_servers(config.clone(), runtime.data_plane()).await.is_err());
        #[cfg(feature = "traffic")]
        assert!(!crate::traffic::snapshot().known_identities.contains(USER));
        drop(occupied);
        let tasks = start_bound_servers(config, runtime.data_plane()).await.unwrap();
        runtime.register_inbound_tasks(TAG, tasks.into_handles());
        #[cfg(feature = "traffic")]
        assert!(crate::traffic::snapshot().known_identities.contains(USER));

        let mut wrong = key.clone();
        wrong[0] ^= 1;
        let denied = tokio::spawn(Client::connect(bind, wrong, Default::default()));
        let junk = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        junk.send_to(&[0; 31], bind).await.unwrap();
        junk.send_to(&[0; 257], bind).await.unwrap();
        let client = Client::connect(bind, key, Default::default()).await.unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut stream = client.open_tcp(&tcp.local_addr().unwrap().to_string()).unwrap();
        stream.write_all(b"upload").await.unwrap();
        stream.shutdown().await.unwrap();
        let (mut peer, _) = tcp.accept().await.unwrap();
        let mut data = vec![];
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"upload");
        peer.write_all(b"download").await.unwrap();
        peer.shutdown().await.unwrap();
        data.clear();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"download");

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packets = client.open_udp(&udp.local_addr().unwrap().to_string()).unwrap();
        packets.send(b"query").unwrap();
        let mut buf = [0; 32];
        let (len, source) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"query");
        // A response that exceeds the path limit is lost individually.
        udp.send_to(&[0x40; 4096], source).await.unwrap();
        udp.send_to(b"answer", source).await.unwrap();
        assert_eq!(packets.recv().await.unwrap(), b"answer");
        // Cross a turn boundary in both directions. A rejected reply
        // must neither terminate the flow nor inflate the traffic counters.
        let replies_sent = udp::BURST as u8 + 4;
        for i in 0..replies_sent {
            packets.send(&[0x55, i]).unwrap();
            if i == 4 {
                udp.send_to(&[0x40; 4096], source).await.unwrap();
            }
            udp.send_to(&[i], source).await.unwrap();
        }
        let mut uploads = Vec::new();
        for _ in 0..replies_sent {
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(peer, source);
            assert_eq!(n, 2);
            assert_eq!(buf[0], 0x55);
            uploads.push(buf[1]);
        }
        uploads.sort_unstable();
        assert_eq!(uploads, (0..replies_sent).collect::<Vec<_>>());
        let mut replies = Vec::new();
        for _ in 0..replies_sent {
            let reply = packets.recv().await.unwrap();
            assert_eq!(reply.len(), 1);
            replies.push(reply[0]);
        }
        replies.sort_unstable();
        assert_eq!(replies, (0..replies_sent).collect::<Vec<_>>());
        #[cfg(feature = "traffic")]
        {
            use crate::traffic::{inbound_traffic, outbound_traffic, user_traffic};
            // The receiving task can run between socket send and accounting.
            // Wait for publication, then require exact, single-count totals.
            let expected_up = 11 + 2 * u64::from(replies_sent);
            let expected_down = 14 + u64::from(replies_sent);
            let counters = || [user_traffic(USER), inbound_traffic(TAG), outbound_traffic(DIRECT)];
            timeout(Duration::from_secs(2), async {
                while counters().iter().any(|n| n.is_none_or(|(up, down)| up < expected_up || down < expected_down)) {
                    tokio::task::yield_now().await;
                }
            }).await.expect("Tsubasa accounting did not catch up");
            assert_eq!(counters(), [Some((expected_up, expected_down)); 3]);
        }

        // Publish a new route while the same UDP flow and socket remain open.
        authorize(&runtime, "different-user");
        packets.send(b"blocked").unwrap();
        udp.send_to(b"late-response", source).await.unwrap();
        let delay = Duration::from_millis(150);
        assert!(timeout(delay, udp.recv_from(&mut buf)).await.is_err());
        assert!(timeout(delay, packets.recv()).await.is_err());
        block_listener(&runtime, bind);
        packets.send(b"blocked-by-local-port").unwrap();
        udp.send_to(b"blocked-downlink", source).await.unwrap();
        assert!(timeout(delay, udp.recv_from(&mut buf)).await.is_err());
        assert!(timeout(delay, packets.recv()).await.is_err());
        authorize(&runtime, USER);
        packets.send(b"again").unwrap();
        let (len, next) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"again");
        assert_eq!(next, source);
        assert!(denied.await.unwrap().is_err());

        let _held = client.open_tcp(&tcp.local_addr().unwrap().to_string()).unwrap();
        let (mut held, _) = tcp.accept().await.unwrap();
        // Stop with both an accepted stream and receive work outstanding.
        let (sent, ready) = tokio::sync::oneshot::channel();
        let traffic = tokio::spawn(async move {
            junk.send_to(&[0; 127], bind).await.unwrap();
            sent.send(()).unwrap();
            for _ in 0..4096 {
                if junk.send_to(&[0; 127], bind).await.is_err() {
                    break;
                }
            }
        });
        ready.await.unwrap();
        assert!(runtime.stop_inbound_tasks(TAG).await);
        let _replacement = UdpSocket::bind(bind).await.expect("listener remained bound");
        traffic.await.unwrap();
        assert!(matches!(held.read(&mut buf).await, Ok(0) | Err(_)));
        while runtime.tracked_inbound_connection_count() != 0 {
            tokio::task::yield_now().await;
        }
    }).await.expect("Tsubasa loopback test timed out");
}

#[tokio::test]
async fn tsubasa_udp_refreshes_idle_after_upload_and_reply() {
    use tsubasa_wire::transport::User;
    let mut listener = Listener::bind(
        "127.0.0.1:0".parse().unwrap(),
        vec![User {
            name: "idle-check".into(),
            key: [27; 32].into(),
        }],
        Default::default(),
    )
    .unwrap();
    let bind = listener.local_addr();
    let runtime = RuntimeState::new(
        Vec::new(),
        vec![freedom_outbound_allow_loopback("idle-test-direct")],
    );
    runtime.replace_policy(Some(&PolicyConfig {
        levels: std::collections::HashMap::from([(
            0,
            Some(PolicyLevelConfig {
                connection_idle: Some(2),
                ..Default::default()
            }),
        )]),
        ..Default::default()
    }));
    timeout(Duration::from_secs(15), async {
        let client = Client::connect(bind, [27; 32].into(), Default::default())
            .await
            .unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut flow = client
            .open_udp(&target.local_addr().unwrap().to_string())
            .unwrap();
        flow.send(b"start").unwrap();
        let incoming = listener.accept().await.unwrap();
        let relay = tokio::spawn(forward(
            incoming,
            "idle-test-in",
            runtime.data_plane(),
            bind,
            udp::Batch::default(),
        ));
        let mut buf = [0u8; 32];
        let (n, source) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"start");

        // Cross the original deadline after a reply, then the reply's
        // deadline after another upload. Keep both endpoints open.
        let pause = Duration::from_millis(1200);
        tokio::time::sleep(pause).await;
        target.send_to(b"first", source).await.unwrap();
        assert_eq!(flow.recv().await.unwrap(), b"first");
        tokio::time::sleep(pause).await;
        flow.send(b"again").unwrap();
        let (n, peer) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!(peer, source);
        assert_eq!(&buf[..n], b"again");
        tokio::time::sleep(pause).await;
        target.send_to(b"last", source).await.unwrap();
        assert_eq!(flow.recv().await.unwrap(), b"last");
        let since = Instant::now();
        timeout(Duration::from_secs(4), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(since.elapsed() >= Duration::from_millis(1600));
    })
    .await
    .expect("Tsubasa idle timeout test stalled");
}

#[tokio::test]
async fn tsubasa_udp_burst_exceeding_the_accept_queue_drains_and_stops() {
    const INBOUND: &str = "tsubasa-open-burst";
    const FLOWS: usize = 512;
    timeout(Duration::from_secs(30), async {
        let reserved = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bind = reserved.local_addr().unwrap();
        let item: InboudItem = serde_json::from_value(serde_json::json!({
            "tag": INBOUND, "listen": "127.0.0.1", "port": bind.port(),
            "protocol": "tsubasa",
            "settings": {"users": {"burst-test": "local-test-only"}}
        }))
        .unwrap();
        let config = ServerConfig::try_from(item).unwrap();
        let ServerProxyConfig::Tsubasa { config: settings } = &config.protocol
        else {
            panic!("expected Tsubasa");
        };
        let key = settings.derive_users().await.unwrap().pop().unwrap().key;
        let runtime = RuntimeState::new(
            vec![config.clone()],
            vec![freedom_outbound_allow_loopback("burst-test-direct")],
        );
        drop(reserved);
        let tasks = start_bound_servers(config, runtime.data_plane())
            .await
            .unwrap();
        runtime.register_inbound_tasks(INBOUND, tasks.into_handles());

        // Queue multiple OPENs per session in one turn. Leave most flows
        // waiting for their first upload so this test needs few descriptors.
        let mut clients = Vec::new();
        for _ in 0..4 {
            clients.push(
                Client::connect(bind, key.clone(), Default::default())
                    .await
                    .unwrap(),
            );
        }
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = target.local_addr().unwrap().to_string();
        let mut flows: Vec<_> = (0..FLOWS)
            .map(|i| clients[i % clients.len()].open_udp(&destination).unwrap())
            .collect();
        while runtime.tracked_inbound_connection_count() < FLOWS {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(runtime.tracked_inbound_connection_count(), FLOWS);
        for i in [0, 31, 32, 255, 256, FLOWS - 1] {
            let data = (i as u16).to_be_bytes();
            flows[i].send(&data).unwrap();
            let mut buf = [0; 8];
            let (n, from) = target.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &data);
            target.send_to(&data, from).await.unwrap();
            assert_eq!(flows[i].recv().await.unwrap(), data);
        }
        assert!(runtime.stop_inbound_tasks(INBOUND).await);
        while runtime.tracked_inbound_connection_count() != 0 {
            tokio::task::yield_now().await;
        }
        UdpSocket::bind(bind)
            .await
            .expect("listener remained bound");
    })
    .await
    .expect("UDP accept burst did not finish");
}

//! Use Xray's CLI as the encoder. An accepted AddInbound alone is insufficient.
use super::*;

struct Api {
    _server: ChildGuard,
    _fixture: vless_fixture::Fixture,
    dir: PathBuf,
    addr: SocketAddr,
}

impl Api {
    fn start(outbound: Value) -> Self {
        Self::with_routes(outbound, json!([]))
    }

    fn with_routes(outbound: Value, rules: Value) -> Self {
        let fixture = vless_fixture::Fixture::new("vless-management");
        let dir = fixture.0.clone();
        let config = dir.join("managed.json");
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
        write_json(
            &config,
            json!({
                "api":{"tag":"api","listen":addr.to_string(),"services":["HandlerService"]},
                "inbounds":[{"tag":"seed", "listen":"127.0.0.1","port":free_localhost_port(),
                    "protocol":"vless", "settings":{"decryption":"none","clients":[]}}],
                "outbounds":[outbound,{"protocol":"blackhole","tag":"deny"}],
                "routing":{"rules":rules}
            }),
        );
        let mut server = start_chimera(&workspace_root(), &dir, &config);
        wait_for_tcp(addr);
        server.assert_running();
        Self {
            _server: server,
            _fixture: fixture,
            dir,
            addr,
        }
    }

    fn invoke(&self, operation: &str, arg: &std::ffi::OsStr) -> bool {
        Command::new(xray_binary(&workspace_root()))
            .current_dir(&self.dir)
            .env("XRAY_LOCATION_CERT", &self.dir)
            .env("xray.location.cert", &self.dir)
            .args(["api", operation, &format!("--server={}", self.addr)])
            .arg(arg)
            .output()
            .expect("run official Xray API client")
            .status
            .success()
    }

    fn add(&self, inbound: Value) -> bool {
        let path = self.dir.join("add.json");
        write_json(&path, json!({"inbounds":[inbound]}));
        self.invoke("adi", path.as_os_str())
    }

    fn client(
        &self,
        server: SocketAddr,
        stream: Value,
        encryption: &str,
    ) -> (ChildGuard, SocketAddr) {
        let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
        let config = self.dir.join(format!("client-{}.json", socks.port()));
        write_json(
            &config,
            json!({
               "inbounds":[{"listen":"127.0.0.1","port":socks.port(),"protocol":"socks","settings":{"auth":"noauth","udp":true}}],
               "outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":server.port(),"id":TEST_UUID,"encryption":encryption},"streamSettings":stream}]
            }),
        );
        let mut xray = start_xray(&workspace_root(), &self.dir, &config);
        wait_for_tcp(socks);
        xray.assert_running();
        (xray, socks)
    }

    fn remove(&self, addr: SocketAddr) {
        assert!(self.invoke("rmi", std::ffi::OsStr::new("managed")));
        let deadline = Instant::now() + IO_TIMEOUT;
        while TcpStream::connect_timeout(&addr, IO_TIMEOUT).is_ok() {
            assert!(Instant::now() < deadline, "listener is still accepting");
            thread::sleep(CONNECT_RETRY_INTERVAL);
        }
    }
}

fn rule(port: u16) -> Value {
    json!({"listen":"127.0.0.1","tag":"managed","port":port,
        "protocol":"vless","settings":{"decryption":"none",
        "clients":[{"id":TEST_UUID,"email":"managed@example.test","level":1}]}})
}

#[test]
#[ignore = "runs Xray's HandlerService client and a local VLESS inbound"]
fn xray_api_reaches_vless_dynamic_fallback() {
    let target = start_proxy_protocol_marker_echo_server(2, b"peer:");
    let api = Api::start(loopback_tcp_freedom_outbound(&[target.port()]));
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
    let mut inbound = rule(addr.port());
    inbound["settings"]["fallbacks"] = json!([{
        "path":"/fallback","dest":target.to_string(),"xver":2
    }]);
    for _ in 0..2 {
        assert!(api.add(inbound.clone()), "Xray api adi");
        wait_for_tcp(addr);
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        let payload = b"GET /fallback?a=1 HTTP/1.1\r\nHost: test\r\n\r\n";
        stream.write_all(payload).unwrap();
        let expected = [b"peer:".as_slice(), payload].concat();
        let mut buf = vec![0; expected.len()];
        stream
            .read_exact(&mut buf)
            .expect("forward through dynamic fallback");
        assert_eq!(buf, expected);
        drop(stream);
        api.remove(addr);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "valid REALITY and an unknown VLESS credential, with loopback fallback counters"]
async fn xray_client_reaches_vless_reality_sni_fallback() {
    let dir = create_test_dir("reality-fallback");
    let dest = start_tls13_dest().await;
    let (named, hits) = start_tcp_echo_server_with_counter();
    let (otherwise, misses) = start_tcp_echo_server_with_counter();
    let (never, denied) = start_tcp_echo_server_with_counter();
    let server = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
    let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
    let settings = dir.join("server.json");
    write_json(
        &settings,
        json!({
            "inbounds":[{"listen":"127.0.0.1","tag":"entry","port":server.port(),"protocol":"vless",
                "settings":{"clients":[{"id":TEST_UUID,"flow":"xtls-rprx-vision"}],"decryption":"none",
                    "fallbacks":[{"dest":otherwise.to_string()},{"name":REALITY_SERVER_NAME,"dest":named.to_string()}]},
                "streamSettings":{"network":"tcp","security":"reality","realitySettings":{
                    "dest":dest.to_string(), "serverNames":["unused.test",REALITY_SERVER_NAME],
                    "privateKey":REALITY_PRIVATE_KEY,"shortIds":[REALITY_SHORT_ID]
                }}}],
            "outbounds":[loopback_tcp_freedom_outbound(&[named.port(),otherwise.port(),never.port()])]
        }),
    );
    let mut server_proc = start_chimera(&workspace_root(), &dir, &settings);
    wait_for_tcp(server);
    let path = dir.join("client.json");
    write_json(
        &path,
        json!({
            "inbounds":[{"listen":"127.0.0.1","port":socks.port(),"protocol":"socks","settings":{"auth":"noauth"}}],
            "outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":server.port(),"id":WRONG_TEST_UUID,"encryption":"none"},
                "streamSettings":{"network":"tcp","security":"reality","realitySettings":{
                    "serverName":REALITY_SERVER_NAME,"fingerprint":"chrome",
                    "publicKey":REALITY_PUBLIC_KEY,"shortId":REALITY_SHORT_ID
                }}}]
        }),
    );
    let mut client = start_xray(&workspace_root(), &dir, &path);
    wait_for_tcp(socks);
    assert_socks5_echo_does_not_succeed(socks, never);
    assert_eq!(
        denied.load(Ordering::Relaxed),
        0,
        "must not dial VLESS destination"
    );
    assert_eq!(misses.load(Ordering::Relaxed), 0, "must not select default");
    assert_eq!(
        hits.load(Ordering::Relaxed),
        1,
        "must select negotiated SNI"
    );
    server_proc.assert_running();
    client.assert_running();
}

#[test]
#[ignore = "checks fixed fallback selection even when inbound sniffing overrides HTTP destinations"]
fn sniffed_host_cannot_redirect_traffic_that_reaches_vless_fallback() {
    let target = start_tcp_marker_echo_server(b"fixed:");
    let server = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
    let dir = create_test_dir("vless-fixed-fallback");
    let path = dir.join("config.json");
    let mut inbound = rule(server.port());
    inbound["sniffing"] =
        json!({"enabled":true,"destOverride":["http"],"routeOnly":false});
    inbound["settings"]["fallbacks"] = json!([{"dest":target.to_string()}]);
    write_json(
        &path,
        json!({
            "inbounds":[inbound],
            "outbounds":[loopback_tcp_freedom_outbound(&[target.port()]),{"tag":"deny","protocol":"blackhole"}],
            "routing":{"rules":[{"type":"field","domain":["full:redirect.invalid"],"outboundTag":"deny"}]}
        }),
    );
    let mut child = start_chimera(&workspace_root(), &dir, &path);
    wait_for_tcp(server);
    let mut client = TcpStream::connect(server).unwrap();
    client.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    let payload = b"GET / HTTP/1.1\r\nHost: redirect.invalid\r\n\r\n";
    let expected = [b"fixed:".as_slice(), payload].concat();
    client.write_all(payload).unwrap();
    let mut bytes = vec![0; expected.len()];
    client
        .read_exact(&mut bytes)
        .expect("connect only to configured fallback");
    assert_eq!(bytes, expected);
    child.assert_running();
}

#[test]
#[ignore = "Xray api adi and the real Xray transport client, loopback only"]
fn xray_api_adds_vless_transports_with_real_traffic() {
    let echo = start_tcp_echo_server();
    let api = Api::start(loopback_tcp_freedom_outbound(&[echo.port()]));
    let (private, public) = vless_fixture::key_pair("x25519");
    let secret = format!("mlkem768x25519plus.native.600s.{private}");
    let encryption = format!("mlkem768x25519plus.native.0rtt.{public}");
    for stream in [
        json!({"network":"raw"}),
        json!({"network":"ws"}),
        json!({"network":"ws","wsSettings":{"host":"localhost","path":"/live"}}),
        json!({"network":"httpupgrade","httpupgradeSettings":{"host":"localhost","path":"/live"}}),
        json!({"network":"grpc","grpcSettings":{"serviceName":"live","multiMode":true,"idle_timeout":30}}),
        json!({"network":"xhttp","xhttpSettings":{"path":"/live","mode":"packet-up"}}),
        json!({"network":"mkcp","kcpSettings":{"mtu":1280,"tti":20}}),
    ] {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
        let mut inbound = rule(addr.port());
        inbound["settings"]["decryption"] = json!(secret);
        inbound["streamSettings"] = stream.clone();
        assert!(
            api.add(inbound),
            "Xray AddInbound for {}",
            stream["network"]
        );
        if stream["network"] != "mkcp" {
            wait_for_tcp(addr);
        }
        let (client, socks) = api.client(addr, stream, &encryption);
        for data in [b"first".as_slice(), b"reconnect"] {
            assert_socks5_echo(socks, echo, data);
        }
        drop(client);
        api.remove(addr);
    }
}

#[test]
#[ignore = "Xray api adi and routing based on sniffed HTTP host"]
fn xray_api_adds_vless_route_only_and_sniff_exclusions() {
    let (target, hits) = start_tcp_echo_server_with_counter();
    let api = Api::with_routes(
        loopback_tcp_freedom_outbound(&[target.port()]),
        json!([{
            "type":"field","domain":["full:deny.example.test","full:skip.example.test"],"outboundTag":"deny"
        }]),
    );
    let server = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
    let mut inbound = rule(server.port());
    inbound["sniffing"] = json!({"enabled":true,"destOverride":["http"],"routeOnly":true,"domainsExcluded":["full:skip.example.test"]});
    inbound["streamSettings"] = json!({"network":"tcp","sockopt":{"tcpKeepAliveIdle":60,"tcpKeepAliveInterval":10}});
    assert!(api.add(inbound));
    wait_for_tcp(server);
    let (_client, socks) = api.client(server, json!({"network":"tcp"}), "none");
    assert_socks5_ip_http_host_echo(socks, target, "pass.example.test", b"pass");
    assert_socks5_ip_http_host_echo_does_not_succeed(
        socks,
        target,
        "deny.example.test",
        b"deny",
    );
    assert_socks5_ip_http_host_echo(socks, target, "skip.example.test", b"excluded");
    assert_eq!(hits.load(Ordering::Relaxed), 2);
    api.remove(server);
}

fn tls_identity(name: &str) -> (Value, Vec<u8>) {
    // Match AcceptTestServerCert's advertised signature schemes explicitly.
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new([name.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (
        json!({"certificate":[cert.pem()],"key":[key.serialize_pem()],"oneTimeLoading":true}),
        cert.der().to_vec(),
    )
}

async fn peer_certificate(
    addr: SocketAddr,
    name: &'static str,
    version: &'static rustls::SupportedProtocolVersion,
) -> io::Result<Vec<u8>> {
    install_rustls_provider();
    let config = RustlsClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[version])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptTestServerCert))
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("listener should remain available");
    let tls = tokio::time::timeout(
        IO_TIMEOUT,
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(name).unwrap(), tcp),
    )
    .await
    .expect("server should complete or reject TLS")?;
    Ok(tls.get_ref().1.peer_certificates().unwrap()[0].to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "Xray api adi, two distinct certificates, SNI and TLS version bounds"]
async fn xray_api_adds_vless_tls_certificate_selection_and_versions() {
    use rustls::version::{TLS12, TLS13};
    let echo = start_tcp_echo_server();
    let api = Api::start(loopback_tcp_freedom_outbound(&[echo.port()]));
    let (first, one) = tls_identity("one.example.test");
    let (material, two) = tls_identity("two.example.test");
    // Only the CLI uses this certificate directory. Its wire message carries both
    // the relative path on the management host and the file contents.
    let relative = format!("cli-{}", std::process::id());
    fs::create_dir(api.dir.join(&relative)).unwrap();
    let cert = format!("{relative}/chain.pem");
    let key = format!("{relative}/key.pem");
    fs::write(
        api.dir.join(&cert),
        material["certificate"][0].as_str().unwrap(),
    )
    .unwrap();
    fs::write(api.dir.join(&key), material["key"][0].as_str().unwrap()).unwrap();
    let second = json!({"certificateFile":cert,"keyFile":key,"oneTimeLoading":true});
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
    for (version, accepted, denied) in
        [("1.3", &TLS13, &TLS12), ("1.2", &TLS12, &TLS13)]
    {
        let mut inbound = rule(addr.port());
        inbound["streamSettings"] = json!({"network":"tcp","security":"tls",
            "tlsSettings":{"certificates":[first,second],"rejectUnknownSni":true,"minVersion":version,"maxVersion":version}});
        assert!(api.add(inbound));
        wait_for_tcp(addr);
        assert_eq!(
            peer_certificate(addr, "one.example.test", accepted)
                .await
                .unwrap(),
            one
        );
        assert!(
            peer_certificate(addr, "unknown.example.test", accepted)
                .await
                .is_err()
        );
        assert!(
            peer_certificate(addr, "two.example.test", denied)
                .await
                .is_err()
        );
        assert_eq!(
            peer_certificate(addr, "two.example.test", accepted)
                .await
                .unwrap(),
            two
        );
        api.remove(addr);
    }
}

// Hold both ephemeral reservations until the pair is selected. Keep the
// second one while adding the group so rollback cannot be an empty operation.
fn reserve_pair() -> (SocketAddr, TcpListener) {
    let one = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let two = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    (one.local_addr().unwrap(), two)
}

#[test]
#[ignore = "Xray api adi, partial bind rollback, retry and two live clients"]
fn xray_api_vless_port_group_is_atomic() {
    let echo = start_tcp_echo_server();
    let api = Api::start(loopback_tcp_freedom_outbound(&[echo.port()]));
    for stream in [
        json!({"network":"tcp"}),
        json!({"network":"grpc","grpcSettings":{"serviceName":"dual"}}),
        json!({"network":"xhttp","xhttpSettings":{"path":"/dual","mode":"packet-up"}}),
    ] {
        let (a, occupied) = reserve_pair();
        let b = occupied.local_addr().unwrap();
        let mut inbound = rule(a.port());
        inbound["port"] = json!(format!("{},{}", a.port(), b.port()));
        inbound["streamSettings"] = stream.clone();
        assert!(!api.add(inbound.clone()), "the second bind must fail");
        let reusable = TcpListener::bind(a)
            .expect("failed receiver must release the first port");
        drop((reusable, occupied));
        assert!(
            api.add(inbound),
            "retry must start the full {} group",
            stream["network"]
        );
        for addr in [a, b] {
            wait_for_tcp(addr);
            let (_client, socks) = api.client(addr, stream.clone(), "none");
            assert_socks5_echo(socks, echo, b"group");
        }
        api.remove(a);
        assert!(
            TcpStream::connect_timeout(&b, IO_TIMEOUT).is_err(),
            "second listener survived removal"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "Chimera removal cancels active traffic on all ports of one generation"]
async fn xray_api_vless_port_group_revokes_live_connections() {
    check_port_group_replacement(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "Xray rmu and adu must update both ports in a live VLESS receiver"]
async fn xray_api_vless_port_group_replaces_user_on_both_ports() {
    check_port_group_replacement(true).await;
}

async fn check_port_group_replacement(replace_user: bool) {
    let echo = start_tcp_echo_server();
    let api = Api::start(loopback_tcp_freedom_outbound(&[echo.port()]));
    let (a, reserved) = reserve_pair();
    let b = reserved.local_addr().unwrap();
    drop(reserved);
    let mut inbound = rule(a.port());
    inbound["port"] = json!(format!("{},{}", a.port(), b.port()));
    assert!(api.add(inbound.clone()));
    let mut active = Vec::new();
    for addr in [a, b] {
        wait_for_tcp(addr);
        let (client, socks) = api.client(addr, json!({"network":"raw"}), "none");
        let mut conn = connect_socks5_tcp(socks, echo).await;
        conn.write_all(b"live").await.unwrap();
        let mut reply = [0; 4];
        tokio::time::timeout(IO_TIMEOUT, conn.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"live");
        active.push((client, conn));
    }
    if replace_user {
        let removed = Command::new(xray_binary(&workspace_root()))
            .current_dir(&api.dir)
            .args([
                "api",
                "rmu",
                &format!("--server={}", api.addr),
                "--tag=managed",
                "managed@example.test",
            ])
            .output()
            .expect("run Xray api rmu");
        assert!(removed.status.success());
        assert!(api.invoke("adu", api.dir.join("add.json").as_os_str()));
    } else {
        api.remove(a);
        assert!(api.add(inbound));
    }
    for (_client, mut conn) in active {
        match tokio::time::timeout(IO_TIMEOUT, conn.read(&mut [0])).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            _ => panic!("old connection remained active after replacing port group"),
        }
    }
    for addr in [a, b] {
        let (_client, socks) = api.client(addr, json!({"network":"raw"}), "none");
        assert_socks5_echo(socks, echo, b"new");
    }
    api.remove(b);
}

// One forwarding task per transport, with owned and cancellable children.
// The endpoint sends a real VLESS request inside TLS, after the clear header.
async fn with_proxy_header(
    upstream: SocketAddr,
    v2: bool,
) -> (SocketAddr, tokio::task::JoinSet<()>) {
    let listener = TokioTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let mut owner = tokio::task::JoinSet::new();
    owner.spawn(async move{
        let mut tasks=tokio::task::JoinSet::new();
        loop{
            tokio::select!{
                result=listener.accept()=>{
                    let (mut client,_)=result.unwrap();
                    tasks.spawn(async move{
                        let Ok(mut server)=tokio::net::TcpStream::connect(upstream).await else{return};
                        let prefix:&[u8]=if v2{
                            b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c\xc0\x00\x02\x17\x7f\0\0\x01\x04\xd2\x01\xbb"
                        }else{b"PROXY TCP4 192.0.2.23 127.0.0.1 1234 443\r\n"};
                        if server.write_all(prefix).await.is_ok(){
                            let _ = tokio::io::copy_bidirectional(&mut client,&mut server).await;
                        }
                    });
                }
                _=tasks.join_next(),if !tasks.is_empty()=>{}
            }
        }
    });
    (addr, owner)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "Xray api adi and TLS over a local PROXY v1/v2 relay"]
async fn xray_api_vless_accepts_proxy_before_tls() {
    let (echo, hits) = start_tcp_echo_server_with_counter();
    let api = Api::with_routes(
        loopback_tcp_freedom_outbound(&[echo.port()]),
        json!([
            {"type":"field","source":["192.0.2.23/32"],"outboundTag":"direct"},
            {"type":"field","inboundTag":["managed"],"outboundTag":"deny"}
        ]),
    );
    let (cert_path, key_path) = generate_test_certificate(&api.dir);
    let pin = first_cert_sha256_hex(&cert_path);
    for (i, (network, key, settings)) in [
        ("ws", "wsSettings", json!({"path":"/ws"})),
        (
            "httpupgrade",
            "httpupgradeSettings",
            json!({"path":"/upgrade"}),
        ),
        ("tcp", "rawSettings", json!({})),
        ("raw", "sockopt", json!({})),
        ("httpupgrade", "sockopt", json!({})),
        ("grpc", "sockopt", json!({})),
        ("xhttp", "sockopt", json!({})),
    ]
    .into_iter()
    .enumerate()
    {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
        let mut inbound = rule(addr.port());
        let mut server = json!({"network":network,"security":"tls","tlsSettings":{"certificates":[{
            "certificateFile":cert_path,"keyFile":key_path,"oneTimeLoading":true
        }]}});
        let mut outbound = json!({"network":network,"security":"tls","tlsSettings":{"serverName":"localhost","pinnedPeerCertSha256":pin}});
        if key != "sockopt" {
            outbound[key] = settings.clone();
        }
        if network == "xhttp" {
            server["xhttpSettings"] = json!({"path":"/test","mode":"stream-one"});
            outbound["xhttpSettings"] = server["xhttpSettings"].clone();
        }
        server[key] = settings;
        server[key]["acceptProxyProtocol"] = json!(true);
        inbound["streamSettings"] = server;
        assert!(api.add(inbound), "AddInbound {network} / {key}");
        wait_for_tcp(addr);
        let (forwarder, mut tasks) = with_proxy_header(addr, i % 2 == 1).await;
        let (client, socks) = api.client(forwarder, outbound, "none");
        assert_socks5_echo_async(socks, echo, b"proxy before tls").await;
        assert_eq!(hits.load(Ordering::Relaxed), i + 1);
        drop(client);
        tasks.shutdown().await;
        api.remove(addr);
    }
}

#[test]
#[ignore = "real Xray client, no upstream proxy header"]
fn xray_api_vless_requires_configured_proxy_header() {
    let (echo, hits) = start_tcp_echo_server_with_counter();
    let api = Api::start(loopback_tcp_freedom_outbound(&[echo.port()]));
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
    let mut inbound = rule(addr.port());
    inbound["streamSettings"] =
        json!({"network":"tcp","tcpSettings":{"acceptProxyProtocol":true}});
    assert!(api.add(inbound));
    wait_for_tcp(addr);
    let (_client, socks) = api.client(addr, json!({"network":"tcp"}), "none");
    assert_socks5_echo_does_not_succeed(socks, echo);
    assert_eq!(hits.load(Ordering::Relaxed), 0);
    api.remove(addr);
    // A plain connection through the same client is a positive control.
    assert!(api.add(rule(addr.port())));
    wait_for_tcp(addr);
    assert_socks5_echo(socks, echo, b"policy removed");
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    api.remove(addr);
}

#[test]
#[ignore = "Xray CLI, clear RAW PROXY v1/v2 headers and a VLESS fallback"]
fn xray_api_vless_proxy_fallback_preserves_both_reported_endpoints() {
    let echo = start_tcp_echo_server();
    let api = Api::start(loopback_tcp_freedom_outbound(&[echo.port()]));
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
    let payload = b"GET /test HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let v1 = b"PROXY TCP4 192.0.2.23 198.51.100.9 1234 443\r\n".as_slice();
    let v2=b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c\xc0\x00\x02\x17\xc6\x33\x64\x09\x04\xd2\x01\xbb".as_slice();
    for (version, expected) in [(2, v2), (1, v1)] {
        let mut inbound = rule(addr.port());
        inbound["streamSettings"] =
            json!({"network":"tcp","rawSettings":{"acceptProxyProtocol":true}});
        inbound["settings"]["fallbacks"] =
            json!([{"dest":echo.to_string(),"xver":version}]);
        assert!(api.add(inbound));
        wait_for_tcp(addr);
        for incoming in [v1, v2] {
            let mut conn = TcpStream::connect(addr).unwrap();
            conn.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
            conn.write_all(&[incoming, payload].concat()).unwrap();
            let mut buf = vec![0; expected.len()];
            conn.read_exact(&mut buf).unwrap();
            assert_eq!(buf, expected);
            let mut buf = vec![0; payload.len()];
            conn.read_exact(&mut buf).unwrap();
            assert_eq!(buf, payload);
        }
        api.remove(addr);
    }
}

#[test]
#[ignore = "Xray CLI and loopback PROXY header acceptance matrix"]
fn xray_api_vless_proxy_header_limits() {
    let (echo, hits) = start_tcp_echo_server_with_counter();
    let api = Api::start(loopback_tcp_freedom_outbound(&[echo.port()]));
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
    let mut inbound = rule(addr.port());
    inbound["streamSettings"] =
        json!({"network":"tcp","sockopt":{"acceptProxyProtocol":true}});
    inbound["settings"]["fallbacks"] = json!([{"dest":echo.to_string()}]);
    assert!(api.add(inbound));
    wait_for_tcp(addr);
    let v2 = |cmd: u8, kind: u8, len: u16| {
        let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
        header.extend_from_slice(&[cmd, kind]);
        header.extend_from_slice(&len.to_be_bytes());
        header.resize(16 + usize::from(len), 0);
        header
    };
    let mut accepted = 0;
    for (name, header, expect) in [
        ("unknown", b"PROXY UNKNOWN\r\n".to_vec(), true),
        (
            "bad token",
            b"PROXYx TCP4 192.0.2.1 192.0.2.2 123 443\r\n".to_vec(),
            false,
        ),
        (
            "extra field",
            b"PROXY TCP4 192.0.2.1 192.0.2.2 123 443 bad\r\n".to_vec(),
            false,
        ),
        (
            "port",
            b"PROXY TCP4 192.0.2.1 192.0.2.2 0123 443\r\n".to_vec(),
            false,
        ),
        ("local", v2(0x20, 0x11, 3), true),
        ("invalid family", v2(0x21, 0x13, 12), false),
        ("local limit", v2(0x20, 0, 4096), true),
        ("oversized", v2(0x20, 0, 4097), false),
    ] {
        let mut conn = TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        let request = b"GET /test HTTP/1.1\r\nHost: example.test\r\n\r\n";
        conn.write_all(&[header.as_slice(), request].concat())
            .unwrap();
        let mut reply = vec![0; request.len()];
        let result = conn.read_exact(&mut reply);
        if expect {
            result.unwrap_or_else(|e| panic!("{name} should reach fallback: {e}"));
            assert_eq!(reply, request);
            accepted += 1;
        } else {
            assert!(
                result.is_err_and(|e| matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                )),
                "{name} must be explicitly rejected"
            );
        }
        assert_eq!(hits.load(Ordering::Relaxed), accepted, "{name}");
    }
    api.remove(addr);
}

#[test]
#[ignore = "Xray api adi, UDP port rollback and actual mKCP and XHTTP/3 traffic"]
fn xray_api_vless_port_group_udp_transports() {
    use std::net::UdpSocket;
    let echo = start_tcp_echo_server();
    let api = Api::start(loopback_tcp_freedom_outbound(&[echo.port()]));
    let (cert, key) = generate_test_certificate(&api.dir);
    let pin = first_cert_sha256_hex(&cert);
    for network in ["mkcp", "xhttp"] {
        let mut server =
            json!({"network":network,"kcpSettings":{"mtu":1280,"tti":20}});
        let mut client = server.clone();
        if network == "xhttp" {
            server = json!({"network":"xhttp","security":"tls",
                "xhttpSettings":{"path":"/dual","mode":"stream-one"},
                "tlsSettings":{"alpn":["h3"],"certificates":[{
                    "certificateFile":cert,"keyFile":key,"oneTimeLoading":true
                }]}
            });
            client = server.clone();
            client["tlsSettings"] = json!({"serverName":"localhost","alpn":["h3"],"pinnedPeerCertSha256":pin});
        }
        let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let a = first.local_addr().unwrap();
        let b = second.local_addr().unwrap();
        let mut inbound = rule(a.port());
        inbound["port"] = json!(format!("{},{}", a.port(), b.port()));
        inbound["streamSettings"] = server;
        drop(first);
        assert!(
            !api.add(inbound.clone()),
            "{network} must refuse a partial bind"
        );
        let check =
            UdpSocket::bind(a).expect("first UDP port must be free after rollback");
        drop((check, second));
        assert!(api.add(inbound), "{network} failed to retry");
        for target in [a, b] {
            let (_client, socks) = api.client(target, client.clone(), "none");
            assert_socks5_echo(socks, echo, b"udp transport");
        }
        assert!(api.invoke("rmi", std::ffi::OsStr::new("managed")));
        let deadline = Instant::now() + IO_TIMEOUT;
        for target in [a, b] {
            while UdpSocket::bind(target).is_err() {
                assert!(
                    Instant::now() < deadline,
                    "{network} socket still held after removal"
                );
                thread::sleep(CONNECT_RETRY_INTERVAL);
            }
        }
    }
}

#[test]
#[ignore = "file receiver with a range, a single additional port and a child-only environment variable"]
fn xray_vless_file_port_group_includes_all_range_endpoints() {
    let echo = start_tcp_echo_server();
    let fixture = vless_fixture::Fixture::new("vless-file-group");
    let dir = fixture.0.clone();
    let config = dir.join("file.json");
    let (one, two) = (0..32)
        .find_map(|_| {
            let one = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
            let next = one.local_addr().ok()?.port().checked_add(1)?;
            let two = TcpListener::bind((Ipv4Addr::LOCALHOST, next)).ok()?;
            Some((one, two))
        })
        .expect("two consecutive local ports");
    let third = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let a = one.local_addr().unwrap();
    let b = two.local_addr().unwrap();
    let c = third.local_addr().unwrap();
    let mut inbound = rule(a.port());
    inbound["port"] = json!(format!("env:chimera.test.range, {}", c.port()));
    inbound["listen"] = json!("env:chimera.test.listen");
    write_json(
        &config,
        json!({
            "inbounds":[inbound],"outbounds":[loopback_tcp_freedom_outbound(&[echo.port()])]
        }),
    );
    let range = format!("{}-{}", a.port(), b.port());
    drop((one, two, third));
    let mut server = start_chimera_with_env(
        &workspace_root(),
        &dir,
        &config,
        &[
            ("CHIMERA_TEST_RANGE", &range),
            ("CHIMERA_TEST_LISTEN", "localhost"),
        ],
    );
    for addr in [a, b, c] {
        wait_for_tcp(addr);
        server.assert_running();
        let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, free_localhost_port()));
        let path = dir.join(format!("client-{}.json", addr.port()));
        write_json(
            &path,
            json!({
                "inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":socks.port(),"settings":{"auth":"noauth"}}],
                "outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":addr.port(),"id":TEST_UUID,"encryption":"none"}}]
            }),
        );
        let _client = start_xray(&workspace_root(), &dir, &path);
        wait_for_tcp(socks);
        assert_socks5_echo(socks, echo, b"file-port");
    }
}

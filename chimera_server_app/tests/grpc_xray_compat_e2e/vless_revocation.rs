//! Run the same two-ended VLESS TCP probe against either HandlerService.
//! A silent read timeout is not sufficient evidence that a flow was revoked.

use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    thread,
    time::Instant,
};

use super::{
    CONNECT_RETRY_INTERVAL, GrpcTarget, Harness, IO_TIMEOUT, TargetKind,
    VLESS_ADDED_USER_EMAIL, VLESS_ADDED_USER_ID, VLESS_TAG, VLESS_USER_B_ID,
    acquire_global_test_lock, build_chimera_vless_multi_user_config,
    build_xray_vless_multi_user_config, free_localhost_port,
    mutate_add_vless_user_snapshot, mutate_remove_user_snapshot, parse_uuid_bytes,
};

#[test]
#[cfg_attr(
    not(all(feature = "api", feature = "protocols", feature = "freedom-firewall")),
    ignore = "requires the management API, VLESS and an explicit loopback allow rule"
)]
fn chimera_remove_user_revokes_only_matching_streams() -> io::Result<()> {
    check_revocation(TargetKind::Chimera, false)
}

#[test]
#[ignore = "runs the VLESS user revocation contract against the XRAY_BIN server"]
fn xray_remove_user_revokes_only_matching_streams() -> io::Result<()> {
    check_revocation(TargetKind::Xray, false)
}

#[test]
#[cfg_attr(
    not(all(feature = "api", feature = "protocols", feature = "freedom-firewall")),
    ignore = "requires VLESS, HandlerService and a loopback rule"
)]
fn chimera_remove_inbound_closes_active_vless_tunnels() -> io::Result<()> {
    check_revocation(TargetKind::Chimera, true)
}

#[test]
#[ignore = "runs the VLESS RemoveInbound lifecycle probe against the XRAY_BIN server"]
fn xray_remove_inbound_closes_active_vless_tunnels() -> io::Result<()> {
    check_revocation(TargetKind::Xray, true)
}

fn check_revocation(target: TargetKind, remove_inbound: bool) -> io::Result<()> {
    let _guard = acquire_global_test_lock();
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    echo.set_nonblocking(true)?;
    let grpc_port = free_localhost_port()?;
    let mut port = free_localhost_port()?;
    while port == grpc_port {
        port = free_localhost_port()?;
    }
    let config = match target {
        TargetKind::Chimera => {
            build_chimera_vless_multi_user_config(grpc_port, port)
        }
        TargetKind::Xray => build_xray_vless_multi_user_config(grpc_port, port),
    };
    let mut config: serde_json::Value = serde_json::from_str(&config)?;
    config["outbounds"][0]["settings"] = serde_json::json!({
        "firewall": [{
            "action": "allow", "network": "tcp", "ip": "127.0.0.1/32",
            "port": echo.local_addr()?.port()
        }]
    });
    let check_online =
        cfg!(feature = "traffic") && matches!(target, TargetKind::Chimera);
    if check_online {
        config["api"]["services"] =
            serde_json::json!(["HandlerService", "StatsService"]);
        config["stats"] = serde_json::json!({});
        config["policy"] = serde_json::json!({
            "levels": { "0": { "statsUserOnline": true } }
        });
    }
    let harness = Harness::start_with_config(
        target,
        GrpcTarget::Tcp((Ipv4Addr::LOCALHOST, grpc_port).into()),
        config.to_string(),
    )?;
    let add = || {
        let result = mutate_add_vless_user_snapshot(&harness, VLESS_TAG);
        assert_eq!(
            result.outcome, "ok",
            "AddUser failed ({})",
            result.grpc_code
        );
    };
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut unaffected = Tunnel::open(proxy, &echo, VLESS_USER_B_ID)?;
    add();
    let first = Tunnel::open(proxy, &echo, VLESS_ADDED_USER_ID)?;
    let second = Tunnel::open(proxy, &echo, VLESS_ADDED_USER_ID)?;
    if check_online {
        assert_online(&harness, true);
    }
    if remove_inbound {
        let _: super::RemoveInboundResponse = harness
            .unary(
                super::PATH_HANDLER_REMOVE_INBOUND,
                super::RemoveInboundRequest {
                    tag: VLESS_TAG.to_owned(),
                },
            )
            .map_err(|s| {
                io::Error::other(format!("RemoveInbound failed: {}", s.code()))
            })?;
        first.assert_closed()?;
        second.assert_closed()?;
        unaffected.assert_closed()?;
        assert!(
            TcpStream::connect_timeout(&proxy, IO_TIMEOUT).is_err(),
            "removed listener accepted a new VLESS request"
        );
        return Ok(());
    }
    let removed =
        mutate_remove_user_snapshot(&harness, VLESS_TAG, VLESS_ADDED_USER_EMAIL);
    assert_eq!(
        removed.outcome, "ok",
        "RemoveUser failed ({})",
        removed.grpc_code
    );

    first.assert_closed()?;
    unaffected.round_trip(b'b')?;
    if check_online {
        assert_online(&harness, false);
    }
    let mut denied = request(proxy, &echo, VLESS_ADDED_USER_ID)?;
    expect_closed(&mut denied)?;
    assert_eq!(echo.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);

    // Recreate the same account before inspecting the other old tunnel.
    add();
    let mut replacement = Tunnel::open(proxy, &echo, VLESS_ADDED_USER_ID)?;
    second.assert_closed()?;
    unaffected.round_trip(b'c')?;
    replacement.round_trip(b'd')?;
    if check_online {
        assert_online(&harness, true);
    }
    Ok(())
}

// Chimera's GetUsersStats includes loopback clients, unlike GetStatsOnline.
// Decode just the identity field and allow the connection guards to drain.
fn assert_online(harness: &Harness, added_online: bool) {
    #[derive(Clone, PartialEq, prost::Message)]
    struct OnlineUsers {
        #[prost(message, repeated, tag = "1")]
        users: Vec<OnlineUser>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct OnlineUser {
        #[prost(string, tag = "1")]
        email: String,
    }
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        let response: OnlineUsers = harness
            .unary("/xray.app.stats.command.StatsService/GetUsersStats", ())
            .expect("GetUsersStats failed");
        let online =
            |email: &str| response.users.iter().any(|user| user.email == email);
        assert!(online(super::VLESS_USER_B_EMAIL), "other user lost");
        if online(VLESS_ADDED_USER_EMAIL) == added_online {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "stale online state after account update"
        );
        thread::sleep(CONNECT_RETRY_INTERVAL);
    }
}

fn request(
    proxy: SocketAddr,
    echo: &TcpListener,
    id: &str,
) -> io::Result<TcpStream> {
    let mut client = TcpStream::connect_timeout(&proxy, IO_TIMEOUT)?;
    client.set_read_timeout(Some(IO_TIMEOUT))?;
    client.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut header = vec![0];
    header.extend_from_slice(&parse_uuid_bytes(id)?);
    header.extend_from_slice(&[0, 1]); // No addons, TCP.
    header.extend_from_slice(&echo.local_addr()?.port().to_be_bytes());
    header.push(1); // IPv4.
    header.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    header.push(b'a');
    client.write_all(&header)?;
    Ok(client)
}

struct Tunnel {
    client: TcpStream,
    destination: TcpStream,
}

impl Tunnel {
    fn open(proxy: SocketAddr, echo: &TcpListener, id: &str) -> io::Result<Self> {
        let mut client = request(proxy, echo, id)?;
        let deadline = Instant::now() + IO_TIMEOUT;
        let mut destination = loop {
            match echo.accept() {
                Ok((stream, _)) => break stream,
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    thread::sleep(CONNECT_RETRY_INTERVAL);
                }
                Err(err) => return Err(err),
            }
        };
        destination.set_nonblocking(false)?;
        destination.set_read_timeout(Some(IO_TIMEOUT))?;
        destination.set_write_timeout(Some(IO_TIMEOUT))?;
        let mut initial = [0];
        destination.read_exact(&mut initial)?;
        assert_eq!(initial, [b'a']);
        destination.write_all(&initial)?;
        let mut response = [0; 3];
        client.read_exact(&mut response)?;
        assert_eq!(response, [0, 0, b'a']);
        Ok(Self {
            client,
            destination,
        })
    }

    fn round_trip(&mut self, value: u8) -> io::Result<()> {
        self.client.write_all(&[value])?;
        let mut buf = [0];
        self.destination.read_exact(&mut buf)?;
        assert_eq!(buf, [value]);
        self.destination.write_all(&buf)?;
        self.client.read_exact(&mut buf)?;
        assert_eq!(buf, [value]);
        Ok(())
    }

    fn assert_closed(mut self) -> io::Result<()> {
        expect_closed(&mut self.destination)?;
        expect_closed(&mut self.client)
    }
}

fn expect_closed(stream: &mut TcpStream) -> io::Result<()> {
    match stream.read(&mut [0]) {
        Ok(0) => Ok(()),
        Ok(_) => Err(io::Error::other("revoked VLESS stream delivered data")),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[test]
#[cfg(all(
    feature = "api",
    feature = "freedom-firewall",
    any(feature = "protocols", feature = "vless-reverse")
))]
fn chimera_removed_default_cannot_promote_a_different_outbound() -> io::Result<()> {
    removed_default(TargetKind::Chimera)
}

#[test]
#[ignore = "requires a real Xray HandlerService"]
fn xray_removed_default_cannot_promote_a_different_outbound() -> io::Result<()> {
    removed_default(TargetKind::Xray)
}

fn removed_default(target: TargetKind) -> io::Result<()> {
    let _guard = acquire_global_test_lock();
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    echo.set_nonblocking(true)?;
    let api = free_localhost_port()?;
    let mut port = free_localhost_port()?;
    while port == api {
        port = free_localhost_port()?;
    }
    let mut config: serde_json::Value =
        serde_json::from_str(&build_chimera_vless_multi_user_config(api, port))?;
    config["api"]["tag"] = serde_json::json!("api");
    config["inbounds"][0]["settings"]["clients"][0]["reverse"] =
        serde_json::json!({"tag":"portal"});
    config["outbounds"] = serde_json::json!([
        {"protocol":"blackhole","tag":"deny"},
        {"protocol":"freedom","tag":"allowed-only-by-rule","settings":{"firewall":[
            {"network":"tcp","ip":"127.0.0.1/32","port":echo.local_addr()?.port(),"action":"allow"}
        ]}}
    ]);
    let harness = Harness::start_with_config(
        target,
        GrpcTarget::Tcp((Ipv4Addr::LOCALHOST, api).into()),
        config.to_string(),
    )?;
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let _reverse =
        super::trigger_vless_reverse_session(port, super::VLESS_USER_A_ID)?;
    let remove = |tag: &str| {
        let _: super::RemoveOutboundResponse = harness
            .unary(
                super::PATH_HANDLER_REMOVE_OUTBOUND,
                super::RemoveOutboundRequest { tag: tag.into() },
            )
            .expect("remove outbound");
    };
    let denied = || -> io::Result<()> {
        let mut attempt = request(proxy, &echo, VLESS_USER_B_ID)?;
        attempt.set_read_timeout(Some(std::time::Duration::from_millis(500)))?;
        let mut response = [0; 3];
        let _ = attempt.read_exact(&mut response);
        assert!(
            matches!(echo.accept(),Err(e) if e.kind()==io::ErrorKind::WouldBlock),
            "an unrelated Freedom outbound was promoted to default"
        );
        Ok(())
    };
    remove("deny");
    denied()?;
    let snapshot =
        mutate_remove_user_snapshot(&harness, VLESS_TAG, super::VLESS_USER_A_EMAIL);
    assert_eq!(snapshot.outcome, "ok");
    denied()?;
    remove("allowed-only-by-rule");
    denied()
}

#[test]
#[cfg_attr(
    not(all(feature = "api", feature = "protocols", feature = "freedom-firewall")),
    ignore = "requires the management API, VLESS and an explicit loopback allow rule"
)]
fn chimera_vless_untagged_default_is_not_addressable_by_name() -> io::Result<()> {
    untagged_default(TargetKind::Chimera, false)
}

#[test]
#[ignore = "requires the official Xray AddOutbound CLI"]
fn chimera_vless_untagged_default_with_official_cli() -> io::Result<()> {
    untagged_default(TargetKind::Chimera, true)
}

#[test]
#[ignore = "requires the reference Xray HandlerService"]
fn xray_vless_untagged_default_is_not_addressable_by_name() -> io::Result<()> {
    untagged_default(TargetKind::Xray, true)
}

fn untagged_default(target: TargetKind, use_cli: bool) -> io::Result<()> {
    let _guard = acquire_global_test_lock();
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    echo.set_nonblocking(true)?;
    let address = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let api = address.local_addr()?.port();
    let port = free_localhost_port()?;
    let mut config: serde_json::Value =
        serde_json::from_str(&build_chimera_vless_multi_user_config(api, port))?;
    config["api"]["tag"] = serde_json::json!("api");
    config["inbounds"][0]["settings"]["clients"][0]["reverse"] =
        serde_json::json!({"tag":"portal"});
    config["outbounds"] = serde_json::json!([
        {"protocol":"freedom","settings":{"finalRules":[
            {"network":"tcp","ip":"127.0.0.1/32","port":echo.local_addr()?.port(),"action":"allow"}
        ]}},
        {"protocol":"blackhole","tag":null},
        {"protocol":"blackhole","tag":""}
    ]);
    drop(address);
    let harness = Harness::start_with_config(
        target,
        GrpcTarget::Tcp((Ipv4Addr::LOCALHOST, api).into()),
        config.to_string(),
    )?;
    let count_untagged = || {
        let result: super::ListOutboundsResponse = harness
            .unary(
                super::PATH_HANDLER_LIST_OUTBOUNDS,
                super::ListOutboundsRequest {},
            )
            .expect("list anonymous outbounds");
        let anonymous = result
            .outbounds
            .iter()
            .take_while(|item| item.tag.is_empty())
            .count();
        assert!(
            result.outbounds[anonymous..]
                .iter()
                .all(|item| !item.tag.is_empty())
        );
        for item in &result.outbounds[..anonymous] {
            let sender = item
                .sender_settings
                .as_ref()
                .expect("default sender settings");
            assert_eq!(sender.r#type, "xray.app.proxyman.SenderConfig");
            assert!(sender.value.is_empty());
        }
        anonymous
    };
    let add = |tag: &str| {
        let mut outbound = super::build_added_outbound_config();
        outbound.tag = tag.to_owned();
        harness.unary::<_, super::AddOutboundResponse>(
            super::PATH_HANDLER_ADD_OUTBOUND,
            super::AddOutboundRequest {
                outbound: Some(outbound),
            },
        )
    };
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    assert_eq!(count_untagged(), 3);
    let _reverse =
        super::trigger_vless_reverse_session(port, super::VLESS_USER_A_ID)?;
    super::wait_for_outbound_tag(&harness, "portal", true)?;
    let mut tunnel = Tunnel::open(proxy, &echo, VLESS_USER_B_ID)?;
    if use_cli {
        let path = harness.server.workdir.join("add-default.json");
        let invoke = |settings: serde_json::Value| -> io::Result<bool> {
            std::fs::write(
                &path,
                serde_json::json!({"outbounds":[settings]}).to_string(),
            )?;
            Ok(std::process::Command::new(super::resolve_xray_bin())
                .args(["api", "ado", &format!("--server=127.0.0.1:{api}")])
                .arg(&path)
                .output()?
                .status
                .success())
        };
        assert!(invoke(serde_json::json!({"protocol":"freedom"}))?);
        assert!(invoke(
            serde_json::json!({"protocol":"freedom", "tag":"cli-named"})
        )?);
        super::wait_for_outbound_tag(&harness, "cli-named", true)?;
        if matches!(target, TargetKind::Chimera) {
            for unsupported in [
                serde_json::json!({"protocol":"freedom","sendThrough":"127.0.0.1"}),
                serde_json::json!({"protocol":"freedom","targetStrategy":"UseIP"}),
            ] {
                assert!(!invoke(unsupported)?);
            }
        }
    } else {
        add("").expect("add first anonymous outbound");
    }
    add("").expect("add second anonymous outbound");
    assert_eq!(count_untagged(), 5);
    add("named").expect("add named outbound");
    assert!(add("named").is_err(), "named tags must stay unique");
    let rejected = harness
        .unary::<_, super::RemoveOutboundResponse>(
            super::PATH_HANDLER_REMOVE_OUTBOUND,
            super::RemoveOutboundRequest { tag: String::new() },
        )
        .expect_err("an empty tag must never remove the first anonymous handler");
    assert_eq!(rejected.code(), tonic::Code::Unknown);
    assert_eq!(count_untagged(), 5);
    let snapshot =
        mutate_remove_user_snapshot(&harness, VLESS_TAG, super::VLESS_USER_A_EMAIL);
    assert_eq!(snapshot.outcome, "ok");
    super::wait_for_outbound_tag(&harness, "portal", false)?;
    tunnel.round_trip(b'b')?;
    Tunnel::open(proxy, &echo, VLESS_USER_B_ID)?.round_trip(b'c')
}

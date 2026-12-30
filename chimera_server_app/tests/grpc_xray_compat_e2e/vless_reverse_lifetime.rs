//! An endpoint belongs to the accounts that actually acquired it. One account
//! can maintain multiple physical workers without acquiring multiple shares.
use super::*;

const SHARED: &str = "shared-portal";

#[test]
#[ignore = "runs real Xray as the reference HandlerService"]
fn xray_shared_reverse_holders() -> io::Result<()> {
    contract(TargetKind::Xray)
}

#[test]
#[cfg_attr(
    not(all(feature = "api", any(feature = "full", feature = "vless-reverse"))),
    ignore = "requires HandlerService and VLESS Reverse"
)]
fn chimera_shared_reverse_holders() -> io::Result<()> {
    contract(TargetKind::Chimera)
}

fn contract(target: TargetKind) -> io::Result<()> {
    let _guard = acquire_global_test_lock();
    let api = free_localhost_port()?;
    let mut port = free_localhost_port()?;
    while port == api {
        port = free_localhost_port()?
    }
    let text = match target {
        TargetKind::Chimera => build_chimera_vless_multi_user_config(api, port),
        TargetKind::Xray => build_xray_vless_multi_user_config(api, port),
    };
    let mut config: serde_json::Value = serde_json::from_str(&text)?;
    let metered = matches!(target, TargetKind::Xray)
        || cfg!(any(
            feature = "full",
            feature = "full-core",
            feature = "traffic"
        ));
    if metered {
        config["api"]["services"] =
            serde_json::json!(["HandlerService", "StatsService"]);
        config["stats"] = serde_json::json!({});
        config["policy"] = serde_json::json!({"levels":{"0":{
            "statsUserUplink":true,"statsUserDownlink":true}}});
    }
    let clients = config["inbounds"][0]["settings"]["clients"]
        .as_array_mut()
        .unwrap();
    for user in clients.iter_mut() {
        user["reverse"] = serde_json::json!({"tag":SHARED});
    }
    let harness = Harness::start_with_config(
        target,
        GrpcTarget::Tcp((Ipv4Addr::LOCALHOST, api).into()),
        config.to_string(),
    )?;
    let check = |tag: &str, expected: bool| {
        let tags = list_outbound_tags(&harness).expect("read published routes");
        assert_eq!(tags.contains(tag), expected, "portal publication: {tag}");
    };
    let remove = |email: &str| {
        let result = mutate_remove_user_snapshot(&harness, VLESS_TAG, email);
        assert_eq!(
            result.outcome, "ok",
            "RemoveUser failed ({})",
            result.grpc_code
        );
    };
    let add = |email: &str, id: &str, tag: &str| {
        let operation = AddUserOperation {
            user: Some(User {
                level: 0,
                email: email.to_owned(),
                account: Some(TypedMessage {
                    r#type: "xray.proxy.vless.Account".into(),
                    value: VlessAccount {
                        id: id.to_owned(),
                        flow: String::new(),
                        reverse: Some(VlessReverse {
                            tag: tag.to_owned(),
                        }),
                    }
                    .encode_to_vec(),
                }),
            }),
        };
        let _: AlterInboundResponse = harness
            .unary(
                PATH_HANDLER_ALTER_INBOUND,
                AlterInboundRequest {
                    tag: VLESS_TAG.into(),
                    operation: Some(TypedMessage {
                        r#type: "xray.app.proxyman.command.AddUserOperation".into(),
                        value: operation.encode_to_vec(),
                    }),
                },
            )
            .expect("AddUser");
    };
    check(SHARED, false);
    let mut a = trigger_vless_reverse_session(port, VLESS_USER_A_ID)?;
    if metered {
        let counter = |direction: &str| {
            let result: Result<GetStatsResponse, Status> = harness.unary(
                PATH_STATS_GET_STATS,
                GetStatsRequest {
                    name: format!(
                        "user>>>{VLESS_USER_A_EMAIL}>>>traffic>>>{direction}"
                    ),
                    reset: false,
                },
            );
            result
                .ok()
                .and_then(|response| response.stat)
                .map(|stat| stat.value)
                .unwrap_or(0)
        };
        // The uplink must count the Mux frame, excluding the 19-byte
        // VLESS request. Downlink includes the initial ACTIVE control.
        a.write_all(&[0, 4, 0, 0, 4, 0])?;
        let until = Instant::now() + IO_TIMEOUT;
        while (counter("uplink") == 0 || counter("downlink") == 0)
            && Instant::now() < until
        {
            thread::sleep(CONNECT_RETRY_INTERVAL);
        }
        assert_eq!(counter("uplink"), 6, "wrong Reverse account upload");
        assert!(counter("downlink") > 2, "missing Reverse control traffic");
    }
    let a2 = trigger_vless_reverse_session(port, VLESS_USER_A_ID)?;
    check(SHARED, true);
    add(
        VLESS_REVERSE_DYNAMIC_EMAIL,
        VLESS_REVERSE_DYNAMIC_ID,
        SHARED,
    );
    remove(VLESS_REVERSE_DYNAMIC_EMAIL);
    check(SHARED, true);
    let b = trigger_vless_reverse_session(port, VLESS_USER_B_ID)?;
    remove(VLESS_USER_A_EMAIL);
    check(SHARED, true);
    drop((a, a2, b));
    // Closing all physical connections does not retire the account.
    check(SHARED, true);
    remove(VLESS_USER_B_EMAIL);
    check(SHARED, false);

    // A dormant account cannot delete an existing static outbound.
    add(
        VLESS_REVERSE_DYNAMIC_EMAIL,
        VLESS_REVERSE_DYNAMIC_ID,
        DIRECT_TAG,
    );
    remove(VLESS_REVERSE_DYNAMIC_EMAIL);
    check(DIRECT_TAG, true);

    // Remove an endpoint, re-publish the same tag from another account,
    // then remove the old holder after the replacement exists.
    add(VLESS_USER_A_EMAIL, VLESS_USER_A_ID, SHARED);
    add(VLESS_USER_B_EMAIL, VLESS_USER_B_ID, SHARED);
    let old = trigger_vless_reverse_session(port, VLESS_USER_A_ID)?;
    let _: RemoveOutboundResponse = harness
        .unary(
            PATH_HANDLER_REMOVE_OUTBOUND,
            RemoveOutboundRequest { tag: SHARED.into() },
        )
        .expect("RemoveOutbound");
    check(SHARED, false);
    let new = trigger_vless_reverse_session(port, VLESS_USER_B_ID)?;
    remove(VLESS_USER_A_EMAIL);
    check(SHARED, true);
    let _: RemoveInboundResponse = harness
        .unary(
            PATH_HANDLER_REMOVE_INBOUND,
            RemoveInboundRequest {
                tag: VLESS_TAG.into(),
            },
        )
        .expect("RemoveInbound");
    check(SHARED, false);
    drop((old, new));
    Ok(())
}

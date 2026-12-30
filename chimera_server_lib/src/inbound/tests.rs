use super::{
    AlterRecoveryGuard, ConfiguredStartGuard, ConfiguredStartingGuard,
    InboundLifecycleState, InboundManager, InboundTaskSet, stop_task_set,
};
use crate::{
    address::{BindLocation, NetLocation},
    beginning::start_servers,
    config::{
        Transport,
        server_config::{ServerConfig, ServerProxyConfig, SocksUserStore},
    },
    runtime::RuntimeState,
};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

fn free_localhost_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind ephemeral port")
        .local_addr()
        .expect("read local addr")
        .port()
}

async fn wait_for_tcp_listener(port: u16) -> bool {
    for _ in 0..50 {
        if tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

fn inbound(tag: &str, port: u16) -> ServerConfig {
    ServerConfig {
        tag: tag.to_string(),
        bind_location: BindLocation::Address(NetLocation::from_ip_addr(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
        )),
        protocol: ServerProxyConfig::Socks {
            accounts: SocksUserStore::new(Vec::new()),
            udp_enabled: false,
            udp_response_ip: None,
            user_level: 0,
        },
        transport: Transport::Tcp,
        quic_settings: None,
        sniffing: None,
        tcp_socket_policy: None,
    }
}

#[test]
fn config_registry_rejects_duplicate_tags() {
    let manager = InboundManager::new(vec![inbound("primary", 10001)]);

    assert!(manager.add_config(inbound("primary", 10002)).is_err());
    assert_eq!(manager.configs().len(), 1);
    assert_eq!(
        manager.config_by_tag("primary").map(|config| config.tag),
        Some("primary".to_string())
    );
}

#[test]
fn config_registry_allows_multiple_untagged_inbounds() {
    let manager = InboundManager::new(Vec::new());

    manager
        .add_config(inbound("", 10001))
        .expect("first untagged inbound");
    manager
        .add_config(inbound("", 10002))
        .expect("second untagged inbound");
    assert_eq!(manager.configs().len(), 2);
}

#[tokio::test]
async fn configured_start_uses_generation_for_untagged_inbounds() {
    let first_port = free_localhost_port();
    let second_port = free_localhost_port();
    let runtime = RuntimeState::new(
        vec![inbound("", first_port), inbound("", second_port)],
        Vec::new(),
    );
    let manager = runtime.inbound_manager();

    assert_eq!(
        manager
            .start_configured_inbounds(runtime.data_plane(), None)
            .await
            .expect("start untagged inbounds"),
        2
    );
    assert!(wait_for_tcp_listener(first_port).await);
    assert!(wait_for_tcp_listener(second_port).await);
    assert_eq!(manager.stop_all_tasks().await, 2);
}

#[tokio::test]
async fn configured_start_rejects_duplicate_nonempty_tags_before_binding() {
    let first_port = free_localhost_port();
    let second_port = free_localhost_port();
    let runtime = RuntimeState::new(
        vec![
            inbound("duplicate", first_port),
            inbound("duplicate", second_port),
        ],
        Vec::new(),
    );
    let manager = runtime.inbound_manager();

    let error = manager
        .start_configured_inbounds(runtime.data_plane(), None)
        .await
        .expect_err("duplicate nonempty tags must fail startup");
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, first_port)).is_ok());
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, second_port)).is_ok());
}

#[tokio::test]
async fn stopping_tasks_does_not_remove_config() {
    let manager = InboundManager::new(vec![inbound("primary", 10001)]);
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Prepared)
    );
    let task = tokio::spawn(std::future::pending());
    manager.register_tasks("primary", vec![task]);
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Running)
    );

    assert!(manager.stop_tasks("primary").await);
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Prepared)
    );
    assert!(manager.config_by_tag("primary").is_some());
    assert!(!manager.stop_tasks("primary").await);
}

#[tokio::test]
async fn stopping_all_tasks_aborts_every_listener_before_reset() {
    let manager =
        InboundManager::new(vec![inbound("first", 10001), inbound("second", 10002)]);
    let first = tokio::spawn(std::future::pending());
    let second = tokio::spawn(std::future::pending());
    let first_abort = first.abort_handle();
    let second_abort = second.abort_handle();
    manager.register_tasks("first", vec![first]);
    manager.register_tasks("second", vec![second]);

    assert_eq!(manager.stop_all_tasks().await, 2);
    assert!(first_abort.is_finished());
    assert!(second_abort.is_finished());
    assert_eq!(
        manager.lifecycle_state("first"),
        Some(InboundLifecycleState::Prepared)
    );
    assert_eq!(
        manager.lifecycle_state("second"),
        Some(InboundLifecycleState::Prepared)
    );
    assert_eq!(manager.configs().len(), 2);
    assert_eq!(manager.stop_all_tasks().await, 0);
}

#[tokio::test]
async fn server_shutdown_exposes_per_inbound_draining_state() {
    let manager = Arc::new(InboundManager::new(vec![inbound("primary", 10001)]));
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let task = tokio::task::spawn_blocking(move || {
        started_tx.send(()).expect("signal blocking task start");
        release_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("wait for test release");
    });
    started_rx.recv().expect("blocking task should start");
    manager.register_tasks("primary", vec![task]);

    let stopping = {
        let manager = Arc::clone(&manager);
        tokio::spawn(async move { manager.stop_all_tasks().await })
    };
    for _ in 0..50 {
        if manager.lifecycle_state("primary")
            == Some(InboundLifecycleState::Draining)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Draining)
    );

    release_tx.send(()).expect("release blocking task");
    assert_eq!(stopping.await.expect("join stop task"), 1);
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Prepared)
    );
}

#[tokio::test]
async fn unexpected_listener_completion_marks_generation_failed() {
    let manager = InboundManager::new(vec![inbound("primary", 10001)]);
    let generation = manager.generation("primary").expect("generation");
    manager.register_tasks("primary", vec![tokio::spawn(async {})]);
    tokio::task::yield_now().await;

    assert!(manager.has_unhealthy_inbound());
    let failure =
        tokio::time::timeout(Duration::from_secs(1), manager.wait_for_failure())
            .await
            .expect("listener failure should be detected");
    assert_eq!(failure.tag, "primary");
    assert_eq!(failure.generation, generation);
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Failed)
    );

    assert_eq!(manager.stop_all_tasks().await, 1);
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Failed)
    );
}

#[tokio::test]
async fn intentional_listener_stop_is_not_reported_as_failure() {
    let manager = InboundManager::new(vec![inbound("primary", 10001)]);
    manager.register_tasks("primary", vec![tokio::spawn(std::future::pending())]);

    assert!(manager.stop_tasks("primary").await);
    assert!(!manager.has_unhealthy_inbound());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), manager.wait_for_failure())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn registering_tasks_for_missing_instance_aborts_them() {
    let manager = InboundManager::new(Vec::new());
    let task = tokio::spawn(std::future::pending());
    let abort_handle = task.abort_handle();

    manager.register_tasks("missing", vec![task]);
    tokio::task::yield_now().await;

    assert!(abort_handle.is_finished());
    assert_eq!(manager.lifecycle_state("missing"), None);
}

#[test]
fn cancelled_configured_start_restores_prepared_state() {
    let manager = Arc::new(InboundManager::new(vec![inbound("primary", 10001)]));
    let generation = manager.generation("primary").unwrap();
    assert!(manager.set_lifecycle_for_generation(
        "primary",
        generation,
        InboundLifecycleState::Starting,
    ));
    let guard = ConfiguredStartingGuard::new(
        Arc::clone(&manager),
        "primary".to_string(),
        generation,
    );

    drop(guard);

    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Prepared)
    );
}

#[tokio::test]
async fn stale_generation_cannot_stop_recreated_inbound_tasks() {
    let manager = InboundManager::new(vec![inbound("primary", 10001)]);
    let old_generation = manager.generation("primary").unwrap();
    assert!(manager.remove_config("primary").is_some());
    manager.add_config(inbound("primary", 10002)).unwrap();
    let new_generation = manager.generation("primary").unwrap();
    assert_ne!(old_generation, new_generation);

    let task = tokio::spawn(std::future::pending());
    assert!(manager.register_tasks_for_generation(
        "primary",
        new_generation,
        vec![task]
    ));
    assert!(
        !manager
            .stop_tasks_for_generation("primary", old_generation)
            .await
    );
    assert!(
        manager
            .stop_tasks_for_generation("primary", new_generation)
            .await
    );
}

#[tokio::test]
async fn stale_generation_registration_aborts_old_task() {
    let manager = InboundManager::new(vec![inbound("primary", 10001)]);
    let old_generation = manager.generation("primary").unwrap();
    assert!(manager.remove_config("primary").is_some());
    manager.add_config(inbound("primary", 10002)).unwrap();

    let task = tokio::spawn(std::future::pending());
    let abort_handle = task.abort_handle();
    assert!(!manager.register_tasks_for_generation(
        "primary",
        old_generation,
        vec![task]
    ));
    tokio::task::yield_now().await;
    assert!(abort_handle.is_finished());
}

#[tokio::test]
async fn cancelled_alter_recovers_original_listener() {
    let port = free_localhost_port();
    let original = inbound("primary", port);
    let runtime = RuntimeState::new(vec![original.clone()], Vec::new());
    let manager = runtime.inbound_manager();
    let generation = manager.generation("primary").unwrap();
    let handles = start_servers(original.clone(), runtime.clone())
        .await
        .expect("start original listener");
    assert!(manager.register_tasks_for_generation("primary", generation, handles));
    assert!(wait_for_tcp_listener(port).await);

    let (armed_tx, armed_rx) = tokio::sync::oneshot::channel();
    let transition_manager = Arc::clone(&manager);
    let transition_runtime = runtime.data_plane();
    let transition_original = original.clone();
    let transition = tokio::spawn(async move {
        let _operation_guard =
            transition_manager.operation_lock("primary").lock().await;
        let task_set = {
            let mut state = transition_manager
                .state
                .write()
                .expect("inbound manager lock poisoned");
            let entry = state
                .configs
                .iter_mut()
                .find(|entry| entry.config.tag == "primary")
                .expect("original inbound registered");
            InboundTaskSet {
                generation: entry.generation,
                handles: entry
                    .tasks
                    .take()
                    .expect("original listener tasks registered"),
            }
        };
        let _recovery = AlterRecoveryGuard::new(
            Arc::clone(&transition_manager),
            transition_runtime,
            "primary".to_string(),
            generation,
            transition_original,
        );
        stop_task_set(task_set).await;
        let _ = armed_tx.send(());
        std::future::pending::<()>().await;
    });

    armed_rx.await.expect("alter recovery guard armed");
    transition.abort();
    let _ = transition.await;

    assert!(
        wait_for_tcp_listener(port).await,
        "cancelling alter must restore the original listener"
    );
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Running)
    );
    assert!(manager.stop_tasks("primary").await);
}

#[tokio::test]
async fn configured_start_rolls_back_prior_listener_on_later_bind_failure() {
    let first_port = free_localhost_port();
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind occupied second port");
    let second_port = occupied.local_addr().unwrap().port();
    let runtime = RuntimeState::new(
        vec![inbound("first", first_port), inbound("second", second_port)],
        Vec::new(),
    );
    let manager = runtime.inbound_manager();

    manager
        .start_configured_inbounds(runtime.data_plane(), None)
        .await
        .expect_err("second inbound bind must fail");

    assert!(
        TcpListener::bind((Ipv4Addr::LOCALHOST, first_port)).is_ok(),
        "failed initial startup must release previously started listeners"
    );
    assert!(manager.config_by_tag("first").is_some());
    assert!(manager.config_by_tag("second").is_some());
    assert_eq!(
        manager.lifecycle_state("first"),
        Some(InboundLifecycleState::Prepared)
    );
    assert_eq!(
        manager.lifecycle_state("second"),
        Some(InboundLifecycleState::Prepared)
    );
    assert!(!manager.stop_tasks("first").await);
}

#[tokio::test]
async fn cancelled_configured_start_guard_cleans_recorded_generation() {
    let manager = Arc::new(InboundManager::new(vec![inbound("primary", 10001)]));
    let generation = manager.generation("primary").unwrap();
    let task = tokio::spawn(std::future::pending());
    let abort_handle = task.abort_handle();
    assert!(manager.register_tasks_for_generation(
        "primary",
        generation,
        vec![task]
    ));

    let mut guard = ConfiguredStartGuard::new(Arc::clone(&manager));
    guard.record("primary".to_string(), generation);
    drop(guard);
    for _ in 0..20 {
        if abort_handle.is_finished() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(abort_handle.is_finished());
    assert!(!manager.stop_tasks("primary").await);
}

#[tokio::test]
async fn dynamic_add_publishes_running_and_remove_clears_lifecycle() {
    let port = free_localhost_port();
    let runtime = RuntimeState::new(Vec::new(), Vec::new());
    let manager = runtime.inbound_manager();

    manager
        .add_started(runtime.data_plane(), inbound("primary", port))
        .await
        .expect("dynamic add");
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Running)
    );
    assert!(wait_for_tcp_listener(port).await);

    manager
        .remove_started("primary")
        .await
        .expect("dynamic remove");
    assert_eq!(manager.lifecycle_state("primary"), None);
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok());
}

#[tokio::test]
async fn remove_then_readd_same_tag_keeps_new_generation_running() {
    let first_port = free_localhost_port();
    let second_port = free_localhost_port();
    let runtime = RuntimeState::new(Vec::new(), Vec::new());
    let manager = runtime.inbound_manager();

    manager
        .add_started(runtime.data_plane(), inbound("primary", first_port))
        .await
        .expect("first dynamic add");
    let first_generation = manager.generation("primary").expect("first generation");

    manager
        .remove_started("primary")
        .await
        .expect("remove first generation");
    assert_eq!(manager.lifecycle_state("primary"), None);

    manager
        .add_started(runtime.data_plane(), inbound("primary", second_port))
        .await
        .expect("second dynamic add");
    let second_generation =
        manager.generation("primary").expect("second generation");

    assert!(second_generation > first_generation);
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Running)
    );
    assert!(wait_for_tcp_listener(second_port).await);

    manager
        .remove_started("primary")
        .await
        .expect("remove second generation");
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, first_port)).is_ok());
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, second_port)).is_ok());
}

#[tokio::test]
async fn failed_dynamic_add_clears_starting_reservation() {
    let occupied =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind occupied port");
    let port = occupied.local_addr().unwrap().port();
    let runtime = RuntimeState::new(Vec::new(), Vec::new());
    let manager = runtime.inbound_manager();

    assert!(
        manager
            .add_started(runtime.data_plane(), inbound("primary", port))
            .await
            .is_err()
    );
    assert_eq!(manager.lifecycle_state("primary"), None);
    assert!(manager.config_by_tag("primary").is_none());
}

#[tokio::test]
async fn cancelled_remove_keeps_tombstone_until_task_reaped() {
    let manager = Arc::new(InboundManager::new(vec![inbound("primary", 10001)]));
    let generation = manager.generation("primary").unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let task = tokio::task::spawn_blocking(move || {
        let _ = started_tx.send(());
        let _ = release_rx.recv();
    });
    started_rx.await.expect("blocking task should start");
    assert!(manager.register_tasks_for_generation(
        "primary",
        generation,
        vec![task]
    ));

    let removing_manager = Arc::clone(&manager);
    let removing =
        tokio::spawn(
            async move { removing_manager.remove_started("primary").await },
        );
    for _ in 0..50 {
        if manager.lifecycle_state("primary")
            == Some(InboundLifecycleState::Stopping)
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Stopping)
    );
    assert!(manager.config_by_tag("primary").is_none());

    removing.abort();
    let _ = removing.await;
    assert_eq!(
        manager.lifecycle_state("primary"),
        Some(InboundLifecycleState::Stopping)
    );
    assert!(manager.add_config(inbound("primary", 10002)).is_err());

    release_tx.send(()).expect("release blocking task");
    for _ in 0..100 {
        if manager.lifecycle_state("primary").is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(manager.lifecycle_state("primary"), None);
    assert!(manager.add_config(inbound("primary", 10002)).is_ok());
}

#[tokio::test]
async fn cancelled_alter_recovery_does_not_revive_stale_generation() {
    let old_port = free_localhost_port();
    let new_port = free_localhost_port();
    let original = inbound("primary", old_port);
    let runtime = RuntimeState::new(vec![original.clone()], Vec::new());
    let manager = runtime.inbound_manager();
    let old_generation = manager.generation("primary").unwrap();

    assert!(manager.remove_config("primary").is_some());
    manager.add_config(inbound("primary", new_port)).unwrap();
    let new_generation = manager.generation("primary").unwrap();
    let new_task = tokio::spawn(std::future::pending());
    let new_abort = new_task.abort_handle();
    assert!(manager.register_tasks_for_generation(
        "primary",
        new_generation,
        vec![new_task]
    ));

    drop(AlterRecoveryGuard::new(
        Arc::clone(&manager),
        runtime.data_plane(),
        "primary".to_string(),
        old_generation,
        original,
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(manager.generation("primary"), Some(new_generation));
    assert!(!new_abort.is_finished());
    assert!(
        tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, old_port))
            .await
            .is_err(),
        "stale recovery must not revive the removed generation"
    );
    assert!(manager.stop_tasks("primary").await);
}

#[cfg(all(feature = "api", feature = "vless"))]
#[tokio::test]
async fn panel_ownership_is_explicit_and_does_not_follow_reused_tags() {
    let mut config = inbound("panel", 0);
    config.protocol = ServerProxyConfig::Vless {
        decryption: Default::default(),
        users: vec![crate::config::server_config::VlessUser {
            testseed: Vec::new(),
            user_id: "ead8da20-4cb2-414b-8b58-962eb1d4ad27".into(),
            user_label: "12".into(),
            user_level: 0,
            flow: String::new(),
            reverse: None,
        }],
        fallbacks: Vec::new(),
    };
    let mut other = config.clone();
    other.tag = "private".into();
    let rt = RuntimeState::new(vec![config.clone(), other], vec![]);
    let manager = rt.inbound_manager();
    assert!(manager.enable_panel(&["missing".into()]).is_err());
    assert!(
        manager
            .enable_panel(&["panel".into(), "panel".into()])
            .is_err()
    );
    manager.enable_panel(&["panel".into()]).unwrap();
    assert!(manager.scope("private").is_none());
    let scope = manager.scope("panel").unwrap();
    let old = scope.handshake();
    let lease = scope.handshake().register("panel", "vless", "12").unwrap();
    manager.remove_started("panel").await.unwrap();
    assert!(manager.add_started(rt.data_plane(), config).await.is_err());
    assert!(old.register("panel", "vless", "12").is_err());
    tokio::time::timeout(Duration::from_secs(1), lease.interrupted())
        .await
        .unwrap();
}

#[cfg(feature = "vless")]
fn vless_inbound(tag: &str, port: u16, label: &str) -> ServerConfig {
    let mut cfg = inbound(tag, port);
    cfg.protocol = ServerProxyConfig::Vless {
        users: vec![super::VlessUser {
            user_id: "7c1f799d-1a54-43e8-b600-3d447589f35a".into(),
            user_label: label.into(),
            user_level: 0,
            flow: String::new(),
            testseed: Vec::new(),
            reverse: None,
        }],
        fallbacks: Vec::new(),
        decryption: Default::default(),
    };
    cfg
}

#[cfg(feature = "vless")]
#[tokio::test]
async fn stale_handshake_cannot_observe_same_tag_replacement_or_other_untagged_inbound()
 {
    let runtime = RuntimeState::new(
        vec![
            vless_inbound("", 10001, "first"),
            vless_inbound("", 10002, "second"),
            vless_inbound("edge", 10003, "old"),
        ],
        Vec::new(),
    );
    let manager = runtime.inbound_manager();
    let listener = |index: usize| {
        manager.state.read().unwrap().configs[index]
            .listener_runtime(runtime.data_plane())
            .inbound_handshake_runtime()
    };
    let first = listener(0).vless_users_snapshot("").unwrap();
    let second = listener(1).vless_users_snapshot("").unwrap();
    assert!(!Arc::ptr_eq(&first, &second));
    let stale = listener(2);
    let before = stale.vless_users_snapshot("edge").unwrap();
    let old = &before.iter().next().unwrap().lifetime;
    assert!(!old.is_revoked());
    manager.remove_config("edge").unwrap();
    manager
        .add_config(vless_inbound("edge", 10004, "new"))
        .unwrap();
    assert!(old.is_revoked());
    assert_eq!(
        stale.vless_users_snapshot("edge").unwrap().iter().count(),
        0
    );
    let next = listener(2).vless_users_snapshot("edge").unwrap();
    assert!(!next.iter().next().unwrap().lifetime.is_revoked());
    assert!(!first.iter().next().unwrap().lifetime.is_revoked());
}

#[cfg(feature = "vless")]
#[tokio::test]
async fn remove_and_recreate_closes_a_pending_vless_handshake() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let port = free_localhost_port();
    let runtime = RuntimeState::new(Vec::new(), Vec::new());
    let manager = runtime.inbound_manager();
    manager
        .add_started(
            runtime.data_plane(),
            vless_inbound("edge", port, "original"),
        )
        .await
        .unwrap();
    let mut old = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    old.write_all(&[0, 1]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while runtime.tracked_inbound_connection_count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    manager.remove_started("edge").await.unwrap();
    manager
        .add_started(
            runtime.data_plane(),
            vless_inbound("edge", port, "replacement"),
        )
        .await
        .unwrap();
    let mut buf = [0];
    let result = tokio::time::timeout(Duration::from_secs(2), old.read(&mut buf))
        .await
        .expect("stale handshake survived replacement");
    assert!(
        matches!(result, Ok(0))
            || result
                .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
    );
    assert!(wait_for_tcp_listener(port).await);
    manager.remove_started("edge").await.unwrap();
}

#[cfg(all(feature = "vless", feature = "ws"))]
#[tokio::test]
async fn ws_targets_publish_atomically_and_only_removed_accounts_are_revoked() {
    use crate::{
        config::server_config::ws::WebsocketServerConfig, util::option::OneOrSome,
    };
    let mut cfg = inbound("paths", 10006);
    let target = |label: &str| {
        let mut protocol = vless_inbound("paths", 10006, label).protocol;
        if let ServerProxyConfig::Vless { users, .. } = &mut protocol {
            let mut next = users[0].clone();
            next.user_id = "second-user".into();
            next.user_label = "remove".into();
            users.push(next);
        }
        WebsocketServerConfig {
            matching_path: Some(format!("/{label}")),
            matching_headers: None,
            xray_mismatch_404: true,
            trusted_x_forwarded_for: Vec::new(),
            accept_proxy_protocol: false,
            heartbeat_period: 0,
            protocol,
        }
    };
    cfg.protocol = ServerProxyConfig::Websocket {
        targets: Box::new(OneOrSome::Some(vec![target("one"), target("two")])),
    };
    let runtime = RuntimeState::new(vec![cfg], Vec::new());
    let manager = runtime.inbound_manager();
    let bound = manager.state.read().unwrap().configs[0]
        .listener_runtime(runtime.data_plane());
    let select = |i| {
        let mut context = bound.inbound_handshake_runtime();
        context.select_websocket_target(i);
        context.vless_users_snapshot("paths").unwrap()
    };
    let first = select(0);
    let second = select(1);
    let main = |users: &Arc<crate::handler::vless_handler::CompiledVlessUsers>| {
        users.iter().next().unwrap().lifetime.clone()
    };
    let affected = |users: &Arc<
        crate::handler::vless_handler::CompiledVlessUsers,
    >| users.iter().nth(1).unwrap().lifetime.clone();
    assert!(!main(&first).same_instance(&main(&second)));
    assert_eq!(select(2).iter().count(), 0);
    let alter = |fail| {
        manager.alter_users(
            runtime.data_plane(),
            "paths",
            move |original| {
                let mut updated = original.clone();
                let ServerProxyConfig::Websocket { targets } = &mut updated.protocol
                else {
                    unreachable!()
                };
                let OneOrSome::Some(targets) = targets.as_mut() else {
                    unreachable!()
                };
                for child in targets {
                    let ServerProxyConfig::Vless { users, .. } = &mut child.protocol
                    else {
                        unreachable!()
                    };
                    users.pop();
                    if fail {
                        return Err("rollback");
                    }
                }
                Ok(updated)
            },
            |_, _| panic!("multiple targets cannot share a single store"),
        )
    };
    assert!(alter(true).await.is_err());
    assert!(Arc::ptr_eq(&first, &select(0)));
    assert!(!affected(&first).is_revoked());
    alter(false).await.unwrap();
    assert!(affected(&first).is_revoked());
    assert!(affected(&second).is_revoked());
    assert_eq!(select(0).iter().count(), 1);
    assert_eq!(select(1).iter().count(), 1);
    assert!(main(&first).same_instance(&main(&select(0))));
    assert!(!main(&second).is_revoked());
    manager.remove_started("paths").await.unwrap();
    assert!(main(&second).is_revoked());
}

//! Exercise the app-to-library feature graph through the actual CLI.
#![cfg(feature = "protocols")]

use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

fn check(config: &Value) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_chimera_server_app"))
        .args(["--config", "stdin:", "--format", "json", "--check"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(config).unwrap())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn multi_inbound() -> Value {
    json!({
        "inbounds":[
            {"tag":"local", "listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":true}},
            {"tag":"web", "listen":"127.0.0.1","port":10809,"protocol":"http","settings":{}},
            {"tag":"vless", "listen":"127.0.0.1","port":10810,"protocol":"vless",
             "settings":{"decryption":"none","users":[{"id":"00000000-0000-4000-8000-000000000001"}]},
             "streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"forward"}}}
        ],
        "outbounds":[{"tag":"direct","protocol":"freedom"}],
        "routing":{"rules":[{"type":"field","inboundTag":["local","web","vless"],"outboundTag":"direct"}]}
    })
}

#[test]
fn proxy_protocols_include_grpc_transport_independently_of_management() {
    let output = check(&multi_inbound());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn disabled_services_fail_configuration_instead_of_disappearing() {
    for (field, setting, enabled, capability) in [
        ("api", json!({"tag":"local"}), cfg!(feature = "api"), "api"),
        ("stats", json!({}), cfg!(feature = "traffic"), "traffic"),
        (
            "metrics",
            json!({"listen":"127.0.0.1:12001"}),
            cfg!(feature = "monitoring"),
            "monitoring",
        ),
        (
            "observatory",
            json!({}),
            cfg!(feature = "monitoring"),
            "monitoring",
        ),
        (
            "burstObservatory",
            json!({}),
            cfg!(feature = "monitoring"),
            "monitoring",
        ),
    ] {
        if enabled {
            continue;
        }
        let mut config = multi_inbound();
        config[field] = setting;
        let output = check(&config);
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success()
                && message.contains(field)
                && message.contains(capability)
                && message.contains("feature"),
            "{field}: {message}"
        );
    }
}

//! The operator probes a binary before choosing a server configuration.
use std::process::Command;

use serde_json::{Value, json};

fn server() -> Command {
    Command::new(env!("CARGO_BIN_EXE_chimera_server_app"))
}

#[test]
fn standalone_probe_reports_the_linked_server_without_config() {
    let output = server().arg("--capabilities-json").output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout.iter().filter(|&&b| b == b'\n').count(), 1);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report,
        json!({
            "schema": 1,
            "sessionService": chimera_server_lib::SESSION_SERVICE_SUPPORTED
        })
    );
}

#[test]
fn capability_probe_cannot_replace_a_config_check_or_start() {
    for args in [
        &["--check"][..],
        &["--config", "stdin:"],
        &["--format", "json"],
        &["."],
    ] {
        let output = server()
            .arg("--capabilities-json")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

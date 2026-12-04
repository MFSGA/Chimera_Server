use std::{path::Path, process::Command};

#[test]
fn checks_the_example_configuration() {
    let config = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("examples/hysteria2-perf/server.json5");
    let output = Command::new(env!("CARGO_BIN_EXE_chimera_hysteria2_server"))
        .arg("--config")
        .arg(config)
        .args(["--format", "json5", "--check"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "configuration check failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn rejects_a_missing_configuration() {
    let config = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/configuration-that-does-not-exist.json5");
    let output = Command::new(env!("CARGO_BIN_EXE_chimera_hysteria2_server"))
        .arg("--config")
        .arg(config)
        .arg("--check")
        .output()
        .unwrap();

    assert!(!output.status.success());
}

//! Private, short-lived interoperability fixtures. Do not print vlessenc output.
use super::{create_test_dir, workspace_root, xray_binary};
use std::{fs, path::PathBuf, process::Command};

pub(super) struct Fixture(pub(super) PathBuf);
impl Fixture {
    pub(super) fn new(name: &str) -> Self {
        let dir = create_test_dir(name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(dir)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn key_pair(kind: &str) -> (String, String) {
    let output = Command::new(xray_binary(&workspace_root()))
        .arg("vlessenc")
        .output()
        .expect("start Xray vlessenc");
    assert!(output.status.success(), "Xray key generation failed");
    let fields = std::str::from_utf8(&output.stdout)
        .expect("Xray keys are ASCII")
        .lines()
        .filter(|line| {
            line.starts_with("\"decryption\"") || line.starts_with("\"encryption\"")
        })
        .map(|line| line.trim_end_matches('"').rsplit('.').next().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        fields.len(),
        4,
        "expected the two Xray authentication modes"
    );
    match kind {
        "x25519" => (fields[0].into(), fields[1].into()),
        "mlkem" => (fields[2].into(), fields[3].into()),
        "chain" => (
            format!("{}.{}", fields[0], fields[2]),
            format!("{}.{}", fields[1], fields[3]),
        ),
        _ => panic!("invalid test authentication mode"),
    }
}

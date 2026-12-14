#![allow(clippy::unwrap_used, clippy::expect_used)]

#[test]
fn prints_version() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_asn-blocker"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "asn-blocker 1.0.0-dev");
}

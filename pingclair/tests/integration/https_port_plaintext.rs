// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔒 Plaintext on the HTTPS port is refused by `validate`.
//!
//! The rule lives in `validate_config`, and this test goes through the real
//! `validate` command on a Pingclairfile.

use std::process::Command;

/// 🔒 `pingclair validate` refuses an `http://` site on the HTTPS port.
#[test]
fn test_validate_refuses_an_http_site_on_the_https_port() {
    let https_port = super::free_port();
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("Pingclairfile");
    std::fs::write(
        &config_path,
        format!(
            "{{\n    https_port {https_port}\n}}\n\nhttp://localhost:{https_port} {{\n    \
             respond \"plaintext\"\n}}\n"
        ),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .arg("validate")
        .arg("--config")
        .arg(&config_path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains("the HTTPS port"),
        "validate must refuse plaintext on the HTTPS port: {stderr}"
    );
}

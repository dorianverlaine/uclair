// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Installing and removing this process's internal CA root in the system
//! trust store, behind the `trust` and `untrust` subcommands.

use crate::paths::tls_store_dir;

/// 🔐 Installs or removes the internal CA root from the system trust store.
///
/// Caddy's `trust`/`untrust` do the same for its local CA. Linux needs the
/// root CA copied under `/usr/local/share/ca-certificates` (hence sudo) and
/// `update-ca-certificates`; macOS uses the `security` tool.
pub(crate) fn trust_internal_ca(trust: bool) -> anyhow::Result<()> {
    let root = tls_store_dir().join("pki/authorities/local/root.crt");
    if !root.is_file() {
        anyhow::bail!(
            "❌ No internal CA root at {} (start a localhost site first)",
            root.display()
        );
    }

    #[cfg(target_os = "macos")]
    {
        let action = if trust {
            "add-trusted-cert"
        } else {
            "remove-trusted-cert"
        };
        let status = std::process::Command::new("security")
            .args([action, "-d", "-r", "trustRoot", root.to_str().unwrap()])
            .status()
            .map_err(|error| anyhow::anyhow!("❌ Failed to run security: {error}"))?;
        if !status.success() {
            anyhow::bail!("❌ `security {action}` failed (exit {status})");
        }
        println!(
            "✅ Internal CA root {} the macOS trust store",
            if trust { "added to" } else { "removed from" }
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let destination = "/usr/local/share/ca-certificates/pingclair-root.crt";
        if trust {
            let status = std::process::Command::new("sudo")
                .args(["install", "-m", "644", root.to_str().unwrap(), destination])
                .status()
                .map_err(|error| anyhow::anyhow!("❌ Failed to run sudo install: {error}"))?;
            if !status.success() {
                anyhow::bail!(
                    "❌ Failed to install the root certificate (exit {status}); \
                     run with sudo"
                );
            }
            let status = std::process::Command::new("sudo")
                .args(["update-ca-certificates"])
                .status()
                .map_err(|error| {
                    anyhow::anyhow!("❌ Failed to run update-ca-certificates: {error}")
                })?;
            if !status.success() {
                anyhow::bail!("❌ update-ca-certificates failed (exit {status})");
            }
            println!("✅ Internal CA root installed into the system trust store");
        } else {
            let status = std::process::Command::new("sudo")
                .args(["rm", "-f", destination])
                .status()
                .map_err(|error| {
                    anyhow::anyhow!("❌ Failed to remove the root certificate: {error}")
                })?;
            if !status.success() {
                anyhow::bail!("❌ Failed to remove the root certificate (exit {status})");
            }
            let status = std::process::Command::new("sudo")
                .args(["update-ca-certificates", "--fresh"])
                .status()
                .map_err(|error| {
                    anyhow::anyhow!("❌ Failed to run update-ca-certificates: {error}")
                })?;
            if !status.success() {
                anyhow::bail!("❌ update-ca-certificates failed (exit {status})");
            }
            println!("✅ Internal CA root removed from the system trust store");
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (trust, root);
        anyhow::bail!("❌ System trust management is only supported on macOS and Linux");
    }
}

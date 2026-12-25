// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧾 Configuration loading for UCI (`/etc/config/uhttpd`) and JSON.

use crate::uci::CompiledUci;
use uclair_core::config::UclairConfig;

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub(crate) enum ConfigAdapter {
    Uci,
    Json,
}

/// 🧾 Loads an OpenWrt UCI file (default) or JSON configuration.
pub(crate) fn load(path: &str, adapter: Option<ConfigAdapter>) -> anyhow::Result<CompiledUci> {
    let source = if path == "-" {
        use std::io::Read;
        let mut source = String::new();
        std::io::stdin().read_to_string(&mut source)?;
        source
    } else {
        std::fs::read_to_string(path)?
    };

    let format = adapter.unwrap_or_else(|| {
        if path.ends_with(".json") {
            ConfigAdapter::Json
        } else {
            ConfigAdapter::Uci
        }
    });

    match format {
        ConfigAdapter::Uci => crate::uci::compile_uhttpd_uci_full(&source),
        ConfigAdapter::Json => {
            let config: UclairConfig = serde_json::from_str(&source)?;
            let len = config.servers.len();
            Ok(CompiledUci {
                config,
                cgi: vec![None; len],
                ubus: vec![None; len],
                policies: vec![Default::default(); len],
            })
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🎛️ CLI subcommand dispatch.

use super::Commands;
use crate::server::run_server;
use uclair_core::config::{
    AutoHttpsMode, GlobalConfig, HandlerConfig, RouteConfig, ServerConfig, UclairConfig,
};

const DEFAULT_UCI_PATH: &str = "/etc/config/uhttpd";

pub(crate) fn run(command: Commands) -> anyhow::Result<()> {
    match command {
        Commands::Run {
            path,
            config,
            adapter,
        } => {
            let config_path = config
                .or(path)
                .unwrap_or_else(|| DEFAULT_UCI_PATH.to_string());
            let compiled = super::config::load(&config_path, adapter)?;
            run_server(
                compiled.config,
                compiled.cgi,
                compiled.ubus,
                compiled.policies,
            )
        }

        Commands::Validate {
            path,
            config,
            adapter,
        } => {
            let config_path = config
                .or(path)
                .unwrap_or_else(|| DEFAULT_UCI_PATH.to_string());
            let compiled = super::config::load(&config_path, adapter)?.config;
            crate::server::validate_compiled_config(&compiled)?;
            for server in &compiled.servers {
                let Some(tls) = &server.tls else {
                    continue;
                };
                if let (Some(cert), Some(key)) = (&tls.cert, &tls.key) {
                    uclair_tls::manager::load_manual_certificate(cert, key)
                        .map_err(|reason| anyhow::anyhow!("🔐 {reason}"))?;
                }
            }
            println!("✅ Configuration '{config_path}' is valid!");
            Ok(())
        }

        Commands::FileServer {
            root,
            listen,
            browse,
        } => {
            let config = UclairConfig {
                global: GlobalConfig {
                    auto_https: AutoHttpsMode::Off,
                    worker_threads: Some(1),
                    ..Default::default()
                },
                servers: vec![ServerConfig {
                    name: Some("_".to_string()),
                    listen: vec![listen],
                    routes: vec![RouteConfig {
                        path: "/".to_string(),
                        handler: HandlerConfig::FileServer {
                            root,
                            index: vec!["index.html".to_string()],
                            browse,
                            browse_limit: None,
                            compress: true,
                            precompressed: vec!["gzip".to_string()],
                            hide: Vec::new(),
                            status: None,
                            pass_thru: false,
                            canonical_uris: true,
                            etag_file_extensions: Vec::new(),
                            negotiate: Default::default(),
                        },
                        methods: None,
                        matcher: None,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            };
            run_server(config, vec![None], vec![None], vec![Default::default()])
        }

        Commands::Version => {
            println!("v{}", env!("UCLAIR_VERSION"));
            Ok(())
        }
    }
}

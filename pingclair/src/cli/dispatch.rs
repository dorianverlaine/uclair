// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🎛️ What each subcommand actually does.
//!
//! One arm per subcommand, in the order [`Commands`](super::Commands) declares
//! them, so the shape of this file follows the shape of `--help`. Anything an
//! arm needs that is more than a few lines lives in a module of its own and is
//! called from here; what stays are the arms themselves.
//!
//! Four of them — `run`, `respond`, `reverse-proxy` and `file-server` — build
//! a `PingclairConfig` in memory and hand it to [`run_server`]. That is worth
//! knowing before changing one: the quick commands are not a separate server,
//! they are the same server with a configuration nobody had to write down.

use super::Commands;
use crate::addr::{host_only, listen_for_site, upstream_hostport};
use crate::paths::{DefaultConfig, resolve_config_path, resolve_default_config};
use crate::run::run_server;

/// 🎛️ Runs one subcommand.
pub(crate) fn run(command: Commands) -> anyhow::Result<()> {
    match command {
        Commands::Run {
            path,
            config,
            adapter,
            watch,
        } => {
            let config = config.or(path);
            // 🧭 An explicit path must load, and an omitted path uses the
            // default Pingclairfile/Caddyfile when one exists.
            let config_path = match resolve_default_config(config.as_deref()) {
                DefaultConfig::Given(path) | DefaultConfig::Found(path) => path,
                DefaultConfig::Missing => {
                    anyhow::bail!(
                        "❌ No configuration file found; pass a path or create a Pingclairfile \
                         or Caddyfile"
                    );
                }
            };
            tracing::info!("🚀 Starting Pingclair with config: {}", config_path);
            let config = super::config::load(&config_path, adapter)
                .map_err(|error| anyhow::anyhow!("❌ Failed to load config: {error}"))?;

            // 🔀 A global `log { output … }` block points the process log at a
            // file, so it has to be applied here — where the configuration
            // first exists — and not where the subscriber was built, which is
            // before the file has been read. See `crate::logging`.
            crate::logging::apply_process_log_for_config(&config);

            if watch && config_path == "-" {
                tracing::warn!("👀 No configuration file to watch; continuing without a watcher");
            }
            if watch && config_path != "-" {
                // 👀 `--watch` reloads the config file after every change,
                // like Caddy's local-development flag. Polling the mtime is
                // deliberately simple: correctness matters, latency does not.
                let watch_path = config_path.clone();
                std::thread::spawn(move || {
                    let mut last_modified = std::fs::metadata(&watch_path)
                        .and_then(|meta| meta.modified())
                        .ok();
                    loop {
                        std::thread::sleep(std::time::Duration::from_secs(1));
                        let modified = std::fs::metadata(&watch_path)
                            .and_then(|meta| meta.modified())
                            .ok();
                        if modified.is_some() && modified != last_modified {
                            last_modified = modified;
                            let _ = std::process::Command::new("kill")
                                .args(["-USR1", &std::process::id().to_string()])
                                .status();
                        }
                    }
                });
            }

            crate::run::run_server_with_adapter(
                if config_path == "-" {
                    String::new()
                } else {
                    config_path
                },
                config,
                adapter,
            )?;
        }

        Commands::Start { config } => {
            let path = resolve_config_path(config.as_deref());
            let executable = std::env::current_exe()?;
            let mut command = std::process::Command::new(executable);
            command
                .arg("run")
                .arg(&path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                command.process_group(0);
            }
            let child = command.spawn()?;
            println!(
                "✅ Pingclair started in the background (pid {})",
                child.id()
            );
        }

        Commands::Environ => {
            for (key, value) in std::env::vars() {
                println!("{key}={value}");
            }
        }

        Commands::BuildInfo => {
            println!("pingclair v{}", env!("PINGCLAIR_VERSION"));
            println!("rust edition 2024");
            println!(
                "profile: {}",
                if cfg!(debug_assertions) {
                    "debug"
                } else {
                    "release"
                }
            );
            println!("features: http/1.1, http/2, rustls");
        }

        Commands::Respond {
            status,
            headers,
            body,
            listen,
        } => {
            use pingclair_core::config::{HandlerConfig, RouteConfig, ServerConfig};

            let listen_addr =
                listen_for_site(&listen.unwrap_or_else(|| "127.0.0.1:0".to_string()), false);
            let probe = std::net::TcpListener::bind(&listen_addr)?;
            let bound = probe.local_addr()?;
            drop(probe);
            println!("Server address: {bound}");

            let server = ServerConfig {
                name: Some("_".to_string()),
                listen: vec![bound.to_string()],
                routes: vec![RouteConfig {
                    path: "/*".to_string(),
                    handler: HandlerConfig::Respond {
                        status: Some(status.unwrap_or(200)),
                        body: body.map(pingclair_core::config::ConfigText::Template),
                        headers: headers.into_iter().collect(),
                    },
                    methods: None,
                    matcher: None,
                }],
                ..Default::default()
            };
            let mut config = pingclair_core::config::PingclairConfig::default();
            config.servers.push(server);
            run_server(String::new(), config)?;
        }

        Commands::ReverseProxy {
            from,
            to,
            headers_up,
            headers_down,
            insecure,
            internal_certs,
            disable_redirects,
            change_host_header,
        } => {
            tracing::info!("🚀 Starting reverse proxy: {} -> {:?}", from, to);
            // Create dynamic config
            let mut config = pingclair_core::config::PingclairConfig::default();
            if disable_redirects {
                config.global.auto_https = pingclair_core::config::AutoHttpsMode::DisableRedirects;
            }

            // 🌐 A hostname `--from` names a virtual host and asks for HTTPS,
            // like Caddy's reverse-proxy command.
            let https = !from.starts_with(':') && !from.starts_with("http://");
            let listen = listen_for_site(&from, https);
            let host = host_only(&from);
            let name = if host.is_empty() {
                "_".to_string()
            } else {
                host.to_string()
            };
            let tls = if internal_certs {
                Some(pingclair_core::config::TlsConfig {
                    internal: true,
                    ..Default::default()
                })
            } else if name != "_" {
                let internal = name == "localhost" || name.ends_with(".localhost");
                Some(pingclair_core::config::TlsConfig {
                    auto: !internal,
                    internal,
                    ..Default::default()
                })
            } else {
                None
            };

            use pingclair_core::config::{
                HandlerConfig, LoadBalanceConfig, ReverseProxyConfig, RouteConfig, ServerConfig,
            };

            let mut server = ServerConfig {
                name: Some(name.clone()),
                names: if name == "_" { Vec::new() } else { vec![name] },
                bind: None,
                proxy_protocol_listen: Vec::new(),
                plaintext_listen: (!https).then(|| listen.clone()).into_iter().collect(),
                error_routes: Vec::new(),
                vars_routes: Vec::new(),
                listen: vec![listen],
                routes: Vec::new(),
                tls,
                log: None,
                log_channels: Vec::new(),
                named_logs: Vec::new(),
                client_max_body_size: 10 * 1024 * 1024, // 10MB
                limits: Default::default(),
                security: Default::default(),
                gzip_types: pingclair_core::config::default_gzip_types(),
                encodings: pingclair_core::config::default_encodings(),
                encode: Default::default(),
                error_pages: Default::default(),
                geoip2_vars: None,
            };

            let mut upstream_tls = pingclair_core::config::UpstreamTlsConfig::default();
            if insecure {
                upstream_tls.enable = true;
                upstream_tls.insecure_skip_verify = true;
            }
            let mut headers_up: std::collections::BTreeMap<String, String> =
                headers_up.into_iter().collect();
            if change_host_header && let Some(upstream) = to.first() {
                headers_up.insert("Host".to_string(), upstream_hostport(upstream));
            }
            let handler = HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
                upstreams: to,
                fastcgi: None,
                dynamic_upstream: None,
                handle_response: Vec::new(),
                subrequest: None,
                rewrite_method: None,
                rewrite_uri: None,
                request_buffer_bytes: None,
                response_buffer_bytes: None,
                upstream_versions: None,
                proxy_protocol: None,
                upstream_options: Vec::new(),
                // 🗄️ `pingclair reverse-proxy` is a throwaway one-liner; caching
                // is a deliberate per-route decision, so it stays off here.
                cache: None,
                load_balance: LoadBalanceConfig::default(),
                health_check: None,
                max_fails: None,
                fail_duration_ms: None,
                headers_up: headers_up
                    .into_iter()
                    .map(|(name, value)| (name, value.into()))
                    .collect(),
                // 🚫 The one-liner's `--header-up X=value` spells a set and
                // nothing else; the other shapes belong to a Pingclairfile.
                headers_up_add: Default::default(),
                headers_up_replace: Vec::new(),
                headers_down: headers_down
                    .into_iter()
                    .map(|(name, value)| (name, value.into()))
                    .collect(),
                // 🚫 The one-liner has no `+Name`/`?Name`/`-Name` spelling and
                // no three-argument replacement to offer, so there is nothing
                // for these to carry.
                headers_down_add: Default::default(),
                headers_down_remove: Vec::new(),
                headers_down_default: Default::default(),
                headers_down_replace: Vec::new(),
                // 🚫 The one-liner has no `-Name` spelling to offer, so there
                // is nothing for this to carry.
                headers_up_remove: Vec::new(),
                flush_interval: None,
                read_timeout: None,
                write_timeout: None,
                connect_timeout: None,
                first_byte_timeout: None,
                between_reads_timeout: None,
                retry: Default::default(),
                overload: Default::default(),
                circuit_breaker: Default::default(),
                upstream_tls: Box::new(upstream_tls),
            }));

            server.routes.push(RouteConfig {
                path: "/*".to_string(),
                handler,
                methods: None,
                matcher: None,
            });

            config.servers.push(server);

            run_server("".to_string(), config)?;
        }

        Commands::FileServer {
            listen,
            root,
            browse,
            domain,
            access_log,
            no_compress,
            file_limit,
            templates,
        } => {
            tracing::info!(
                "🚀 Starting file server on {} serving {} (browse: {})",
                listen,
                root,
                browse
            );
            // Create dynamic config
            let mut config = pingclair_core::config::PingclairConfig::default();

            // 🌐 `--domain` names a virtual host and serves HTTPS (internal
            // CA for localhost), like Caddy's file-server command.
            let listen_addr = if let Some(domain) = &domain {
                let base = if listen == ":80" {
                    format!("{domain}:443")
                } else {
                    listen.clone()
                };
                listen_for_site(&base, true)
            } else if listen.starts_with(':') {
                format!("[::]{listen}")
            } else if listen.parse::<u16>().is_ok() {
                format!("[::]:{listen}")
            } else {
                listen.clone()
            };
            let domain_name = domain.clone().unwrap_or_else(|| "_".to_string());
            let tls = domain.as_ref().map(|domain| {
                let internal = domain == "localhost" || domain.ends_with(".localhost");
                pingclair_core::config::TlsConfig {
                    auto: !internal,
                    internal,
                    ..Default::default()
                }
            });

            use pingclair_core::config::{HandlerConfig, RouteConfig, ServerConfig};

            let mut server = ServerConfig {
                name: Some(domain_name.clone()),
                names: domain.clone().map_or_else(Vec::new, |d| vec![d]),
                bind: None,
                proxy_protocol_listen: Vec::new(),
                plaintext_listen: domain
                    .is_none()
                    .then(|| listen_addr.clone())
                    .into_iter()
                    .collect(),
                error_routes: Vec::new(),
                vars_routes: Vec::new(),
                listen: vec![listen_addr],
                routes: Vec::new(),
                tls,
                log: access_log.then(|| pingclair_core::config::LogConfig {
                    output: pingclair_core::config::LogOutput::Stdout,
                    format: pingclair_core::config::LogFormat::Text,
                    level: None,
                    exclude_fields: Vec::new(),
                    // 🖥️ The CLI quick-commands log to stdout, which the shell
                    // or the service manager owns; rotating it here would be
                    // rotating somebody else's file.
                    rotation: Default::default(),
                    request_headers: Vec::new(),
                    response_headers: Vec::new(),
                    include_tls: false,
                    hostnames: Vec::new(),
                    include: Vec::new(),
                    exclude: Vec::new(),
                    sampling: None,
                }),
                log_channels: Vec::new(),
                named_logs: Vec::new(),
                client_max_body_size: 10 * 1024 * 1024,
                limits: Default::default(),
                security: Default::default(),
                gzip_types: pingclair_core::config::default_gzip_types(),
                encode: Default::default(),
                encodings: if no_compress {
                    Vec::new()
                } else {
                    pingclair_core::config::default_encodings()
                },
                error_pages: Default::default(),
                geoip2_vars: None,
            };

            // Resolve absolute path
            let root_path = std::fs::canonicalize(&root)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or(root.clone());

            let template_root = root_path.clone();
            let file_handler = HandlerConfig::FileServer {
                root: root_path,
                index: vec!["index.html".to_string()],
                browse,
                browse_limit: file_limit,
                compress: !no_compress,
                // 📄 `pingclair file-server` is the quick one-liner; the
                // subdirectives that shape a served tree belong to a
                // configuration file, so it takes their defaults.
                precompressed: Vec::new(),
                hide: Vec::new(),
                status: None,
                pass_thru: false,
                canonical_uris: true,
                etag_file_extensions: Vec::new(),
                negotiate: Vec::new(),
            };
            let handler = if templates {
                HandlerConfig::Pipeline {
                    handlers: vec![
                        pingclair_core::config::HandlerElement::plain(HandlerConfig::Templates {
                            root: Some(template_root),
                        }),
                        pingclair_core::config::HandlerElement::plain(file_handler),
                    ],
                }
            } else {
                file_handler
            };

            server.routes.push(RouteConfig {
                path: "/*".to_string(),
                handler,
                methods: None,
                matcher: None,
            });

            // 🛑 SAFETY: Push the server that contains the FileServer route,
            // not a duplicate empty ServerConfig.
            config.servers.push(server);

            run_server("".to_string(), config)?;
        }

        Commands::Validate {
            path,
            config,
            adapter,
        } => {
            let path = resolve_config_path(config.or(path).as_deref());
            let compiled = super::config::load(&path, adapter)
                .map_err(|error| anyhow::anyhow!("❌ Configuration Error: {error}"))?;
            let label = if path == "-" { "<stdin>" } else { &path };

            crate::certs::validate_tls_certificate_sources(&compiled)
                .map_err(|error| anyhow::anyhow!("🔐 {error}"))?;

            // 🔐 Read and match manual pairs through the startup loader without
            // opening listeners or provisioning automatic certificates.
            for server in &compiled.servers {
                let (Some(tls), Some(name)) = (&server.tls, server.name.as_deref()) else {
                    continue;
                };
                if let (Some(cert), Some(key)) = (&tls.cert, &tls.key)
                    && !name.is_empty()
                    && name != "_"
                {
                    pingclair_tls::manager::load_manual_certificate(cert, key)
                        .map_err(|reason| anyhow::anyhow!("🔐 {name}: {reason}"))?;
                }
            }
            println!("✅ Configuration '{label}' is valid!");
        }

        Commands::HashPassword {
            plaintext,
            algorithm,
            bcrypt_cost,
            argon2id_time,
            argon2id_memory,
            argon2id_threads,
            argon2id_keylen,
        } => {
            use std::io::IsTerminal;
            let password = match plaintext {
                Some(password) => password,
                None if std::io::stdin().is_terminal() => {
                    eprint!("Password: ");
                    use std::io::Read;
                    let mut buffer = String::new();
                    std::io::stdin()
                        .read_to_string(&mut buffer)
                        .map_err(|error| anyhow::anyhow!("❌ Failed to read password: {error}"))?;
                    buffer.trim_end_matches(['\r', '\n']).to_string()
                }
                None => {
                    use std::io::Read;
                    let mut buffer = String::new();
                    std::io::stdin()
                        .read_to_string(&mut buffer)
                        .map_err(|error| anyhow::anyhow!("❌ Failed to read password: {error}"))?;
                    buffer.trim_end_matches(['\r', '\n']).to_string()
                }
            };

            match algorithm.as_str() {
                "bcrypt" => {
                    let cost = bcrypt_cost.unwrap_or(pingclair_core::server::MAX_BCRYPT_COST);
                    if !(4..=31).contains(&cost) {
                        anyhow::bail!("❌ bcrypt cost must be between 4 and 31");
                    }
                    let hash = bcrypt::hash(password, cost)
                        .map_err(|error| anyhow::anyhow!("❌ Failed to hash password: {error}"))?;
                    println!("{hash}");
                }
                "argon2id" => {
                    use argon2::password_hash::PasswordHasher;
                    use argon2::{Argon2, Params};

                    let params = Params::new(
                        argon2id_memory.unwrap_or(64 * 1024),
                        argon2id_time.unwrap_or(1),
                        argon2id_threads.unwrap_or(4),
                        Some(argon2id_keylen.unwrap_or(32)),
                    )
                    .map_err(|error| anyhow::anyhow!("❌ Invalid argon2id parameters: {error}"))?;
                    let argon = Argon2::new(Default::default(), Default::default(), params);
                    // 🧂 password-hash 0.6 draws the random salt inside the hasher.
                    let hash = argon
                        .hash_password(password.as_bytes())
                        .map_err(|error| anyhow::anyhow!("❌ Failed to hash password: {error}"))?
                        .to_string();
                    println!("{hash}");
                }
                other => {
                    anyhow::bail!("❌ Unknown algorithm `{other}` (expected bcrypt or argon2id)")
                }
            }
        }

        Commands::Version => {
            println!("v{}", env!("PINGCLAIR_VERSION"));
        }
    }

    Ok(())
}

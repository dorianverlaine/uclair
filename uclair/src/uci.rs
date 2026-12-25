// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧭 Native OpenWrt UCI reader for `/etc/config/uhttpd`.
//!
//! Reads OpenWrt `config uhttpd` sections directly into [`UclairConfig`] plus
//! per-listener CGI/ucode, `/ubus`, and admission/security policies so uclair
//! can replace `uhttpd` without asking operators to rewrite their UCI file.

use crate::cgi::{CgiConfig, DEFAULT_SCRIPT_TIMEOUT, UcodePrefix};
use crate::ubus::{DEFAULT_UBUS_SOCKET, UbusConfig};
use std::path::PathBuf;
use std::time::Duration;
use uclair_core::config::{
    AutoHttpsMode, GlobalConfig, HandlerConfig, RouteConfig, ServerConfig, TlsConfig, UclairConfig,
};

/// Default index filenames matching `uhttpd/main.c:init_defaults_post`.
pub(crate) const DEFAULT_INDEX_PAGES: &[&str] =
    &["index.html", "index.htm", "default.html", "default.htm"];
/// Default CGI URL prefix matching `uhttpd/main.c`.
pub(crate) const DEFAULT_CGI_PREFIX: &str = "/cgi-bin";
/// Default concurrent CGI/ucode script slots matching `uhttpd`.
pub(crate) const DEFAULT_MAX_REQUESTS: usize = 3;
/// Default concurrent connection slots matching `uhttpd`.
pub(crate) const DEFAULT_MAX_CONNECTIONS: usize = 100;

/// 🛡️ Per-listener admission and HTTP policy settings from `/etc/config/uhttpd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListenerPolicy {
    /// Maximum concurrent CGI/ucode script executions (`None` = unlimited when `0`).
    pub(crate) max_requests: Option<usize>,
    /// Maximum concurrent accepted TCP connections (`None` = unlimited when `0`).
    pub(crate) max_connections: Option<usize>,
    /// When set on a plaintext HTTP listener, redirect all requests with `307`
    /// to `https://<host>[:port]<path_and_query>`.
    pub(crate) redirect_https_port: Option<u16>,
    /// Reject requests from RFC1918 IPv4 peers to non-RFC1918 server addresses.
    pub(crate) rfc1918_filter: bool,
}

impl Default for ListenerPolicy {
    fn default() -> Self {
        Self {
            max_requests: Some(DEFAULT_MAX_REQUESTS),
            max_connections: Some(DEFAULT_MAX_CONNECTIONS),
            redirect_https_port: None,
            rfc1918_filter: false,
        }
    }
}

/// 🧾 One parsed `config uhttpd '<name>'` section from `/etc/config/uhttpd`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UhttpdSection {
    pub(crate) name: Option<String>,
    pub(crate) listen_http: Vec<String>,
    pub(crate) listen_https: Vec<String>,
    pub(crate) home: Option<String>,
    pub(crate) cert: Option<String>,
    pub(crate) key: Option<String>,
    pub(crate) index_page: Vec<String>,
    pub(crate) redirect_https: bool,
    pub(crate) rfc1918_filter: bool,
    pub(crate) cgi_prefix: Option<String>,
    pub(crate) ucode_prefix: Vec<String>,
    pub(crate) lua_prefix: Vec<String>,
    pub(crate) ubus_prefix: Option<String>,
    pub(crate) ubus_socket: Option<String>,
    pub(crate) ubus_cors: bool,
    pub(crate) ubus_noauth: bool,
    pub(crate) script_timeout: Option<u64>,
    pub(crate) max_requests: Option<u64>,
    pub(crate) max_connections: Option<u64>,
}

/// 🧭 Parses OpenWrt UCI text using a streaming `libuci`-compatible lexer.
///
/// Supports multi-line single/double-quoted values, `\\\n` line continuations,
/// `#` comments immediately after tokens or quotes, `;` command separators, and
/// unquoted `\` escapes.
pub(crate) fn parse_uhttpd_uci(source: &str) -> anyhow::Result<Vec<UhttpdSection>> {
    let commands = lex_uci_commands(source)?;
    let mut sections = Vec::new();
    let mut current: Option<UhttpdSection> = None;

    for (line_no, tokens) in commands {
        if tokens.is_empty() {
            continue;
        }
        match tokens[0].as_str() {
            "package" => {}
            "config" => {
                if let Some(section) = current.take() {
                    sections.push(section);
                }
                let section_type = tokens
                    .get(1)
                    .ok_or_else(|| anyhow::anyhow!("UCI line {line_no}: missing section type"))?;
                if section_type == "uhttpd" {
                    current = Some(UhttpdSection {
                        name: tokens.get(2).cloned(),
                        ..Default::default()
                    });
                }
            }
            "option" | "list" => {
                let Some(section) = current.as_mut() else {
                    continue;
                };
                let key = tokens
                    .get(1)
                    .ok_or_else(|| anyhow::anyhow!("UCI line {line_no}: missing option key"))?;
                let value = tokens.get(2).cloned().unwrap_or_default();
                apply_uhttpd_field(section, key, value, line_no)?;
            }
            other => {
                anyhow::bail!("UCI line {line_no}: unexpected keyword `{other}`");
            }
        }
    }

    if let Some(section) = current.take() {
        sections.push(section);
    }

    Ok(sections)
}

/// 🧾 Compiled UCI configuration plus per-listener CGI, `/ubus`, and policy state.
pub(crate) struct CompiledUci {
    pub(crate) config: UclairConfig,
    pub(crate) cgi: Vec<Option<CgiConfig>>,
    pub(crate) ubus: Vec<Option<UbusConfig>>,
    pub(crate) policies: Vec<ListenerPolicy>,
}

/// 🧾 Compiles `/etc/config/uhttpd` UCI text directly into [`UclairConfig`]
/// plus per-listener [`CgiConfig`], [`UbusConfig`], and [`ListenerPolicy`].
pub(crate) fn compile_uhttpd_uci_full(source: &str) -> anyhow::Result<CompiledUci> {
    let sections = parse_uhttpd_uci(source)?;
    if sections.is_empty() {
        anyhow::bail!("UCI configuration contains no `config uhttpd` sections");
    }

    let mut servers = Vec::new();
    let mut cgi_configs = Vec::new();
    let mut ubus_configs = Vec::new();
    let mut policies = Vec::new();

    for section in sections {
        let base_name = section.name.clone().unwrap_or_else(|| "uhttpd".to_string());
        for raw_lua in &section.lua_prefix {
            let script_path = raw_lua
                .split_once('=')
                .map(|(_, path)| path.trim())
                .unwrap_or("");
            if !script_path.is_empty() && std::path::Path::new(script_path).exists() {
                anyhow::bail!(
                    "UCI section `{base_name}` sets `lua_prefix` `{raw_lua}`, which is not supported in uclair"
                );
            }
            tracing::warn!(
                "⚠️ Ignoring `lua_prefix` `{raw_lua}` in UCI section `{base_name}` (Lua is unsupported; script not present on disk)"
            );
        }

        let home = section.home.clone().unwrap_or_else(|| "/www".to_string());

        // Match uhttpd defaults (`index.html, index.htm, default.html, default.htm`)
        // and append any configured `index_page` entries without duplicates.
        let mut index: Vec<String> = DEFAULT_INDEX_PAGES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for entry in &section.index_page {
            if !entry.is_empty() && !index.iter().any(|existing| existing == entry) {
                index.push(entry.clone());
            }
        }

        // Match uhttpd: `script_timeout '0'` disables timeout; omitted uses 60s.
        let script_timeout = match section.script_timeout {
            None => Some(DEFAULT_SCRIPT_TIMEOUT),
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
        };

        // Match uhttpd: `cgi_prefix` defaults to `/cgi-bin`; explicit `''` disables CGI.
        let cgi_prefix = match section.cgi_prefix.as_deref() {
            None => Some(DEFAULT_CGI_PREFIX.to_string()),
            Some("") => None,
            Some(prefix) => Some(prefix.to_string()),
        };

        let mut ucode_prefixes = Vec::with_capacity(section.ucode_prefix.len());
        for raw in &section.ucode_prefix {
            let parsed = UcodePrefix::parse(raw)
                .map_err(|reason| anyhow::anyhow!("UCI section `{base_name}`: {reason}"))?;
            ucode_prefixes.push(parsed);
        }

        let section_cgi = if cgi_prefix.is_some() || !ucode_prefixes.is_empty() {
            Some(CgiConfig {
                docroot: PathBuf::from(&home),
                cgi_prefix,
                ucode_prefixes,
                script_timeout,
            })
        } else {
            None
        };

        let section_ubus = section.ubus_prefix.as_ref().map(|prefix| UbusConfig {
            prefix: prefix.clone(),
            socket_path: section
                .ubus_socket
                .clone()
                .unwrap_or_else(|| DEFAULT_UBUS_SOCKET.to_string()),
            cors: section.ubus_cors,
            noauth: section.ubus_noauth,
            timeout: script_timeout,
        });

        let max_requests = match section.max_requests {
            None => Some(DEFAULT_MAX_REQUESTS),
            Some(0) => None,
            Some(n) => Some(usize::try_from(n).unwrap_or(usize::MAX)),
        };
        let max_connections = match section.max_connections {
            None => Some(DEFAULT_MAX_CONNECTIONS),
            Some(0) => None,
            Some(n) => Some(usize::try_from(n).unwrap_or(usize::MAX)),
        };
        let first_https_port = if section.redirect_https {
            section
                .listen_https
                .first()
                .and_then(|addr| extract_port(addr))
        } else {
            None
        };

        let static_route = RouteConfig {
            path: "/".to_string(),
            handler: HandlerConfig::FileServer {
                root: home,
                index,
                browse: false,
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
        };

        if !section.listen_http.is_empty() {
            servers.push(ServerConfig {
                name: Some("_".to_string()),
                listen: section.listen_http.clone(),
                // Explicitly record plaintext listeners so ports like 443/8443
                // configured under `listen_http` are never mistaken for TLS.
                plaintext_listen: section.listen_http.clone(),
                routes: vec![static_route.clone()],
                ..Default::default()
            });
            cgi_configs.push(section_cgi.clone());
            ubus_configs.push(section_ubus.clone());
            policies.push(ListenerPolicy {
                max_requests,
                max_connections,
                redirect_https_port: first_https_port,
                rfc1918_filter: section.rfc1918_filter,
            });
        }

        if !section.listen_https.is_empty() {
            let cert = section.cert.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "UCI section `{base_name}` sets `listen_https` without `option cert`"
                )
            })?;
            let key = section.key.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "UCI section `{base_name}` sets `listen_https` without `option key`"
                )
            })?;
            servers.push(ServerConfig {
                name: Some("_".to_string()),
                listen: section.listen_https.clone(),
                tls: Some(TlsConfig {
                    auto: false,
                    internal: false,
                    cert: Some(cert),
                    key: Some(key),
                    default_sni: Some(format!("{base_name}-https")),
                    ..Default::default()
                }),
                routes: vec![static_route],
                ..Default::default()
            });
            cgi_configs.push(section_cgi);
            ubus_configs.push(section_ubus);
            policies.push(ListenerPolicy {
                max_requests,
                max_connections,
                redirect_https_port: None,
                rfc1918_filter: section.rfc1918_filter,
            });
        }
    }

    if servers.is_empty() {
        anyhow::bail!("UCI `uhttpd` sections define neither `listen_http` nor `listen_https`");
    }

    Ok(CompiledUci {
        config: UclairConfig {
            global: GlobalConfig {
                auto_https: AutoHttpsMode::Off,
                worker_threads: Some(1),
                upstream_keepalive_pool_size: Some(16),
                ..Default::default()
            },
            servers,
            ..Default::default()
        },
        cgi: cgi_configs,
        ubus: ubus_configs,
        policies,
    })
}

/// 🧾 Compiles `/etc/config/uhttpd` UCI text directly into [`UclairConfig`].
#[cfg(test)]
pub(crate) fn compile_uhttpd_uci(source: &str) -> anyhow::Result<UclairConfig> {
    Ok(compile_uhttpd_uci_full(source)?.config)
}

fn parse_uci_bool(value: &str, key: &str, line_no: usize) -> anyhow::Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "on" | "true" | "yes" | "enabled" => Ok(true),
        "0" | "off" | "false" | "no" | "disabled" => Ok(false),
        _ => anyhow::bail!("UCI line {line_no}: invalid boolean `{value}` for `{key}`"),
    }
}

fn extract_port(addr: &str) -> Option<u16> {
    addr.rsplit_once(':')?.1.parse::<u16>().ok()
}

fn apply_uhttpd_field(
    section: &mut UhttpdSection,
    key: &str,
    value: String,
    line_no: usize,
) -> anyhow::Result<()> {
    match key {
        "listen_http" => section.listen_http.push(value),
        "listen_https" => section.listen_https.push(value),
        "home" => section.home = Some(value),
        "cert" => section.cert = Some(value),
        "key" => section.key = Some(value),
        "index_page" => section.index_page.push(value),
        "redirect_https" => section.redirect_https = parse_uci_bool(&value, key, line_no)?,
        "rfc1918_filter" => section.rfc1918_filter = parse_uci_bool(&value, key, line_no)?,
        "cgi_prefix" => section.cgi_prefix = Some(value),
        "ucode_prefix" => section.ucode_prefix.push(value),
        "lua_prefix" => section.lua_prefix.push(value),
        "ubus_prefix" => section.ubus_prefix = Some(value),
        "ubus_socket" => section.ubus_socket = Some(value),
        "ubus_cors" => section.ubus_cors = parse_uci_bool(&value, key, line_no)?,
        "ubus_noauth" => section.ubus_noauth = parse_uci_bool(&value, key, line_no)?,
        "script_timeout" => {
            section.script_timeout = Some(value.parse::<u64>().map_err(|err| {
                anyhow::anyhow!("UCI line {line_no}: invalid `script_timeout` `{value}`: {err}")
            })?);
        }
        "max_requests" => {
            section.max_requests = Some(value.parse::<u64>().map_err(|err| {
                anyhow::anyhow!("UCI line {line_no}: invalid `max_requests` `{value}`: {err}")
            })?);
        }
        "max_connections" => {
            section.max_connections = Some(value.parse::<u64>().map_err(|err| {
                anyhow::anyhow!("UCI line {line_no}: invalid `max_connections` `{value}`: {err}")
            })?);
        }
        // Known OpenWrt 25.12 stock tuning knobs not yet separately tuned in hyper.
        "network_timeout" | "http_keepalive" | "tcp_keepalive" => {
            let _ = value.parse::<u64>().map_err(|err| {
                anyhow::anyhow!("UCI line {line_no}: invalid `{key}` `{value}`: {err}")
            })?;
            tracing::debug!(
                "ℹ️ Accepted OpenWrt option `{key}` = `{value}` (not separately tuned in uclair)"
            );
        }
        other => {
            tracing::warn!("⚠️ Ignoring unknown uhttpd UCI option `{other}` (line {line_no})");
        }
    }
    Ok(())
}

/// 🔤 Streaming `libuci`-style lexer returning `(starting_line, tokens)` commands.
fn lex_uci_commands(source: &str) -> anyhow::Result<Vec<(usize, Vec<String>)>> {
    let mut commands = Vec::new();
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut line_no = 1usize;
    let mut cmd_line = 1usize;
    let mut chars = source.chars().peekable();

    let flush_token = |tokens: &mut Vec<String>, current: &mut String, in_token: &mut bool| {
        if *in_token {
            tokens.push(std::mem::take(current));
            *in_token = false;
        }
    };
    let flush_cmd =
        |commands: &mut Vec<(usize, Vec<String>)>, tokens: &mut Vec<String>, cmd_line: usize| {
            if !tokens.is_empty() {
                commands.push((cmd_line, std::mem::take(tokens)));
            }
        };

    while let Some(ch) = chars.next() {
        match ch {
            '#' => {
                // Comments terminate any adjacent token (e.g. `'0.0.0.0:80'#comment`).
                flush_token(&mut tokens, &mut current, &mut in_token);
                for inner in chars.by_ref() {
                    if inner == '\n' {
                        flush_cmd(&mut commands, &mut tokens, cmd_line);
                        line_no += 1;
                        break;
                    }
                }
            }
            ';' => {
                flush_token(&mut tokens, &mut current, &mut in_token);
                flush_cmd(&mut commands, &mut tokens, cmd_line);
            }
            '\n' => {
                flush_token(&mut tokens, &mut current, &mut in_token);
                flush_cmd(&mut commands, &mut tokens, cmd_line);
                line_no += 1;
            }
            '\r' => {}
            c if c.is_whitespace() => {
                flush_token(&mut tokens, &mut current, &mut in_token);
            }
            '\\' => match chars.peek().copied() {
                Some('\n') => {
                    chars.next();
                    line_no += 1;
                }
                Some('\r') => {
                    chars.next();
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    line_no += 1;
                }
                Some(escaped) => {
                    if !in_token && tokens.is_empty() {
                        cmd_line = line_no;
                    }
                    in_token = true;
                    current.push(escaped);
                    chars.next();
                }
                None => {}
            },
            '\'' => {
                if !in_token && tokens.is_empty() {
                    cmd_line = line_no;
                }
                in_token = true;
                let start_line = line_no;
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == '\n' {
                        line_no += 1;
                    }
                    if inner == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(inner);
                }
                if !closed {
                    anyhow::bail!("UCI line {start_line}: unterminated single-quoted string");
                }
            }
            '"' => {
                if !in_token && tokens.is_empty() {
                    cmd_line = line_no;
                }
                in_token = true;
                let start_line = line_no;
                let mut closed = false;
                while let Some(inner) = chars.next() {
                    if inner == '\\' {
                        match chars.next() {
                            Some('\n') => line_no += 1,
                            Some('\r') => {
                                if chars.peek() == Some(&'\n') {
                                    chars.next();
                                }
                                line_no += 1;
                            }
                            Some(escaped) => current.push(escaped),
                            None => break,
                        }
                    } else if inner == '"' {
                        closed = true;
                        break;
                    } else {
                        if inner == '\n' {
                            line_no += 1;
                        }
                        current.push(inner);
                    }
                }
                if !closed {
                    anyhow::bail!("UCI line {start_line}: unterminated double-quoted string");
                }
            }
            other => {
                if !in_token && tokens.is_empty() {
                    cmd_line = line_no;
                }
                in_token = true;
                current.push(other);
            }
        }
    }

    flush_token(&mut tokens, &mut current, &mut in_token);
    flush_cmd(&mut commands, &mut tokens, cmd_line);
    Ok(commands)
}

#[cfg(test)]
mod tests {
    use super::*;

    const XR30_SAMPLE: &str = r#"
# OpenWrt /etc/config/uhttpd snapshot
config uhttpd 'main'
	list listen_http '0.0.0.0:80'
	list listen_http '[::]:80'
	list listen_https '0.0.0.0:443'
	list listen_https '[::]:443'
	option redirect_https '0'
	option home '/www'
	option rfc1918_filter '1'
	option max_requests '3'
	option max_connections '100'
	option cert '/etc/uhttpd.crt'
	option key '/etc/uhttpd.key'
	option cgi_prefix '/cgi-bin'
	list ucode_prefix '/cgi-bin/luci=/usr/share/ucode/luci/uhttpd.uc'
	option script_timeout '60'
	option ubus_prefix '/ubus'

config cert 'defaults'
	option days '730'
"#;

    #[test]
    fn parses_stock_openwrt_uhttpd_uci() {
        let sections = parse_uhttpd_uci(XR30_SAMPLE).unwrap();
        assert_eq!(sections.len(), 1);
        let main = &sections[0];
        assert_eq!(main.name.as_deref(), Some("main"));
        assert_eq!(main.listen_http, vec!["0.0.0.0:80", "[::]:80"]);
        assert_eq!(main.listen_https, vec!["0.0.0.0:443", "[::]:443"]);
        assert_eq!(main.home.as_deref(), Some("/www"));
        assert_eq!(main.cert.as_deref(), Some("/etc/uhttpd.crt"));
        assert_eq!(main.key.as_deref(), Some("/etc/uhttpd.key"));
        assert_eq!(main.cgi_prefix.as_deref(), Some("/cgi-bin"));
        assert_eq!(
            main.ucode_prefix,
            vec!["/cgi-bin/luci=/usr/share/ucode/luci/uhttpd.uc"]
        );
        assert_eq!(main.ubus_prefix.as_deref(), Some("/ubus"));
        assert_eq!(main.script_timeout, Some(60));
        assert!(main.rfc1918_filter);
    }

    #[test]
    fn compiles_uhttpd_uci_to_http_and_https_servers() {
        let cfg = compile_uhttpd_uci(XR30_SAMPLE).unwrap();
        assert_eq!(cfg.global.auto_https, AutoHttpsMode::Off);
        assert_eq!(cfg.servers.len(), 2);
        assert_eq!(cfg.servers[0].listen, vec!["0.0.0.0:80", "[::]:80"]);
        assert_eq!(
            cfg.servers[0].plaintext_listen,
            vec!["0.0.0.0:80", "[::]:80"]
        );
        assert!(cfg.servers[0].tls.is_none());
        assert_eq!(cfg.servers[1].listen, vec!["0.0.0.0:443", "[::]:443"]);
        let tls = cfg.servers[1].tls.as_ref().unwrap();
        assert_eq!(tls.cert.as_deref(), Some("/etc/uhttpd.crt"));
        assert_eq!(tls.key.as_deref(), Some("/etc/uhttpd.key"));
    }

    #[test]
    fn compiles_ubus_options_into_per_listener_config() {
        let compiled = compile_uhttpd_uci_full(
            r#"
config uhttpd 'main'
    list listen_http '127.0.0.1:8080'
    option home '/www'
    option ubus_prefix '/ubus'
    option ubus_socket '/tmp/test-ubus.sock'
    option ubus_cors '1'
    option ubus_noauth '0'
    option script_timeout '15'
"#,
        )
        .unwrap();
        assert_eq!(compiled.ubus.len(), 1);
        let ubus = compiled.ubus[0].as_ref().unwrap();
        assert_eq!(ubus.prefix, "/ubus");
        assert_eq!(ubus.socket_path, "/tmp/test-ubus.sock");
        assert!(ubus.cors);
        assert!(!ubus.noauth);
        assert_eq!(ubus.timeout, Some(Duration::from_secs(15)));
    }

    #[test]
    fn defaults_match_uhttpd_and_script_timeout_zero_disables_timeout() {
        let compiled = compile_uhttpd_uci_full(
            r#"
config uhttpd 'main'
    list listen_http '127.0.0.1:8443'
    option index_page 'custom.html'
    option script_timeout '0'
    option max_requests '0'
    option max_connections '0'
"#,
        )
        .unwrap();
        // M1: port 8443 under listen_http must stay marked plaintext.
        assert_eq!(
            compiled.config.servers[0].plaintext_listen,
            vec!["127.0.0.1:8443"]
        );
        // M3: script_timeout '0' disables timeout.
        let cgi = compiled.cgi[0].as_ref().unwrap();
        assert_eq!(cgi.script_timeout, None);
        // M5: default CGI prefix and appended index pages.
        assert_eq!(cgi.cgi_prefix.as_deref(), Some("/cgi-bin"));
        if let HandlerConfig::FileServer { index, .. } =
            &compiled.config.servers[0].routes[0].handler
        {
            assert_eq!(
                index,
                &vec![
                    "index.html",
                    "index.htm",
                    "default.html",
                    "default.htm",
                    "custom.html",
                ]
            );
        } else {
            panic!("expected FileServer route");
        }
        // H3: max_requests/max_connections 0 means unlimited.
        assert_eq!(compiled.policies[0].max_requests, None);
        assert_eq!(compiled.policies[0].max_connections, None);
    }

    #[test]
    fn rejects_existing_lua_prefix_and_ignores_missing_stock_lua_prefix() {
        // Stock OpenWrt 25.12.1 ships an uncommented lua_prefix pointing at a
        // nonexistent file after migrating LuCI to ucode.
        let missing = compile_uhttpd_uci_full(
            "config uhttpd 'm'\n  list listen_http '127.0.0.1:8080'\n  list lua_prefix '/cgi-bin/luci=/nonexistent/uhttpd.lua'\n",
        );
        assert!(missing.is_ok());

        // When the Lua script actually exists on disk, fail closed.
        let lua_path =
            std::env::temp_dir().join(format!("uclair-lua-test-{}.lua", std::process::id()));
        std::fs::write(&lua_path, "-- lua").unwrap();
        let res = compile_uhttpd_uci_full(&format!(
            "config uhttpd 'm'\n  list listen_http '127.0.0.1:8080'\n  list lua_prefix '/lua={}'\n",
            lua_path.display()
        ));
        let _ = std::fs::remove_file(&lua_path);
        assert!(res.is_err());

        // Known stock timeout/keepalive options validate as integers.
        assert!(
            compile_uhttpd_uci_full(
                "config uhttpd 'm'\n  list listen_http '127.0.0.1:8080'\n  option network_timeout '30'\n  option http_keepalive '20'\n  option tcp_keepalive '1'\n"
            )
            .is_ok()
        );
        assert!(
            compile_uhttpd_uci_full(
                "config uhttpd 'm'\n  list listen_http '127.0.0.1:8080'\n  option network_timeout 'bad'\n"
            )
            .is_err()
        );

        assert!(
            compile_uhttpd_uci_full(
                "config uhttpd 'm'\n  list listen_http '127.0.0.1:8080'\n  list ucode_prefix 'missing-equals'\n"
            )
            .is_err()
        );
        assert!(
            compile_uhttpd_uci_full(
                "config uhttpd 'm'\n  list listen_http '127.0.0.1:8080'\n  list ucode_prefix '/../evil=/tmp/a.uc'\n"
            )
            .is_err()
        );
        assert!(
            compile_uhttpd_uci_full(
                "config uhttpd 'm'\n  list listen_http '127.0.0.1:8080'\n  option redirect_https 'maybe'\n"
            )
            .is_err()
        );
    }

    #[test]
    fn lexer_handles_multiline_quotes_continuations_comments_and_semicolons() {
        let input = "\
config uhttpd 'main'#inline-comment
    list listen_http '127.0.0.1:8080'#attached; option home '/tmp/www'
    option index_page 'a.html
b.html'
    option script_timeout \\
        '42'
    option redirect_https 'yes'
    list listen_https '127.0.0.1:8443'
    option cert '/etc/uhttpd.crt'
    option key '/etc/uhttpd.key'
";
        let compiled = compile_uhttpd_uci_full(input).unwrap();
        assert_eq!(compiled.config.servers[0].listen, vec!["127.0.0.1:8080"]);
        assert_eq!(compiled.policies[0].redirect_https_port, Some(8443));
        assert_eq!(
            compiled.cgi[0].as_ref().unwrap().script_timeout,
            Some(Duration::from_secs(42))
        );
    }
}

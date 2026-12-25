// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧭 Minimal native OpenWrt UCI reader for `/etc/config/uhttpd`.
//!
//! Reads OpenWrt `config uhttpd` sections directly into [`UclairConfig`] so
//! uclair can replace `uhttpd` without asking operators to rewrite their
//! UCI configuration (and without carrying the 43k-line Caddyfile compiler).

use crate::cgi::{CgiConfig, DEFAULT_SCRIPT_TIMEOUT, UcodePrefix};
use crate::ubus::{DEFAULT_UBUS_SOCKET, UbusConfig};
use std::path::PathBuf;
use std::time::Duration;
use uclair_core::config::{
    AutoHttpsMode, GlobalConfig, HandlerConfig, RouteConfig, ServerConfig, TlsConfig, UclairConfig,
};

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
    pub(crate) cgi_prefix: Option<String>,
    pub(crate) ucode_prefix: Vec<String>,
    pub(crate) ubus_prefix: Option<String>,
    pub(crate) ubus_socket: Option<String>,
    pub(crate) ubus_cors: bool,
    pub(crate) ubus_noauth: bool,
    pub(crate) script_timeout: Option<u64>,
    pub(crate) max_requests: Option<u64>,
    pub(crate) max_connections: Option<u64>,
}

/// 🧭 Parses OpenWrt UCI text and extracts all `config uhttpd` sections.
pub(crate) fn parse_uhttpd_uci(source: &str) -> anyhow::Result<Vec<UhttpdSection>> {
    let mut sections = Vec::new();
    let mut current: Option<UhttpdSection> = None;

    for (index, raw_line) in source.lines().enumerate() {
        let line_no = index + 1;
        let tokens = tokenize_uci_line(raw_line)
            .map_err(|err| anyhow::anyhow!("UCI line {line_no}: {err}"))?;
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

/// 🧾 Compiled UCI configuration plus per-server CGI/ucode and `/ubus` settings.
pub(crate) struct CompiledUci {
    pub(crate) config: UclairConfig,
    pub(crate) cgi: Vec<Option<CgiConfig>>,
    pub(crate) ubus: Vec<Option<UbusConfig>>,
}

/// 🧾 Compiles `/etc/config/uhttpd` UCI text directly into [`UclairConfig`]
/// plus per-server [`CgiConfig`] and [`UbusConfig`] metadata.
pub(crate) fn compile_uhttpd_uci_full(source: &str) -> anyhow::Result<CompiledUci> {
    let sections = parse_uhttpd_uci(source)?;
    if sections.is_empty() {
        anyhow::bail!("UCI configuration contains no `config uhttpd` sections");
    }

    let mut servers = Vec::new();
    let mut cgi_configs = Vec::new();
    let mut ubus_configs = Vec::new();
    for section in sections {
        let home = section.home.clone().unwrap_or_else(|| "/www".to_string());
        let index = if section.index_page.is_empty() {
            vec!["index.html".to_string()]
        } else {
            section.index_page.clone()
        };

        let timeout = section
            .script_timeout
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_SCRIPT_TIMEOUT);
        let ucode_prefixes: Vec<UcodePrefix> = section
            .ucode_prefix
            .iter()
            .filter_map(|raw| UcodePrefix::parse(raw))
            .collect();
        let section_cgi = if section.cgi_prefix.is_some() || !ucode_prefixes.is_empty() {
            Some(CgiConfig {
                docroot: PathBuf::from(&home),
                cgi_prefix: section.cgi_prefix.clone(),
                ucode_prefixes,
                script_timeout: timeout,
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
            timeout,
        });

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

        let base_name = section.name.clone().unwrap_or_else(|| "uhttpd".to_string());

        if !section.listen_http.is_empty() {
            servers.push(ServerConfig {
                name: Some("_".to_string()),
                listen: section.listen_http.clone(),
                routes: vec![static_route.clone()],
                ..Default::default()
            });
            cgi_configs.push(section_cgi.clone());
            ubus_configs.push(section_ubus.clone());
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
    })
}

/// 🧾 Compiles `/etc/config/uhttpd` UCI text directly into [`UclairConfig`].
#[cfg(test)]
pub(crate) fn compile_uhttpd_uci(source: &str) -> anyhow::Result<UclairConfig> {
    Ok(compile_uhttpd_uci_full(source)?.config)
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
        "redirect_https" => section.redirect_https = matches!(value.as_str(), "1" | "true" | "on"),
        "cgi_prefix" => section.cgi_prefix = Some(value),
        "ucode_prefix" => section.ucode_prefix.push(value),
        "ubus_prefix" => section.ubus_prefix = Some(value),
        "ubus_socket" => section.ubus_socket = Some(value),
        "ubus_cors" => section.ubus_cors = matches!(value.as_str(), "1" | "true" | "on"),
        "ubus_noauth" => section.ubus_noauth = matches!(value.as_str(), "1" | "true" | "on"),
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
        // 🧭 Ignore unknown uhttpd options rather than refusing a stock OpenWrt
        // `/etc/config/uhttpd` (which carries rfc1918_filter, lua_prefix, etc.).
        _ => {}
    }
    Ok(())
}

/// 🔤 Tokenizes one UCI line, respecting `'...'`, `"..."`, and `#` comments.
fn tokenize_uci_line(line: &str) -> Result<Vec<String>, &'static str> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '#' if !in_token => break,
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(inner);
                }
                if !closed {
                    return Err("unterminated single-quoted string");
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(inner) = chars.next() {
                    if inner == '\\' {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    } else if inner == '"' {
                        closed = true;
                        break;
                    } else {
                        current.push(inner);
                    }
                }
                if !closed {
                    return Err("unterminated double-quoted string");
                }
            }
            other => {
                in_token = true;
                current.push(other);
            }
        }
    }

    if in_token {
        tokens.push(current);
    }

    Ok(tokens)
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
    }

    #[test]
    fn compiles_uhttpd_uci_to_http_and_https_servers() {
        let cfg = compile_uhttpd_uci(XR30_SAMPLE).unwrap();
        assert_eq!(cfg.global.auto_https, AutoHttpsMode::Off);
        assert_eq!(cfg.servers.len(), 2);
        assert_eq!(cfg.servers[0].listen, vec!["0.0.0.0:80", "[::]:80"]);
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
        assert_eq!(ubus.timeout, Duration::from_secs(15));
    }
}

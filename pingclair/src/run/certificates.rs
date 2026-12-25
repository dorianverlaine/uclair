// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Manual certificate preparation before any listener can accept a handshake.
//!
//! Petitclair serves explicitly configured PEM certificate/key pairs only.
//! ACME, DNS-01, internal CA issuance, and persistent certificate storage have
//! been removed as part of the OpenWrt `uhttpd` cut; configurations requesting
//! those features fail closed here.

use crate::certs::{site_names, validate_tls_certificate_sources};
use std::sync::Arc;

/// What certificate preparation hands back to the rest of startup.
pub(super) struct PreparedCertificates {
    pub(super) manager: Arc<pingclair_tls::manager::TlsManager>,
    /// `(name, cert path, key path)` for every manual pair, loaded later as
    /// one set by `refresh_manual_certs`.
    pub(super) manual: Vec<(String, String, String)>,
}

/// Whether any configured site terminates TLS on any of its listeners.
fn terminates_tls(config: &pingclair_core::config::PingclairConfig) -> bool {
    let http_port = config.global.http_port;
    let https_port = config.global.https_port;
    config.servers.iter().any(|server| {
        server
            .listen_addresses(http_port, https_port)
            .iter()
            .any(|address| server.requires_tls_on(address, http_port, https_port))
    })
}

/// Prepares manual certificate pairs, or refuses configurations that ask for
/// removed ACME/CA features.
pub(super) fn prepare(
    config: &pingclair_core::config::PingclairConfig,
) -> anyhow::Result<PreparedCertificates> {
    let acme_server_sites = acme_server_sites(config);
    if !acme_server_sites.is_empty() {
        anyhow::bail!(
            "site(s) {} configure `acme_server`, which is not supported by Petitclair",
            acme_server_sites.join(", ")
        );
    }

    if config.global.ocsp_stapling_off {
        tracing::info!("OCSP stapling: off — this build staples no OCSP response onto a handshake");
    }

    let tls_manager = Arc::new(pingclair_tls::manager::TlsManager::new());

    if !terminates_tls(config) {
        tracing::info!("No listener terminates TLS; manual certificates are not loaded");
        return Ok(PreparedCertificates {
            manager: tls_manager,
            manual: Vec::new(),
        });
    }

    if config.global.cert_export_dir.is_some() {
        anyhow::bail!("`cert_export_dir` has been removed from Petitclair");
    }

    validate_tls_certificate_sources(config)?;

    let mut manual_certs: Vec<(String, String, String)> = Vec::new();
    for server_config in &config.servers {
        let Some(tls) = &server_config.tls else {
            continue;
        };

        if tls.dns_challenge.is_some() {
            let label = server_config.name.as_deref().unwrap_or("_");
            anyhow::bail!(
                "site `{label}` configures a DNS-01 challenge, which has been removed from Petitclair"
            );
        }

        if tls.internal {
            let label = server_config.name.as_deref().unwrap_or("_");
            anyhow::bail!(
                "site `{label}` configures `tls internal`, which has been removed from Petitclair; \
                 configure a manual certificate and key pair (`tls <cert> <key>`)"
            );
        }

        let (Some(cert_path), Some(key_path)) = (&tls.cert, &tls.key) else {
            continue;
        };

        let names = site_names(server_config);
        if names.is_empty() {
            tracing::warn!(
                "TLS cert/key configured on an unnamed server, skipping manual certificate load"
            );
            continue;
        }
        for name in names {
            if name.is_empty() || name == "_" {
                if let Some(default_sni) = tls.default_sni.as_deref().filter(|s| !s.is_empty()) {
                    manual_certs.push((
                        default_sni.to_string(),
                        cert_path.clone(),
                        key_path.clone(),
                    ));
                } else {
                    tracing::warn!(
                        "Skipping manual TLS certificate for wildcard/unnamed server '{}'",
                        name
                    );
                }
                continue;
            }
            manual_certs.push((name.clone(), cert_path.clone(), key_path.clone()));
        }
    }

    Ok(PreparedCertificates {
        manager: tls_manager,
        manual: manual_certs,
    })
}

/// The sites that configure an ACME server, however deeply it is wrapped.
fn acme_server_sites(config: &pingclair_core::config::PingclairConfig) -> Vec<&str> {
    config
        .servers
        .iter()
        .filter(|server| {
            server
                .routes
                .iter()
                .any(|route| configures_acme_server(&route.handler))
                || server.error_routes.iter().any(|route| {
                    route
                        .handlers
                        .iter()
                        .any(|element| configures_acme_server(&element.handler))
                })
        })
        .map(|server| server.name.as_deref().unwrap_or("_"))
        .collect()
}

/// Whether a handler tree contains an ACME server, at any depth.
fn configures_acme_server(handler: &pingclair_core::config::HandlerConfig) -> bool {
    use pingclair_core::config::HandlerConfig;
    match handler {
        HandlerConfig::AcmeServer(_) => true,
        HandlerConfig::Pipeline { handlers } | HandlerConfig::FirstMatch { handlers } => handlers
            .iter()
            .any(|element| configures_acme_server(&element.handler)),
        HandlerConfig::HandlePath { handlers, .. } => handlers
            .iter()
            .any(|element| configures_acme_server(&element.handler)),
        HandlerConfig::HandleErrors { errors } => {
            errors.values().flatten().any(configures_acme_server)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingclair_core::config::{
        AcmeServerConfig, HandlerConfig, PingclairConfig, RouteConfig, ServerConfig,
    };

    #[test]
    fn an_acme_server_is_refused_at_startup() {
        let config = PingclairConfig {
            servers: vec![ServerConfig {
                name: Some("ca.example.test".to_string()),
                routes: vec![RouteConfig {
                    path: "/".to_string(),
                    handler: HandlerConfig::AcmeServer(Box::new(AcmeServerConfig::default())),
                    methods: None,
                    matcher: None,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(acme_server_sites(&config), ["ca.example.test"]);
    }

    #[test]
    fn an_ordinary_site_names_no_acme_server() {
        let config = PingclairConfig {
            servers: vec![ServerConfig {
                name: Some("www.example.test".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(acme_server_sites(&config).is_empty());
    }
}

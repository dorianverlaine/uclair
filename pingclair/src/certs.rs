// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Rustls certificate resolver backed by [`TlsManager`].
//!
//! Reads pre-parsed manual `CertifiedKey` entries directly from memory without
//! blocking, allocating, or re-parsing PEM during TLS handshakes.

use pingclair_tls::manager::TlsManager;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::sync::Arc;

/// Resolves server certificates for rustls listeners from [`TlsManager`].
pub(crate) struct DynamicCertResolver {
    tls_manager: Arc<TlsManager>,
    default_sni: Option<Arc<str>>,
}

impl std::fmt::Debug for DynamicCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicCertResolver")
            .field("default_sni", &self.default_sni)
            .finish()
    }
}

impl DynamicCertResolver {
    pub(crate) fn new(tls_manager: Arc<TlsManager>) -> Self {
        Self {
            tls_manager,
            default_sni: None,
        }
    }

    pub(crate) fn with_default_sni(mut self, default_sni: Option<&str>) -> Self {
        self.default_sni = default_sni.filter(|name| !name.is_empty()).map(Arc::from);
        self
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name().filter(|s| !s.is_empty())
            && let Some(cert) = self.tls_manager.resolve_cert_sync(sni)
        {
            return Some(cert);
        }
        self.default_sni
            .as_deref()
            .and_then(|fallback| self.tls_manager.resolve_cert_sync(fallback))
    }
}

/// Refuses any TLS-terminating site that does not provide a manual cert/key pair.
pub(crate) fn validate_tls_certificate_sources(
    config: &pingclair_core::config::PingclairConfig,
) -> anyhow::Result<()> {
    let http_port = config.global.http_port;
    let https_port = config.global.https_port;

    for server in &config.servers {
        let tls_addresses: Vec<String> = server
            .listen_addresses(http_port, https_port)
            .into_iter()
            .filter(|address| server.requires_tls_on(address, http_port, https_port))
            .collect();
        if tls_addresses.is_empty() {
            continue;
        }

        let label = server
            .name
            .as_deref()
            .or_else(|| server.names.first().map(String::as_str))
            .filter(|name| !name.is_empty() && *name != "_")
            .unwrap_or_else(|| tls_addresses[0].as_str());

        let Some(tls) = &server.tls else {
            anyhow::bail!(
                "site `{label}` terminates TLS on {} but has no manual certificate pair (`tls <cert> <key>`)",
                tls_addresses.join(", ")
            );
        };

        if tls.client_auth.is_some() {
            anyhow::bail!(
                "site `{label}` configures `tls client_auth` (mTLS), which has been removed from Petitclair"
            );
        }

        if tls.cert.is_some() && tls.key.is_some() {
            continue;
        }

        if tls.internal {
            anyhow::bail!(
                "site `{label}` configures `tls internal`, which has been removed from Petitclair; \
                 configure a manual certificate and key pair (`tls <cert> <key>`)"
            );
        }

        if tls.auto {
            anyhow::bail!(
                "site `{label}` requests automatic ACME certificate issuance, which has been \
                 removed from Petitclair; configure a manual certificate and key pair (`tls <cert> <key>`)"
            );
        }

        anyhow::bail!(
            "site `{label}` terminates TLS on {} without a manual certificate pair \
             (`tls <cert> <key>`); configure one or serve plaintext on a non-HTTPS port",
            tls_addresses.join(", ")
        );
    }

    Ok(())
}

/// Every name one site answers to, which is every name it needs a certificate for.
pub(crate) fn site_names(server: &pingclair_core::config::ServerConfig) -> &[String] {
    if server.names.is_empty() {
        server.name.as_slice()
    } else {
        &server.names
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_tls_certificate_sources_requires_manual_pair() {
        let no_issuer_json: pingclair_core::config::PingclairConfig =
            serde_json::from_value(serde_json::json!({
                "servers": [{
                    "name": "app.example.test",
                    "listen": [":443"],
                    "tls": {}
                }]
            }))
            .expect("json parses");
        assert!(validate_tls_certificate_sources(&no_issuer_json).is_err());

        let auto_json: pingclair_core::config::PingclairConfig =
            serde_json::from_value(serde_json::json!({
                "servers": [{
                    "name": "app.example.test",
                    "listen": [":443"],
                    "tls": { "auto": true }
                }]
            }))
            .expect("json parses");
        let err = validate_tls_certificate_sources(&auto_json).unwrap_err();
        assert!(err.to_string().contains("removed from Petitclair"), "{err}");

        let internal_json: pingclair_core::config::PingclairConfig =
            serde_json::from_value(serde_json::json!({
                "servers": [{
                    "name": "app.example.test",
                    "listen": [":443"],
                    "tls": { "internal": true }
                }]
            }))
            .expect("json parses");
        let err = validate_tls_certificate_sources(&internal_json).unwrap_err();
        assert!(err.to_string().contains("removed from Petitclair"), "{err}");

        let manual_json: pingclair_core::config::PingclairConfig =
            serde_json::from_value(serde_json::json!({
                "servers": [{
                    "name": "app.example.test",
                    "listen": [":443"],
                    "tls": { "cert": "/etc/uhttpd.crt", "key": "/etc/uhttpd.key" }
                }]
            }))
            .expect("json parses");
        validate_tls_certificate_sources(&manual_json).expect("manual pair is accepted");
    }
}

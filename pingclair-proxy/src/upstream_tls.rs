// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Outbound TLS policy for reverse-proxy upstreams.
//!
//! Custom upstream trust roots and upstream client certificates used BoringSSL
//! `X509`/`PKey` types and were removed with the switch to `rustls`. `enable`,
//! `server_name`, and `insecure_skip_verify` remain supported.

use pingclair_core::config::UpstreamTlsConfig;
use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use thiserror::Error;

/// Why an upstream's TLS configuration could not be compiled.
#[derive(Debug, Error)]
pub enum UpstreamTlsError {
    /// Only one of the client certificate or key was configured.
    #[error("incomplete upstream client identity: {detail}")]
    IncompleteIdentity { detail: String },

    /// Custom upstream trust roots or client certificates are not supported on the rustls build.
    #[error("{feature} has been removed from Petitclair (rustls build)")]
    Unsupported { feature: &'static str },
}

/// Everything one route needs to open an upstream TLS connection.
pub struct UpstreamTls {
    force_tls: bool,
    server_name: Option<String>,
    verify: bool,
    pool_key: u64,
    summary: TlsSummary,
}

/// Log-safe description of an upstream TLS policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSummary {
    pub server_name: Option<String>,
    pub trusted_ca_paths: Vec<String>,
    pub trusted_ca_count: usize,
    pub client_subject: Option<String>,
    pub client_not_after: Option<String>,
    pub verify: bool,
}

impl fmt::Display for TlsSummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "verify={}", self.verify)?;
        if let Some(name) = &self.server_name {
            write!(formatter, ", sni={name}")?;
        }
        write!(formatter, ", trust=system, client_cert=none")
    }
}

impl UpstreamTls {
    /// Compiles a route's TLS block.
    ///
    /// Returns `Ok(None)` when the block is entirely default.
    pub fn compile(config: &UpstreamTlsConfig) -> Result<Option<Arc<Self>>, UpstreamTlsError> {
        if !config.is_customized() {
            return Ok(None);
        }

        if !config.trusted_ca_certs.is_empty() {
            return Err(UpstreamTlsError::Unsupported {
                feature: "upstream `trusted_ca_certs`",
            });
        }

        let identity =
            config
                .client_identity()
                .map_err(|detail| UpstreamTlsError::IncompleteIdentity {
                    detail: detail.to_string(),
                })?;
        if identity.is_some() {
            return Err(UpstreamTlsError::Unsupported {
                feature: "upstream client certificate",
            });
        }

        let summary = TlsSummary {
            server_name: config.server_name.clone(),
            trusted_ca_paths: Vec::new(),
            trusted_ca_count: 0,
            client_subject: None,
            client_not_after: None,
            verify: !config.insecure_skip_verify,
        };

        let mut hasher = DefaultHasher::new();
        config.server_name.hash(&mut hasher);
        config.insecure_skip_verify.hash(&mut hasher);
        let pool_key = hasher.finish();

        Ok(Some(Arc::new(Self {
            force_tls: config.enable,
            server_name: config.server_name.clone(),
            verify: !config.insecure_skip_verify,
            pool_key,
            summary,
        })))
    }

    pub fn forces_tls(&self) -> bool {
        self.force_tls
    }

    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    pub fn verifies(&self) -> bool {
        self.verify
    }

    pub fn pool_key(&self) -> u64 {
        self.pool_key
    }

    pub fn summary(&self) -> &TlsSummary {
        &self.summary
    }

    pub fn apply(&self, peer: &mut pingora_core::upstreams::peer::HttpPeer) {
        if let Some(name) = &self.server_name {
            peer.sni = name.clone();
        }
        peer.options.verify_cert = self.verify;
        peer.options.verify_hostname = self.verify;
    }
}

impl fmt::Debug for UpstreamTls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpstreamTls")
            .field("force_tls", &self.force_tls)
            .field("summary", &self.summary)
            .field("pool_key", &self.pool_key)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_compiles_to_none() {
        assert!(
            UpstreamTls::compile(&UpstreamTlsConfig::default())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn custom_ca_is_rejected() {
        let config = UpstreamTlsConfig {
            trusted_ca_certs: vec!["/etc/ca.pem".to_string()],
            ..Default::default()
        };
        assert!(matches!(
            UpstreamTls::compile(&config),
            Err(UpstreamTlsError::Unsupported { .. })
        ));
    }

    #[test]
    fn sni_and_verify_compile_cleanly() {
        let config = UpstreamTlsConfig {
            enable: true,
            server_name: Some("upstream.test".to_string()),
            insecure_skip_verify: true,
            ..Default::default()
        };
        let compiled = UpstreamTls::compile(&config).unwrap().unwrap();
        assert!(compiled.forces_tls());
        assert_eq!(compiled.server_name(), Some("upstream.test"));
        assert!(!compiled.verifies());
    }
}

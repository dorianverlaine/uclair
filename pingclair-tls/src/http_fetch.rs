// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Stub bounded HTTP client after removing `hyper` / `hyper-rustls` from
//! `pingclair-tls` for OpenWrt binary size.

use http::Uri;
use std::time::Duration;

#[derive(Clone, Default)]
pub struct BoundedHttpClient;

impl BoundedHttpClient {
    pub fn new() -> Result<Self, String> {
        Ok(Self)
    }

    pub async fn fetch_text(
        &self,
        _url: &str,
        _timeout: Duration,
        _max_bytes: usize,
    ) -> Result<String, String> {
        Err("outbound HTTP fetch (hyper-rustls) has been removed from Petitclair".to_string())
    }

    pub async fn fetch_text_with_accept(
        &self,
        _url: &str,
        _accept: &str,
        _timeout: Duration,
        _max_bytes: usize,
    ) -> Result<String, String> {
        Err("outbound HTTP fetch (hyper-rustls) has been removed from Petitclair".to_string())
    }
}

/// Strips query strings and fragments before placing a URL in logs or errors.
pub(crate) fn safe_url_str(raw: &str) -> &str {
    raw.split(['?', '#']).next().unwrap_or(raw)
}

/// Returns whether `uri`'s host is explicitly a loopback address or `localhost`.
pub fn is_loopback_uri(uri: &Uri) -> bool {
    matches!(
        uri.host().unwrap_or(""),
        "127.0.0.1" | "::1" | "[::1]" | "localhost"
    )
}

/// Validates a loopback-only base URL override.
pub fn validate_loopback_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let uri: Uri = trimmed
        .parse()
        .map_err(|error| format!("invalid loopback base URL `{raw}`: {error}"))?;
    match uri.scheme_str() {
        Some("http" | "https") if is_loopback_uri(&uri) => Ok(trimmed.to_string()),
        Some("http" | "https") => Err(format!(
            "override URL `{raw}` must target a loopback host (`127.0.0.1`, `[::1]`, or `localhost`)"
        )),
        other => Err(format!(
            "unsupported override URL scheme `{}` for `{raw}`",
            other.unwrap_or("")
        )),
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Everything the binary itself knows about certificates.
//!
//! Two jobs that look unrelated until you notice they answer the same
//! question — *which certificate does this name get, and when* — for the two
//! moments the process has to answer it:
//!
//! - **At an H1/H2 handshake.** [`DynamicCertResolver`] is BoringSSL's SNI
//!   callback. It runs inside the handshake, so it caches the parsed
//!   `X509`/`PKey` objects rather than re-parsing PEM for every connection.
//! - **Before any handshake.** [`eager_issuance_domains`] picks the names worth
//!   asking a CA about at startup, so the first visitor is not the one who pays
//!   for the ACME round trip.
//!
//! The recurring bug this module guards against is handing out a leaf with no
//! intermediates. It completes a handshake against any client that already
//! holds the intermediate — browsers cache them, and will even fetch a missing
//! one over AIA — so it looks fine in a browser and fails hard in `curl`, Go,
//! and Java. Hence a whole chain everywhere, never a single certificate.

use boring::pkey::{PKey, Private};
use boring::ssl::{NameType, SslContextBuilder};
use boring::x509::X509;
use parking_lot::RwLock;
use pingclair_proxy::client_auth::{
    PublishedListenerPolicy, listener_security_revision, record_listener_security_revision,
};
use pingclair_proxy::tls_identity::DownstreamTlsIdentity;
use pingclair_proxy::tls_name_alert::install_name_alert;
use pingclair_tls::manager::TlsManager;
use pingora_core::listeners::TlsAccept;
use pingora_core::protocols::tls::TlsRef;
use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Cached BoringSSL certificate with expiration tracking
struct CachedSslCert {
    /// 🔗 The leaf first, then every intermediate the CA issued alongside it.
    ///
    /// This is a whole chain rather than a single certificate because a TLS
    /// server has to hand the client everything between its leaf and a trusted
    /// root. Keeping only the leaf here is exactly the bug this field replaced.
    chain: Vec<X509>,
    pkey: PKey<Private>,
    /// Unix timestamp when this cache entry expires
    expires_at: u64,
    /// 🔢 Tracks reloads even when client authentication remains unchanged.
    certificate_revision: u64,
}

/// Cache TTL for parsed certificates (1 hour)
const CERT_CACHE_TTL_SECS: u64 = 3600;

/// 🔢 Hard ceiling on parsed certificates held per listener.
///
/// The key is the client's SNI, and a wildcard certificate answers every name
/// under it, so without a ceiling a stranger can make the map grow one entry
/// per handshake until the process runs out of memory. 1,024 entries is far
/// more than a real deployment's active names, and the eviction is FIFO: the
/// oldest key is dropped when a new name arrives at the ceiling.
const SSL_CACHE_MAX_ENTRIES: usize = 1024;

/// Resolves certificates dynamically using TlsManager with BoringSSL caching
pub(crate) struct DynamicCertResolver {
    tls_manager: Arc<TlsManager>,
    /// Cache for parsed BoringSSL objects to avoid PEM parsing on every TLS handshake
    ssl_cache: Arc<RwLock<HashMap<String, CachedSslCert>>>,
    /// 🏷️ The name to resolve when a client sends no SNI.
    ///
    /// Resolved once when the listener is built, because this callback runs on
    /// every single handshake and the answer cannot change between them. An
    /// `Arc<str>` rather than a `String` so the no-SNI path borrows instead of
    /// allocating — the branch that reaches it is already the slow one for the
    /// client, and there is no reason to make it slower for the server.
    default_sni: Option<Arc<str>>,
    /// 🔐 The versioned handshake policy shared with routing.
    ///
    /// `None` only for standalone resolver tests. Production listeners all
    /// carry the handle so a handshake records the same generation its
    /// requests will route by; an ordinary generation has an empty auth table.
    listener_policy: Option<Arc<PublishedListenerPolicy>>,
}

// Manual Debug because TlsManager might not implement it
impl std::fmt::Debug for DynamicCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicCertResolver")
            .field("cache_size", &self.ssl_cache.read().len())
            .finish()
    }
}

impl DynamicCertResolver {
    /// Create a new resolver with caching
    pub(crate) fn new(tls_manager: Arc<TlsManager>) -> Self {
        Self {
            tls_manager,
            ssl_cache: Arc::new(RwLock::new(HashMap::new())),
            default_sni: None,
            listener_policy: None,
        }
    }

    /// 🏷️ Names the certificate to serve when a client sends no SNI.
    ///
    /// Without one, such a client gets no certificate and the handshake fails —
    /// which is correct, because there is nothing to choose by, but it is also
    /// why the option exists: TLS 1.2 made SNI optional and health checkers,
    /// older tooling and anything dialling a bare IP still omit it.
    pub(crate) fn with_default_sni(mut self, default_sni: Option<&str>) -> Self {
        self.default_sni = default_sni.filter(|name| !name.is_empty()).map(Arc::from);
        self
    }

    /// 🔐 Installs the policy snapshot shared by both TLS transports.
    ///
    /// The table is built once at startup — trust stores parsed, files read —
    /// so a handshake only looks a name up and hands BoringSSL a pointer.
    pub(crate) fn with_listener_policy(
        mut self,
        listener_policy: Arc<PublishedListenerPolicy>,
    ) -> Self {
        self.listener_policy = Some(listener_policy);
        self
    }

    /// 🚫 Returns the step that makes this listener refuse an unservable name
    /// with the alert that names it, for the caller to apply to the TLS
    /// context once the resolver itself has been handed to Pingora.
    ///
    /// Without it, an unknown name reached `certificate_callback` below,
    /// found nothing, and left BoringSSL with an empty credential list, which
    /// it reports as `internal_error` — a server fault, for what was a
    /// client asking for the wrong host. The question is asked of the
    /// certificate manager's configuration rather than its certificates,
    /// because the callback that can choose the alert runs before the
    /// asynchronous one that fetches or issues a certificate.
    pub(crate) fn name_alert_installer(&self) -> impl FnOnce(&mut SslContextBuilder) + use<> {
        let tls_manager = Arc::clone(&self.tls_manager);
        let default_sni = self.default_sni.clone();
        move |builder| {
            install_name_alert(builder, default_sni, move |_ssl, name| {
                tls_manager.serves_name(name)
            });
        }
    }

    /// Get current unix timestamp
    fn current_time() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_secs()
    }

    /// 🧹 Removes entries whose TTL has passed. Called before eviction, not on
    /// every handshake: the map is bounded either way.
    fn cleanup_expired(&self) {
        let current = Self::current_time();
        let mut cache = self.ssl_cache.write();
        let before = cache.len();
        cache.retain(|_, entry| entry.expires_at > current);
        let removed = before - cache.len();
        if removed > 0 {
            tracing::debug!("🧹 Cleaned {} expired certificate cache entries", removed);
        }
    }
}

/// 🔗 Parses a PEM bundle into the leaf plus every intermediate that follows it.
///
/// The distinction that matters: `X509::from_pem` stops at the first
/// `-----END CERTIFICATE-----` and silently discards the rest, while
/// `stack_from_pem` returns all of them. A CA-issued bundle is leaf-then-
/// intermediates, so the first parser quietly produces a certificate that no
/// strict client can build a trust path from.
fn parse_certificate_chain(cert_pem: &str) -> Result<Vec<X509>, String> {
    let chain = X509::stack_from_pem(cert_pem.as_bytes()).map_err(|e| e.to_string())?;
    if chain.is_empty() {
        // 🚫 An empty bundle must fail closed: handing BoringSSL no leaf at all
        // would otherwise surface as a confusing handshake error much later.
        return Err("the PEM bundle contained no certificate".to_string());
    }
    Ok(chain)
}

/// 🔗 Installs one leaf, its intermediates, and the matching key on a handshake.
///
/// Sending only the leaf still completes a handshake against any client that
/// already happens to hold the intermediate — browsers cache them and will even
/// fetch a missing one over AIA. That is precisely why a missing chain hides so
/// well: it looks fine in a browser and fails hard in `curl`, Go, and Java.
fn install_certificate_chain(
    ssl: &mut TlsRef,
    chain: &[X509],
    pkey: &PKey<Private>,
) -> Result<(), boring::error::ErrorStack> {
    let (leaf, intermediates) = chain.split_first().expect("chain is never empty");
    ssl.set_certificate(leaf)?;
    for intermediate in intermediates {
        ssl.add_chain_cert(intermediate)?;
    }
    ssl.set_private_key(pkey)?;
    Ok(())
}

#[async_trait::async_trait]
impl TlsAccept for DynamicCertResolver {
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        // 🏷️ The borrow of `ssl` has to end before the chain is installed
        // through `&mut ssl`, which is why the name is copied out. Only the
        // path that has an SNI allocates; the no-SNI path borrows the
        // configured default, so the fix below costs nothing on the hot path.
        // 🔤 Normalized here, once, because everything downstream keys on it.
        // DNS names are case-insensitive and may carry the trailing dot of an
        // absolute name, so `Example.com` and `example.com.` are the same site
        // — but a `HashMap` keyed on the raw bytes disagrees, and the bytes
        // are the client's to choose. Left raw, one configured hostname could
        // be spelled a thousand ways and fill the cache below with a thousand
        // entries, none of them wrong and all of them the same certificate.
        let offered = {
            let sni = ssl.servername(NameType::HOST_NAME).unwrap_or("");
            let sni = sni.strip_suffix('.').unwrap_or(sni);
            (!sni.is_empty()).then(|| sni.to_ascii_lowercase())
        };
        // 🪪 Mutual TLS is decided from the name the client actually sent, not
        // from `default_sni`. A client that named nothing has authorised
        // nothing, so it falls to the catch-all policy — and the SNI-against-
        // Host check at the HTTP layer refuses it any named site afterwards.
        let certificate_revision = if let Some(listener_policy) = &self.listener_policy {
            // 📦 One complete generation, published atomically, so a reload
            // never leaves a handshake without a policy to admit it under.
            let snapshot = listener_policy.handshake_snapshot();
            if let Err(error) = record_listener_security_revision(ssl, snapshot.revision()) {
                tracing::error!(%error, "❌ Failed to record the listener-security generation");
                return;
            }
            if let Some(policy) = snapshot
                .client_auth()
                .policy_for(offered.as_deref().unwrap_or(""))
            {
                policy.install(ssl);
            }
            snapshot.certificate_revision()
        } else {
            0
        };

        let sni: &str = match (&offered, self.default_sni.as_deref()) {
            (Some(sni), _) => sni,
            // 🔐 A client that sent no SNI used to get no certificate at all,
            // so the handshake failed with nothing to explain it. With a
            // configured name there is something to select by.
            (None, Some(default)) => default,
            // 🚫 Unreachable in a listener built by `run.rs`: the servername
            // callback from `name_alert_installer` has already refused this
            // handshake with `missing_extension`. Kept as a quiet return for
            // resolvers built without that callback, such as unit tests.
            (None, None) => return,
        };

        tracing::debug!("🔐 Resolving cert for SNI: {}", sni);

        // Step 1: Check cache first (fast path)
        let current_time = Self::current_time();
        {
            let cache = self.ssl_cache.read();
            if let Some(cached) = cache.get(sni)
                && cached.expires_at > current_time
                && cached.certificate_revision == certificate_revision
            {
                // Cache hit - use cached BoringSSL objects
                tracing::debug!("🚀 Using cached cert for {}", sni);
                if let Err(e) = install_certificate_chain(ssl, &cached.chain, &cached.pkey) {
                    tracing::error!("🔐 Failed to install cached certificate chain: {}", e);
                }
                return;
            }
        }

        // Step 2: Cache miss or expired - fetch and parse PEM
        if let Some((cert_pem, key_pem)) = self.tls_manager.resolve_pem(sni).await {
            let chain = match parse_certificate_chain(&cert_pem) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("🔐 Failed to parse cert PEM: {}", e);
                    return;
                }
            };

            let pkey = match PKey::private_key_from_pem(key_pem.as_bytes()) {
                Ok(k) => k,
                Err(e) => {
                    tracing::error!("🔐 Failed to parse key PEM: {}", e);
                    return;
                }
            };

            // Step 3: Set the leaf, its intermediates, and the key
            if let Err(e) = install_certificate_chain(ssl, &chain, &pkey) {
                tracing::error!("🔐 Failed to install certificate chain: {}", e);
                return;
            }

            // Step 4: Cache the parsed BoringSSL objects for future handshakes
            let expires_at = current_time + CERT_CACHE_TTL_SECS;
            let cached_entry = CachedSslCert {
                chain,
                pkey,
                expires_at,
                certificate_revision,
            };

            // 🧹 Keep the cache bounded before inserting. A wildcard
            // certificate is selected for every name under it, so the key is
            // client-controlled; the ceiling and the expired-entry sweep are
            // what stop that from becoming unbounded memory.
            if self.ssl_cache.read().len() >= SSL_CACHE_MAX_ENTRIES {
                self.cleanup_expired();
            }
            {
                let mut cache = self.ssl_cache.write();
                if !cache.contains_key(sni) && cache.len() >= SSL_CACHE_MAX_ENTRIES {
                    // FIFO-ish eviction: `HashMap` has no order, so drop one
                    // existing key. The exact victim does not matter for a
                    // bounded memory guarantee; a hot name simply gets parsed
                    // again on its next handshake.
                    if let Some(victim) = cache.keys().next().cloned() {
                        cache.remove(&victim);
                    }
                }
                cache.insert(sni.to_string(), cached_entry);
            }
            // 📉 Per-SNI INFO was a log amplifier: every handshake with a new
            // name produced a line, exactly the traffic an attacker controls.
            tracing::debug!(
                "🔐 Cached cert for {} (expires in {}s)",
                sni,
                CERT_CACHE_TTL_SECS
            );
        }
    }

    /// 🪪 Carries the handshake's server name into the request lifecycle.
    ///
    /// Only listeners that ask something of a client certificate pay for this.
    /// Everywhere else the answer is `None` and no allocation happens, because
    /// the only consumer is the SNI-against-Host check, and that check only
    /// runs where being admitted is not the same as being authorised.
    async fn handshake_complete_callback(
        &self,
        ssl: &TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        let listener_policy = self.listener_policy.as_ref()?;
        if !listener_policy.requires_client_auth() {
            return None;
        }
        let security_revision = listener_security_revision(ssl)?;
        let server_name = ssl.servername(NameType::HOST_NAME).unwrap_or("");
        Some(Arc::new(DownstreamTlsIdentity::new(
            server_name,
            security_revision,
        )))
    }
}

/// 🌐 Every hostname this configuration authorises a public CA to be asked
/// about: `tls auto` sites not covered by the internal authority or a manual
/// certificate.
///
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

/// Every name one site answers to, which is every name it needs a
/// certificate for.
///
/// A site written `*.example.com, example.com` keeps its first address in
/// `name` and all of its addresses in `names`; a JSON document may instead
/// carry a listener label in `name` and the hostnames in `names`. Reading
/// `name` alone is how the second address of a two-name site went without a
/// certificate: no internal leaf, no manual pair, and no table entry, so its
/// handshakes were refused (#202).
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

    /// Refuses any TLS-terminating site without a manual certificate pair.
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

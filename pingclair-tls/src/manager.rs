// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Manual TLS certificate manager.
//!
//! Petitclair serves explicitly configured PEM certificate/key pairs (such as
//! OpenWrt's `/etc/uhttpd.crt` and `/etc/uhttpd.key`). ACME issuance, DNS-01,
//! internal CA signing, and persistent certificate storage have been removed.

use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;

/// A complete manual-certificate table validated but not yet published.
pub struct PreparedManualCerts {
    entries: HashMap<String, (String, String)>,
}

impl PreparedManualCerts {
    /// Borrows the validated PEM set for another transport's preparation.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.entries
            .iter()
            .map(|(name, (cert, key))| (name.as_str(), cert.as_str(), key.as_str()))
    }
}

/// Manages explicitly configured manual PEM certificate/key pairs.
#[derive(Default)]
pub struct TlsManager {
    /// Explicitly configured PEM pairs keyed on the canonical spelling
    /// (lowercase, no trailing dot), matching how a handshake looks up SNI.
    manual_pem_certs: RwLock<HashMap<String, (String, String)>>,
    /// Pre-parsed rustls keys keyed identically to `manual_pem_certs`, so
    /// synchronous TLS handshakes never re-parse PEM.
    manual_certified_keys: RwLock<HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
}

impl TlsManager {
    /// Creates an empty manager with no certificates loaded.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an explicitly configured PEM pair.
    pub fn add_manual_cert(&self, domain: &str, cert_pem: String, key_pem: String) {
        let key = normalize_domain(domain);
        if let Ok(certified) = convert_to_rustls(&cert_pem, &key_pem) {
            self.manual_certified_keys
                .write()
                .insert(key.clone(), Arc::new(certified));
        }
        self.manual_pem_certs
            .write()
            .insert(key, (cert_pem, key_pem));
    }

    /// Replaces the whole manual certificate table, or leaves it untouched if
    /// any pair fails validation.
    pub fn refresh_manual_certs(
        &self,
        entries: &[(String, String, String)],
    ) -> Result<usize, Vec<String>> {
        let prepared = self.prepare_manual_certs(entries)?;
        Ok(self.publish_manual_certs(prepared))
    }

    /// Reads and validates every manual pair without changing active TLS.
    pub fn prepare_manual_certs(
        &self,
        entries: &[(String, String, String)],
    ) -> Result<PreparedManualCerts, Vec<String>> {
        let mut prepared: HashMap<String, (String, String)> = HashMap::new();
        let mut problems = Vec::new();

        for (domain, cert_path, key_path) in entries {
            let (cert_pem, key_pem) = match load_manual_certificate(cert_path, key_path) {
                Ok(pair) => pair,
                Err(reason) => {
                    problems.push(format!("{domain}: {reason}"));
                    continue;
                }
            };
            prepared.insert(normalize_domain(domain), (cert_pem, key_pem));
        }

        if !problems.is_empty() {
            return Err(problems);
        }

        Ok(PreparedManualCerts { entries: prepared })
    }

    /// Publishes a table whose files and key pairs already passed validation.
    pub fn publish_manual_certs(&self, prepared: PreparedManualCerts) -> usize {
        let count = prepared.entries.len();
        let mut parsed = HashMap::with_capacity(count);
        for (domain, (cert_pem, key_pem)) in &prepared.entries {
            if let Ok(certified) = convert_to_rustls(cert_pem, key_pem) {
                parsed.insert(domain.clone(), Arc::new(certified));
            }
        }
        *self.manual_certified_keys.write() = parsed;
        *self.manual_pem_certs.write() = prepared.entries;
        count
    }

    /// Synchronously resolves a pre-parsed rustls `CertifiedKey` for a handshake.
    pub fn resolve_cert_sync(&self, domain: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let name = canonical_domain(domain);
        let name = name.as_ref();
        let table = self.manual_certified_keys.read();
        if let Some(key) = table.get(name) {
            return Some(Arc::clone(key));
        }
        table
            .iter()
            .find(|(pattern, _)| pattern_covers(pattern, name))
            .map(|(_, key)| Arc::clone(key))
    }

    /// Whether a manual certificate is installed for `domain`.
    pub fn has_manual_cert(&self, domain: &str) -> bool {
        self.manual_pem_certs
            .read()
            .contains_key(canonical_domain(domain).as_ref())
    }

    /// Whether a handshake naming `domain` has a configured manual certificate.
    pub fn serves_name(&self, domain: &str) -> bool {
        let domain = canonical_domain(domain);
        let domain = domain.as_ref();
        let table = self.manual_pem_certs.read();
        table.contains_key(domain) || table.keys().any(|pattern| pattern_covers(pattern, domain))
    }

    /// Returns the manual PEM pair for `name`: exact entry first, then a
    /// single-label wildcard (`*.example.com`).
    fn manual_pem(&self, name: &str) -> Option<(String, String)> {
        let table = self.manual_pem_certs.read();
        if let Some(pair) = table.get(name) {
            return Some(pair.clone());
        }
        table
            .iter()
            .find(|(pattern, _)| pattern_covers(pattern, name))
            .map(|(_, pair)| pair.clone())
    }

    /// Resolves a manual PEM pair without starting any issuance.
    pub async fn peek_pem(&self, domain: &str) -> Option<(String, String)> {
        self.manual_pem(canonical_domain(domain).as_ref())
    }

    /// Resolves a manual PEM pair for a client hello.
    pub async fn resolve_pem(&self, domain: &str) -> Option<(String, String)> {
        self.manual_pem(canonical_domain(domain).as_ref())
    }

    /// Resolves a parsed rustls certificate for a client hello.
    pub async fn resolve_cert(&self, domain: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let (cert_pem, key_pem) = self.manual_pem(canonical_domain(domain).as_ref())?;
        match convert_to_rustls(&cert_pem, &key_pem) {
            Ok(key) => Some(Arc::new(key)),
            Err(e) => {
                tracing::error!(
                    "❌ Failed to parse manual certificate for {}: {}",
                    domain,
                    e
                );
                None
            }
        }
    }

    /// Checks that a PEM pair is well formed, supported, and matches.
    fn validate_pem_pair_impl(cert_pem: &str, key_pem: &str) -> Result<(), String> {
        let mut reader = std::io::Cursor::new(cert_pem.as_bytes());
        let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("certificate PEM is malformed: {error}"))?;
        if certs.is_empty() {
            return Err("certificate PEM contains no certificate".to_string());
        }

        let mut reader = std::io::Cursor::new(key_pem.as_bytes());
        let key = rustls_pemfile::private_key(&mut reader)
            .map_err(|error| format!("private key PEM is malformed: {error}"))?
            .ok_or_else(|| "private key PEM contains no key".to_string())?;

        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
            .map_err(|_| "private key type is not supported".to_string())?;

        let key_spki = signing_key
            .public_key()
            .ok_or_else(|| "private key does not expose a public key".to_string())?;
        let (_, parsed) = x509_parser::parse_x509_certificate(&certs[0])
            .map_err(|error| format!("certificate cannot be parsed: {error}"))?;
        if parsed.tbs_certificate.subject_pki.raw != key_spki.as_ref() {
            return Err("the private key does not match the certificate's public key".to_string());
        }
        Ok(())
    }
}

/// Converts a PEM certificate chain and private key into a rustls `CertifiedKey`.
fn convert_to_rustls(cert_pem: &str, key_pem: &str) -> Result<rustls::sign::CertifiedKey, String> {
    use rustls::pki_types::CertificateDer;

    let mut reader = std::io::Cursor::new(cert_pem);
    let certs: Vec<CertificateDer<'_>> = rustls_pemfile::certs(&mut reader)
        .filter_map(|r| r.ok())
        .collect();

    if certs.is_empty() {
        return Err("No certificates found".to_string());
    }

    let mut reader = std::io::Cursor::new(key_pem);
    let key = rustls_pemfile::private_key(&mut reader)
        .map_err(|e| e.to_string())?
        .ok_or("No private key found")?;

    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|_| "Unsupported key type".to_string())?;

    Ok(rustls::sign::CertifiedKey::new(certs, signing_key))
}

/// Whether `pattern` covers `name`: exact match or a single-label wildcard
/// (`*.example.com` matches `a.example.com`, not `example.com` or `a.b.example.com`).
pub fn pattern_covers(pattern: &str, name: &str) -> bool {
    if pattern == name {
        return true;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    let Some(label) = name.strip_suffix(suffix) else {
        return false;
    };
    let Some(label) = label.strip_suffix('.') else {
        return false;
    };
    !label.is_empty() && !label.contains('.')
}

/// Normalizes DNS case and a trailing absolute-name dot for SNI comparison.
fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

/// The same spelling as [`normalize_domain`], borrowed when already canonical.
fn canonical_domain(domain: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(trimmed)
    }
}

/// Loads and validates a manual PEM certificate/key pair from disk.
pub fn load_manual_certificate(
    cert_path: &str,
    key_path: &str,
) -> Result<(String, String), String> {
    let cert_pem = std::fs::read_to_string(cert_path)
        .map_err(|error| format!("cannot read {cert_path}: {error}"))?;
    let key_pem = std::fs::read_to_string(key_path)
        .map_err(|error| format!("cannot read {key_path}: {error}"))?;
    validate_pem_pair(&cert_pem, &key_pem)
        .map_err(|reason| format!("{reason} ({cert_path}, {key_path})"))?;
    Ok((cert_pem, key_pem))
}

fn validate_pem_pair(cert_pem: &str, key_pem: &str) -> Result<(), String> {
    TlsManager::validate_pem_pair_impl(cert_pem, key_pem)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed(name: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn serves_name_covers_exact_and_wildcard_manual_certs() {
        let manager = TlsManager::new();
        manager.add_manual_cert("manual.example", "CERT".to_string(), "KEY".to_string());
        manager.add_manual_cert("*.sandbox.test", "WCERT".to_string(), "WKEY".to_string());

        let served: Vec<bool> = [
            "manual.example",
            "MANUAL.example.",
            "other.sandbox.test",
            "sandbox.test",
            "a.b.sandbox.test",
            "stranger.example",
        ]
        .iter()
        .map(|name| manager.serves_name(name))
        .collect();
        assert_eq!(served, [true, true, true, false, false, false]);
    }

    #[tokio::test]
    async fn a_manual_wildcard_covers_one_label_underneath_it() {
        let manager = TlsManager::new();
        manager.add_manual_cert(
            "*.sandbox.test",
            "CERT for *.sandbox.test".to_string(),
            "KEY for *.sandbox.test".to_string(),
        );

        let pair = Some((
            "CERT for *.sandbox.test".to_string(),
            "KEY for *.sandbox.test".to_string(),
        ));
        assert_eq!(manager.resolve_pem("other.sandbox.test").await, pair);
        assert_eq!(manager.peek_pem("other.sandbox.test").await, pair);
        assert_eq!(manager.peek_pem("*.sandbox.test").await, pair);
    }

    #[tokio::test]
    async fn a_rotated_manual_certificate_is_served_immediately() {
        let directory = tempfile::tempdir().unwrap();
        let manager = TlsManager::new();

        let (first_pem, first_key) = self_signed("rotate.example");
        let (second_pem, second_key) = self_signed("rotate.example");
        assert_ne!(first_pem, second_pem);

        let write = |name: &str, contents: &str| {
            let path = directory.path().join(name);
            std::fs::write(&path, contents).unwrap();
            path.to_string_lossy().into_owned()
        };

        manager
            .refresh_manual_certs(&[(
                "rotate.example".to_string(),
                write("a.crt", &first_pem),
                write("a.key", &first_key),
            )])
            .unwrap();
        let before = manager.resolve_cert("rotate.example").await.unwrap();

        manager
            .refresh_manual_certs(&[(
                "rotate.example".to_string(),
                write("b.crt", &second_pem),
                write("b.key", &second_key),
            )])
            .unwrap();
        let after = manager.resolve_cert("rotate.example").await.unwrap();

        assert_ne!(before.cert, after.cert);
    }

    #[test]
    fn a_certificate_and_a_stranger_key_are_refused() {
        let (cert_pem, key_pem) = self_signed("match.example");
        let (_, other_key_pem) = self_signed("other.example");

        TlsManager::validate_pem_pair_impl(&cert_pem, &key_pem)
            .expect("a matching pair must still be accepted");

        let error = TlsManager::validate_pem_pair_impl(&cert_pem, &other_key_pem)
            .expect_err("a key that does not belong to the certificate must be refused");
        assert!(
            error.contains("does not match"),
            "the message must say what is wrong; got {error}"
        );
    }

    #[test]
    fn a_truncated_certificate_is_rejected() {
        let (cert, key) = self_signed("example.com");
        let truncated = &cert[..cert.len() / 2];
        let error = validate_pem_pair(truncated, &key).unwrap_err();
        assert!(error.contains("certificate"), "{error}");
    }

    #[test]
    fn a_missing_key_is_rejected_by_name() {
        let (cert, _) = self_signed("example.com");
        let error = validate_pem_pair(&cert, "").unwrap_err();
        assert!(error.contains("key"), "{error}");
    }

    #[test]
    fn one_bad_pair_leaves_the_previous_table_intact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (cert, key) = self_signed("example.com");
        let good_cert = dir.path().join("good.crt");
        let good_key = dir.path().join("good.key");
        std::fs::write(&good_cert, &cert).unwrap();
        std::fs::write(&good_key, &key).unwrap();

        let manager = TlsManager::new();
        let good = vec![(
            "a.example".to_string(),
            good_cert.to_string_lossy().into_owned(),
            good_key.to_string_lossy().into_owned(),
        )];
        assert_eq!(manager.refresh_manual_certs(&good).unwrap(), 1);

        let bad_cert = dir.path().join("bad.crt");
        std::fs::write(&bad_cert, &cert[..cert.len() / 2]).unwrap();
        let mixed = vec![
            good[0].clone(),
            (
                "b.example".to_string(),
                bad_cert.to_string_lossy().into_owned(),
                good_key.to_string_lossy().into_owned(),
            ),
        ];
        let problems = manager.refresh_manual_certs(&mixed).unwrap_err();
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("b.example"));
        assert!(manager.has_manual_cert("a.example"));
        assert!(!manager.has_manual_cert("b.example"));
    }

    #[tokio::test]
    async fn a_mixed_case_site_name_finds_its_manual_certificate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (cert, key) = self_signed("example.com");
        let cert_path = dir.path().join("site.crt");
        let key_path = dir.path().join("site.key");
        std::fs::write(&cert_path, &cert).unwrap();
        std::fs::write(&key_path, &key).unwrap();

        let manager = TlsManager::new();
        let entries = vec![(
            "Example.test.".to_string(),
            cert_path.to_string_lossy().into_owned(),
            key_path.to_string_lossy().into_owned(),
        )];
        assert_eq!(manager.refresh_manual_certs(&entries).unwrap(), 1);

        let expected = Some((cert.clone(), key.clone()));
        assert_eq!(manager.resolve_pem("example.test").await, expected);
        assert_eq!(manager.peek_pem("Example.test").await, expected);
        assert!(manager.has_manual_cert("EXAMPLE.TEST"));
    }
}

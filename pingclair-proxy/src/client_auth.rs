// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Versioned listener policy publication for atomic reloads.
//!
//! Per-SNI mutual TLS (`client_auth`) and its BoringSSL verification stack
//! have been removed as part of the OpenWrt `uhttpd` cut. The lightweight
//! generation holder stays so route tables swap atomically on reload.

use crate::listener_generation::{ListenerGeneration, RouteTable};
use arc_swap::ArcSwap;
use std::sync::Arc;

/// Empty placeholder kept while `client_auth` config fields remain in `pingclair-core`.
#[derive(Debug, Default)]
pub struct ClientAuthTable;

impl ClientAuthTable {
    /// Mutual TLS is disabled in Petitclair, so this table is always empty.
    pub fn is_empty(&self) -> bool {
        true
    }
}

/// One immutable listener-security generation shared by H1/H2 listeners.
#[derive(Debug)]
pub struct ListenerSecuritySnapshot {
    client_auth: Arc<ClientAuthTable>,
    revision: u64,
    certificate_revision: u64,
}

impl ListenerSecuritySnapshot {
    /// Returns the (always empty) client-auth table for this generation.
    pub fn client_auth(&self) -> &ClientAuthTable {
        &self.client_auth
    }

    /// Advances on every publication so callers can observe reload boundaries.
    pub fn certificate_revision(&self) -> u64 {
        self.certificate_revision
    }

    /// Returns the generation revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }
}

/// Publishes one listener's routes and security snapshot together atomically.
pub struct PublishedListenerPolicy {
    current: ArcSwap<ListenerGeneration>,
}

impl std::fmt::Debug for PublishedListenerPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PublishedListenerPolicy")
            .field("revision", &self.revision())
            .finish()
    }
}

impl PublishedListenerPolicy {
    /// Creates the generation installed before the listener begins serving.
    pub fn new(client_auth: Arc<ClientAuthTable>) -> Self {
        Self {
            current: ArcSwap::from_pointee(ListenerGeneration {
                security: Arc::new(ListenerSecuritySnapshot {
                    client_auth,
                    revision: 0,
                    certificate_revision: 0,
                }),
                routes: Arc::new(RouteTable::default()),
            }),
        }
    }

    /// Reports whether the active generation asks any client for a certificate.
    pub fn requires_client_auth(&self) -> bool {
        false
    }

    /// Returns the currently published listener-security generation.
    pub fn revision(&self) -> u64 {
        self.current.load().security.revision
    }

    /// Loads the complete current generation.
    pub fn generation(&self) -> Arc<ListenerGeneration> {
        self.current.load_full()
    }

    /// Loads the security snapshot half of the current generation.
    pub fn handshake_snapshot(&self) -> Arc<ListenerSecuritySnapshot> {
        Arc::clone(&self.current.load().security)
    }

    /// Publishes the next generation atomically.
    pub fn publish(&self, client_auth: Arc<ClientAuthTable>, routes: Arc<RouteTable>) {
        let current = self.current.load();
        self.current.store(Arc::new(ListenerGeneration {
            security: Arc::new(ListenerSecuritySnapshot {
                client_auth,
                revision: current.security.revision,
                certificate_revision: current.security.certificate_revision.wrapping_add(1),
            }),
            routes,
        }));
    }

    /// Replaces only the routes, keeping the current security snapshot.
    pub(crate) fn replace_routes(&self, update: impl Fn(&RouteTable) -> RouteTable) {
        self.current.rcu(|current| ListenerGeneration {
            security: Arc::clone(&current.security),
            routes: Arc::new(update(&current.routes)),
        });
    }
}

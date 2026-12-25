// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Petitclair TLS module.
//!
//! Manual PEM certificate loading and validation, plus the shared JWT and
//! bounded HTTP fetch helpers that still live beside it. ACME, DNS-01, the
//! internal CA, and the persistent certificate store were removed as part of
//! the OpenWrt `uhttpd` cut.

pub mod http_fetch;
pub mod jwt;
pub mod manager;
/// The owner-only atomic writer, shared with everything that puts a
/// secret on disk. See the module docs for why there is exactly one.
pub mod secure_file;

pub use manager::TlsManager;

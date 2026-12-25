// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧰 Runtime services every transport shares.
//!
//! Keeping the access log records, destination selection and writers here —
//! instead of inside the HTTP proxy — keeps logging policy in one place while
//! the proxy stays focused on requests.
//!
//! 📌 Nothing here runs on the request path except the two lookups the callers
//! make: a precomputed [`access_log::LogTargets::select`] walk and the
//! redaction predicates. Formatting and writing happen on the destination's
//! own thread, behind a bounded queue.

pub mod access_log;
pub mod metrics;
pub mod proxy_protocol;
pub mod redaction;

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! No-op metrics switch after removing `prometheus` for OpenWrt size.

/// Always returns `false`: Prometheus metrics are disabled in Petitclair.
pub fn configure(_enabled: bool) {}

/// Lets connection and request paths skip disabled metric collection.
#[inline]
pub fn enabled() -> bool {
    false
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Zero-cost no-op metrics module after removing `prometheus` and `protobuf`
//! for OpenWrt size.

use std::borrow::Cow;

pub use pingclair_runtime::metrics::enabled;

pub const SCRAPE_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Zero-sized no-op stand-in for Prometheus counters, gauges, and histograms.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopMetric;

impl NoopMetric {
    #[inline]
    pub fn with_label_values(&self, _labels: &[&str]) -> Self {
        Self
    }

    #[inline]
    pub fn inc(&self) {}

    #[inline]
    pub fn dec(&self) {}

    #[inline]
    pub fn set(&self, _val: i64) {}

    #[inline]
    pub fn get(&self) -> i64 {
        0
    }

    #[inline]
    pub fn observe(&self, _val: f64) {}
}

pub static REQUESTS_TOTAL: NoopMetric = NoopMetric;
pub static REQUEST_DURATION_SECONDS: NoopMetric = NoopMetric;
pub static REQUEST_SIZE_BYTES: NoopMetric = NoopMetric;
pub static RESPONSE_SIZE_BYTES: NoopMetric = NoopMetric;
pub static RESPONSE_DURATION_SECONDS: NoopMetric = NoopMetric;
pub static REQUEST_ERRORS_TOTAL: NoopMetric = NoopMetric;
pub static ACTIVE_CONNECTIONS: NoopMetric = NoopMetric;
pub static OVERLOAD_REJECTIONS_TOTAL: NoopMetric = NoopMetric;
pub static CACHE_REQUESTS_TOTAL: NoopMetric = NoopMetric;
pub static CACHE_SIZE_BYTES: NoopMetric = NoopMetric;
pub static CACHE_LIMIT_BYTES: NoopMetric = NoopMetric;
pub static CACHE_EVICTED_BYTES_TOTAL: NoopMetric = NoopMetric;
pub static UPSTREAM_RETRIES_TOTAL: NoopMetric = NoopMetric;
pub static UPSTREAM_CONNECTIONS_TOTAL: NoopMetric = NoopMetric;
pub static UPSTREAM_DURATION_SECONDS: NoopMetric = NoopMetric;
pub static UPSTREAM_ERRORS_TOTAL: NoopMetric = NoopMetric;
pub static UPSTREAM_IN_FLIGHT: NoopMetric = NoopMetric;
pub static ROUTE_IN_FLIGHT: NoopMetric = NoopMetric;
pub static ROUTE_PENDING: NoopMetric = NoopMetric;
pub static CIRCUIT_STATE: NoopMetric = NoopMetric;
pub static CIRCUIT_TRANSITIONS_TOTAL: NoopMetric = NoopMetric;
pub static ACCEPT_ERRORS_TOTAL: NoopMetric = NoopMetric;
pub static DOWNSTREAM_HANDSHAKE_FAILURES_TOTAL: NoopMetric = NoopMetric;
pub static READY: NoopMetric = NoopMetric;
pub static CONFIG_VERSION: NoopMetric = NoopMetric;
pub static TRUSTED_PROXY_SOURCE_REFRESHES_TOTAL: NoopMetric = NoopMetric;
pub static TRUSTED_PROXY_SOURCE_STALE: NoopMetric = NoopMetric;
pub static TRUSTED_PROXY_SOURCE_RANGES: NoopMetric = NoopMetric;
pub static TRUSTED_PROXY_SOURCE_LAST_SUCCESS_TIMESTAMP_SECONDS: NoopMetric = NoopMetric;

pub fn configure(_enabled: bool) {}

pub fn configure_host_labels<'a>(
    _options: &pingclair_core::config::MetricsOptions,
    _hosts: impl IntoIterator<Item = &'a str>,
) {
}

#[inline]
pub fn host_label(host: &str) -> Cow<'_, str> {
    Cow::Borrowed(host)
}

#[inline]
pub fn request_started(_host: &str) -> Option<NoopMetric> {
    None
}

pub fn set_upstream_healthy(_upstream: &str, _healthy: bool) {}

pub fn retain_upstream_health(_live: &std::collections::HashSet<String>) {}

pub fn gather() -> String {
    String::new()
}

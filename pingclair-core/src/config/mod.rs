// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Configuration types and management

mod bind;
mod domain;
mod ip_ranges;
mod jwt;
mod listener_tls;
mod loader;
pub mod observability;
mod proxy_protocol;
pub mod secret;
mod shared_ports;
mod text;
mod types;

pub use bind::{bind_listeners, bind_socket_host};
pub use domain::{
    InvalidDomainName, is_ip_literal, is_local_https_host, normalize_admin_origin,
    normalize_cors_origin, normalize_domain_host, normalize_domain_pattern,
    normalize_host_matcher_entry, normalize_host_or_hostport, normalize_site_name,
    normalize_strict_domain_host,
};
pub use ip_ranges::{InvalidIpRange, IpRanges, PRIVATE_RANGES};
pub use jwt::{CompiledJwtSpec, build_jwt_verifier_spec};
pub use listener_tls::{
    CONVENTIONAL_HTTPS_PORT, is_catch_all_site_name, is_valid_public_issuance_name, listen_port,
    validate_public_issuance_names,
};
pub use loader::ConfigLoader;
pub use observability::{
    CompiledLogTemplate, DEFAULT_TRACE_BODY_BYTES, LogTimeFormat, LogTransformConfig,
    MAX_TRACE_BODY_BYTES, TemplateField, TemplatePart, TraceConfig, TraceLevel,
};
pub use pingclair_tls::jwt::JwtAlgorithm;
pub use proxy_protocol::ProxyProtocolVersion;
pub use secret::SecretString;
pub use shared_ports::{FoldedListener, SharedPortConflict, SharedPortFold, covering_wildcard};
pub use text::{ConfigText, TextSegment, TextSource};
pub use types::*;

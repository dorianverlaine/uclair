// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Stub module after removing `maxminddb` / GeoIP2 support for OpenWrt size.

use crate::config::{Geoip2Config, Geoip2VarsConfig, MaxmindGeolocationMatcher};
use crate::error::{Error, Result};
use std::net::IpAddr;

/// Always-false compiled GeoIP matcher stub.
#[derive(Debug, Clone, Default)]
pub struct CompiledGeoMatcher;

impl CompiledGeoMatcher {
    pub fn compile(_spec: &MaxmindGeolocationMatcher) -> Self {
        Self
    }

    pub fn matches(&self, _client_ip: Option<IpAddr>) -> bool {
        false
    }
}

pub fn validate_country_code(raw: &str) -> std::result::Result<String, String> {
    Ok(raw.to_ascii_uppercase())
}

pub fn parse_asn_token(raw: &str) -> std::result::Result<u32, String> {
    raw.trim_start_matches(['A', 'S', 'a', 's'])
        .parse::<u32>()
        .map_err(|e| format!("invalid ASN `{raw}`: {e}"))
}

pub fn validate_matcher_spec(_spec: &MaxmindGeolocationMatcher) -> Result<()> {
    Err(Error::Config(
        "maxmind_geolocation has been removed from Petitclair".to_string(),
    ))
}

#[derive(Debug, Clone, Default)]
pub struct Geoip2Placeholders;

impl Geoip2Placeholders {
    pub fn get(&self, _name: &str) -> &str {
        ""
    }
}

pub fn resolve_geoip2_paths(_config: &Geoip2Config) -> Result<Vec<String>> {
    Err(Error::Config(
        "geoip2 has been removed from Petitclair".to_string(),
    ))
}

pub fn validate_geoip2_global_config(_config: &Geoip2Config) -> Result<Vec<String>> {
    Err(Error::Config(
        "geoip2 has been removed from Petitclair".to_string(),
    ))
}

pub fn validate_geoip2_vars(_config: &Geoip2VarsConfig) -> Result<()> {
    Err(Error::Config(
        "geoip2_vars has been removed from Petitclair".to_string(),
    ))
}

#[derive(Debug, Clone, Default)]
pub struct CompiledGeoip2Vars;

impl CompiledGeoip2Vars {
    pub fn compile(_config: &Geoip2VarsConfig) -> Result<Self> {
        Err(Error::Config(
            "geoip2_vars has been removed from Petitclair".to_string(),
        ))
    }

    pub fn lookup(&self, _ip: IpAddr) -> Geoip2Placeholders {
        Geoip2Placeholders
    }
}

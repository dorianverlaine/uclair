// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Stub module after removing `hickory-resolver` dynamic DNS upstreams for OpenWrt size.

use crate::upstream::UpstreamSpec;
use pingclair_core::config::DynamicUpstreamConfig;
use std::io;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    pub host: String,
    pub port: u16,
}

#[derive(Clone)]
pub struct DynamicResolver;

impl DynamicResolver {
    pub fn new(_resolvers: &[String], _timeout: Option<Duration>) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "dynamic DNS upstreams have been removed from Petitclair",
        ))
    }

    pub fn lookup_srv(&self, _name: &str) -> io::Result<Vec<SrvRecord>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "dynamic DNS upstreams have been removed from Petitclair",
        ))
    }
}

pub trait DynamicUpstreamSource: Send + Sync {
    fn resolve_specs(&self) -> io::Result<Vec<UpstreamSpec>>;
    fn describe(&self) -> String;
    fn refresh_interval(&self) -> Option<Duration>;
    fn grace_period(&self) -> Option<Duration>;
}

pub fn dynamic_source(
    _config: &DynamicUpstreamConfig,
) -> io::Result<Box<dyn DynamicUpstreamSource>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "dynamic DNS upstreams have been removed from Petitclair",
    ))
}

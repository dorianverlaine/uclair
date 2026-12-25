// SPDX-License-Identifier: Apache-2.0
//! Stubbed out for Petitclair OpenWrt size reduction (`brotli` removed).

use super::{Encode, COMPRESSION_ERROR};
use bytes::Bytes;
use pingora_error::{Error, Result};
use std::time::Duration;

pub struct Decompressor;

impl Decompressor {
    pub fn new() -> Self {
        Self
    }
}

impl Encode for Decompressor {
    fn encode(&mut self, _input: &[u8], _end: bool) -> Result<Bytes> {
        Error::e_explain(COMPRESSION_ERROR, "brotli has been removed from Petitclair")
    }

    fn stat(&self) -> (&'static str, usize, usize, Duration) {
        ("de-br", 0, 0, Duration::ZERO)
    }
}

pub struct Compressor;

impl Compressor {
    pub fn new(_level: u32) -> Self {
        Self
    }
}

impl Encode for Compressor {
    fn encode(&mut self, _input: &[u8], _end: bool) -> Result<Bytes> {
        Error::e_explain(COMPRESSION_ERROR, "brotli has been removed from Petitclair")
    }

    fn stat(&self) -> (&'static str, usize, usize, Duration) {
        ("br", 0, 0, Duration::ZERO)
    }
}

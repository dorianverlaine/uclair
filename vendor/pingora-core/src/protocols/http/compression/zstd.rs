// SPDX-License-Identifier: Apache-2.0
//! Stubbed out for Petitclair OpenWrt size reduction (`zstd` removed).

use super::{Encode, COMPRESSION_ERROR};
use bytes::Bytes;
use pingora_error::{Error, Result};
use std::time::Duration;

/// [RFC 9842](https://datatracker.ietf.org/doc/html/rfc9842) magic number for dcz.
pub const DCZ_MAGIC: [u8; 8] = [0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00];

/// [RFC 9842](https://datatracker.ietf.org/doc/html/rfc9842) header size: 8-byte magic + 32-byte SHA-256 hash.
pub const DCZ_HEADER_SIZE: usize = 40;

pub struct Compressor;

impl Compressor {
    pub fn new(_level: u32) -> Self {
        Self
    }
}

impl Encode for Compressor {
    fn encode(&mut self, _input: &[u8], _end: bool) -> Result<Bytes> {
        Error::e_explain(COMPRESSION_ERROR, "zstd has been removed from Petitclair")
    }

    fn stat(&self) -> (&'static str, usize, usize, Duration) {
        ("zstd", 0, 0, Duration::ZERO)
    }
}

pub struct DictionaryCompressor;

impl DictionaryCompressor {
    pub fn new(_level: u32, _dict: &[u8], _hash: [u8; 32]) -> Result<Self> {
        Error::e_explain(COMPRESSION_ERROR, "zstd has been removed from Petitclair")
    }
}

impl Encode for DictionaryCompressor {
    fn encode(&mut self, _input: &[u8], _end: bool) -> Result<Bytes> {
        Error::e_explain(COMPRESSION_ERROR, "zstd has been removed from Petitclair")
    }

    fn stat(&self) -> (&'static str, usize, usize, Duration) {
        ("dcz", 0, 0, Duration::ZERO)
    }
}

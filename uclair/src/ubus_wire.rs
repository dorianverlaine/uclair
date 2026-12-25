// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔌 Pure-Rust, zero-`unsafe` OpenWrt `ubus` Unix socket wire client.
//!
//! Speaks the `ubusd` binary protocol (`ubus_msghdr` + `libubox` `blob_attr` /
//! `blobmsg` TLV) directly over `/var/run/ubus/ubus.sock`. Every header,
//! attribute length, string NUL terminator, nesting depth, and attribute count
//! is verified with checked arithmetic before allocation or recursion so a
//! malformed or hostile peer cannot panic, overflow, or exhaust memory.
//!
//! All multi-byte fields on the wire (`ubus_msghdr.seq`, `ubus_msghdr.peer`,
//! `blob_attr.id_len`, `blobmsg_hdr.namelen`, and `blobmsg` integer/float
//! payloads) are big-endian, matching `openwrt/ubus` (`libubus-io.c`) and
//! `openwrt/libubox` (`blob.h`).

use serde_json::{Map, Number, Value};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

// MARK: - Protocol constants (`ubusmsg.h`, `blob.h`, `blobmsg.h`)

pub(crate) const UBUS_MSG_HDR_LEN: usize = 8;
pub(crate) const BLOB_ATTR_HDR_LEN: usize = 4;

pub(crate) const BLOB_ATTR_ID_MASK: u32 = 0x7f00_0000;
pub(crate) const BLOB_ATTR_ID_SHIFT: u32 = 24;
pub(crate) const BLOB_ATTR_LEN_MASK: u32 = 0x00ff_ffff;
pub(crate) const BLOB_ATTR_EXTENDED: u32 = 0x8000_0000;

pub(crate) const UBUS_MSG_HELLO: u8 = 0;
pub(crate) const UBUS_MSG_STATUS: u8 = 1;
pub(crate) const UBUS_MSG_DATA: u8 = 2;
pub(crate) const UBUS_MSG_LOOKUP: u8 = 4;
pub(crate) const UBUS_MSG_INVOKE: u8 = 5;

pub(crate) const UBUS_ATTR_STATUS: u8 = 1;
pub(crate) const UBUS_ATTR_OBJPATH: u8 = 2;
pub(crate) const UBUS_ATTR_OBJID: u8 = 3;
pub(crate) const UBUS_ATTR_METHOD: u8 = 4;
pub(crate) const UBUS_ATTR_SIGNATURE: u8 = 6;
pub(crate) const UBUS_ATTR_DATA: u8 = 7;

pub(crate) const UBUS_STATUS_OK: u32 = 0;
pub(crate) const UBUS_STATUS_INVALID_COMMAND: u32 = 1;
pub(crate) const UBUS_STATUS_INVALID_ARGUMENT: u32 = 2;
pub(crate) const UBUS_STATUS_METHOD_NOT_FOUND: u32 = 3;
pub(crate) const UBUS_STATUS_NOT_FOUND: u32 = 4;
pub(crate) const UBUS_STATUS_NO_DATA: u32 = 5;
pub(crate) const UBUS_STATUS_PERMISSION_DENIED: u32 = 6;
pub(crate) const UBUS_STATUS_TIMEOUT: u32 = 7;
pub(crate) const UBUS_STATUS_NOT_SUPPORTED: u32 = 8;
pub(crate) const UBUS_STATUS_UNKNOWN_ERROR: u32 = 9;
pub(crate) const UBUS_STATUS_CONNECTION_FAILED: u32 = 10;
pub(crate) const UBUS_STATUS_NO_MEMORY: u32 = 11;
pub(crate) const UBUS_STATUS_PARSE_ERROR: u32 = 12;
pub(crate) const UBUS_STATUS_SYSTEM_ERROR: u32 = 13;

pub(crate) const BLOBMSG_TYPE_UNSPEC: u8 = 0;
pub(crate) const BLOBMSG_TYPE_ARRAY: u8 = 1;
pub(crate) const BLOBMSG_TYPE_TABLE: u8 = 2;
pub(crate) const BLOBMSG_TYPE_STRING: u8 = 3;
pub(crate) const BLOBMSG_TYPE_INT64: u8 = 4;
pub(crate) const BLOBMSG_TYPE_INT32: u8 = 5;
pub(crate) const BLOBMSG_TYPE_INT16: u8 = 6;
pub(crate) const BLOBMSG_TYPE_INT8: u8 = 7;
pub(crate) const BLOBMSG_TYPE_DOUBLE: u8 = 8;

// MARK: - Hard security ceilings

/// 🛡️ Maximum accepted or emitted `blob_attr` frame size (1 MiB, well below libubox's 16 MiB limit).
pub(crate) const MAX_WIRE_MSG_BYTES: usize = 1024 * 1024;
/// 🛡️ Maximum container nesting depth allowed while encoding or decoding `blobmsg`.
pub(crate) const MAX_BLOB_DEPTH: usize = 16;
/// 🛡️ Maximum number of attributes decoded from one message to bound CPU cost.
pub(crate) const MAX_BLOB_ATTRS: usize = 8192;
/// 🛡️ Maximum objects accepted from a single `UBUS_MSG_LOOKUP` response stream.
pub(crate) const MAX_LOOKUP_OBJECTS: usize = 1024;
/// 🛡️ Maximum IPC messages read for a single RPC exchange before aborting.
const MAX_REPLY_FRAMES: usize = 2048;

/// Human-readable message for standard `ubus_msg_status` codes.
pub(crate) fn ubus_status_message(code: u32) -> &'static str {
    match code {
        UBUS_STATUS_OK => "Success",
        UBUS_STATUS_INVALID_COMMAND => "Invalid command",
        UBUS_STATUS_INVALID_ARGUMENT => "Invalid argument",
        UBUS_STATUS_METHOD_NOT_FOUND => "Method not found",
        UBUS_STATUS_NOT_FOUND => "Not found",
        UBUS_STATUS_NO_DATA => "No data",
        UBUS_STATUS_PERMISSION_DENIED => "Permission denied",
        UBUS_STATUS_TIMEOUT => "Request timed out",
        UBUS_STATUS_NOT_SUPPORTED => "Not supported",
        UBUS_STATUS_UNKNOWN_ERROR => "Unknown error",
        UBUS_STATUS_CONNECTION_FAILED => "Connection failed",
        UBUS_STATUS_NO_MEMORY => "Out of memory",
        UBUS_STATUS_PARSE_ERROR => "Parsing message data failed",
        UBUS_STATUS_SYSTEM_ERROR => "System error",
        _ => "Unknown error",
    }
}

/// 🧾 Result tuple returned by `UBUS_MSG_INVOKE`: `(ubus_status, optional_data_table)`.
pub(crate) type InvokeResult = (u32, Option<Map<String, Value>>);

/// 🧾 One object returned by `UBUS_MSG_LOOKUP`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct UbusObjectInfo {
    pub(crate) id: u32,
    pub(crate) path: String,
    /// Map of `<method_name> -> { <arg_name> -> <type_string> }`.
    pub(crate) signature: Map<String, Value>,
}

/// 🚫 Errors produced by the wire codec or socket transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WireError {
    Io(String),
    Protocol(&'static str),
    LimitExceeded(&'static str),
    Status(u32),
}

// MARK: - Padding & framing helpers

const fn align4(len: usize) -> Option<usize> {
    match len.checked_add(3) {
        Some(v) => Some(v & !3),
        None => None,
    }
}

fn push_pad4(buf: &mut Vec<u8>) -> Result<(), WireError> {
    let rem = buf.len() % 4;
    if rem != 0 {
        let pad = 4 - rem;
        if buf
            .len()
            .checked_add(pad)
            .is_none_or(|n| n > MAX_WIRE_MSG_BYTES)
        {
            return Err(WireError::LimitExceeded("ubus message exceeds size limit"));
        }
        buf.resize(buf.len() + pad, 0);
    }
    Ok(())
}

/// Writes a `blob_attr` header with placeholder length and returns its offset.
fn begin_attr(buf: &mut Vec<u8>, id: u8, extended: bool) -> Result<usize, WireError> {
    let start = buf.len();
    if start
        .checked_add(BLOB_ATTR_HDR_LEN)
        .is_none_or(|n| n > MAX_WIRE_MSG_BYTES)
    {
        return Err(WireError::LimitExceeded("ubus message exceeds size limit"));
    }
    let id_bits =
        (u32::from(id) << BLOB_ATTR_ID_SHIFT) | if extended { BLOB_ATTR_EXTENDED } else { 0 };
    buf.extend_from_slice(&id_bits.to_be_bytes());
    Ok(start)
}

fn end_attr(buf: &mut Vec<u8>, start: usize) -> Result<(), WireError> {
    let raw_len = buf
        .len()
        .checked_sub(start)
        .ok_or(WireError::Protocol("invalid blob nesting offset"))?;
    if !(BLOB_ATTR_HDR_LEN..=MAX_WIRE_MSG_BYTES).contains(&raw_len)
        || raw_len > BLOB_ATTR_LEN_MASK as usize
    {
        return Err(WireError::LimitExceeded(
            "blob attribute exceeds size limit",
        ));
    }
    let existing = u32::from_be_bytes(
        buf[start..start + 4]
            .try_into()
            .map_err(|_| WireError::Protocol("truncated blob header"))?,
    );
    let updated = (existing & !BLOB_ATTR_LEN_MASK) | (raw_len as u32);
    buf[start..start + 4].copy_from_slice(&updated.to_be_bytes());
    push_pad4(buf)
}

fn put_raw_attr(buf: &mut Vec<u8>, id: u8, payload: &[u8]) -> Result<(), WireError> {
    let start = begin_attr(buf, id, false)?;
    if buf
        .len()
        .checked_add(payload.len())
        .is_none_or(|n| n > MAX_WIRE_MSG_BYTES)
    {
        return Err(WireError::LimitExceeded("ubus message exceeds size limit"));
    }
    buf.extend_from_slice(payload);
    end_attr(buf, start)
}

fn put_cstr_attr(buf: &mut Vec<u8>, id: u8, s: &str) -> Result<(), WireError> {
    if s.bytes().any(|b| b == 0) {
        return Err(WireError::Protocol("string contains embedded NUL"));
    }
    let start = begin_attr(buf, id, false)?;
    let total = s
        .len()
        .checked_add(1)
        .and_then(|n| buf.len().checked_add(n))
        .ok_or(WireError::LimitExceeded("ubus message exceeds size limit"))?;
    if total > MAX_WIRE_MSG_BYTES {
        return Err(WireError::LimitExceeded("ubus message exceeds size limit"));
    }
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    end_attr(buf, start)
}

fn put_u32_attr(buf: &mut Vec<u8>, id: u8, value: u32) -> Result<(), WireError> {
    put_raw_attr(buf, id, &value.to_be_bytes())
}

// MARK: - `blobmsg` encoder (`serde_json::Value` -> `blob_attr`)

fn write_blobmsg_name(buf: &mut Vec<u8>, name: &str) -> Result<(), WireError> {
    if name.bytes().any(|b| b == 0) {
        return Err(WireError::Protocol("blobmsg key contains embedded NUL"));
    }
    let namelen = u16::try_from(name.len())
        .map_err(|_| WireError::LimitExceeded("blobmsg key exceeds u16 length"))?;
    let hdr_len = align4(
        2usize
            .checked_add(name.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(WireError::LimitExceeded("blobmsg header overflow"))?,
    )
    .ok_or(WireError::LimitExceeded("blobmsg header overflow"))?;
    if buf
        .len()
        .checked_add(hdr_len)
        .is_none_or(|n| n > MAX_WIRE_MSG_BYTES)
    {
        return Err(WireError::LimitExceeded("ubus message exceeds size limit"));
    }
    let start = buf.len();
    buf.extend_from_slice(&namelen.to_be_bytes());
    buf.extend_from_slice(name.as_bytes());
    buf.push(0);
    buf.resize(start + hdr_len, 0);
    Ok(())
}

fn encode_blobmsg_value(
    buf: &mut Vec<u8>,
    name: Option<&str>,
    value: &Value,
    depth: usize,
) -> Result<(), WireError> {
    if depth > MAX_BLOB_DEPTH {
        return Err(WireError::LimitExceeded("JSON nesting depth exceeded"));
    }
    let extended = name.is_some();
    match value {
        Value::Null => {
            let start = begin_attr(buf, BLOBMSG_TYPE_UNSPEC, extended)?;
            if let Some(key) = name {
                write_blobmsg_name(buf, key)?;
            }
            end_attr(buf, start)
        }
        Value::Bool(b) => {
            let start = begin_attr(buf, BLOBMSG_TYPE_INT8, extended)?;
            if let Some(key) = name {
                write_blobmsg_name(buf, key)?;
            }
            buf.push(u8::from(*b));
            end_attr(buf, start)
        }
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                if let Ok(i32_val) = i32::try_from(i) {
                    let start = begin_attr(buf, BLOBMSG_TYPE_INT32, extended)?;
                    if let Some(key) = name {
                        write_blobmsg_name(buf, key)?;
                    }
                    buf.extend_from_slice(&i32_val.to_be_bytes());
                    end_attr(buf, start)
                } else {
                    let start = begin_attr(buf, BLOBMSG_TYPE_INT64, extended)?;
                    if let Some(key) = name {
                        write_blobmsg_name(buf, key)?;
                    }
                    buf.extend_from_slice(&i.to_be_bytes());
                    end_attr(buf, start)
                }
            } else if let Some(u) = num.as_u64() {
                let start = begin_attr(buf, BLOBMSG_TYPE_INT64, extended)?;
                if let Some(key) = name {
                    write_blobmsg_name(buf, key)?;
                }
                buf.extend_from_slice(&u.to_be_bytes());
                end_attr(buf, start)
            } else if let Some(f) = num.as_f64() {
                if !f.is_finite() {
                    return Err(WireError::Protocol("non-finite float in JSON payload"));
                }
                let start = begin_attr(buf, BLOBMSG_TYPE_DOUBLE, extended)?;
                if let Some(key) = name {
                    write_blobmsg_name(buf, key)?;
                }
                buf.extend_from_slice(&f.to_be_bytes());
                end_attr(buf, start)
            } else {
                Err(WireError::Protocol(
                    "unsupported JSON number representation",
                ))
            }
        }
        Value::String(s) => {
            if s.bytes().any(|b| b == 0) {
                return Err(WireError::Protocol("string contains embedded NUL"));
            }
            let start = begin_attr(buf, BLOBMSG_TYPE_STRING, extended)?;
            if let Some(key) = name {
                write_blobmsg_name(buf, key)?;
            }
            if buf
                .len()
                .checked_add(s.len())
                .and_then(|n| n.checked_add(1))
                .is_none_or(|n| n > MAX_WIRE_MSG_BYTES)
            {
                return Err(WireError::LimitExceeded("ubus message exceeds size limit"));
            }
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
            end_attr(buf, start)
        }
        Value::Array(items) => {
            let start = begin_attr(buf, BLOBMSG_TYPE_ARRAY, extended)?;
            if let Some(key) = name {
                write_blobmsg_name(buf, key)?;
            }
            for item in items {
                encode_blobmsg_value(buf, None, item, depth + 1)?;
            }
            end_attr(buf, start)
        }
        Value::Object(map) => {
            let start = begin_attr(buf, BLOBMSG_TYPE_TABLE, extended)?;
            if let Some(key) = name {
                write_blobmsg_name(buf, key)?;
            }
            for (k, v) in map {
                encode_blobmsg_value(buf, Some(k), v, depth + 1)?;
            }
            end_attr(buf, start)
        }
    }
}

pub(crate) fn encode_ubus_frame(
    msg_type: u8,
    seq: u16,
    peer: u32,
    body_builder: impl FnOnce(&mut Vec<u8>) -> Result<(), WireError>,
) -> Result<Vec<u8>, WireError> {
    let mut frame = Vec::with_capacity(64);
    frame.push(0); // version = 0
    frame.push(msg_type);
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&peer.to_be_bytes());

    let root_start = begin_attr(&mut frame, 0, false)?;
    body_builder(&mut frame)?;
    end_attr(&mut frame, root_start)?;
    Ok(frame)
}

pub(crate) fn encode_lookup_request(seq: u16, path: Option<&str>) -> Result<Vec<u8>, WireError> {
    encode_ubus_frame(UBUS_MSG_LOOKUP, seq, 0, |buf| {
        if let Some(obj_path) = path {
            put_cstr_attr(buf, UBUS_ATTR_OBJPATH, obj_path)?;
        }
        Ok(())
    })
}

pub(crate) fn encode_invoke_request(
    seq: u16,
    obj_id: u32,
    method: &str,
    args: &Map<String, Value>,
) -> Result<Vec<u8>, WireError> {
    encode_ubus_frame(UBUS_MSG_INVOKE, seq, obj_id, |buf| {
        put_u32_attr(buf, UBUS_ATTR_OBJID, obj_id)?;
        put_cstr_attr(buf, UBUS_ATTR_METHOD, method)?;
        let data_start = begin_attr(buf, UBUS_ATTR_DATA, false)?;
        for (k, v) in args {
            encode_blobmsg_value(buf, Some(k), v, 1)?;
        }
        end_attr(buf, data_start)
    })
}

// MARK: - Zero-`unsafe` `blob_attr` / `blobmsg` decoder

#[derive(Debug, Clone, Copy)]
pub(crate) struct RawAttr<'a> {
    pub(crate) id: u8,
    pub(crate) extended: bool,
    pub(crate) data: &'a [u8],
}

/// Iterates padded `blob_attr` elements strictly within `slice`.
pub(crate) fn iter_blob_attrs(mut slice: &[u8]) -> Result<Vec<RawAttr<'_>>, WireError> {
    let mut out = Vec::new();
    while !slice.is_empty() {
        if slice.len() < BLOB_ATTR_HDR_LEN {
            return Err(WireError::Protocol("truncated blob_attr header"));
        }
        if out.len() >= MAX_BLOB_ATTRS {
            return Err(WireError::LimitExceeded("too many blob attributes"));
        }
        let id_len = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
        let extended = (id_len & BLOB_ATTR_EXTENDED) != 0;
        let id = ((id_len & BLOB_ATTR_ID_MASK) >> BLOB_ATTR_ID_SHIFT) as u8;
        let raw_len = (id_len & BLOB_ATTR_LEN_MASK) as usize;
        if raw_len < BLOB_ATTR_HDR_LEN || raw_len > slice.len() {
            return Err(WireError::Protocol("invalid blob_attr length"));
        }
        let padded_len =
            align4(raw_len).ok_or(WireError::Protocol("blob_attr padding overflow"))?;
        if padded_len > slice.len() {
            return Err(WireError::Protocol("truncated blob_attr padding"));
        }
        out.push(RawAttr {
            id,
            extended,
            data: &slice[BLOB_ATTR_HDR_LEN..raw_len],
        });
        slice = &slice[padded_len..];
    }
    Ok(out)
}

fn split_blobmsg_header<'a>(attr: RawAttr<'a>) -> Result<(Option<&'a str>, &'a [u8]), WireError> {
    if !attr.extended {
        return Ok((None, attr.data));
    }
    if attr.data.len() < 3 {
        return Err(WireError::Protocol("truncated blobmsg header"));
    }
    let namelen = u16::from_be_bytes([attr.data[0], attr.data[1]]) as usize;
    let name_end = 2usize
        .checked_add(namelen)
        .ok_or(WireError::Protocol("blobmsg namelen overflow"))?;
    let hdr_len = name_end
        .checked_add(1)
        .and_then(align4)
        .ok_or(WireError::Protocol("blobmsg hdr_len overflow"))?;
    if hdr_len > attr.data.len() {
        return Err(WireError::Protocol(
            "blobmsg header exceeds attribute bounds",
        ));
    }
    if attr.data[name_end] != 0 {
        return Err(WireError::Protocol("blobmsg key missing NUL terminator"));
    }
    let name = std::str::from_utf8(&attr.data[2..name_end])
        .map_err(|_| WireError::Protocol("blobmsg key is not valid UTF-8"))?;
    Ok((Some(name), &attr.data[hdr_len..]))
}

fn decode_cstr(data: &[u8]) -> Result<&str, WireError> {
    let trimmed = match data.last() {
        Some(0) => &data[..data.len() - 1],
        Some(_) => return Err(WireError::Protocol("blob string missing NUL terminator")),
        None => return Err(WireError::Protocol("empty blob string attribute")),
    };
    if trimmed.contains(&0) {
        return Err(WireError::Protocol("blob string contains embedded NUL"));
    }
    std::str::from_utf8(trimmed).map_err(|_| WireError::Protocol("blob string is not valid UTF-8"))
}

fn decode_u32(data: &[u8]) -> Result<u32, WireError> {
    let bytes: [u8; 4] = data
        .try_into()
        .map_err(|_| WireError::Protocol("expected 4-byte u32 attribute"))?;
    Ok(u32::from_be_bytes(bytes))
}

fn decode_blobmsg_payload(
    type_id: u8,
    payload: &[u8],
    depth: usize,
    budget: &mut usize,
) -> Result<Value, WireError> {
    if depth > MAX_BLOB_DEPTH {
        return Err(WireError::LimitExceeded("blobmsg nesting depth exceeded"));
    }
    *budget = budget.checked_sub(1).ok_or(WireError::LimitExceeded(
        "blobmsg attribute budget exceeded",
    ))?;

    match type_id {
        BLOBMSG_TYPE_UNSPEC => Ok(Value::Null),
        BLOBMSG_TYPE_STRING => Ok(Value::String(decode_cstr(payload)?.to_string())),
        BLOBMSG_TYPE_INT8 => {
            if payload.len() != 1 {
                return Err(WireError::Protocol("invalid INT8/BOOL blobmsg length"));
            }
            Ok(Value::Bool(payload[0] != 0))
        }
        BLOBMSG_TYPE_INT16 => {
            let bytes: [u8; 2] = payload
                .try_into()
                .map_err(|_| WireError::Protocol("invalid INT16 blobmsg length"))?;
            Ok(Value::Number(Number::from(i16::from_be_bytes(bytes))))
        }
        BLOBMSG_TYPE_INT32 => {
            let bytes: [u8; 4] = payload
                .try_into()
                .map_err(|_| WireError::Protocol("invalid INT32 blobmsg length"))?;
            Ok(Value::Number(Number::from(i32::from_be_bytes(bytes))))
        }
        BLOBMSG_TYPE_INT64 => {
            let bytes: [u8; 8] = payload
                .try_into()
                .map_err(|_| WireError::Protocol("invalid INT64 blobmsg length"))?;
            Ok(Value::Number(Number::from(i64::from_be_bytes(bytes))))
        }
        BLOBMSG_TYPE_DOUBLE => {
            let bytes: [u8; 8] = payload
                .try_into()
                .map_err(|_| WireError::Protocol("invalid DOUBLE blobmsg length"))?;
            let val = f64::from_be_bytes(bytes);
            Ok(Number::from_f64(val)
                .map(Value::Number)
                .unwrap_or(Value::Null))
        }
        BLOBMSG_TYPE_ARRAY => {
            let attrs = iter_blob_attrs(payload)?;
            let mut arr = Vec::with_capacity(attrs.len());
            for child in attrs {
                let (_, child_payload) = split_blobmsg_header(child)?;
                arr.push(decode_blobmsg_payload(
                    child.id,
                    child_payload,
                    depth + 1,
                    budget,
                )?);
            }
            Ok(Value::Array(arr))
        }
        BLOBMSG_TYPE_TABLE => {
            let attrs = iter_blob_attrs(payload)?;
            let mut map = Map::with_capacity(attrs.len());
            for child in attrs {
                let (name, child_payload) = split_blobmsg_header(child)?;
                let key = name.ok_or(WireError::Protocol("table entry missing blobmsg name"))?;
                let val = decode_blobmsg_payload(child.id, child_payload, depth + 1, budget)?;
                map.insert(key.to_string(), val);
            }
            Ok(Value::Object(map))
        }
        _ => Ok(Value::Null),
    }
}

pub(crate) fn decode_blobmsg_table(data: &[u8]) -> Result<Map<String, Value>, WireError> {
    let attrs = iter_blob_attrs(data)?;
    let mut map = Map::with_capacity(attrs.len());
    let mut budget = MAX_BLOB_ATTRS;
    for attr in attrs {
        let (name, payload) = split_blobmsg_header(attr)?;
        let key = name.ok_or(WireError::Protocol("table entry missing blobmsg name"))?;
        let val = decode_blobmsg_payload(attr.id, payload, 1, &mut budget)?;
        map.insert(key.to_string(), val);
    }
    Ok(map)
}

/// Maps `blobmsg` type IDs to the exact string labels emitted by `uhttpd/ubus.c`.
fn signature_type_label(type_id: u32) -> &'static str {
    match u8::try_from(type_id).ok() {
        Some(BLOBMSG_TYPE_INT8) => "boolean",
        Some(BLOBMSG_TYPE_INT32) => "number",
        Some(BLOBMSG_TYPE_STRING) => "string",
        Some(BLOBMSG_TYPE_ARRAY) => "array",
        Some(BLOBMSG_TYPE_TABLE) => "object",
        _ => "unknown",
    }
}

fn decode_signature(data: &[u8]) -> Result<Map<String, Value>, WireError> {
    let methods = iter_blob_attrs(data)?;
    let mut sig_map = Map::with_capacity(methods.len());
    for method_attr in methods {
        let (method_name, method_payload) = split_blobmsg_header(method_attr)?;
        let Some(method_name) = method_name else {
            continue;
        };
        let args = iter_blob_attrs(method_payload)?;
        let mut arg_map = Map::with_capacity(args.len());
        for arg_attr in args {
            if arg_attr.id != BLOBMSG_TYPE_INT32 {
                continue;
            }
            let (arg_name, arg_payload) = split_blobmsg_header(arg_attr)?;
            let Some(arg_name) = arg_name else {
                continue;
            };
            let type_id = decode_u32(arg_payload)?;
            arg_map.insert(
                arg_name.to_string(),
                Value::String(signature_type_label(type_id).to_string()),
            );
        }
        sig_map.insert(method_name.to_string(), Value::Object(arg_map));
    }
    Ok(sig_map)
}

// MARK: - Async `UnixStream` client

#[derive(Debug)]
struct UbusFrame {
    msg_type: u8,
    seq: u16,
    _peer: u32,
    payload: Vec<u8>,
}

async fn read_ubus_frame(stream: &mut UnixStream) -> Result<UbusFrame, WireError> {
    let mut hdr = [0u8; UBUS_MSG_HDR_LEN + BLOB_ATTR_HDR_LEN];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|err| WireError::Io(err.to_string()))?;

    let version = hdr[0];
    if version != 0 {
        return Err(WireError::Protocol("unsupported ubus protocol version"));
    }
    let msg_type = hdr[1];
    let seq = u16::from_be_bytes([hdr[2], hdr[3]]);
    let peer = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

    let id_len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let raw_len = (id_len & BLOB_ATTR_LEN_MASK) as usize;
    if raw_len < BLOB_ATTR_HDR_LEN {
        return Err(WireError::Protocol("invalid ubus frame blob length"));
    }
    let padded_len = align4(raw_len).ok_or(WireError::Protocol("ubus frame length overflow"))?;
    if padded_len > MAX_WIRE_MSG_BYTES {
        return Err(WireError::LimitExceeded("ubus frame exceeds size limit"));
    }
    let body_len = padded_len - BLOB_ATTR_HDR_LEN;
    let payload_len = raw_len - BLOB_ATTR_HDR_LEN;
    let mut buf = vec![0u8; body_len];
    if body_len > 0 {
        stream
            .read_exact(&mut buf)
            .await
            .map_err(|err| WireError::Io(err.to_string()))?;
    }
    buf.truncate(payload_len);
    Ok(UbusFrame {
        msg_type,
        seq,
        _peer: peer,
        payload: buf,
    })
}

fn parse_status_code(payload: &[u8]) -> Result<u32, WireError> {
    for attr in iter_blob_attrs(payload)? {
        if attr.id == UBUS_ATTR_STATUS {
            return decode_u32(attr.data);
        }
    }
    Ok(UBUS_STATUS_UNKNOWN_ERROR)
}

/// 🔌 Stateless per-RPC `ubusd` Unix socket client.
///
/// Opening a fresh Unix socket per RPC avoids cross-request state corruption
/// when one call times out or aborts on a constrained router event loop.
#[derive(Debug, Clone)]
pub(crate) struct UnixUbusClient {
    socket_path: PathBuf,
}

impl UnixUbusClient {
    pub(crate) fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
        }
    }

    async fn connect_and_hello(&self) -> Result<UnixStream, WireError> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|err| WireError::Io(err.to_string()))?;
        let hello = read_ubus_frame(&mut stream).await?;
        if hello.msg_type != UBUS_MSG_HELLO {
            return Err(WireError::Protocol("expected UBUS_MSG_HELLO from ubusd"));
        }
        Ok(stream)
    }

    pub(crate) async fn lookup_on_socket(
        &self,
        path: Option<&str>,
    ) -> Result<Vec<UbusObjectInfo>, WireError> {
        let mut stream = self.connect_and_hello().await?;
        let seq = 1u16;
        let req = encode_lookup_request(seq, path)?;
        stream
            .write_all(&req)
            .await
            .map_err(|err| WireError::Io(err.to_string()))?;

        let mut objects = Vec::new();
        for _ in 0..MAX_REPLY_FRAMES {
            let frame = read_ubus_frame(&mut stream).await?;
            if frame.seq != seq {
                continue;
            }
            match frame.msg_type {
                UBUS_MSG_DATA => {
                    if objects.len() >= MAX_LOOKUP_OBJECTS {
                        return Err(WireError::LimitExceeded("too many objects in lookup reply"));
                    }
                    let mut obj_id = None;
                    let mut obj_path = None;
                    let mut sig = Map::new();
                    for attr in iter_blob_attrs(&frame.payload)? {
                        match attr.id {
                            UBUS_ATTR_OBJID => obj_id = Some(decode_u32(attr.data)?),
                            UBUS_ATTR_OBJPATH => {
                                obj_path = Some(decode_cstr(attr.data)?.to_string())
                            }
                            UBUS_ATTR_SIGNATURE => sig = decode_signature(attr.data)?,
                            _ => {}
                        }
                    }
                    if let (Some(id), Some(p)) = (obj_id, obj_path) {
                        objects.push(UbusObjectInfo {
                            id,
                            path: p,
                            signature: sig,
                        });
                    }
                }
                UBUS_MSG_STATUS => {
                    let status = parse_status_code(&frame.payload)?;
                    if status == UBUS_STATUS_OK {
                        return Ok(objects);
                    }
                    return Err(WireError::Status(status));
                }
                _ => return Err(WireError::Protocol("unexpected ubus message during lookup")),
            }
        }
        Err(WireError::LimitExceeded("too many frames in lookup reply"))
    }

    pub(crate) async fn invoke_on_socket(
        &self,
        obj_id: u32,
        method: &str,
        args: &Map<String, Value>,
    ) -> Result<InvokeResult, WireError> {
        let mut stream = self.connect_and_hello().await?;
        let seq = 2u16;
        let req = encode_invoke_request(seq, obj_id, method, args)?;
        stream
            .write_all(&req)
            .await
            .map_err(|err| WireError::Io(err.to_string()))?;

        let mut merged = Map::new();
        let mut saw_data = false;
        let mut total_bytes = 0usize;

        for _ in 0..MAX_REPLY_FRAMES {
            let frame = read_ubus_frame(&mut stream).await?;
            if frame.seq != seq {
                continue;
            }
            match frame.msg_type {
                UBUS_MSG_DATA => {
                    total_bytes = total_bytes
                        .checked_add(frame.payload.len())
                        .ok_or(WireError::LimitExceeded("ubus reply size overflow"))?;
                    if total_bytes > MAX_WIRE_MSG_BYTES {
                        return Err(WireError::LimitExceeded("ubus reply exceeds size limit"));
                    }
                    for attr in iter_blob_attrs(&frame.payload)? {
                        if attr.id == UBUS_ATTR_DATA {
                            let table = decode_blobmsg_table(attr.data)?;
                            if !table.is_empty() {
                                saw_data = true;
                                for (k, v) in table {
                                    merged.insert(k, v);
                                }
                            }
                        }
                    }
                }
                UBUS_MSG_STATUS => {
                    let status = parse_status_code(&frame.payload)?;
                    return Ok((status, saw_data.then_some(merged)));
                }
                _ => return Err(WireError::Protocol("unexpected ubus message during invoke")),
            }
        }
        Err(WireError::LimitExceeded("too many frames in invoke reply"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn round_trips_blobmsg_table_and_nested_types() {
        let mut input = Map::new();
        input.insert("str".into(), json!("hello"));
        input.insert("bool_t".into(), json!(true));
        input.insert("bool_f".into(), json!(false));
        input.insert("num".into(), json!(42));
        input.insert("big".into(), json!(i64::MAX));
        input.insert("neg".into(), json!(-7));
        input.insert("flt".into(), json!(3.25));
        input.insert("arr".into(), json!([1, "two", false]));
        input.insert("nested".into(), json!({ "k": "v" }));
        input.insert("empty".into(), Value::Null);

        let mut buf = Vec::new();
        for (k, v) in &input {
            encode_blobmsg_value(&mut buf, Some(k), v, 1).unwrap();
        }
        let decoded = decode_blobmsg_table(&buf).unwrap();
        assert_eq!(decoded, input);
    }

    #[test]
    fn rejects_excessive_nesting_depth_on_encode_and_decode() {
        // Build a deeply nested JSON object exceeding MAX_BLOB_DEPTH.
        let mut v = json!(1);
        for _ in 0..=MAX_BLOB_DEPTH + 2 {
            v = json!({ "a": v });
        }
        let mut buf = Vec::new();
        let err = encode_blobmsg_value(&mut buf, Some("root"), &v, 1).unwrap_err();
        assert!(matches!(err, WireError::LimitExceeded(_)));

        // Hand-craft deeply nested blobmsg tables exceeding MAX_BLOB_DEPTH.
        let mut nested = Vec::new();
        let leaf = begin_attr(&mut nested, BLOBMSG_TYPE_INT32, true).unwrap();
        write_blobmsg_name(&mut nested, "x").unwrap();
        nested.extend_from_slice(&1i32.to_be_bytes());
        end_attr(&mut nested, leaf).unwrap();

        for _ in 0..=MAX_BLOB_DEPTH + 2 {
            let mut outer = Vec::new();
            let start = begin_attr(&mut outer, BLOBMSG_TYPE_TABLE, true).unwrap();
            write_blobmsg_name(&mut outer, "n").unwrap();
            outer.extend_from_slice(&nested);
            end_attr(&mut outer, start).unwrap();
            nested = outer;
        }
        let err = decode_blobmsg_table(&nested).unwrap_err();
        assert!(matches!(err, WireError::LimitExceeded(_)));
    }

    #[test]
    fn rejects_truncated_and_non_nul_terminated_blob_attrs() {
        // Truncated header
        assert!(iter_blob_attrs(&[0x03, 0x00]).is_err());

        // Length smaller than header size
        assert!(iter_blob_attrs(&[0x03, 0x00, 0x00, 0x02]).is_err());

        // Length larger than remaining buffer
        assert!(iter_blob_attrs(&[0x03, 0x00, 0x00, 0x20, 0, 0, 0, 0]).is_err());

        // String without trailing NUL
        assert!(decode_cstr(b"abc").is_err());

        // String with embedded NUL
        assert!(decode_cstr(b"a\0b\0").is_err());
    }

    #[test]
    fn encodes_big_endian_ubus_invoke_and_lookup_headers() {
        let frame = encode_lookup_request(0x0102, Some("system")).unwrap();
        assert_eq!(frame[0], 0); // version
        assert_eq!(frame[1], UBUS_MSG_LOOKUP);
        assert_eq!(&frame[2..4], &[0x01, 0x02]); // big-endian seq
        assert_eq!(&frame[4..8], &[0, 0, 0, 0]); // peer
        let outer = iter_blob_attrs(&frame[8..]).unwrap();
        assert_eq!(outer.len(), 1);
        let children = iter_blob_attrs(outer[0].data).unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].id, UBUS_ATTR_OBJPATH);
        assert_eq!(decode_cstr(children[0].data).unwrap(), "system");
    }

    #[test]
    fn decodes_signature_labels_matching_uhttpd() {
        let mut sig = Vec::new();
        let m_start = begin_attr(&mut sig, BLOBMSG_TYPE_TABLE, true).unwrap();
        write_blobmsg_name(&mut sig, "exec").unwrap();
        for (name, ty) in [
            ("command", BLOBMSG_TYPE_STRING),
            ("timeout", BLOBMSG_TYPE_INT32),
            ("async", BLOBMSG_TYPE_INT8),
            ("params", BLOBMSG_TYPE_ARRAY),
            ("env", BLOBMSG_TYPE_TABLE),
            ("raw", BLOBMSG_TYPE_INT64),
        ] {
            let a_start = begin_attr(&mut sig, BLOBMSG_TYPE_INT32, true).unwrap();
            write_blobmsg_name(&mut sig, name).unwrap();
            sig.extend_from_slice(&u32::from(ty).to_be_bytes());
            end_attr(&mut sig, a_start).unwrap();
        }
        end_attr(&mut sig, m_start).unwrap();

        let decoded = decode_signature(&sig).unwrap();
        assert_eq!(
            decoded.get("exec").unwrap(),
            &json!({
                "command": "string",
                "timeout": "number",
                "async": "boolean",
                "params": "array",
                "env": "object",
                "raw": "unknown",
            })
        );
    }

    #[tokio::test]
    async fn unix_socket_client_speaks_hello_lookup_and_invoke() {
        let sock_path =
            std::env::temp_dir().join(format!("uclair-ubus-wire-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            for expected_msg in [UBUS_MSG_LOOKUP, UBUS_MSG_INVOKE] {
                let (mut conn, _) = listener.accept().await.unwrap();
                let hello = encode_ubus_frame(UBUS_MSG_HELLO, 0, 0x1234, |_| Ok(())).unwrap();
                conn.write_all(&hello).await.unwrap();

                let req = read_ubus_frame(&mut conn).await.unwrap();
                assert_eq!(req.msg_type, expected_msg);

                if expected_msg == UBUS_MSG_LOOKUP {
                    let data = encode_ubus_frame(UBUS_MSG_DATA, req.seq, 0x1234, |buf| {
                        put_u32_attr(buf, UBUS_ATTR_OBJID, 7)?;
                        put_cstr_attr(buf, UBUS_ATTR_OBJPATH, "system")?;
                        let sig = begin_attr(buf, UBUS_ATTR_SIGNATURE, false)?;
                        let m = begin_attr(buf, BLOBMSG_TYPE_TABLE, true)?;
                        write_blobmsg_name(buf, "board")?;
                        end_attr(buf, m)?;
                        end_attr(buf, sig)
                    })
                    .unwrap();
                    conn.write_all(&data).await.unwrap();
                } else {
                    let data = encode_ubus_frame(UBUS_MSG_DATA, req.seq, 0x1234, |buf| {
                        let d = begin_attr(buf, UBUS_ATTR_DATA, false)?;
                        encode_blobmsg_value(buf, Some("hostname"), &json!("xr30"), 1)?;
                        end_attr(buf, d)
                    })
                    .unwrap();
                    conn.write_all(&data).await.unwrap();
                }

                let status = encode_ubus_frame(UBUS_MSG_STATUS, req.seq, 0x1234, |buf| {
                    put_u32_attr(buf, UBUS_ATTR_STATUS, UBUS_STATUS_OK)
                })
                .unwrap();
                conn.write_all(&status).await.unwrap();
            }
        });

        let client = UnixUbusClient::new(&sock_path);
        let objects = client.lookup_on_socket(Some("system")).await.unwrap();
        assert_eq!(objects.len(), 1);
        assert_eq!(objects[0].id, 7);
        assert_eq!(objects[0].path, "system");
        assert!(objects[0].signature.contains_key("board"));

        let (code, payload) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.invoke_on_socket(7, "board", &Map::new()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(code, UBUS_STATUS_OK);
        assert_eq!(payload.unwrap().get("hostname"), Some(&json!("xr30")));

        server.await.unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    /// 🛡️ Deterministic adversarial fuzz pass over the zero-`unsafe` TLV parser:
    /// exercises thousands of truncated, corrupted, oversized-length, invalid-UTF-8,
    /// and deeply nested inputs to prove decoders never panic or overflow.
    #[test]
    fn wire_decoders_never_panic_on_mutated_and_adversarial_inputs() {
        // Seed corpus: valid encoded message + valid signature + edge-length headers.
        let valid_msg = encode_invoke_request(
            1,
            7,
            "exec",
            &serde_json::from_value(json!({
                "cmd": "/bin/true",
                "args": ["-a", 1, true, null, { "nested": "ok" }]
            }))
            .unwrap(),
        )
        .unwrap();

        let corpus: &[&[u8]] = &[
            &[],
            &[0xff],
            &[0x80, 0x00, 0x00, 0x04],
            &[0x82, 0x00, 0x00, 0x08, 0xff, 0xff, b'a', 0],
            &[0x03, 0xff, 0xff, 0xff],
            &[0x02, 0x00, 0x00, 0x04],
            &valid_msg[8..],
        ];

        // 1. Every prefix truncation of every seed must cleanly return Ok or Err.
        for seed in corpus {
            for len in 0..=seed.len() {
                let slice = &seed[..len];
                let _ = iter_blob_attrs(slice);
                let _ = decode_blobmsg_table(slice);
                let _ = decode_signature(slice);
            }
        }

        // 2. Deterministic xorshift64 mutations across 2,000 adversarial buffers.
        let mut rng: u64 = 0x5eed_cafe_1225_2026;
        let mut next = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for _ in 0..2_000 {
            let base = corpus[(next() as usize) % corpus.len()];
            let mut buf = if base.is_empty() || (next() & 3) == 0 {
                let len = (next() as usize) % 96;
                (0..len).map(|_| (next() & 0xff) as u8).collect::<Vec<_>>()
            } else {
                base.to_vec()
            };
            let flips = 1 + ((next() as usize) % 6);
            if !buf.is_empty() {
                for _ in 0..flips {
                    let idx = (next() as usize) % buf.len();
                    buf[idx] ^= (next() & 0xff) as u8;
                }
            }
            let _ = iter_blob_attrs(&buf);
            let _ = decode_blobmsg_table(&buf);
            let _ = decode_signature(&buf);
            let _ = parse_status_code(&buf);
        }
    }
}

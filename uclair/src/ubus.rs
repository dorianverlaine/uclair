// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🛡️ Security-hardened OpenWrt `/ubus` JSON-RPC 2.0 endpoint.
//!
//! Independently replaces `uhttpd-mod-ubus` in memory-safe Rust so uclair is
//! immune to the class of defects behind `GHSA-788h-w5m4-j5xv` (CVSS 9.8,
//! fixed upstream in `openwrt/uhttpd@93b05e0`):
//! - strict 64 KiB request body ceiling enforced via `Limited` before parsing;
//! - strict `Content-Type: application/json` check on `POST`;
//! - pre-parse zero-allocation JSON nesting depth cap (`MAX_JSON_DEPTH = 16`);
//! - strict batch length cap (`MAX_BATCH_LEN = 64`) and empty-batch rejection;
//! - `list` path count cap (`MAX_LIST_PATHS = 64`), string-only validation, and
//!   first-seen deduplication so repeated paths are queried and emitted once;
//! - incremental serialized response size ceiling (`MAX_RESPONSE_BYTES = 1 MiB`)
//!   enforced both within a single `list` and across an entire batch;
//! - strict 32-hex-char `session_id` validation, safe object/method character
//!   allowlist, and rejection of caller-supplied `ubus_rpc_session` keys;
//! - fail-closed `session.access` ACL verification before every `call`;
//! - bounded concurrency (`Semaphore`) and per-call timeout.

use crate::ubus_wire::{
    InvokeResult, UBUS_STATUS_OK, UBUS_STATUS_TIMEOUT, UbusObjectInfo, UnixUbusClient, WireError,
    ubus_status_message,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

// MARK: - Limits and constants

pub(crate) const DEFAULT_UBUS_SOCKET: &str = "/var/run/ubus/ubus.sock";
pub(crate) const DEFAULT_UBUS_SID: &str = "00000000000000000000000000000000";

/// 🛡️ Maximum accepted HTTP request body size for `POST /ubus` (64 KiB, matching `uhttpd`).
pub(crate) const MAX_UBUS_POST_BYTES: usize = 65_536;
/// 🛡️ Maximum nesting depth allowed in incoming JSON-RPC payloads.
pub(crate) const MAX_JSON_DEPTH: usize = 16;
/// 🛡️ Maximum elements allowed in a single JSON-RPC batch request.
pub(crate) const MAX_BATCH_LEN: usize = 64;
/// 🛡️ Maximum object paths accepted in a single JSON-RPC `list` call.
pub(crate) const MAX_LIST_PATHS: usize = 64;
/// 🛡️ Maximum accumulated JSON response bytes for one `list`, batch, or HTTP response (1 MiB).
pub(crate) const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// 🛡️ Maximum length for ubus object paths and method names.
const MAX_IDENT_LEN: usize = 128;
/// 🛡️ Maximum concurrent in-flight ubus RPCs per listener.
const MAX_CONCURRENT_RPCS: usize = 16;

// JSON-RPC 2.0 error codes + uhttpd's ubus extension codes.
const ERR_PARSE: i32 = -32700;
const ERR_INVALID_REQUEST: i32 = -32600;
const ERR_METHOD_NOT_FOUND: i32 = -32601;
const ERR_INVALID_PARAMS: i32 = -32602;
const ERR_INTERNAL: i32 = -32603;
const ERR_OBJECT_NOT_FOUND: i32 = -32000;
const ERR_ACCESS_DENIED: i32 = -32002;
const ERR_TIMEOUT: i32 = -32003;

fn rpc_error_message(code: i32) -> &'static str {
    match code {
        ERR_PARSE => "Parse error",
        ERR_INVALID_REQUEST => "Invalid request",
        ERR_METHOD_NOT_FOUND => "Method not found",
        ERR_INVALID_PARAMS => "Invalid parameters",
        ERR_INTERNAL => "Internal error",
        ERR_OBJECT_NOT_FOUND => "Object not found",
        ERR_ACCESS_DENIED => "Access denied",
        ERR_TIMEOUT => "ubus request timed out",
        _ => "Internal error",
    }
}

// MARK: - Backend abstraction

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstraction over `ubusd` IPC so unit and adversarial tests can exercise
/// every HTTP/JSON-RPC security rule without a live OpenWrt daemon.
pub(crate) trait UbusBackend: Send + Sync {
    fn lookup<'a>(
        &'a self,
        path: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<UbusObjectInfo>, WireError>>;

    fn invoke<'a>(
        &'a self,
        obj_id: u32,
        method: &'a str,
        args: &'a Map<String, Value>,
    ) -> BoxFuture<'a, Result<InvokeResult, WireError>>;
}

impl UbusBackend for UnixUbusClient {
    fn lookup<'a>(
        &'a self,
        path: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<UbusObjectInfo>, WireError>> {
        Box::pin(self.lookup_on_socket(path))
    }

    fn invoke<'a>(
        &'a self,
        obj_id: u32,
        method: &'a str,
        args: &'a Map<String, Value>,
    ) -> BoxFuture<'a, Result<InvokeResult, WireError>> {
        Box::pin(self.invoke_on_socket(obj_id, method, args))
    }
}

// MARK: - Configuration and handler state

/// ⚙️ Parsed `/ubus` configuration derived from `/etc/config/uhttpd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UbusConfig {
    pub(crate) prefix: String,
    pub(crate) socket_path: String,
    pub(crate) cors: bool,
    pub(crate) noauth: bool,
    pub(crate) timeout: Option<Duration>,
}

/// 🧱 Rendered HTTP response returned to the `hyper` dispatcher.
pub(crate) struct UbusHttpResponse {
    pub(crate) status: StatusCode,
    pub(crate) headers: Vec<(header::HeaderName, HeaderValue)>,
    pub(crate) body: Bytes,
}

/// 🛡️ Shared `/ubus` handler holding backend, timeout, and concurrency permit pool.
pub(crate) struct UbusHandler {
    prefix: String,
    cors: bool,
    noauth: bool,
    timeout: Option<Duration>,
    max_response_bytes: usize,
    backend: Arc<dyn UbusBackend>,
    permits: Arc<Semaphore>,
}

impl UbusHandler {
    pub(crate) fn new(config: UbusConfig) -> Self {
        let backend: Arc<dyn UbusBackend> = Arc::new(UnixUbusClient::new(&config.socket_path));
        Self::with_backend(config, backend, MAX_RESPONSE_BYTES)
    }

    pub(crate) fn with_backend(
        config: UbusConfig,
        backend: Arc<dyn UbusBackend>,
        max_response_bytes: usize,
    ) -> Self {
        let trimmed = config.prefix.trim_end_matches('/');
        let prefix = if trimmed.is_empty() {
            "/ubus".to_string()
        } else {
            trimmed.to_string()
        };
        Self {
            prefix,
            cors: config.cors,
            noauth: config.noauth,
            timeout: config.timeout,
            max_response_bytes,
            backend,
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_RPCS)),
        }
    }

    /// 🔎 Checks whether `path` targets this handler (`<prefix>` or `<prefix>/...`).
    pub(crate) fn match_subpath<'a>(&self, path: &'a str) -> Option<&'a str> {
        let rest = path.strip_prefix(self.prefix.as_str())?;
        if rest.is_empty() || rest.starts_with('/') {
            Some(rest)
        } else {
            None
        }
    }

    /// 🚀 Dispatches one HTTP request targeting `<ubus_prefix>`.
    pub(crate) async fn handle_http(
        &self,
        method: &Method,
        subpath: &str,
        req_headers: &HeaderMap,
        body: &[u8],
    ) -> UbusHttpResponse {
        let mut resp_headers = Vec::new();
        if self.cors {
            append_cors_headers(req_headers, &mut resp_headers);
        }

        match *method {
            Method::OPTIONS => {
                resp_headers.push((
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                ));
                UbusHttpResponse {
                    status: StatusCode::OK,
                    headers: resp_headers,
                    body: Bytes::new(),
                }
            }
            Method::GET => self.handle_get(subpath, resp_headers).await,
            Method::POST => {
                self.handle_post(subpath, req_headers, body, resp_headers)
                    .await
            }
            _ => {
                resp_headers.push((
                    header::ALLOW,
                    HeaderValue::from_static("GET, POST, OPTIONS"),
                ));
                resp_headers.push((
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                ));
                UbusHttpResponse {
                    status: StatusCode::METHOD_NOT_ALLOWED,
                    headers: resp_headers,
                    body: Bytes::from_static(b"405 Method Not Allowed\n"),
                }
            }
        }
    }

    // MARK: - GET routes (`/list`, `/list/<path>`)

    async fn handle_get(
        &self,
        subpath: &str,
        resp_headers: Vec<(header::HeaderName, HeaderValue)>,
    ) -> UbusHttpResponse {
        let lookup_path = if subpath == "/list" {
            None
        } else if let Some(raw_path) = subpath.strip_prefix("/list/") {
            if raw_path.is_empty() {
                None
            } else if is_valid_object_path(raw_path) {
                Some(raw_path)
            } else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    resp_headers,
                    json!({ "code": -22, "message": "Invalid object path" }),
                );
            }
        } else {
            // Note: `GET /ubus/subscribe/<path>` (SSE event streaming) is not
            // yet implemented in uclair and intentionally returns 404.
            return UbusHttpResponse {
                status: StatusCode::NOT_FOUND,
                headers: resp_headers,
                body: Bytes::from_static(b"404 Not Found\n"),
            };
        };

        let Ok(_permit) = self.permits.try_acquire() else {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                resp_headers,
                json!({ "code": ERR_TIMEOUT, "message": "ubus handler busy" }),
            );
        };

        let objects = match self.timed_lookup(lookup_path).await {
            Ok(objs) => objs,
            Err(WireError::Status(code)) => {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    resp_headers,
                    json!({ "code": code, "message": ubus_status_message(code) }),
                );
            }
            Err(_) => {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    resp_headers,
                    json!({ "code": ERR_INTERNAL, "message": "Internal error" }),
                );
            }
        };

        let add_object = lookup_path.is_none();
        match self.build_verbose_list(&objects, add_object, 0) {
            Ok((map, _)) => json_response(StatusCode::OK, resp_headers, Value::Object(map)),
            Err(()) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                resp_headers,
                json!({ "code": -27, "message": "Response too large" }),
            ),
        }
    }

    // MARK: - POST routes (`/`, `/call/<object>`)

    async fn handle_post(
        &self,
        subpath: &str,
        req_headers: &HeaderMap,
        body: &[u8],
        resp_headers: Vec<(header::HeaderName, HeaderValue)>,
    ) -> UbusHttpResponse {
        if !is_json_content_type(req_headers) {
            return UbusHttpResponse {
                status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
                headers: resp_headers,
                body: Bytes::from_static(b"415 Unsupported Media Type\n"),
            };
        }

        if body.len() > MAX_UBUS_POST_BYTES {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                resp_headers,
                json_rpc_error(Value::Null, ERR_INVALID_REQUEST),
            );
        }

        let call_object = if let Some(obj) = subpath.strip_prefix("/call/") {
            if !is_valid_object_path(obj) {
                return json_response(
                    StatusCode::OK,
                    resp_headers,
                    json_rpc_error(Value::Null, ERR_INVALID_PARAMS),
                );
            }
            Some(obj)
        } else if is_legacy_post_subpath(subpath) {
            None
        } else {
            return UbusHttpResponse {
                status: StatusCode::NOT_FOUND,
                headers: resp_headers,
                body: Bytes::from_static(b"404 Not Found\n"),
            };
        };

        // 🛡️ Reject deeply nested JSON bombs before serde_json builds a Value tree.
        if !check_json_depth(body, MAX_JSON_DEPTH) {
            return json_response(
                StatusCode::OK,
                resp_headers,
                json_rpc_error(Value::Null, ERR_PARSE),
            );
        }

        let parsed: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => {
                return json_response(
                    StatusCode::OK,
                    resp_headers,
                    json_rpc_error(Value::Null, ERR_PARSE),
                );
            }
        };

        let Ok(_permit) = self.permits.try_acquire() else {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                resp_headers,
                json_rpc_error(Value::Null, ERR_TIMEOUT),
            );
        };

        if let Some(obj_path) = call_object {
            let sid = extract_bearer_sid(req_headers).unwrap_or(DEFAULT_UBUS_SID);
            let resp = self.handle_modern_call(&parsed, obj_path, sid).await;
            return json_response(StatusCode::OK, resp_headers, resp);
        }

        match parsed {
            Value::Object(obj) => {
                let (resp, _) = self.handle_legacy_object(&obj, 0).await;
                json_response(StatusCode::OK, resp_headers, resp)
            }
            Value::Array(items) => {
                if items.is_empty() || items.len() > MAX_BATCH_LEN {
                    return json_response(
                        StatusCode::OK,
                        resp_headers,
                        json_rpc_error(Value::Null, ERR_INVALID_REQUEST),
                    );
                }
                let mut out = Vec::with_capacity(items.len());
                // Account for '[' + ']' and commas between entries.
                let mut total_bytes = 2usize.saturating_add(items.len().saturating_sub(1));
                for item in items {
                    let (resp, size) = match item {
                        Value::Object(obj) => self.handle_legacy_object(&obj, total_bytes).await,
                        _ => {
                            let err = json_rpc_error(Value::Null, ERR_INVALID_REQUEST);
                            let sz = serialized_len(&err);
                            (err, sz)
                        }
                    };
                    total_bytes = total_bytes.saturating_add(size);
                    if total_bytes > self.max_response_bytes {
                        return json_response(
                            StatusCode::OK,
                            resp_headers,
                            json_rpc_error(Value::Null, ERR_INTERNAL),
                        );
                    }
                    out.push(resp);
                }
                json_response(StatusCode::OK, resp_headers, Value::Array(out))
            }
            _ => json_response(
                StatusCode::OK,
                resp_headers,
                json_rpc_error(Value::Null, ERR_INVALID_REQUEST),
            ),
        }
    }

    // MARK: - JSON-RPC object dispatch

    async fn handle_legacy_object(
        &self,
        obj: &Map<String, Value>,
        used_bytes: usize,
    ) -> (Value, usize) {
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            let err = json_rpc_error(id, ERR_INVALID_REQUEST);
            let len = serialized_len(&err);
            return (err, len);
        }
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            let err = json_rpc_error(id, ERR_INVALID_REQUEST);
            let len = serialized_len(&err);
            return (err, len);
        };

        let resp = match method {
            "list" => self.handle_list(id, obj.get("params"), used_bytes).await,
            "call" => self.handle_legacy_call(id, obj.get("params")).await,
            _ => json_rpc_error(id, ERR_METHOD_NOT_FOUND),
        };
        let len = serialized_len(&resp);
        (resp, len)
    }

    async fn handle_modern_call(&self, value: &Value, obj_path: &str, sid: &str) -> Value {
        let Some(obj) = value.as_object() else {
            return json_rpc_error(Value::Null, ERR_INVALID_REQUEST);
        };
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return json_rpc_error(id, ERR_INVALID_REQUEST);
        }
        let Some(func) = obj.get("method").and_then(Value::as_str) else {
            return json_rpc_error(id, ERR_INVALID_REQUEST);
        };
        let args = match obj.get("params") {
            None => Map::new(),
            Some(Value::Object(m)) => m.clone(),
            Some(_) => return json_rpc_error(id, ERR_INVALID_PARAMS),
        };

        match self.execute_call(sid, obj_path, func, args).await {
            Ok((UBUS_STATUS_OK, Some(data))) => json_rpc_result(id, Value::Object(data)),
            Ok((UBUS_STATUS_OK, None)) => json_rpc_result(id, Value::Null),
            Ok((status, _)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": status,
                    "message": ubus_status_message(status),
                }
            }),
            Err(code) => json_rpc_error(id, code),
        }
    }

    async fn handle_legacy_call(&self, id: Value, params: Option<&Value>) -> Value {
        let Some(arr) = params.and_then(Value::as_array) else {
            return json_rpc_error(id, ERR_INVALID_PARAMS);
        };
        if arr.len() < 3 || arr.len() > 4 {
            return json_rpc_error(id, ERR_INVALID_PARAMS);
        }
        let Some(raw_sid) = arr[0].as_str() else {
            return json_rpc_error(id, ERR_INVALID_PARAMS);
        };
        let sid = if self.noauth && raw_sid.is_empty() {
            DEFAULT_UBUS_SID
        } else {
            raw_sid
        };
        let Some(obj_path) = arr[1].as_str() else {
            return json_rpc_error(id, ERR_INVALID_PARAMS);
        };
        let Some(func) = arr[2].as_str() else {
            return json_rpc_error(id, ERR_INVALID_PARAMS);
        };
        let args = match arr.get(3) {
            Some(Value::Object(m)) => m.clone(),
            _ => return json_rpc_error(id, ERR_INVALID_PARAMS),
        };

        match self.execute_call(sid, obj_path, func, args).await {
            Ok((status, Some(data))) => {
                let mut result = vec![Value::from(status), Value::Object(data)];
                if serialized_len(&result[1]) > self.max_response_bytes {
                    result.clear();
                    return json_rpc_error(id, ERR_INTERNAL);
                }
                json_rpc_result(id, Value::Array(result))
            }
            Ok((status, None)) => json_rpc_result(id, json!([status])),
            Err(code) => json_rpc_error(id, code),
        }
    }

    async fn execute_call(
        &self,
        sid: &str,
        obj_path: &str,
        func: &str,
        mut args: Map<String, Value>,
    ) -> Result<InvokeResult, i32> {
        if !is_valid_sid(sid) || !is_valid_object_path(obj_path) || !is_valid_method_name(func) {
            return Err(ERR_INVALID_PARAMS);
        }
        // 🛡️ Anti-spoofing rule matching `uhttpd/ubus.c`: callers may never
        // pass `ubus_rpc_session` inside the RPC argument table.
        if args.contains_key("ubus_rpc_session") {
            return Err(ERR_INVALID_PARAMS);
        }

        let target_objs = match self.timed_lookup(Some(obj_path)).await {
            Ok(objs) => objs,
            Err(WireError::Status(UBUS_STATUS_TIMEOUT)) => return Err(ERR_TIMEOUT),
            Err(_) => return Err(ERR_OBJECT_NOT_FOUND),
        };
        let Some(target) = target_objs.iter().find(|o| o.path == obj_path) else {
            return Err(ERR_OBJECT_NOT_FOUND);
        };

        if !self.noauth && !self.check_acl(sid, obj_path, func).await? {
            return Err(ERR_ACCESS_DENIED);
        }

        args.insert(
            "ubus_rpc_session".to_string(),
            Value::String(sid.to_string()),
        );
        match self.timed_invoke(target.id, func, &args).await {
            Ok(reply) => Ok(reply),
            Err(WireError::Status(UBUS_STATUS_TIMEOUT)) => Err(ERR_TIMEOUT),
            Err(_) => Err(ERR_INTERNAL),
        }
    }

    async fn check_acl(&self, sid: &str, obj_path: &str, func: &str) -> Result<bool, i32> {
        let session_objs = match self.timed_lookup(Some("session")).await {
            Ok(objs) => objs,
            Err(WireError::Status(UBUS_STATUS_TIMEOUT)) => return Err(ERR_TIMEOUT),
            Err(_) => return Ok(false),
        };
        let Some(session_obj) = session_objs.iter().find(|o| o.path == "session") else {
            return Ok(false);
        };

        let mut acl_args = Map::with_capacity(3);
        acl_args.insert(
            "ubus_rpc_session".to_string(),
            Value::String(sid.to_string()),
        );
        acl_args.insert("object".to_string(), Value::String(obj_path.to_string()));
        acl_args.insert("function".to_string(), Value::String(func.to_string()));

        match self.timed_invoke(session_obj.id, "access", &acl_args).await {
            Ok((UBUS_STATUS_OK, Some(data))) => {
                Ok(data.get("access").and_then(Value::as_bool).unwrap_or(false))
            }
            Err(WireError::Status(UBUS_STATUS_TIMEOUT)) => Err(ERR_TIMEOUT),
            _ => Ok(false),
        }
    }

    async fn handle_list(&self, id: Value, params: Option<&Value>, used_bytes: usize) -> Value {
        let Some(Value::Array(items)) = params else {
            // Matching `uhttpd/ubus.c`: missing or non-array params list all object paths.
            let objects = match self.timed_lookup(None).await {
                Ok(objs) => objs,
                Err(WireError::Status(UBUS_STATUS_TIMEOUT)) => {
                    return json_rpc_error(id, ERR_TIMEOUT);
                }
                Err(_) => return json_rpc_error(id, ERR_INTERNAL),
            };
            let mut out = Vec::with_capacity(objects.len());
            let mut bytes = used_bytes.saturating_add(64);
            for obj in objects {
                bytes = bytes.saturating_add(obj.path.len().saturating_add(3));
                if bytes > self.max_response_bytes {
                    return json_rpc_error(id, ERR_INTERNAL);
                }
                out.push(Value::String(obj.path));
            }
            return json_rpc_result(id, Value::Array(out));
        };

        // 🛡️ Defeat `GHSA-788h-w5m4-j5xv`:
        // 1. Cap total requested path entries (`MAX_LIST_PATHS`).
        // 2. Reject any non-string or unsafe path entry with `-32602`.
        // 3. Deduplicate paths so repeating one path queries & emits it once.
        if items.len() > MAX_LIST_PATHS {
            return json_rpc_error(id, ERR_INVALID_PARAMS);
        }

        let mut seen = HashSet::with_capacity(items.len());
        let mut unique_paths = Vec::with_capacity(items.len());
        for entry in items {
            let Some(path) = entry.as_str() else {
                return json_rpc_error(id, ERR_INVALID_PARAMS);
            };
            if !is_valid_object_path(path) {
                return json_rpc_error(id, ERR_INVALID_PARAMS);
            }
            if seen.insert(path) {
                unique_paths.push(path);
            }
        }

        let mut result_map = Map::new();
        let mut bytes = used_bytes.saturating_add(64);
        for path in unique_paths {
            let objects = match self.timed_lookup(Some(path)).await {
                Ok(objs) => objs,
                Err(WireError::Status(UBUS_STATUS_TIMEOUT)) => {
                    return json_rpc_error(id, ERR_TIMEOUT);
                }
                Err(WireError::Status(_)) => continue,
                Err(_) => return json_rpc_error(id, ERR_INTERNAL),
            };
            let Ok((partial, new_bytes)) = self.build_verbose_list(&objects, true, bytes) else {
                return json_rpc_error(id, ERR_INTERNAL);
            };
            bytes = new_bytes;
            for (k, v) in partial {
                result_map.insert(k, v);
            }
        }
        json_rpc_result(id, Value::Object(result_map))
    }

    fn build_verbose_list(
        &self,
        objects: &[UbusObjectInfo],
        add_object: bool,
        mut bytes: usize,
    ) -> Result<(Map<String, Value>, usize), ()> {
        let mut out = Map::new();
        for obj in objects {
            let sig_val = Value::Object(obj.signature.clone());
            let entry_bytes = serialized_len(&sig_val).saturating_add(obj.path.len() + 4);
            bytes = bytes.saturating_add(entry_bytes);
            if bytes > self.max_response_bytes {
                return Err(());
            }
            if add_object {
                out.insert(obj.path.clone(), sig_val);
            } else {
                for (method_name, method_sig) in &obj.signature {
                    out.insert(method_name.clone(), method_sig.clone());
                }
            }
        }
        Ok((out, bytes))
    }

    async fn timed_lookup(&self, path: Option<&str>) -> Result<Vec<UbusObjectInfo>, WireError> {
        match self.timeout {
            Some(limit) => tokio::time::timeout(limit, self.backend.lookup(path))
                .await
                .map_err(|_| WireError::Status(UBUS_STATUS_TIMEOUT))?,
            None => self.backend.lookup(path).await,
        }
    }

    async fn timed_invoke(
        &self,
        obj_id: u32,
        method: &str,
        args: &Map<String, Value>,
    ) -> Result<InvokeResult, WireError> {
        match self.timeout {
            Some(limit) => tokio::time::timeout(limit, self.backend.invoke(obj_id, method, args))
                .await
                .map_err(|_| WireError::Status(UBUS_STATUS_TIMEOUT))?,
            None => self.backend.invoke(obj_id, method, args).await,
        }
    }
}

// MARK: - Helpers and validation

fn json_rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn json_rpc_error(id: Value, code: i32) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": rpc_error_message(code),
        }
    })
}

fn serialized_len(value: &Value) -> usize {
    serde_json::to_vec(value)
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
}

fn json_response(
    status: StatusCode,
    mut headers: Vec<(header::HeaderName, HeaderValue)>,
    value: Value,
) -> UbusHttpResponse {
    headers.push((
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    ));
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| {
        br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Internal error"}}"#
            .to_vec()
    });
    UbusHttpResponse {
        status,
        headers,
        body: Bytes::from(body),
    }
}

/// Zero-allocation byte scanner rejecting JSON payloads nested deeper than `max_depth`.
fn check_json_depth(input: &[u8], max_depth: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in input {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return false;
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    true
}

/// Allows legacy `POST /ubus` requests with LuCI's `rpc.js` diagnostic label
/// suffix (`/<obj>.<method>[;<obj>.<method>...]`, or `//...` when `env.ubuspath`
/// ends with `/`) while keeping nested/traversal paths and `/list` rejected.
fn is_legacy_post_subpath(subpath: &str) -> bool {
    if subpath.is_empty() || subpath == "/" {
        return true;
    }
    let Some(rest) = subpath.strip_prefix('/') else {
        return false;
    };
    let label = rest.strip_prefix('/').unwrap_or(rest);
    if label.is_empty() || label == "list" || label.contains("..") {
        return false;
    }
    label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b';' | b':' | b'*'))
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mime = raw.split(';').next().unwrap_or("").trim();
    mime.eq_ignore_ascii_case("application/json")
}

fn extract_bearer_sid(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(token.trim())
    } else {
        None
    }
}

/// Strict 32 ASCII hex character validation matching OpenWrt `rpcd` session IDs.
pub(crate) fn is_valid_sid(sid: &str) -> bool {
    sid.len() == 32 && sid.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Safe ubus object path allowlist (`[A-Za-z0-9._-:/]`, no `..` traversal).
pub(crate) fn is_valid_object_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_IDENT_LEN
        && !path.contains("..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
}

/// Safe ubus method name allowlist (`[A-Za-z0-9._-:]`).
pub(crate) fn is_valid_method_name(method: &str) -> bool {
    !method.is_empty()
        && method.len() <= MAX_IDENT_LEN
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

fn append_cors_headers(req: &HeaderMap, out: &mut Vec<(header::HeaderName, HeaderValue)>) {
    let Some(origin) = req.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return;
    };
    if origin.is_empty()
        || origin
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return;
    }
    if let Some(req_method) = req
        .get(header::ACCESS_CONTROL_REQUEST_METHOD)
        .and_then(|v| v.to_str().ok())
        && !matches!(req_method, "GET" | "POST" | "OPTIONS")
    {
        return;
    }
    let Ok(origin_val) = HeaderValue::from_str(origin) else {
        return;
    };
    out.push((header::ACCESS_CONTROL_ALLOW_ORIGIN, origin_val));
    if let Some(req_headers) = req
        .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
        .and_then(|v| v.to_str().ok())
        && req_headers
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b',' | b' '))
        && let Ok(val) = HeaderValue::from_str(req_headers)
    {
        out.push((header::ACCESS_CONTROL_ALLOW_HEADERS, val));
    }
    out.push((
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    ));
    out.push((
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type RecordedCall = (u32, String, Map<String, Value>);

    struct MockUbus {
        objects: Vec<UbusObjectInfo>,
        lookup_calls: AtomicUsize,
        invoke_calls: Mutex<Vec<RecordedCall>>,
        allow_acl: bool,
        sleep_ms: u64,
    }

    impl MockUbus {
        fn new(objects: Vec<UbusObjectInfo>, allow_acl: bool) -> Self {
            Self {
                objects,
                lookup_calls: AtomicUsize::new(0),
                invoke_calls: Mutex::new(Vec::new()),
                allow_acl,
                sleep_ms: 0,
            }
        }
    }

    impl UbusBackend for MockUbus {
        fn lookup<'a>(
            &'a self,
            path: Option<&'a str>,
        ) -> BoxFuture<'a, Result<Vec<UbusObjectInfo>, WireError>> {
            Box::pin(async move {
                self.lookup_calls.fetch_add(1, Ordering::Relaxed);
                if self.sleep_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(self.sleep_ms)).await;
                }
                match path {
                    None => Ok(self.objects.clone()),
                    Some(p) => Ok(self
                        .objects
                        .iter()
                        .filter(|o| o.path == p)
                        .cloned()
                        .collect()),
                }
            })
        }

        fn invoke<'a>(
            &'a self,
            obj_id: u32,
            method: &'a str,
            args: &'a Map<String, Value>,
        ) -> BoxFuture<'a, Result<InvokeResult, WireError>> {
            Box::pin(async move {
                if self.sleep_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(self.sleep_ms)).await;
                }
                self.invoke_calls
                    .lock()
                    .unwrap()
                    .push((obj_id, method.to_string(), args.clone()));
                if obj_id == 1 && method == "access" {
                    let mut m = Map::new();
                    m.insert("access".into(), Value::Bool(self.allow_acl));
                    return Ok((UBUS_STATUS_OK, Some(m)));
                }
                let mut m = Map::new();
                m.insert("echo".into(), Value::Object(args.clone()));
                Ok((UBUS_STATUS_OK, Some(m)))
            })
        }
    }

    fn json_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        h
    }

    fn sample_objects() -> Vec<UbusObjectInfo> {
        let mut sys_sig = Map::new();
        sys_sig.insert("board".into(), json!({}));
        sys_sig.insert("info".into(), json!({ "detail": "boolean" }));
        vec![
            UbusObjectInfo {
                id: 1,
                path: "session".into(),
                signature: Map::new(),
            },
            UbusObjectInfo {
                id: 2,
                path: "system".into(),
                signature: sys_sig,
            },
        ]
    }

    fn make_handler(mock: Arc<MockUbus>, max_resp: usize, timeout_ms: u64) -> UbusHandler {
        UbusHandler::with_backend(
            UbusConfig {
                prefix: "/ubus".into(),
                socket_path: "/nonexistent".into(),
                cors: true,
                noauth: false,
                timeout: Some(Duration::from_millis(timeout_ms)),
            },
            mock,
            max_resp,
        )
    }

    #[test]
    fn match_subpath_never_matches_sibling_prefix() {
        let handler = make_handler(Arc::new(MockUbus::new(vec![], true)), 1024, 500);
        assert_eq!(handler.match_subpath("/ubus"), Some(""));
        assert_eq!(handler.match_subpath("/ubus/"), Some("/"));
        assert_eq!(handler.match_subpath("/ubus/list"), Some("/list"));
        assert_eq!(handler.match_subpath("/ubusfoo"), None);
    }

    #[tokio::test]
    async fn legacy_post_accepts_luci_rpc_label_subpaths_and_rejects_nested() {
        let handler = make_handler(Arc::new(MockUbus::new(vec![], true)), 1024, 500);
        let body = br#"[{"jsonrpc":"2.0","id":1,"method":"list"}]"#;

        for ok_subpath in [
            "",
            "/",
            "/system.info",
            "//system.info;luci.getMountPoints;luci-rpc.getNetworkDevices",
            "//hostapd.phy0-ap0.get_clients;system.board",
        ] {
            let resp = handler
                .handle_http(&Method::POST, ok_subpath, &json_headers(), body)
                .await;
            assert_eq!(
                resp.status,
                StatusCode::OK,
                "expected 200 for {ok_subpath:?}"
            );
        }

        for bad_subpath in ["/list", "/unknown/nested", "/..", "//a/b"] {
            let resp = handler
                .handle_http(&Method::POST, bad_subpath, &json_headers(), body)
                .await;
            assert_eq!(
                resp.status,
                StatusCode::NOT_FOUND,
                "expected 404 for {bad_subpath:?}"
            );
        }
    }

    #[tokio::test]
    async fn ghsa_788h_duplicate_list_paths_are_deduplicated() {
        let mock = Arc::new(MockUbus::new(sample_objects(), true));
        let handler = make_handler(Arc::clone(&mock), MAX_RESPONSE_BYTES, 1000);
        let dup_paths: Vec<&str> = std::iter::repeat_n("system", 64).collect();
        let req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "list",
            "params": dup_paths,
        }))
        .unwrap();

        let resp = handler
            .handle_http(&Method::POST, "", &json_headers(), &req)
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(mock.lookup_calls.load(Ordering::Relaxed), 1);
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert!(v["result"]["system"]["board"].is_object());
    }

    #[tokio::test]
    async fn list_rejects_too_many_paths_and_non_string_entries() {
        let mock = Arc::new(MockUbus::new(sample_objects(), true));
        let handler = make_handler(Arc::clone(&mock), MAX_RESPONSE_BYTES, 1000);

        let too_many: Vec<String> = (0..=MAX_LIST_PATHS).map(|i| format!("obj{i}")).collect();
        let req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "list",
            "params": too_many,
        }))
        .unwrap();
        let resp = handler
            .handle_http(&Method::POST, "", &json_headers(), &req)
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"]["code"], ERR_INVALID_PARAMS);

        let bad_type = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "list",
            "params": ["system", 123],
        }))
        .unwrap();
        let resp = handler
            .handle_http(&Method::POST, "", &json_headers(), &bad_type)
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"]["code"], ERR_INVALID_PARAMS);
    }

    #[tokio::test]
    async fn list_without_params_returns_array_and_enforces_response_ceiling() {
        let mock = Arc::new(MockUbus::new(sample_objects(), true));
        let handler = make_handler(Arc::clone(&mock), MAX_RESPONSE_BYTES, 1000);
        let req = br#"{"jsonrpc":"2.0","id":1,"method":"list"}"#;
        let resp = handler
            .handle_http(&Method::POST, "", &json_headers(), req)
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["result"], json!(["session", "system"]));

        // Enforce tight response cap and assert fail-closed -32603.
        let tiny_handler = make_handler(Arc::clone(&mock), 32, 1000);
        let resp = tiny_handler
            .handle_http(&Method::POST, "", &json_headers(), req)
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"]["code"], ERR_INTERNAL);
    }

    #[tokio::test]
    async fn call_enforces_acl_and_rejects_spoofed_session_key() {
        let sid = "0123456789abcdef0123456789abcdef";

        // Denied ACL returns -32002 and never invokes target object.
        let deny_mock = Arc::new(MockUbus::new(sample_objects(), false));
        let deny_handler = make_handler(Arc::clone(&deny_mock), MAX_RESPONSE_BYTES, 1000);
        let req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "call",
            "params": [sid, "system", "board", {}],
        }))
        .unwrap();
        let resp = deny_handler
            .handle_http(&Method::POST, "", &json_headers(), &req)
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"]["code"], ERR_ACCESS_DENIED);
        assert_eq!(deny_mock.invoke_calls.lock().unwrap().len(), 1); // Only session.access ran.

        // Allowed ACL injects ubus_rpc_session and returns legacy [0, data].
        let allow_mock = Arc::new(MockUbus::new(sample_objects(), true));
        let allow_handler = make_handler(Arc::clone(&allow_mock), MAX_RESPONSE_BYTES, 1000);
        let resp = allow_handler
            .handle_http(&Method::POST, "", &json_headers(), &req)
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["result"][0], 0);
        assert_eq!(v["result"][1]["echo"]["ubus_rpc_session"], sid);

        // Caller trying to spoof ubus_rpc_session inside args is rejected with -32602.
        let spoof_req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "call",
            "params": [sid, "system", "board", { "ubus_rpc_session": DEFAULT_UBUS_SID }],
        }))
        .unwrap();
        let resp = allow_handler
            .handle_http(&Method::POST, "", &json_headers(), &spoof_req)
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"]["code"], ERR_INVALID_PARAMS);

        // Invalid session ID format is rejected before lookup.
        let bad_sid_req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "call",
            "params": ["not-hex", "system", "board", {}],
        }))
        .unwrap();
        let resp = allow_handler
            .handle_http(&Method::POST, "", &json_headers(), &bad_sid_req)
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"]["code"], ERR_INVALID_PARAMS);
    }

    #[tokio::test]
    async fn enforces_content_type_depth_batch_and_timeout_bounds() {
        let mock = Arc::new(MockUbus::new(sample_objects(), true));
        let handler = make_handler(Arc::clone(&mock), MAX_RESPONSE_BYTES, 1000);

        // Missing Content-Type -> 415.
        let resp = handler
            .handle_http(&Method::POST, "", &HeaderMap::new(), b"{}")
            .await;
        assert_eq!(resp.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // Deeply nested JSON -> -32700 Parse error.
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        let resp = handler
            .handle_http(&Method::POST, "", &json_headers(), deep.as_bytes())
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"]["code"], ERR_PARSE);

        // Empty batch -> -32600.
        let resp = handler
            .handle_http(&Method::POST, "", &json_headers(), b"[]")
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"]["code"], ERR_INVALID_REQUEST);

        // Oversized batch -> -32600.
        let big_batch: Vec<Value> = (0..=MAX_BATCH_LEN)
            .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "list"}))
            .collect();
        let body = serde_json::to_vec(&big_batch).unwrap();
        let resp = handler
            .handle_http(&Method::POST, "", &json_headers(), &body)
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"]["code"], ERR_INVALID_REQUEST);

        // Timeout returns -32003.
        let mut slow_mock = MockUbus::new(sample_objects(), true);
        slow_mock.sleep_ms = 200;
        let slow_handler = make_handler(Arc::new(slow_mock), MAX_RESPONSE_BYTES, 30);
        let resp = slow_handler
            .handle_http(
                &Method::POST,
                "",
                &json_headers(),
                br#"{"jsonrpc":"2.0","id":9,"method":"list"}"#,
            )
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"]["code"], ERR_TIMEOUT);
    }

    #[tokio::test]
    async fn modern_call_and_get_list_and_cors_preflight() {
        let mock = Arc::new(MockUbus::new(sample_objects(), true));
        let handler = make_handler(Arc::clone(&mock), MAX_RESPONSE_BYTES, 1000);

        let mut headers = json_headers();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer 0123456789abcdef0123456789abcdef"),
        );
        let resp = handler
            .handle_http(
                &Method::POST,
                "/call/system",
                &headers,
                br#"{"jsonrpc":"2.0","id":1,"method":"board","params":{"a":1}}"#,
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["result"]["echo"]["a"], 1);

        let resp = handler
            .handle_http(&Method::GET, "/list/system", &HeaderMap::new(), b"")
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert!(v["board"].is_object());
        assert_eq!(v["info"]["detail"], "boolean");

        let mut cors_req = HeaderMap::new();
        cors_req.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://router.local"),
        );
        cors_req.insert(
            header::ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("POST"),
        );
        let resp = handler
            .handle_http(&Method::OPTIONS, "", &cors_req, b"")
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        assert!(
            resp.headers
                .iter()
                .any(|(k, v)| k == header::ACCESS_CONTROL_ALLOW_ORIGIN
                    && v == "https://router.local")
        );
    }
}

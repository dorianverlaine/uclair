// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🐚 RFC 3875 CGI/1.1 and OpenWrt `ucode_prefix` request executor.
//!
//! Handles `/cgi-bin/*` (such as LuCI's `cgi-backup`, `cgi-download`,
//! `cgi-upload`, `cgi-exec`, and `/cgi-bin/luci`) with:
//! - lexical + canonical docroot confinement (refusing `..` and symlink escapes);
//! - clean scrubbed child environment (`env_clear()` + RFC 3875 allowlist);
//! - streaming request body to child `stdin`;
//! - bounded CGI header parsing (`Status:`, implicit `302` on `Location:`,
//!   preserved multi-value `Set-Cookie:`);
//! - enforced `script_timeout` with `kill_on_drop(true)` to prevent zombie/hung scripts.

use bytes::Bytes;
use futures_core::Stream;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version, header};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::process::{Child, ChildStdout, Command};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, Sleep};

/// 📏 Hard ceiling on CGI response header block size (64 KiB).
const MAX_CGI_HEADER_BYTES: usize = 64 * 1024;
/// 📏 Default script execution timeout matching OpenWrt `uhttpd` (60s).
pub(crate) const DEFAULT_SCRIPT_TIMEOUT: Duration = Duration::from_secs(60);

/// 🧭 Parsed `ucode_prefix` mapping (`<url_prefix>=<script_path>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UcodePrefix {
    pub(crate) prefix: String,
    pub(crate) script: PathBuf,
}

impl UcodePrefix {
    /// Parses OpenWrt's `list ucode_prefix '/cgi-bin/luci=/usr/share/ucode/luci/uhttpd.uc'`.
    ///
    /// 🛡️ Rejects malformed entries, relative script paths, control bytes, and
    /// `..` segments so `ucode_prefix` cannot escape `docroot`.
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let Some((raw_prefix, raw_script)) = raw.split_once('=') else {
            return Err(format!("invalid `ucode_prefix` `{raw}`: missing `=`"));
        };
        let prefix = raw_prefix.trim().trim_end_matches('/');
        let script = raw_script.trim();
        if prefix.is_empty() || !prefix.starts_with('/') {
            return Err(format!(
                "invalid `ucode_prefix` `{raw}`: URL prefix must start with `/`"
            ));
        }
        if prefix
            .bytes()
            .any(|b| b == 0 || b.is_ascii_control() || b == b'\\')
            || Path::new(prefix)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(format!(
                "invalid `ucode_prefix` `{raw}`: URL prefix contains forbidden characters or `..`"
            ));
        }
        if script.is_empty() || !script.starts_with('/') {
            return Err(format!(
                "invalid `ucode_prefix` `{raw}`: script path must be absolute"
            ));
        }
        if script.bytes().any(|b| b == 0 || b.is_ascii_control())
            || Path::new(script)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(format!(
                "invalid `ucode_prefix` `{raw}`: script path contains forbidden characters or `..`"
            ));
        }
        Ok(Self {
            prefix: prefix.to_string(),
            script: PathBuf::from(script),
        })
    }
}

/// ⚙️ Per-listener CGI / ucode configuration derived from `/etc/config/uhttpd`.
#[derive(Debug, Clone)]
pub(crate) struct CgiConfig {
    pub(crate) docroot: PathBuf,
    pub(crate) cgi_prefix: Option<String>,
    pub(crate) ucode_prefixes: Vec<UcodePrefix>,
    /// `None` disables the script timeout (matching `uhttpd` `script_timeout '0'`).
    pub(crate) script_timeout: Option<Duration>,
}

impl CgiConfig {
    /// 🔎 Checks whether `req_path` matches a configured `ucode_prefix` or `cgi_prefix`.
    pub(crate) fn resolve(&self, req_path: &str) -> Option<ResolvedCgi> {
        // 1. Check explicit `ucode_prefix` entries first (longest prefix wins).
        let mut best_ucode: Option<(&UcodePrefix, &str)> = None;
        for entry in &self.ucode_prefixes {
            if let Some(rest) = match_url_prefix(req_path, &entry.prefix)
                && best_ucode.is_none_or(|(prev, _)| entry.prefix.len() > prev.prefix.len())
            {
                best_ucode = Some((entry, rest));
            }
        }
        if let Some((entry, path_info)) = best_ucode {
            // If `<docroot><prefix>` is an executable CGI script inside docroot
            // (OpenWrt ships `/www/cgi-bin/luci` as an executable ucode script),
            // run it directly as standard CGI; otherwise invoke `/usr/bin/ucode`
            // with our embedded `uhttpd.recv`/`uhttpd.send` bridge on `entry.script`.
            let cgi_fallback = self.docroot.join(entry.prefix.trim_start_matches('/'));
            if let (Ok(canon_root), Ok(canon_fallback)) = (
                std::fs::canonicalize(&self.docroot),
                std::fs::canonicalize(&cgi_fallback),
            ) && canon_fallback.starts_with(&canon_root)
                && is_executable_regular_file(&canon_fallback)
            {
                return Some(ResolvedCgi {
                    kind: CgiKind::Executable(canon_fallback),
                    docroot: canon_root,
                    script_name: entry.prefix.clone(),
                    path_info: path_info.to_string(),
                });
            }
            return Some(ResolvedCgi {
                kind: CgiKind::UcodeBridge(entry.script.clone()),
                docroot: std::fs::canonicalize(&self.docroot)
                    .unwrap_or_else(|_| self.docroot.clone()),
                script_name: entry.prefix.clone(),
                path_info: path_info.to_string(),
            });
        }

        // 2. Check `cgi_prefix` (e.g. `/cgi-bin`).
        let prefix = self.cgi_prefix.as_deref()?.trim_end_matches('/');
        let rest = match_url_prefix(req_path, prefix)?;
        let rest_trimmed = rest.strip_prefix('/')?;
        if rest_trimmed.is_empty() {
            return None;
        }

        // Split `<script_segment>[/<path_info>]` and reject traversal segments.
        let (script_rel, path_info) = match rest_trimmed.find('/') {
            Some(idx) => (&rest_trimmed[..idx], &rest_trimmed[idx..]),
            None => (rest_trimmed, ""),
        };
        if !is_safe_single_segment(script_rel) {
            return None;
        }

        let cgi_dir = self.docroot.join(prefix.trim_start_matches('/'));
        let candidate = cgi_dir.join(script_rel);
        let canonical_dir = std::fs::canonicalize(&cgi_dir).ok()?;
        let canonical_file = std::fs::canonicalize(&candidate).ok()?;
        if !canonical_file.starts_with(&canonical_dir) {
            return None;
        }
        if !is_executable_regular_file(&canonical_file) {
            return None;
        }

        Some(ResolvedCgi {
            kind: CgiKind::Executable(canonical_file),
            docroot: std::fs::canonicalize(&self.docroot).unwrap_or_else(|_| self.docroot.clone()),
            script_name: format!("{prefix}/{script_rel}"),
            path_info: path_info.to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CgiKind {
    Executable(PathBuf),
    UcodeBridge(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedCgi {
    pub(crate) kind: CgiKind,
    pub(crate) docroot: PathBuf,
    pub(crate) script_name: String,
    pub(crate) path_info: String,
}

/// 📏 Default ceiling on streamed CGI request bodies (16 MiB, covering LuCI uploads).
pub(crate) const MAX_CGI_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
/// 📏 Streaming chunk size for CGI `stdout` (16 KiB keeps memory bounded on routers).
const CGI_STREAM_CHUNK_BYTES: usize = 16 * 1024;

/// 📬 Parsed CGI response header block plus a bounded streaming body.
pub(crate) struct CgiResponse {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: CgiBodyStream,
}

/// 🌊 Bounded async stream over a CGI child process's `stdout`.
///
/// Holds the child process (`kill_on_drop(true)`), optional `stdin` writer task,
/// and `max_requests` concurrency permit so disconnecting a client reaps the
/// script and frees its slot immediately without buffering large responses.
pub(crate) struct CgiBodyStream {
    prefix: Option<Bytes>,
    stdout: Option<ChildStdout>,
    child: Option<Child>,
    deadline: Option<Pin<Box<Sleep>>>,
    _permit: Option<OwnedSemaphorePermit>,
    stdin_task: Option<tokio::task::JoinHandle<()>>,
    overflowed: Arc<AtomicBool>,
    done: bool,
}

impl Drop for CgiBodyStream {
    fn drop(&mut self) {
        if let Some(task) = self.stdin_task.take() {
            task.abort();
        }
        // `child` has `kill_on_drop(true)`, so dropping it terminates the script.
        self.stdout.take();
        self.child.take();
    }
}

impl Stream for CgiBodyStream {
    type Item = Result<Frame<Bytes>, std::io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        if this.overflowed.load(Ordering::Acquire) {
            this.done = true;
            this.stdout.take();
            this.child.take();
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CGI request body exceeded size limit",
            ))));
        }
        if let Some(sleep) = &mut this.deadline
            && sleep.as_mut().poll(cx).is_ready()
        {
            this.done = true;
            this.stdout.take();
            this.child.take();
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "CGI script timed out while streaming response",
            ))));
        }
        if let Some(prefix) = this.prefix.take()
            && !prefix.is_empty()
        {
            return Poll::Ready(Some(Ok(Frame::data(prefix))));
        }
        let Some(stdout) = &mut this.stdout else {
            this.done = true;
            return Poll::Ready(None);
        };
        let mut raw = vec![0u8; CGI_STREAM_CHUNK_BYTES];
        let mut buf = ReadBuf::new(&mut raw);
        match Pin::new(stdout).poll_read(cx, &mut buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len();
                if n == 0 {
                    this.done = true;
                    this.stdout.take();
                    this.child.take();
                    Poll::Ready(None)
                } else {
                    raw.truncate(n);
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from(raw)))))
                }
            }
            Poll::Ready(Err(err)) => {
                this.done = true;
                this.stdout.take();
                this.child.take();
                Poll::Ready(Some(Err(err)))
            }
        }
    }
}

/// 🧾 Request metadata passed into CGI execution (streaming body, zero full buffering).
pub(crate) struct CgiRequestMeta<'a, B> {
    pub(crate) method: &'a Method,
    pub(crate) version: Version,
    pub(crate) query: &'a str,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) peer: SocketAddr,
    pub(crate) local: SocketAddr,
    pub(crate) is_tls: bool,
    pub(crate) body: B,
    pub(crate) max_body_bytes: usize,
}

/// 🌉 `ucode` shim supplying `uhttpd.recv` / `uhttpd.send` globals on top of
/// stdin/stdout for `/usr/share/ucode/luci/uhttpd.uc` (auto-detecting `{%`
/// template mode vs raw script mode, and honoring `CONTENT_LENGTH` when set).
const UCODE_UHTTPD_SHIM: &str = r#"
import { stdin, stdout, readfile } from 'fs';
const input_bufsize = 4096;
let input_available = (getenv('CONTENT_LENGTH') != null) ? +getenv('CONTENT_LENGTH') : null;
global.uhttpd = {
    recv: function(len) {
        if (input_available === 0) {
            stdin.close();
            return null;
        }
        let max_len = (input_available != null)
            ? min(input_available, len ?? input_bufsize, input_bufsize)
            : min(len ?? input_bufsize, input_bufsize);
        let chunk = stdin.read(max_len);
        if (chunk == null) {
            input_available = 0;
            stdin.close();
        } else if (input_available != null) {
            input_available -= length(chunk);
        }
        return chunk;
    },
    send: function(data) { return stdout.write(data); },
};
let script = ARGV[0];
let src = readfile(script) ?? '';
let raw_mode = (substr(ltrim(src), 0, 2) != '{%');
let fn = loadfile(script, { raw_mode });
fn();
if (type(global.handle_request) == 'function') {
    global.handle_request(getenv());
}
"#;

/// 🐚 Executes a resolved CGI script or `ucode` bridge, streaming the HTTP
/// request body straight into child `stdin` with backpressure and a cumulative
/// byte limit (never buffering up to 16 MiB per request on small routers).
pub(crate) async fn execute<B>(
    resolved: &ResolvedCgi,
    req: CgiRequestMeta<'_, B>,
    timeout: Option<Duration>,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<CgiResponse, (StatusCode, &'static str)>
where
    B: Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Send + 'static,
{
    let mut cmd = match &resolved.kind {
        CgiKind::Executable(path) => {
            let mut c = Command::new(path);
            if let Some(parent) = path.parent() {
                c.current_dir(parent);
            }
            c
        }
        CgiKind::UcodeBridge(script) => {
            let mut c = Command::new("/usr/bin/ucode");
            c.arg("-e").arg(UCODE_UHTTPD_SHIM).arg(script);
            c
        }
    };

    // 🛡️ Scrub inherited environment and inject only RFC 3875 variables.
    cmd.env_clear();
    cmd.env("GATEWAY_INTERFACE", "CGI/1.1");
    cmd.env(
        "SERVER_SOFTWARE",
        concat!("uclair/", env!("UCLAIR_VERSION")),
    );
    cmd.env("SERVER_PROTOCOL", format_http_version(req.version));
    cmd.env("REQUEST_METHOD", req.method.as_str());
    cmd.env("SCRIPT_NAME", &resolved.script_name);
    cmd.env("DOCUMENT_ROOT", &resolved.docroot);
    let (CgiKind::Executable(path) | CgiKind::UcodeBridge(path)) = &resolved.kind;
    cmd.env("SCRIPT_FILENAME", path);
    if !resolved.path_info.is_empty() {
        cmd.env("PATH_INFO", &resolved.path_info);
    }
    cmd.env("QUERY_STRING", req.query);
    cmd.env("REMOTE_ADDR", req.peer.ip().to_string());
    cmd.env("REMOTE_PORT", req.peer.port().to_string());
    cmd.env("SERVER_PORT", req.local.port().to_string());
    cmd.env(
        "SERVER_NAME",
        req.headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(|h| h.split(':').next())
            .unwrap_or("localhost"),
    );
    cmd.env("REDIRECT_STATUS", "200");
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    if req.is_tls {
        cmd.env("HTTPS", "on");
    }
    if let Some(ct) = req
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    {
        cmd.env("CONTENT_TYPE", ct);
    }
    if let Some(cl) = req
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
    {
        if let Ok(parsed_len) = cl.trim().parse::<usize>()
            && parsed_len > req.max_body_bytes
        {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, "413 Payload Too Large\n"));
        }
        cmd.env("CONTENT_LENGTH", cl);
    }

    // 🧾 Forward request headers as `HTTP_<UPPER_SNAKE>` (RFC 3875 §4.1.18).
    let mut http_env: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for (name, value) in req.headers {
        if *name == header::CONTENT_TYPE || *name == header::CONTENT_LENGTH {
            continue;
        }
        let Ok(val_str) = value.to_str() else {
            continue;
        };
        let env_key = format!(
            "HTTP_{}",
            name.as_str()
                .bytes()
                .map(|b| if b == b'-' {
                    '_'
                } else {
                    (b as char).to_ascii_uppercase()
                })
                .collect::<String>()
        );
        // Cookie headers join with `; `, other repeated headers with `, `.
        let sep = if *name == header::COOKIE { "; " } else { ", " };
        http_env
            .entry(env_key)
            .and_modify(|existing| {
                existing.push_str(sep);
                existing.push_str(val_str);
            })
            .or_insert_with(|| val_str.to_string());
    }
    for (k, v) in http_env {
        cmd.env(k, v);
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "502 Bad Gateway (CGI spawn failed)\n",
        )
    })?;

    let mut child_stdin = child.stdin.take();
    let mut child_stdout = child
        .stdout
        .take()
        .ok_or((StatusCode::BAD_GATEWAY, "502 Bad Gateway\n"))?;

    let mut body = req.body;
    let max_body_bytes = req.max_body_bytes;
    let overflowed = Arc::new(AtomicBool::new(false));
    let overflow_flag = Arc::clone(&overflowed);
    let stdin_task = tokio::spawn(async move {
        let Some(mut stdin) = child_stdin.take() else {
            return;
        };
        let mut written = 0usize;
        while let Some(frame_res) = body.frame().await {
            let Ok(frame) = frame_res else {
                break;
            };
            if let Ok(data) = frame.into_data() {
                if data.is_empty() {
                    continue;
                }
                match written.checked_add(data.len()) {
                    Some(next) if next <= max_body_bytes => written = next,
                    _ => {
                        // 🛡️ Stop feeding the child immediately and signal 413.
                        overflow_flag.store(true, Ordering::Release);
                        drop(stdin);
                        return;
                    }
                }
                if stdin.write_all(&data).await.is_err() {
                    break;
                }
            }
        }
        let _ = stdin.shutdown().await;
    });

    let deadline_at = timeout.map(|limit| Instant::now() + limit);

    // 🌊 Read ONLY the header block (capped at `MAX_CGI_HEADER_BYTES + 4`).
    // Any body bytes that arrived in the same read become the first streamed chunk.
    let mut header_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let (header_end, body_start) = loop {
        if overflowed.load(Ordering::Acquire) {
            stdin_task.abort();
            return Err((StatusCode::PAYLOAD_TOO_LARGE, "413 Payload Too Large\n"));
        }
        if let Some(delim) = find_header_delimiter(&header_buf) {
            break delim;
        }
        if header_buf.len() >= MAX_CGI_HEADER_BYTES + 4 {
            stdin_task.abort();
            return Err((
                StatusCode::BAD_GATEWAY,
                "502 Bad Gateway (CGI headers too large)\n",
            ));
        }
        let read_res = match deadline_at {
            Some(at) => match tokio::time::timeout_at(at, child_stdout.read(&mut chunk)).await {
                Ok(r) => r,
                Err(_) => {
                    stdin_task.abort();
                    return Err((StatusCode::GATEWAY_TIMEOUT, "504 Gateway Timeout (CGI)\n"));
                }
            },
            None => child_stdout.read(&mut chunk).await,
        };
        match read_res {
            Ok(0) => {
                stdin_task.abort();
                if overflowed.load(Ordering::Acquire) {
                    return Err((StatusCode::PAYLOAD_TOO_LARGE, "413 Payload Too Large\n"));
                }
                return Err((
                    StatusCode::BAD_GATEWAY,
                    "502 Bad Gateway (malformed CGI headers)\n",
                ));
            }
            Ok(n) => {
                let keep = n.min((MAX_CGI_HEADER_BYTES + 4).saturating_sub(header_buf.len()));
                header_buf.extend_from_slice(&chunk[..keep]);
            }
            Err(_) => {
                stdin_task.abort();
                if overflowed.load(Ordering::Acquire) {
                    return Err((StatusCode::PAYLOAD_TOO_LARGE, "413 Payload Too Large\n"));
                }
                return Err((StatusCode::BAD_GATEWAY, "502 Bad Gateway\n"));
            }
        }
    };

    let Some((status, headers)) = parse_cgi_headers(&header_buf[..header_end]) else {
        stdin_task.abort();
        return Err((
            StatusCode::BAD_GATEWAY,
            "502 Bad Gateway (malformed CGI headers)\n",
        ));
    };
    let prefix = if body_start < header_buf.len() {
        Some(Bytes::copy_from_slice(&header_buf[body_start..]))
    } else {
        None
    };

    Ok(CgiResponse {
        status,
        headers,
        body: CgiBodyStream {
            prefix,
            stdout: Some(child_stdout),
            child: Some(child),
            deadline: deadline_at.map(|at| Box::pin(tokio::time::sleep_until(at))),
            _permit: permit,
            stdin_task: Some(stdin_task),
            overflowed,
            done: false,
        },
    })
}

/// 🧾 Parses RFC 3875 CGI header lines (`Status:`, implicit `302`, repeated `Set-Cookie:`).
pub(crate) fn parse_cgi_headers(header_bytes: &[u8]) -> Option<(StatusCode, HeaderMap)> {
    if header_bytes.len() > MAX_CGI_HEADER_BYTES {
        return None;
    }

    let header_text = std::str::from_utf8(header_bytes).ok()?;
    let mut status: Option<StatusCode> = None;
    let mut headers = HeaderMap::new();
    let mut has_location = false;

    for line in header_text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let (raw_name, raw_val) = line.split_once(':')?;
        let name_trimmed = raw_name.trim();
        let val_trimmed = raw_val.trim();

        if name_trimmed.eq_ignore_ascii_case("status") {
            let code_str = val_trimmed.split_whitespace().next()?;
            let code = code_str.parse::<u16>().ok()?;
            status = Some(StatusCode::from_u16(code).ok()?);
            continue;
        }

        let header_name = HeaderName::from_bytes(name_trimmed.as_bytes()).ok()?;
        let header_val = HeaderValue::from_str(val_trimmed).ok()?;
        if header_name == header::LOCATION {
            has_location = true;
        }
        headers.append(header_name, header_val);
    }

    let final_status = status.unwrap_or(if has_location {
        StatusCode::FOUND
    } else {
        StatusCode::OK
    });

    Some((final_status, headers))
}

#[cfg(test)]
pub(crate) fn parse_cgi_output(raw: &[u8]) -> Option<(StatusCode, HeaderMap, Bytes)> {
    let (header_end, body_start) = find_header_delimiter(raw)?;
    let (status, headers) = parse_cgi_headers(&raw[..header_end])?;
    Some((status, headers, Bytes::copy_from_slice(&raw[body_start..])))
}

fn find_header_delimiter(raw: &[u8]) -> Option<(usize, usize)> {
    let limit = raw.len().min(MAX_CGI_HEADER_BYTES + 4);
    let slice = &raw[..limit];
    for i in 0..slice.len() {
        if i + 4 <= slice.len() && &slice[i..i + 4] == b"\r\n\r\n" {
            return Some((i, i + 4));
        }
        if i + 2 <= slice.len() && &slice[i..i + 2] == b"\n\n" {
            return Some((i, i + 2));
        }
    }
    None
}

fn match_url_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(prefix)?;
    if rest.is_empty() || rest.starts_with('/') {
        Some(rest)
    } else {
        None
    }
}

fn is_safe_single_segment(seg: &str) -> bool {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\0') {
        return false;
    }
    let mut comps = Path::new(seg).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

fn is_executable_regular_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn format_http_version(version: Version) -> &'static str {
    match version {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        _ => "HTTP/1.1",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ucode_prefix_mapping_and_rejects_traversal() {
        let parsed = UcodePrefix::parse("/cgi-bin/luci=/usr/share/ucode/luci/uhttpd.uc").unwrap();
        assert_eq!(parsed.prefix, "/cgi-bin/luci");
        assert_eq!(
            parsed.script,
            PathBuf::from("/usr/share/ucode/luci/uhttpd.uc")
        );
        assert!(UcodePrefix::parse("relative=/foo").is_err());
        assert!(UcodePrefix::parse("/cgi-bin/luci").is_err());
        assert!(UcodePrefix::parse("/../evil.sh=/usr/bin/a.uc").is_err());
        assert!(UcodePrefix::parse("/cgi-bin/luci=relative.uc").is_err());
        assert!(UcodePrefix::parse("/cgi-bin/luci=/tmp/../a.uc").is_err());
    }

    async fn collect_cgi_body(body: CgiBodyStream) -> Vec<u8> {
        use http_body_util::{BodyExt, StreamBody};
        StreamBody::new(body)
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec()
    }

    #[test]
    fn parses_cgi_headers_status_location_and_multi_cookies() {
        let raw = b"Status: 201 Created\r\nContent-Type: text/plain\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nhello";
        let (status, headers, body) = parse_cgi_output(raw).unwrap();
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "text/plain");
        let cookies: Vec<&str> = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies, vec!["a=1", "b=2"]);
        assert_eq!(&body[..], b"hello");

        let (redir_status, redir_headers, _) =
            parse_cgi_output(b"Location: /cgi-bin/luci\n\n").unwrap();
        assert_eq!(redir_status, StatusCode::FOUND);
        assert_eq!(
            redir_headers.get(header::LOCATION).unwrap(),
            "/cgi-bin/luci"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn executes_cgi_script_with_env_body_and_path_info() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("uclair-cgi-test-{}", std::process::id()));
        let cgi_dir = dir.join("cgi-bin");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&cgi_dir).unwrap();

        let script = cgi_dir.join("echo.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf 'Content-Type: text/plain\\r\\n\\r\\n'\nprintf 'M=%s Q=%s P=%s H=%s B=' \"$REQUEST_METHOD\" \"$QUERY_STRING\" \"$PATH_INFO\" \"$HTTP_X_CUSTOM\"\ncat\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let cfg = CgiConfig {
            docroot: dir.clone(),
            cgi_prefix: Some("/cgi-bin".to_string()),
            ucode_prefixes: Vec::new(),
            script_timeout: Some(Duration::from_secs(5)),
        };

        // Path traversal must be rejected.
        assert!(cfg.resolve("/cgi-bin/../etc/passwd").is_none());

        let resolved = cfg.resolve("/cgi-bin/echo.sh/extra/path").unwrap();
        assert_eq!(resolved.script_name, "/cgi-bin/echo.sh");
        assert_eq!(resolved.path_info, "/extra/path");

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-custom"),
            HeaderValue::from_static("ok"),
        );
        headers.insert(header::HOST, HeaderValue::from_static("router.lan:80"));

        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let permit = std::sync::Arc::clone(&sem).try_acquire_owned().unwrap();

        let resp = execute(
            &resolved,
            CgiRequestMeta {
                method: &Method::POST,
                version: Version::HTTP_11,
                query: "a=1&b=2",
                headers: &headers,
                peer: "192.168.1.50:54321".parse().unwrap(),
                local: "192.168.1.1:80".parse().unwrap(),
                is_tls: false,
                body: http_body_util::Full::new(Bytes::from_static(b"payload-123")),
                max_body_bytes: MAX_CGI_REQUEST_BODY_BYTES,
            },
            cfg.script_timeout,
            Some(permit),
        )
        .await
        .unwrap();

        // Permit must remain held while the streamed CGI body is still open.
        assert_eq!(sem.available_permits(), 0);
        assert_eq!(resp.status, StatusCode::OK);
        let body_bytes = collect_cgi_body(resp.body).await;
        assert_eq!(sem.available_permits(), 1);
        assert_eq!(
            std::str::from_utf8(&body_bytes).unwrap(),
            "M=POST Q=a=1&b=2 P=/extra/path H=ok B=payload-123"
        );

        // Streamed upload exceeding `max_body_bytes` (without Content-Length) must fail closed.
        let overflow_resp = execute(
            &resolved,
            CgiRequestMeta {
                method: &Method::POST,
                version: Version::HTTP_11,
                query: "",
                headers: &headers,
                peer: "192.168.1.50:54321".parse().unwrap(),
                local: "192.168.1.1:80".parse().unwrap(),
                is_tls: false,
                body: http_body_util::Full::new(Bytes::from(vec![b'x'; 256])),
                max_body_bytes: 64,
            },
            cfg.script_timeout,
            None,
        )
        .await;
        match overflow_resp {
            Err((status, _)) => assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE),
            Ok(resp) => {
                use http_body_util::{BodyExt, StreamBody};
                let collected = StreamBody::new(resp.body).collect().await;
                assert!(
                    collected.is_err(),
                    "oversized streamed upload must error before completion"
                );
            }
        }

        // `script_timeout: None` (UCI `script_timeout '0'`) disables timeout.
        let resp_no_timeout = execute(
            &resolved,
            CgiRequestMeta {
                method: &Method::GET,
                version: Version::HTTP_11,
                query: "",
                headers: &headers,
                peer: "192.168.1.50:54321".parse().unwrap(),
                local: "192.168.1.1:80".parse().unwrap(),
                is_tls: false,
                body: http_body_util::Full::new(Bytes::new()),
                max_body_bytes: MAX_CGI_REQUEST_BODY_BYTES,
            },
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(resp_no_timeout.status, StatusCode::OK);
        let _ = collect_cgi_body(resp_no_timeout.body).await;

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn enforces_script_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("uclair-cgi-timeout-{}", std::process::id()));
        let cgi_dir = dir.join("cgi-bin");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&cgi_dir).unwrap();

        let script = cgi_dir.join("slow.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 5\n").unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let cfg = CgiConfig {
            docroot: dir.clone(),
            cgi_prefix: Some("/cgi-bin".to_string()),
            ucode_prefixes: Vec::new(),
            script_timeout: Some(Duration::from_millis(100)),
        };
        let resolved = cfg.resolve("/cgi-bin/slow.sh").unwrap();
        let err = execute(
            &resolved,
            CgiRequestMeta {
                method: &Method::GET,
                version: Version::HTTP_11,
                query: "",
                headers: &HeaderMap::new(),
                peer: "127.0.0.1:12345".parse().unwrap(),
                local: "127.0.0.1:80".parse().unwrap(),
                is_tls: false,
                body: http_body_util::Full::new(Bytes::new()),
                max_body_bytes: MAX_CGI_REQUEST_BODY_BYTES,
            },
            cfg.script_timeout,
            None,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.0, StatusCode::GATEWAY_TIMEOUT);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🚀 `hyper 1.x` (HTTP/1.1 + HTTP/2) + `tokio-rustls` listener and static
//! file request dispatcher.

use crate::certs::{DynamicCertResolver, site_names, validate_tls_certificate_sources};
use crate::cgi::{self, CgiConfig, CgiRequestMeta, MAX_CGI_REQUEST_BODY_BYTES};
use crate::ubus::{MAX_UBUS_POST_BYTES, UbusConfig, UbusHandler};
use crate::uci::ListenerPolicy;
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use std::io::Read as _;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use uclair_core::config::{HandlerConfig, ServerConfig, UclairConfig};
use uclair_static::{
    FileRequest, FileServer, FileServerConfig, NOT_ACCEPTABLE_BODY, ServedResponse,
};
use uclair_tls::manager::TlsManager;

type RespBody = BoxBody<Bytes, std::io::Error>;

/// 🌊 Streams a [`uclair_static::StreamingFile`] in bounded chunks without
/// buffering the entire file in memory.
struct StreamingFileBody {
    file: std::fs::File,
    remaining: u64,
    chunk_size: usize,
}

impl futures_core::Stream for StreamingFileBody {
    type Item = Result<Frame<Bytes>, std::io::Error>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let to_read = (this.remaining as usize).min(this.chunk_size.max(4096));
        let mut buf = vec![0u8; to_read];
        match this.file.read(&mut buf) {
            Ok(0) => {
                this.remaining = 0;
                Poll::Ready(None)
            }
            Ok(n) => {
                buf.truncate(n);
                this.remaining = this.remaining.saturating_sub(n as u64);
                Poll::Ready(Some(Ok(Frame::data(Bytes::from(buf)))))
            }
            Err(err) => {
                this.remaining = 0;
                Poll::Ready(Some(Err(err)))
            }
        }
    }
}

/// Listen backlog matching standard HTTP server defaults.
const LISTEN_BACKLOG: u32 = 1024;

/// 🧱 One bound listener serving `/ubus`, CGI/ucode, and static files.
struct ListenerState {
    file_server: Arc<FileServer>,
    cgi: Option<CgiConfig>,
    ubus: Option<Arc<UbusHandler>>,
    cgi_permits: Option<Arc<Semaphore>>,
    redirect_https_port: Option<u16>,
    rfc1918_filter: bool,
    local_addr: SocketAddr,
    is_tls: bool,
}

/// 🔎 Resolves one configured listen entry (IP literal or hostname like `localhost:8080`).
pub(crate) fn resolve_listen_addresses(raw: &str) -> anyhow::Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = raw
        .to_socket_addrs()
        .map_err(|err| anyhow::anyhow!("🚫 Invalid listen address `{raw}`: {err}"))?
        .collect();
    if addrs.is_empty() {
        anyhow::bail!("🚫 Listen address `{raw}` resolved to no socket addresses");
    }
    Ok(addrs)
}

/// 🛡️ Single shared validation gate invoked by both `uclair validate` and `uclair run`.
///
/// Fails closed instead of silently ignoring unsupported handlers, matchers,
/// non-root routes, empty server lists, or unresolvable listen addresses.
pub(crate) fn validate_compiled_config(config: &UclairConfig) -> anyhow::Result<()> {
    if config.servers.is_empty() {
        anyhow::bail!("🚫 No servers configured");
    }
    validate_tls_certificate_sources(config)?;

    for (idx, server) in config.servers.iter().enumerate() {
        let label = server.name.as_deref().unwrap_or("<unnamed>");
        let addresses = server.listen_addresses(config.global.http_port, config.global.https_port);
        if addresses.is_empty() {
            anyhow::bail!("🚫 Server #{idx} (`{label}`) defines no listen addresses");
        }
        for addr_str in &addresses {
            let _ = resolve_listen_addresses(addr_str)?;
        }

        if server.routes.is_empty() {
            anyhow::bail!("🚫 Server #{idx} (`{label}`) defines no routes");
        }
        let mut saw_file_server = false;
        for (r_idx, route) in server.routes.iter().enumerate() {
            if route.path != "/" && route.path != "/*" {
                anyhow::bail!(
                    "🚫 Server #{idx} (`{label}`) route #{r_idx} uses unsupported path `{}` (uclair only supports `/` or `/*`)",
                    route.path
                );
            }
            if route.methods.is_some() {
                anyhow::bail!(
                    "🚫 Server #{idx} (`{label}`) route #{r_idx} uses unsupported `methods` filter"
                );
            }
            if route.matcher.is_some() {
                anyhow::bail!(
                    "🚫 Server #{idx} (`{label}`) route #{r_idx} uses unsupported `matcher`"
                );
            }
            match &route.handler {
                HandlerConfig::FileServer { .. } => {
                    saw_file_server = true;
                }
                other => {
                    anyhow::bail!(
                        "🚫 Server #{idx} (`{label}`) route #{r_idx} uses unsupported handler `{}`",
                        unsupported_handler_name(other)
                    );
                }
            }
        }
        if !saw_file_server {
            anyhow::bail!("🚫 Server #{idx} (`{label}`) must configure a `file_server` route");
        }
    }
    Ok(())
}

fn unsupported_handler_name(handler: &HandlerConfig) -> &'static str {
    match handler {
        HandlerConfig::FileServer { .. } => "file_server",
        HandlerConfig::AcmeServer(_) => "acme_server",
        HandlerConfig::Templates { .. } => "templates",
        HandlerConfig::ReverseProxy(_) => "reverse_proxy",
        HandlerConfig::CopyResponse { .. } => "copy_response",
        HandlerConfig::CopyResponseHeaders { .. } => "copy_response_headers",
        HandlerConfig::Intercept { .. } => "intercept",
        HandlerConfig::ForwardAuth(_) => "forward_auth",
        HandlerConfig::Jwt(_) => "jwt",
        HandlerConfig::Trace(_) => "trace",
        HandlerConfig::ResponseReplace(_) => "replace",
        HandlerConfig::ResponseStatusReplace(_) => "replace_status",
        HandlerConfig::Redirect { .. } => "redirect",
        HandlerConfig::Rewrite { .. } => "rewrite",
        HandlerConfig::Abort => "abort",
        HandlerConfig::Metrics { .. } => "metrics",
        HandlerConfig::RequestHeaders { .. } => "request_header",
        HandlerConfig::RequestBody { .. } => "request_body",
        HandlerConfig::Respond { .. } => "respond",
        HandlerConfig::Error { .. } => "error",
        HandlerConfig::Headers { .. } => "header",
        HandlerConfig::LogSkip => "log_skip",
        HandlerConfig::Vars { .. } => "vars",
        HandlerConfig::Map(_) => "map",
        HandlerConfig::LogAppend(_) => "log_append",
        HandlerConfig::LogName { .. } => "log_name",
        HandlerConfig::Pipeline { .. } => "route",
        HandlerConfig::FirstMatch { .. } => "first_match",
        HandlerConfig::BasicAuth { .. } => "basic_auth",
        HandlerConfig::RateLimit { .. } => "rate_limit",
        HandlerConfig::HandleErrors { .. } => "handle_errors",
        HandlerConfig::HandlePath { .. } => "handle_path",
        HandlerConfig::Cors { .. } => "cors",
        HandlerConfig::AccessControl(_) => "access_control",
        HandlerConfig::TryFiles { .. } => "try_files",
    }
}

/// 🔌 Binds one TCP socket with `IPV6_V6ONLY = true` on IPv6 listeners so
/// OpenWrt's dual-stack `0.0.0.0:80` + `[::]:80` pair binds cleanly on Linux.
fn bind_tcp_listener(addr: SocketAddr) -> anyhow::Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => {
            let sock = TcpSocket::new_v6()?;
            socket2::SockRef::from(&sock).set_only_v6(true)?;
            sock
        }
    };
    let _ = socket.set_reuseaddr(true);
    socket
        .bind(addr)
        .map_err(|err| anyhow::anyhow!("🚫 Failed to bind `{addr}`: {err}"))?;
    socket
        .listen(LISTEN_BACKLOG)
        .map_err(|err| anyhow::anyhow!("🚫 Failed to listen on `{addr}`: {err}"))
}

/// 🚀 Runs the server on a `current_thread` runtime when `worker_threads <= 1`
/// (ideal for OpenWrt routers) or a bounded multi-thread runtime otherwise.
pub(crate) fn run_server(
    config: UclairConfig,
    cgi_configs: Vec<Option<CgiConfig>>,
    ubus_configs: Vec<Option<UbusConfig>>,
    policies: Vec<ListenerPolicy>,
) -> anyhow::Result<()> {
    validate_compiled_config(&config)?;

    let workers = config.global.worker_threads.unwrap_or(1);
    let runtime = if workers <= 1 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()?
    };

    runtime.block_on(run_async(config, cgi_configs, ubus_configs, policies))
}

async fn run_async(
    config: UclairConfig,
    cgi_configs: Vec<Option<CgiConfig>>,
    ubus_configs: Vec<Option<UbusConfig>>,
    policies: Vec<ListenerPolicy>,
) -> anyhow::Result<()> {
    let tls_manager = Arc::new(TlsManager::new());
    let mut manual_entries = Vec::new();
    for server in &config.servers {
        let Some(tls) = &server.tls else {
            continue;
        };
        let (Some(cert), Some(key)) = (&tls.cert, &tls.key) else {
            continue;
        };
        for name in site_names(server) {
            if name.is_empty() || name == "_" {
                if let Some(default_sni) = tls.default_sni.as_deref().filter(|s| !s.is_empty()) {
                    manual_entries.push((default_sni.to_string(), cert.clone(), key.clone()));
                }
            } else {
                manual_entries.push((name.clone(), cert.clone(), key.clone()));
            }
        }
    }
    if !manual_entries.is_empty() {
        tls_manager
            .refresh_manual_certs(&manual_entries)
            .map_err(|problems| {
                anyhow::anyhow!("🔐 TLS certificate error: {}", problems.join("; "))
            })?;
    }

    let mut handles = Vec::new();
    for (idx, server) in config.servers.iter().enumerate() {
        let file_server = Arc::new(build_file_server(server)?);
        let cgi = cgi_configs.get(idx).cloned().flatten();
        let ubus = ubus_configs
            .get(idx)
            .cloned()
            .flatten()
            .map(|cfg| Arc::new(UbusHandler::new(cfg)));
        let policy = policies.get(idx).cloned().unwrap_or_default();
        let cgi_permits = policy.max_requests.map(|n| Arc::new(Semaphore::new(n)));
        let conn_permits = policy.max_connections.map(|n| Arc::new(Semaphore::new(n)));

        let tls_acceptor = if let Some(tls) = &server.tls {
            let resolver = Arc::new(
                DynamicCertResolver::new(Arc::clone(&tls_manager))
                    .with_default_sni(tls.default_sni.as_deref()),
            );
            let mut tls_cfg = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(resolver);
            tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Some(TlsAcceptor::from(Arc::new(tls_cfg)))
        } else {
            None
        };

        let addresses = server.listen_addresses(config.global.http_port, config.global.https_port);
        for addr_str in addresses {
            for addr in resolve_listen_addresses(&addr_str)? {
                let listener = bind_tcp_listener(addr)?;
                let bound_addr = listener.local_addr().unwrap_or(addr);
                let is_tls = tls_acceptor.is_some();
                let scheme = if is_tls { "https" } else { "http" };
                tracing::info!("🚀 Listening on {scheme}://{bound_addr}");

                let state = Arc::new(ListenerState {
                    file_server: Arc::clone(&file_server),
                    cgi: cgi.clone(),
                    ubus: ubus.clone(),
                    cgi_permits: cgi_permits.clone(),
                    redirect_https_port: if is_tls {
                        None
                    } else {
                        policy.redirect_https_port
                    },
                    rfc1918_filter: policy.rfc1918_filter,
                    local_addr: bound_addr,
                    is_tls,
                });
                let tls_acceptor = tls_acceptor.clone();
                let conn_permits = conn_permits.clone();
                handles.push(tokio::spawn(async move {
                    accept_loop(listener, state, tls_acceptor, conn_permits).await;
                }));
            }
        }
    }

    wait_for_shutdown_signal().await;
    tracing::info!("🛑 Shutdown signal received, stopping listeners");
    for handle in handles {
        handle.abort();
    }
    Ok(())
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<ListenerState>,
    tls_acceptor: Option<TlsAcceptor>,
    conn_permits: Option<Arc<Semaphore>>,
) {
    let tcp_nodelay = std::env::var("UCLAIR_TCP_NODELAY")
        .map(|v| !matches!(v.as_str(), "0" | "false" | "off"))
        .unwrap_or(true);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                tracing::debug!("accept error: {err}");
                continue;
            }
        };
        let conn_permit = match &conn_permits {
            Some(sem) => match Arc::clone(sem).try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    tracing::debug!("dropping connection from {peer}: max_connections reached");
                    drop(stream);
                    continue;
                }
            },
            None => None,
        };
        let conn_local = stream.local_addr().unwrap_or(state.local_addr);
        let _ = stream.set_nodelay(tcp_nodelay);
        let state = Arc::clone(&state);
        let tls_acceptor = tls_acceptor.clone();

        tokio::spawn(async move {
            let _permit = conn_permit;
            let service = service_fn(move |req: Request<Incoming>| {
                let state = Arc::clone(&state);
                async move {
                    Ok::<_, std::convert::Infallible>(
                        handle_request(req, &state, peer, conn_local).await,
                    )
                }
            });
            let builder = AutoBuilder::new(TokioExecutor::new());
            if let Some(acceptor) = tls_acceptor {
                match acceptor.accept(stream).await {
                    Ok(tls_stream) => {
                        let _ = builder
                            .serve_connection(TokioIo::new(tls_stream), service)
                            .await;
                    }
                    Err(err) => {
                        tracing::debug!("TLS handshake failed: {err}");
                    }
                }
            } else {
                let _ = builder
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            }
        });
    }
}

/// Matching `uhttpd/utils.c:uh_addr_rfc1918`: checks RFC1918 IPv4 (including v4-mapped IPv6).
fn is_rfc1918_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| v4.is_private()),
    }
}

/// Builds a `307 Temporary Redirect` Location matching `uhttpd/client.c:tls_redirect_check`.
fn https_redirect_location(host_header: &str, https_port: u16, path_and_query: &str) -> String {
    let host = if let Some(end) = host_header.find(']') {
        &host_header[..=end]
    } else if let Some((h, _)) = host_header.split_once(':') {
        h
    } else {
        host_header
    };
    if https_port == 443 {
        format!("https://{host}{path_and_query}")
    } else {
        format!("https://{host}:{https_port}{path_and_query}")
    }
}

async fn handle_request(
    req: Request<Incoming>,
    state: &ListenerState,
    peer: SocketAddr,
    conn_local: SocketAddr,
) -> Response<RespBody> {
    let mut resp = handle_request_inner(req, state, peer, conn_local).await;
    // Match upstream Pingclair: advertise the bare product name when the
    // response does not already carry an explicit `Server` header.
    if !resp.headers().contains_key(header::SERVER) {
        resp.headers_mut()
            .insert(header::SERVER, HeaderValue::from_static("uclair"));
    }
    resp
}

async fn handle_request_inner(
    req: Request<Incoming>,
    state: &ListenerState,
    peer: SocketAddr,
    conn_local: SocketAddr,
) -> Response<RespBody> {
    // 🛡️ Match `uhttpd/client.c:rfc1918_filter_check`: inspect the accepted
    // socket's real local IP (`conn_local`), NOT the wildcard bind address
    // (`0.0.0.0` / `[::]`), otherwise LAN clients are falsely rejected.
    if state.rfc1918_filter && is_rfc1918_ip(peer.ip()) && !is_rfc1918_ip(conn_local.ip()) {
        return text_response(
            StatusCode::FORBIDDEN,
            "Rejected request from RFC1918 IP to public server address\n",
        );
    }

    // 🔐 Match `uhttpd/client.c:tls_redirect_check` (`307 Temporary Redirect`).
    if !state.is_tls
        && let Some(https_port) = state.redirect_https_port
        && let Some(host) = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
    {
        let target = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let location = https_redirect_location(host, https_port, target);
        if let Ok(val) = HeaderValue::from_str(&location) {
            return Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(header::LOCATION, val)
                .header(header::CONTENT_LENGTH, 0)
                .body(empty_body())
                .unwrap_or_else(|_| {
                    text_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "500 Internal Server Error\n",
                    )
                });
        }
    }

    let method = req.method().clone();
    let version = req.version();
    let is_head = method == Method::HEAD;

    // 🛡️ Dispatch hardened `/ubus` JSON-RPC requests before CGI and static files.
    if let Some(ubus) = &state.ubus
        && let Some(subpath) = ubus.match_subpath(req.uri().path())
    {
        let subpath = subpath.to_string();
        let headers = req.headers().clone();
        let body = if method == Method::POST {
            match Limited::new(req.into_body(), MAX_UBUS_POST_BYTES)
                .collect()
                .await
            {
                Ok(c) => c.to_bytes(),
                Err(_) => {
                    return text_response(StatusCode::PAYLOAD_TOO_LARGE, "413 Payload Too Large\n");
                }
            }
        } else {
            Bytes::new()
        };
        let resp = ubus.handle_http(&method, &subpath, &headers, &body).await;
        let mut builder = Response::builder().status(resp.status);
        for (name, val) in &resp.headers {
            builder = builder.header(name, val);
        }
        builder = builder.header(header::CONTENT_LENGTH, resp.body.len());
        let resp_body = if is_head {
            empty_body()
        } else {
            full_body(resp.body)
        };
        return builder.body(resp_body).unwrap_or_else(|_| {
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "500 Internal Server Error\n",
            )
        });
    }

    // 🐚 Dispatch CGI / ucode requests when the path matches `cgi_prefix` or `ucode_prefix`.
    if let Some(cgi_cfg) = &state.cgi
        && let Some(resolved) = cgi_cfg.resolve(req.uri().path())
    {
        let query = req.uri().query().unwrap_or("").to_string();
        let headers = req.headers().clone();
        if headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            .is_some_and(|cl| cl > MAX_CGI_REQUEST_BODY_BYTES)
        {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE, "413 Payload Too Large\n");
        }

        // 🛡️ Queue excess CGI/ucode requests up to a bounded wait instead of
        // immediately failing parallel LuCI RPCs with 503 when `max_requests`
        // (stock OpenWrt default: 3) is saturated, matching `uhttpd`'s queue.
        let cgi_permit = match &state.cgi_permits {
            Some(sem) => {
                let queue_timeout = cgi_cfg
                    .script_timeout
                    .unwrap_or(std::time::Duration::from_secs(30))
                    .min(std::time::Duration::from_secs(30));
                match tokio::time::timeout(queue_timeout, Arc::clone(sem).acquire_owned()).await {
                    Ok(Ok(permit)) => Some(permit),
                    Ok(Err(_)) | Err(_) => {
                        return text_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "503 Service Unavailable (max_requests reached)\n",
                        );
                    }
                }
            }
            None => None,
        };

        let meta = CgiRequestMeta {
            method: &method,
            version,
            query: &query,
            headers: &headers,
            peer,
            local: conn_local,
            is_tls: state.is_tls,
            body: req.into_body(),
            max_body_bytes: MAX_CGI_REQUEST_BODY_BYTES,
        };
        return match cgi::execute(&resolved, meta, cgi_cfg.script_timeout, cgi_permit).await {
            Ok(resp) => {
                let mut builder = Response::builder().status(resp.status);
                for (name, val) in &resp.headers {
                    builder = builder.header(name, val);
                }
                let body = if is_head {
                    drop(resp.body);
                    empty_body()
                } else {
                    BoxBody::new(StreamBody::new(resp.body))
                };
                builder
                    .body(body)
                    .unwrap_or_else(|_| text_response(StatusCode::BAD_GATEWAY, "502 Bad Gateway\n"))
            }
            Err((status, msg)) => text_response(status, msg),
        };
    }

    let uri = req.uri();
    let path = uri.path();
    let original_uri = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or(path);
    let accept_encoding = req
        .headers()
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok());

    let file_req = FileRequest::new(&method, req.headers());

    match state
        .file_server
        .serve_auto(path, original_uri, file_req, accept_encoding)
        .await
    {
        Ok(Some(ServedResponse::Buffered(file))) => {
            let mut builder = Response::builder()
                .status(file.status)
                .header(header::CONTENT_TYPE, file.content_type)
                .header(header::CONTENT_LENGTH, file.content_length)
                .header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Some(lm) = file.last_modified {
                builder = builder.header(header::LAST_MODIFIED, lm);
            }
            if let Some(etag) = file.etag {
                builder = builder.header(header::ETAG, etag);
            }
            if let Some(range) = file.content_range {
                builder = builder.header(header::CONTENT_RANGE, range);
            }
            if let Some(enc) = file.content_encoding {
                builder = builder.header(header::CONTENT_ENCODING, enc);
            }
            if file.vary_accept_encoding {
                builder = builder.header(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            }
            let body = if is_head {
                empty_body()
            } else {
                full_body(file.content)
            };
            builder.body(body).unwrap_or_else(|_| {
                text_response(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n")
            })
        }
        Ok(Some(ServedResponse::Stream(stream))) => {
            let mut builder = Response::builder()
                .status(stream.status)
                .header(header::CONTENT_TYPE, stream.content_type)
                .header(header::CONTENT_LENGTH, stream.content_length)
                .header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Some(lm) = stream.last_modified {
                builder = builder.header(header::LAST_MODIFIED, lm);
            }
            if let Some(etag) = stream.etag {
                builder = builder.header(header::ETAG, etag);
            }
            if let Some(range) = stream.content_range {
                builder = builder.header(header::CONTENT_RANGE, range);
            }
            if let Some(enc) = stream.content_encoding {
                builder = builder.header(header::CONTENT_ENCODING, enc);
            }
            if stream.vary_accept_encoding {
                builder = builder.header(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            }
            let body = if is_head {
                empty_body()
            } else {
                BoxBody::new(StreamBody::new(StreamingFileBody {
                    file: stream.file,
                    remaining: stream.body_len,
                    chunk_size: stream.chunk_size,
                }))
            };
            builder.body(body).unwrap_or_else(|_| {
                text_response(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n")
            })
        }
        Ok(Some(ServedResponse::Redirect(location))) => Response::builder()
            .status(StatusCode::PERMANENT_REDIRECT)
            .header(header::LOCATION, location)
            .body(empty_body())
            .unwrap_or_else(|_| {
                text_response(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n")
            }),
        Ok(Some(ServedResponse::NotModified(nm))) => {
            let mut builder = Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(header::ETAG, nm.etag);
            if let Some(lm) = nm.last_modified {
                builder = builder.header(header::LAST_MODIFIED, lm);
            }
            if nm.vary_accept_encoding {
                builder = builder.header(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            }
            builder.body(empty_body()).unwrap_or_else(|_| {
                text_response(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n")
            })
        }
        Ok(Some(ServedResponse::PreconditionFailed)) => {
            text_response(StatusCode::PRECONDITION_FAILED, "precondition failed\n")
        }
        Ok(Some(ServedResponse::MethodNotAllowed)) => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, HeaderValue::from_static("GET, HEAD"))
            .body(empty_body())
            .unwrap_or_else(|_| text_response(StatusCode::METHOD_NOT_ALLOWED, "")),
        Ok(Some(ServedResponse::NotAcceptable)) => Response::builder()
            .status(StatusCode::NOT_ACCEPTABLE)
            .header(header::VARY, HeaderValue::from_static("Accept"))
            .body(full_body(Bytes::from_static(
                NOT_ACCEPTABLE_BODY.as_bytes(),
            )))
            .unwrap_or_else(|_| text_response(StatusCode::NOT_ACCEPTABLE, NOT_ACCEPTABLE_BODY)),
        Ok(None) => text_response(StatusCode::NOT_FOUND, "404 Not Found\n"),
        Err(err) => {
            tracing::warn!("file server error for {path}: {err}");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "500 Internal Server Error\n",
            )
        }
    }
}

fn build_file_server(server: &ServerConfig) -> anyhow::Result<FileServer> {
    for route in &server.routes {
        if let HandlerConfig::FileServer {
            root,
            index,
            browse,
            browse_limit,
            compress,
            precompressed,
            hide,
            status,
            pass_thru: _,
            canonical_uris,
            etag_file_extensions,
            negotiate,
        } = &route.handler
        {
            return Ok(FileServer::new(
                FileServerConfig::from_handler(
                    root,
                    index,
                    *browse,
                    *browse_limit,
                    *compress,
                    precompressed,
                    hide,
                    *status,
                    *canonical_uris,
                    etag_file_extensions,
                    negotiate,
                )
                .with_site_encode(server),
            ));
        }
    }
    anyhow::bail!("🚫 Server configures no `file_server` route (refusing fallback to `/www`)")
}

fn empty_body() -> RespBody {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed()
}

fn full_body(bytes: Bytes) -> RespBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn text_response(status: StatusCode, body: &'static str) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        )
        .header(header::CONTENT_LENGTH, body.len())
        .body(full_body(Bytes::from_static(body.as_bytes())))
        .expect("static response")
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use uclair_core::config::RouteConfig;

    #[test]
    fn validate_rejects_empty_servers_bad_addr_and_unsupported_handlers() {
        // Empty config
        assert!(validate_compiled_config(&UclairConfig::default()).is_err());

        // Unsupported `respond` handler (H2)
        let respond_cfg = UclairConfig {
            servers: vec![ServerConfig {
                name: Some("_".into()),
                listen: vec!["127.0.0.1:8080".into()],
                routes: vec![RouteConfig {
                    path: "/".into(),
                    handler: HandlerConfig::Respond {
                        status: Some(418),
                        body: None,
                        headers: BTreeMap::new(),
                    },
                    methods: None,
                    matcher: None,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(validate_compiled_config(&respond_cfg).is_err());

        // Non-root `file_server` route (H2)
        let non_root_cfg = UclairConfig {
            servers: vec![ServerConfig {
                name: Some("_".into()),
                listen: vec!["127.0.0.1:8080".into()],
                routes: vec![RouteConfig {
                    path: "/assets/*".into(),
                    handler: HandlerConfig::FileServer {
                        root: "/tmp".into(),
                        index: vec!["index.html".into()],
                        browse: false,
                        browse_limit: None,
                        compress: false,
                        precompressed: Vec::new(),
                        hide: Vec::new(),
                        status: None,
                        pass_thru: false,
                        canonical_uris: true,
                        etag_file_extensions: Vec::new(),
                        negotiate: Default::default(),
                    },
                    methods: None,
                    matcher: None,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(validate_compiled_config(&non_root_cfg).is_err());

        // Invalid listen address (M4)
        let bad_addr_cfg = UclairConfig {
            servers: vec![ServerConfig {
                name: Some("_".into()),
                listen: vec!["not-a-valid-listen-addr".into()],
                routes: vec![RouteConfig {
                    path: "/".into(),
                    handler: HandlerConfig::FileServer {
                        root: "/tmp".into(),
                        index: vec!["index.html".into()],
                        browse: false,
                        browse_limit: None,
                        compress: false,
                        precompressed: Vec::new(),
                        hide: Vec::new(),
                        status: None,
                        pass_thru: false,
                        canonical_uris: true,
                        etag_file_extensions: Vec::new(),
                        negotiate: Default::default(),
                    },
                    methods: None,
                    matcher: None,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(validate_compiled_config(&bad_addr_cfg).is_err());
    }

    #[test]
    fn resolves_hostname_listen_address_and_formats_https_redirect() {
        // L3: hostnames like `localhost:<port>` must resolve cleanly.
        let addrs = resolve_listen_addresses("localhost:38095").unwrap();
        assert!(!addrs.is_empty());
        assert!(addrs.iter().all(|a| a.port() == 38095));

        // M2: HTTPS redirect formatting omits :443 and keeps IPv6 brackets.
        assert_eq!(
            https_redirect_location("router.lan:8080", 443, "/cgi-bin/luci?a=1"),
            "https://router.lan/cgi-bin/luci?a=1"
        );
        assert_eq!(
            https_redirect_location("[::1]:8080", 8443, "/status"),
            "https://[::1]:8443/status"
        );
    }

    #[test]
    fn rfc1918_filter_distinguishes_private_and_public_addresses() {
        assert!(is_rfc1918_ip("192.168.1.10".parse().unwrap()));
        assert!(is_rfc1918_ip("10.0.0.1".parse().unwrap()));
        assert!(is_rfc1918_ip("172.16.5.2".parse().unwrap()));
        assert!(is_rfc1918_ip("::ffff:192.168.1.10".parse().unwrap()));
        assert!(!is_rfc1918_ip("203.0.113.5".parse().unwrap()));
        assert!(!is_rfc1918_ip("127.0.0.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn dual_stack_ipv4_and_ipv6_bind_same_port_without_eaddrinuse() {
        let v4 = bind_tcp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = v4.local_addr().unwrap().port();
        if let Ok(v6) = bind_tcp_listener(SocketAddr::new("::1".parse().unwrap(), port)) {
            assert_eq!(v6.local_addr().unwrap().port(), port);
            drop(v6);
        }
        // Also verify wildcard dual-stack pair using IPV6_V6ONLY=1 when IPv6 is enabled.
        let wild_v4 = bind_tcp_listener("0.0.0.0:0".parse().unwrap()).unwrap();
        let wild_port = wild_v4.local_addr().unwrap().port();
        let wild_v6_addr = SocketAddr::new("::".parse().unwrap(), wild_port);
        match bind_tcp_listener(wild_v6_addr) {
            Ok(wild_v6) => assert_eq!(wild_v6.local_addr().unwrap().port(), wild_port),
            Err(err) => {
                // Only tolerate environments without IPv6; never EADDRINUSE.
                let msg = err.to_string();
                assert!(
                    !msg.contains("Address already in use") && !msg.contains("os error 98"),
                    "H1 regression: dual-stack bind failed with {msg}"
                );
            }
        }
    }

    #[tokio::test]
    async fn handle_request_enforces_redirect_https_and_rfc1918_filter() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Helper: spawn one-shot HTTP/1.1 listener using `handle_request`.
        async fn hit(
            state: Arc<ListenerState>,
            peer: SocketAddr,
            conn_local: SocketAddr,
            req_bytes: &'static [u8],
        ) -> String {
            let listener = bind_tcp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let service = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&state);
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            handle_request(req, &st, peer, conn_local).await,
                        )
                    }
                });
                let _ = AutoBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client.write_all(req_bytes).await.unwrap();
            let mut out = String::new();
            client.read_to_string(&mut out).await.unwrap();
            let _ = srv.await;
            out
        }

        // M2: redirect_https returns 307 preserving path+query and omitting :443.
        let redirect_state = Arc::new(ListenerState {
            file_server: Arc::new(FileServer::serve_dir("/tmp")),
            cgi: None,
            ubus: None,
            cgi_permits: None,
            redirect_https_port: Some(443),
            rfc1918_filter: false,
            local_addr: "127.0.0.1:80".parse().unwrap(),
            is_tls: false,
        });
        let resp = hit(
            redirect_state,
            "127.0.0.1:50000".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            b"GET /cgi-bin/luci?x=1 HTTP/1.1\r\nHost: router.lan:8080\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 307 "), "{resp}");
        assert!(
            resp.to_ascii_lowercase()
                .contains("location: https://router.lan/cgi-bin/luci?x=1"),
            "{resp}"
        );

        // M6: rfc1918_filter returns 403 when peer is RFC1918 and server address is public.
        let filter_state = Arc::new(ListenerState {
            file_server: Arc::new(FileServer::serve_dir("/tmp")),
            cgi: None,
            ubus: None,
            cgi_permits: None,
            redirect_https_port: None,
            rfc1918_filter: true,
            local_addr: "0.0.0.0:80".parse().unwrap(),
            is_tls: false,
        });
        let resp = hit(
            Arc::clone(&filter_state),
            "192.168.1.50:50000".parse().unwrap(),
            "203.0.113.10:80".parse().unwrap(),
            b"GET / HTTP/1.1\r\nHost: router.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403 "), "{resp}");
        assert!(
            resp.to_ascii_lowercase().contains("\r\nserver: uclair\r\n"),
            "{resp}"
        );

        // Wildcard 0.0.0.0 listener must ALLOW RFC1918 peer -> RFC1918 accepted socket.
        let resp = hit(
            filter_state,
            "192.168.1.50:50000".parse().unwrap(),
            "192.168.1.1:80".parse().unwrap(),
            b"GET /nonexistent-lan-check HTTP/1.1\r\nHost: router.lan\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 404 "), "{resp}");
        assert!(
            resp.to_ascii_lowercase().contains("\r\nserver: uclair\r\n"),
            "{resp}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn max_requests_queues_then_times_out_with_503() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!("uclair-cgi-cap-{}", std::process::id()));
        let cgi_dir = dir.join("cgi-bin");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&cgi_dir).unwrap();
        let script = cgi_dir.join("ok.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf 'Content-Type: text/plain\\r\\n\\r\\nok'\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let sem = Arc::new(Semaphore::new(1));
        let state = Arc::new(ListenerState {
            file_server: Arc::new(FileServer::serve_dir(&dir)),
            cgi: Some(CgiConfig {
                docroot: dir.clone(),
                cgi_prefix: Some("/cgi-bin".into()),
                ucode_prefixes: Vec::new(),
                script_timeout: Some(std::time::Duration::from_millis(150)),
            }),
            ubus: None,
            cgi_permits: Some(Arc::clone(&sem)),
            redirect_https_port: None,
            rfc1918_filter: false,
            local_addr: "127.0.0.1:8080".parse().unwrap(),
            is_tls: false,
        });

        let send_one = |st: Arc<ListenerState>| async move {
            let listener = bind_tcp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                let conn_local = stream.local_addr().unwrap_or(st.local_addr);
                let service = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&st);
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            handle_request(req, &st, peer, conn_local).await,
                        )
                    }
                });
                let _ = AutoBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client
                .write_all(
                    b"GET /cgi-bin/ok.sh HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut out = String::new();
            client.read_to_string(&mut out).await.unwrap();
            let _ = srv.await;
            out
        };

        // Case 1: slot freed within queue timeout -> queued request succeeds with 200.
        let queue_state = Arc::new(ListenerState {
            file_server: Arc::clone(&state.file_server),
            cgi: Some(CgiConfig {
                docroot: dir.clone(),
                cgi_prefix: Some("/cgi-bin".into()),
                ucode_prefixes: Vec::new(),
                script_timeout: Some(std::time::Duration::from_secs(5)),
            }),
            ubus: None,
            cgi_permits: Some(Arc::clone(&sem)),
            redirect_https_port: None,
            rfc1918_filter: false,
            local_addr: state.local_addr,
            is_tls: false,
        });
        let held = Arc::clone(&sem).try_acquire_owned().unwrap();
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            drop(held);
        });
        let queued_out = send_one(queue_state).await;
        let _ = releaser.await;
        assert!(queued_out.starts_with("HTTP/1.1 200 "), "{queued_out}");

        // Case 2: slot held past queue timeout -> fails closed with 503.
        let _held = Arc::clone(&sem).try_acquire_owned().unwrap();
        let timeout_out = send_one(Arc::clone(&state)).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(timeout_out.starts_with("HTTP/1.1 503 "), "{timeout_out}");
    }
}

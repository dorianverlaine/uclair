// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🚀 `hyper 1.x` (HTTP/1.1 + HTTP/2) + `tokio-rustls` listener and static
//! file request dispatcher.

use crate::certs::{DynamicCertResolver, site_names, validate_tls_certificate_sources};
use crate::cgi::{self, CgiConfig, CgiRequestMeta};
use crate::ubus::{MAX_UBUS_POST_BYTES, UbusConfig, UbusHandler};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use std::io::Read as _;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::net::TcpListener;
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

/// 📏 Ceiling on buffered CGI request bodies (16 MiB, covering LuCI firmware/backup uploads).
const MAX_CGI_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

/// 🧱 One bound listener serving `/ubus`, CGI/ucode, and static files.
struct ListenerState {
    file_server: Arc<FileServer>,
    cgi: Option<CgiConfig>,
    ubus: Option<Arc<UbusHandler>>,
    local_addr: SocketAddr,
    is_tls: bool,
}

/// 🚀 Runs the server on a `current_thread` runtime when `worker_threads <= 1`
/// (ideal for OpenWrt routers) or a bounded multi-thread runtime otherwise.
pub(crate) fn run_server(
    config: UclairConfig,
    cgi_configs: Vec<Option<CgiConfig>>,
    ubus_configs: Vec<Option<UbusConfig>>,
) -> anyhow::Result<()> {
    validate_tls_certificate_sources(&config)?;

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

    runtime.block_on(run_async(config, cgi_configs, ubus_configs))
}

async fn run_async(
    config: UclairConfig,
    cgi_configs: Vec<Option<CgiConfig>>,
    ubus_configs: Vec<Option<UbusConfig>>,
) -> anyhow::Result<()> {
    if config.servers.is_empty() {
        anyhow::bail!("🚫 No servers configured");
    }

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
        let file_server = Arc::new(build_file_server(server));
        let cgi = cgi_configs.get(idx).cloned().flatten();
        let ubus = ubus_configs
            .get(idx)
            .cloned()
            .flatten()
            .map(|cfg| Arc::new(UbusHandler::new(cfg)));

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
            let addr: SocketAddr = addr_str
                .parse()
                .map_err(|err| anyhow::anyhow!("🚫 Invalid listen address `{addr_str}`: {err}"))?;
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|err| anyhow::anyhow!("🚫 Failed to bind `{addr}`: {err}"))?;
            let is_tls = tls_acceptor.is_some();
            let scheme = if is_tls { "https" } else { "http" };
            tracing::info!("🚀 Listening on {scheme}://{addr}");

            let state = Arc::new(ListenerState {
                file_server: Arc::clone(&file_server),
                cgi: cgi.clone(),
                ubus: ubus.clone(),
                local_addr: addr,
                is_tls,
            });
            let tls_acceptor = tls_acceptor.clone();
            handles.push(tokio::spawn(async move {
                accept_loop(listener, state, tls_acceptor).await;
            }));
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
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                tracing::debug!("accept error: {err}");
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let state = Arc::clone(&state);
        let tls_acceptor = tls_acceptor.clone();

        tokio::spawn(async move {
            let service = service_fn(move |req: Request<Incoming>| {
                let state = Arc::clone(&state);
                async move { Ok::<_, std::convert::Infallible>(handle_request(req, &state, peer).await) }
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

async fn handle_request(
    req: Request<Incoming>,
    state: &ListenerState,
    peer: SocketAddr,
) -> Response<RespBody> {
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
        let collected = match Limited::new(req.into_body(), MAX_CGI_REQUEST_BODY_BYTES)
            .collect()
            .await
        {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                return text_response(StatusCode::PAYLOAD_TOO_LARGE, "413 Payload Too Large\n");
            }
        };

        let meta = CgiRequestMeta {
            method: &method,
            version,
            query: &query,
            headers: &headers,
            peer,
            local: state.local_addr,
            is_tls: state.is_tls,
            body: collected,
        };
        return match cgi::execute(&resolved, meta, cgi_cfg.script_timeout).await {
            Ok(resp) => {
                let mut builder = Response::builder().status(resp.status);
                for (name, val) in &resp.headers {
                    builder = builder.header(name, val);
                }
                if !resp.headers.contains_key(header::CONTENT_LENGTH) {
                    builder = builder.header(header::CONTENT_LENGTH, resp.body.len());
                }
                let body = if is_head {
                    empty_body()
                } else {
                    full_body(resp.body)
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

fn build_file_server(server: &ServerConfig) -> FileServer {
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
            return FileServer::new(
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
            );
        }
    }
    FileServer::serve_dir("/www")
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

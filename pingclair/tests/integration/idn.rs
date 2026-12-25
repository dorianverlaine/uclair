// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌍 Real-binary end-to-end coverage for Unicode (IDN) domains across
//! Pingclairfile, JSON/Admin `/load`, `validate`, `tls internal`, `host`
//! matchers, `default_sni`, H1/H2, and Layer 4 TLS SNI routing (#352).

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boring::x509::X509;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

use super::{TestServer, no_proxy_client, presented_server_certificate};

/// 🧹 Ensures a spawned child exits if a test fails before collecting it.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn leaf_dns_sans(der: &[u8]) -> Vec<String> {
    let cert = X509::from_der(der).expect("parse DER leaf certificate");
    cert.subject_alt_names()
        .expect("leaf certificate carries SAN extension")
        .iter()
        .filter_map(|name| name.dnsname().map(str::to_string))
        .collect()
}

fn run_expecting_quick_refusal(
    bin: &str,
    config_path: &std::path::Path,
    store_dir: &std::path::Path,
    log_dir: &std::path::Path,
    label: &str,
) -> String {
    let stdout_path = log_dir.join(format!("{label}.stdout.log"));
    let stderr_path = log_dir.join(format!("{label}.stderr.log"));
    let stdout = std::fs::File::create(&stdout_path).expect("create stdout log");
    let stderr = std::fs::File::create(&stderr_path).expect("create stderr log");

    let mut child = ChildGuard(
        Command::new(bin)
            .args(["run", "-c"])
            .arg(config_path)
            .env("PINGCLAIR_TLS_STORE", store_dir)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("spawn pingclair run"),
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll pingclair run") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "`pingclair run` stayed alive instead of refusing {label}"
        );
        std::thread::sleep(Duration::from_millis(25));
    };

    assert!(!status.success(), "{label}: expected non-zero exit");
    format!(
        "{}{}",
        std::fs::read_to_string(&stdout_path).unwrap_or_default(),
        std::fs::read_to_string(&stderr_path).unwrap_or_default(),
    )
}

/// 🌐 Unicode site addresses, wildcards, `@host` matchers, and `default_sni`
/// select canonical `xn--...` `tls internal` certificates and route cleanly over
/// HTTP/1.1 and HTTP/2.
#[tokio::test]
async fn idn_sites_serve_internal_certs_and_route_over_h1_and_h2() {
    let config = r#"
        {
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            default_sni 例子.测试
        }

        https://例子.测试.:__PINGCLAIR_TEST_PORT__ {
            tls internal

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            @zh host 例子.测试
            respond @zh "zh-ok"
            respond "zh-fallback"
        }

        https://*.例え.テスト:__PINGCLAIR_TEST_PORT__ {
            tls internal
            respond "jp-wild-ok"
        }

        https://실례.테스트:__PINGCLAIR_TEST_PORT__ {
            tls internal
            respond "ko-ok"
        }

        https://例子:__PINGCLAIR_TEST_PORT__, https://실례:__PINGCLAIR_TEST_PORT__ {
            tls internal
            respond "single-label-multi-ok"
        }
    "#;

    let mut server = TestServer::new_pingclairfile(config);
    assert!(
        server.wait_until_tls_ready("xn--fsqu00a.xn--0zwm56d").await,
        "IDN `tls internal` server failed to become ready"
    );
    let address = server.address(0);

    // 📜 Verify presented X.509 SANs for exact, wildcard, Korean, and no-SNI `default_sni`.
    let checks = tokio::task::spawn_blocking(move || {
        let zh = leaf_dns_sans(&presented_server_certificate(
            address,
            "xn--fsqu00a.xn--0zwm56d",
        ));
        let jp = leaf_dns_sans(&presented_server_certificate(
            address,
            "sub.xn--r8jz45g.xn--zckzah",
        ));
        let ko = leaf_dns_sans(&presented_server_certificate(
            address,
            "xn--9n2bp8q.xn--9t4b11yi5a",
        ));
        let single_zh = leaf_dns_sans(&presented_server_certificate(address, "xn--fsqu00a"));
        let single_ko = leaf_dns_sans(&presented_server_certificate(address, "xn--9n2bp8q"));
        (zh, jp, ko, single_zh, single_ko)
    })
    .await
    .expect("cert inspection task");

    assert!(
        checks.0.iter().any(|san| san == "xn--fsqu00a.xn--0zwm56d"),
        "missing Chinese A-label SAN: {:?}",
        checks.0
    );
    assert!(
        checks.1.iter().any(|san| san == "*.xn--r8jz45g.xn--zckzah"),
        "missing Japanese wildcard A-label SAN: {:?}",
        checks.1
    );
    assert!(
        checks
            .2
            .iter()
            .any(|san| san == "xn--9n2bp8q.xn--9t4b11yi5a"),
        "missing Korean A-label SAN: {:?}",
        checks.2
    );
    assert!(
        checks.3.iter().any(|san| san == "xn--fsqu00a"),
        "missing single-label Chinese A-label SAN: {:?}",
        checks.3
    );
    assert!(
        checks.4.iter().any(|san| san == "xn--9n2bp8q"),
        "missing single-label Korean A-label SAN: {:?}",
        checks.4
    );

    let root_path = server
        ._temp_dir
        .path()
        .join("tls/pki/authorities/local/root.crt");
    let root = reqwest::Certificate::from_pem(&std::fs::read(root_path).unwrap()).unwrap();

    for (label, builder) in [
        ("HTTP/1.1", reqwest::Client::builder().http1_only()),
        ("HTTP/2", reqwest::Client::builder().http2_prior_knowledge()),
    ] {
        let client = builder
            .no_proxy()
            .add_root_certificate(root.clone())
            .resolve("xn--fsqu00a.xn--0zwm56d", address)
            .resolve("sub.xn--r8jz45g.xn--zckzah", address)
            .resolve("xn--9n2bp8q.xn--9t4b11yi5a", address)
            .resolve("xn--fsqu00a", address)
            .resolve("xn--9n2bp8q", address)
            .build()
            .unwrap();

        for (host, expected_body) in [
            ("xn--fsqu00a.xn--0zwm56d", "zh-ok"),
            ("sub.xn--r8jz45g.xn--zckzah", "jp-wild-ok"),
            ("xn--9n2bp8q.xn--9t4b11yi5a", "ko-ok"),
            ("xn--fsqu00a", "single-label-multi-ok"),
            ("xn--9n2bp8q", "single-label-multi-ok"),
        ] {
            let url = format!("https://{host}:{}/", address.port());
            let resp = client.get(&url).send().await.unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK, "{label} {host}");
            assert_eq!(resp.text().await.unwrap(), expected_body, "{label} {host}");
        }
    }

    // 🏷️ A bare-IP HTTP/1.1 request without SNI uses normalized `default_sni` (`例子.测试`).
    let no_sni_client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .http1_only()
        .build()
        .unwrap();
    let no_sni = no_sni_client
        .get(format!("https://{address}/"))
        .header("Host", "xn--fsqu00a.xn--0zwm56d")
        .send()
        .await
        .expect("no-SNI request succeeds using normalized Unicode default_sni");
    assert_eq!(no_sni.status(), reqwest::StatusCode::OK);
    assert_eq!(no_sni.text().await.unwrap(), "zh-ok");
}

/// 🛡️ `pingclair validate` and `run` handle valid Unicode Pingclairfile inputs
/// and fail closed on malformed IDNA labels.
#[tokio::test]
async fn cli_validate_normalizes_unicode_and_rejects_invalid_idna() {
    let bin = env!("CARGO_BIN_EXE_pingclair");
    let dir = tempfile::tempdir().unwrap();
    let tls_store = dir.path().join("tls");
    std::fs::create_dir(&tls_store).unwrap();

    // 1. CLI `validate` accepts valid Unicode Pingclairfile & JSON (including DNS-01 override).
    let valid_dsl = dir.path().join("valid.pingclair");
    std::fs::write(
        &valid_dsl,
        r#"
        例子.测试 {
            tls {
                dns cloudflare dummy-token
                dns_challenge_override_domain _acme-challenge.例子.测试
            }
            respond "ok"
        }
        "#,
    )
    .unwrap();
    let out = Command::new(bin)
        .args(["validate", "-c"])
        .arg(&valid_dsl)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "valid Unicode Pingclairfile must pass validate: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. CLI `validate` & `run` fail closed on malformed IDNA.
    for (label, bad_source, expected) in [
        (
            "bad_empty_label",
            "例子..测试 {\n respond \"ok\"\n}\n",
            "例子..测试",
        ),
        ("bad_punycode", "xn--! {\n respond \"ok\"\n}\n", "xn--!"),
        (
            "bad_dynamic_a",
            "example.test {\n tls internal\n reverse_proxy {\n dynamic a {\n name xn--!\n port 8080\n }\n }\n}\n",
            "xn--!",
        ),
        (
            "bad_health_check_host",
            "example.test {\n tls internal\n reverse_proxy https://127.0.0.1:8443 {\n health_check {\n path /health\n host xn--!\n }\n }\n}\n",
            "xn--!",
        ),
        (
            "bad_access_control_referer",
            "example.test {\n tls internal\n access_control {\n deny_referer 例子..测试\n }\n respond \"ok\"\n}\n",
            "例子..测试",
        ),
        (
            "bad_cors_bare_host",
            "example.test {\n tls internal\n cors 例子.测试\n respond \"ok\"\n}\n",
            "例子.测试",
        ),
        (
            "bad_cors_origin",
            "example.test {\n tls internal\n cors https://xn--!\n respond \"ok\"\n}\n",
            "xn--!",
        ),
    ] {
        let bad_path = dir.path().join(format!("{label}.pingclair"));
        std::fs::write(&bad_path, bad_source).unwrap();
        let val = Command::new(bin)
            .args(["validate", "-c"])
            .arg(&bad_path)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&val.stderr);
        assert!(
            !val.status.success() && err.contains(expected),
            "validate must refuse {label} naming `{expected}`; stderr:\n{err}"
        );
        let run_err = run_expecting_quick_refusal(bin, &bad_path, &tls_store, dir.path(), label);
        assert!(
            run_err.contains(expected),
            "run refusal for {label} must name `{expected}`; output:\n{run_err}"
        );
    }
}

fn tls_client_hello(sni: &str) -> Vec<u8> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let mut client =
        rustls::ClientConnection::new(Arc::new(config), sni.to_string().try_into().unwrap())
            .unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    wire
}

/// 🔌 Layer 4 routes Unicode `tls sni 例子.测试` when a client sends its punycode
/// SNI `xn--fsqu00a.xn--0zwm56d` in the ClientHello.
#[tokio::test]
async fn layer4_routes_unicode_sni_matching_wire_punycode() {
    timeout(Duration::from_secs(30), async {
        let idn_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = format!(
            r#"
            {{
                auto_https off
                admin off
                layer4 {{
                    :__PINGCLAIR_TEST_HTTP_PORT__ {{
                        proxy_half_close on
                        @idn tls {{
                            sni 例子.测试
                        }}
                        route @idn {{
                            proxy {idn}
                        }}
                        route {{
                            proxy {fallback}
                        }}
                    }}
                }}
            }}
            http://__PINGCLAIR_TEST_LISTEN__ {{
                @ready path __PINGCLAIR_TEST_READINESS_PATH__
                respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"
            }}
            "#,
            idn = idn_origin.local_addr().unwrap(),
            fallback = fallback_origin.local_addr().unwrap(),
        );
        let mut server = TestServer::new_pingclairfile(&config);
        assert!(server.wait_until_ready().await);
        let l4_addr = server.listener_address(0, 1);

        let idn_task = tokio::spawn(async move {
            let (mut stream, _) = idn_origin.accept().await.unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            stream.write_all(b"from-idn-origin").await.unwrap();
        });
        let fallback_task = tokio::spawn(async move {
            let (mut stream, _) = fallback_origin.accept().await.unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            stream.write_all(b"from-fallback-origin").await.unwrap();
        });

        for (sni, expected) in [
            ("xn--fsqu00a.xn--0zwm56d", &b"from-idn-origin"[..]),
            ("other.example.test", &b"from-fallback-origin"[..]),
        ] {
            let mut stream = tokio::net::TcpStream::connect(l4_addr).await.unwrap();
            stream.write_all(&tls_client_hello(sni)).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply.as_slice(), expected, "SNI `{sni}` routed wrongly");
        }

        idn_task.await.unwrap();
        fallback_task.await.unwrap();
    })
    .await
    .unwrap();
}

/// 🔐 Real-binary end-to-end checks for:
/// - `access_control { deny_referer 坏.例子.测试 }` blocking punycode `Referer` with 403;
/// - `cors https://例子.测试` reflecting punycode `Origin`;
/// - `https://例子.ｌｏｃａｌ` defaulting to internal CA TLS (`xn--fsqu00a.local`).
#[tokio::test]
async fn idn_access_control_cors_and_local_tls_end_to_end() {
    let config = r#"
        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            cors https://例子.测试:443
            access_control {
                deny_referer 坏.例子.测试
            }
            respond "allowed"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(
        server.wait_until_ready().await,
        "IDN access/cors server failed to become ready"
    );
    let client = no_proxy_client();

    let blocked = client
        .get(server.url(0, "/"))
        .header("Referer", "https://xn--7es.xn--fsqu00a.xn--0zwm56d/")
        .send()
        .await
        .unwrap();
    assert_eq!(
        blocked.status(),
        reqwest::StatusCode::FORBIDDEN,
        "Unicode `deny_referer` must reject punycode Referer with 403"
    );

    let allowed = client
        .get(server.url(0, "/"))
        .header("Referer", "https://xn--fsqu00a.xn--0zwm56d/")
        .header("Origin", "https://xn--fsqu00a.xn--0zwm56d")
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.status(), reqwest::StatusCode::OK);
    assert_eq!(
        allowed
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://xn--fsqu00a.xn--0zwm56d")
    );
    assert_eq!(allowed.text().await.unwrap(), "allowed");
    drop(server);

    // 2. Fullwidth `.ｌｏｃａｌ` defaults to the internal authority without explicit `tls internal`.
    let local_config = r#"
        {
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
        }

        https://例子.ｌｏｃａｌ:__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "local-idn-ok"
        }
    "#;
    let mut local_server = TestServer::new_pingclairfile(local_config);
    assert!(
        local_server.wait_until_tls_ready("xn--fsqu00a.local").await,
        "fullwidth `.ｌｏｃａｌ` site must start with internal CA cert"
    );
    let local_addr = local_server.address(0);
    let sans = tokio::task::spawn_blocking(move || {
        leaf_dns_sans(&presented_server_certificate(
            local_addr,
            "xn--fsqu00a.local",
        ))
    })
    .await
    .unwrap();
    assert!(
        sans.iter().any(|s| s == "xn--fsqu00a.local"),
        "expected `xn--fsqu00a.local` SAN: {sans:?}"
    );
}

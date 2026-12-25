// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🪪 Real-binary verification for Layer 4 outbound `proxy_protocol` v1/v2
//! and `proxy { upstream ... }` blocks (#345).

use super::*;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};

fn multi_listener_fixture(blocks: &str) -> String {
    format!(
        r#"
{{
    auto_https off
    grace_period 5s
    layer4 {{
        {blocks}
    }}
}}
http://__PINGCLAIR_TEST_LISTEN__ {{
    @ready path __PINGCLAIR_TEST_READINESS_PATH__
    respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"
}}
"#
    )
}

#[tokio::test]
async fn l4_emits_exact_v1_and_v2_headers_for_ipv4_and_ipv6_before_payload() {
    timeout(Duration::from_secs(30), async {
        // 1️⃣ IPv4 PROXY v2 (`proxy { proxy_protocol v2; upstream ... }`) and v1 (`proxy <addr> { proxy_protocol v1 }`)
        // using harness-reserved ports so there is no TOCTOU bind race.
        let backend_v4_v2 = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let backend_v4_v1 = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let v4_blocks = format!(
            r#"
        127.0.0.1:__PINGCLAIR_TEST_HTTP_PORT__ {{
            proxy_half_close on
            @tls tls
            route @tls {{
                proxy {v4_v1} {{
                    proxy_protocol v1
                }}
            }}
            route {{
                proxy {{
                    proxy_protocol v2
                    upstream {v4_v2}
                }}
            }}
        }}
"#,
            v4_v1 = backend_v4_v1.local_addr().unwrap(),
            v4_v2 = backend_v4_v2.local_addr().unwrap(),
        );

        let mut server = TestServer::new_pingclairfile(&multi_listener_fixture(&v4_blocks));
        assert!(server.wait_until_ready().await, "server failed to start");

        // 🧪 IPv4 PROXY v2 (`proxy { proxy_protocol v2; upstream ... }`).
        let l4_v4_addr = server.listener_address(0, 1);
        let mut client_v4 = TcpStream::connect(l4_v4_addr).await.unwrap();
        let client_v4_local = client_v4.local_addr().unwrap();
        client_v4.write_all(b"EHLO ipv4.test\r\n").await.unwrap();
        client_v4.shutdown().await.unwrap();
        let (mut origin_v4, _) = backend_v4_v2.accept().await.unwrap();

        let mut received_v4 = Vec::new();
        origin_v4.read_to_end(&mut received_v4).await.unwrap();
        assert!(received_v4.len() > 28, "{received_v4:?}");
        assert_eq!(&received_v4[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(received_v4[12], 0x21);
        assert_eq!(received_v4[13], 0x11);
        assert_eq!(&received_v4[14..16], &[0x00, 0x0c]);
        assert_eq!(&received_v4[16..20], &Ipv4Addr::LOCALHOST.octets());
        assert_eq!(&received_v4[20..24], &Ipv4Addr::LOCALHOST.octets());
        assert_eq!(
            u16::from_be_bytes([received_v4[24], received_v4[25]]),
            client_v4_local.port()
        );
        assert_eq!(
            u16::from_be_bytes([received_v4[26], received_v4[27]]),
            l4_v4_addr.port()
        );
        assert_eq!(&received_v4[28..], b"EHLO ipv4.test\r\n");
        origin_v4.write_all(b"250 V4 OK\r\n").await.unwrap();
        origin_v4.shutdown().await.unwrap();
        let mut reply_v4 = Vec::new();
        client_v4.read_to_end(&mut reply_v4).await.unwrap();
        assert_eq!(reply_v4, b"250 V4 OK\r\n");

        // 🧪 IPv4 PROXY v1 (`proxy <addr> { proxy_protocol v1 }`) triggered by TLS ClientHello.
        let mut tls_client_v1 = TcpStream::connect(l4_v4_addr).await.unwrap();
        let tls_client_v1_local = tls_client_v1.local_addr().unwrap();
        let client_hello = hello();
        tls_client_v1.write_all(&client_hello).await.unwrap();
        tls_client_v1.shutdown().await.unwrap();
        let (mut origin_v1, _) = backend_v4_v1.accept().await.unwrap();
        let mut received_v1 = Vec::new();
        origin_v1.read_to_end(&mut received_v1).await.unwrap();
        let expected_v4_v1_line = format!(
            "PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n",
            tls_client_v1_local.port(),
            l4_v4_addr.port()
        );
        assert!(
            received_v1.starts_with(expected_v4_v1_line.as_bytes()),
            "unexpected IPv4 v1 header: {:?}",
            String::from_utf8_lossy(&received_v1)
        );
        assert_eq!(
            &received_v1[expected_v4_v1_line.len()..],
            client_hello.as_slice()
        );
        server.stop();

        // 2️⃣ IPv6 `[::1]` PROXY v1 and v2 (skipped gracefully if IPv6 loopback is unavailable).
        if StdTcpListener::bind("[::1]:0").is_err() {
            return;
        }
        let backend_v6_v1 = AsyncListener::bind("[::1]:0").await.unwrap();
        let backend_v6_v2 = AsyncListener::bind("[::1]:0").await.unwrap();
        // 🔁 Retry `[::1]` ephemeral port assignment across parallel test suites.
        let mut v6_ready = None;
        for _ in 0..4 {
            let p1 = StdTcpListener::bind("[::1]:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let p2 = StdTcpListener::bind("[::1]:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let v6_blocks = format!(
                r#"
        [::1]:{p1} {{
            proxy_half_close on
            route {{
                proxy {{
                    proxy_protocol v1
                    upstream {v6_v1}
                }}
            }}
        }}
        [::1]:{p2} {{
            proxy_half_close on
            route {{
                proxy {{
                    proxy_protocol v2
                    upstream {v6_v2}
                }}
            }}
        }}
"#,
                v6_v1 = backend_v6_v1.local_addr().unwrap(),
                v6_v2 = backend_v6_v2.local_addr().unwrap(),
            );
            let mut srv = TestServer::new_pingclairfile(&multi_listener_fixture(&v6_blocks));
            if srv.wait_until_ready().await {
                v6_ready = Some((srv, p1, p2));
                break;
            }
        }
        let (mut v6_server, v6_v1_port, v6_v2_port) =
            v6_ready.expect("IPv6 L4 server should bind within retry budget");

        let l4_v6_v1_addr: SocketAddr = format!("[::1]:{v6_v1_port}").parse().unwrap();
        let mut client_v6_v1 = TcpStream::connect(l4_v6_v1_addr).await.unwrap();
        let client_v6_v1_local = client_v6_v1.local_addr().unwrap();
        let (mut origin_v6_v1, _) = backend_v6_v1.accept().await.unwrap();
        client_v6_v1.write_all(b"PING-V6-V1").await.unwrap();
        client_v6_v1.shutdown().await.unwrap();

        let mut received_v6_v1 = Vec::new();
        origin_v6_v1.read_to_end(&mut received_v6_v1).await.unwrap();
        let expected_v1_line = format!(
            "PROXY TCP6 ::1 ::1 {} {}\r\n",
            client_v6_v1_local.port(),
            v6_v1_port
        );
        assert!(
            received_v6_v1.starts_with(expected_v1_line.as_bytes()),
            "got: {:?}",
            String::from_utf8_lossy(&received_v6_v1)
        );
        assert_eq!(&received_v6_v1[expected_v1_line.len()..], b"PING-V6-V1");

        let l4_v6_v2_addr: SocketAddr = format!("[::1]:{v6_v2_port}").parse().unwrap();
        let mut client_v6_v2 = TcpStream::connect(l4_v6_v2_addr).await.unwrap();
        let client_v6_v2_local = client_v6_v2.local_addr().unwrap();
        let (mut origin_v6_v2, _) = backend_v6_v2.accept().await.unwrap();
        client_v6_v2.write_all(b"PING-V6-V2").await.unwrap();
        client_v6_v2.shutdown().await.unwrap();

        let mut received_v6_v2 = Vec::new();
        origin_v6_v2.read_to_end(&mut received_v6_v2).await.unwrap();
        assert!(received_v6_v2.len() > 52, "{received_v6_v2:?}");
        assert_eq!(&received_v6_v2[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(received_v6_v2[12], 0x21);
        assert_eq!(received_v6_v2[13], 0x21);
        assert_eq!(&received_v6_v2[14..16], &[0x00, 0x24]);
        assert_eq!(&received_v6_v2[16..32], &Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&received_v6_v2[32..48], &Ipv6Addr::LOCALHOST.octets());
        assert_eq!(
            u16::from_be_bytes([received_v6_v2[48], received_v6_v2[49]]),
            client_v6_v2_local.port()
        );
        assert_eq!(
            u16::from_be_bytes([received_v6_v2[50], received_v6_v2[51]]),
            v6_v2_port
        );
        assert_eq!(&received_v6_v2[52..], b"PING-V6-V2");

        v6_server.stop();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_matcher_preread_replays_client_hello_after_proxy_v2_and_completes_handshake() {
    timeout(Duration::from_secs(30), async {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["mail.example.test".to_string()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(signing_key.serialize_der())
            .expect("private key der");

        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("rustls server config"),
        );
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
        );

        let tls_origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let routes = format!(
            "@mail tls sni MAIL.EXAMPLE.TEST\n\
             route @mail {{\n\
                 proxy {{\n\
                     proxy_protocol v2\n\
                     upstream {}\n\
                 }}\n\
             }}",
            tls_origin.local_addr().unwrap()
        );
        let mut server = TestServer::new_pingclairfile(&fixture("", &routes));
        assert!(server.wait_until_ready().await, "server failed to start");

        let l4_addr = server.listener_address(0, 1);
        let client_tcp = TcpStream::connect(l4_addr).await.unwrap();
        let expected_client_port = client_tcp.local_addr().unwrap().port();
        let std_client = client_tcp.into_std().unwrap();
        std_client.set_nonblocking(false).unwrap();

        let backend_task = tokio::spawn(async move {
            let (mut stream, _) = tls_origin.accept().await.unwrap();
            let mut hdr = [0u8; 28];
            stream.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr[..12], b"\r\n\r\n\0\r\nQUIT\n");
            assert_eq!(hdr[12], 0x21);
            assert_eq!(hdr[13], 0x11);
            assert_eq!(u16::from_be_bytes([hdr[24], hdr[25]]), expected_client_port);
            assert_eq!(u16::from_be_bytes([hdr[26], hdr[27]]), l4_addr.port());

            let std_backend = stream.into_std().unwrap();
            std_backend.set_nonblocking(false).unwrap();
            tokio::task::spawn_blocking(move || {
                let conn = rustls::ServerConnection::new(server_cfg).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, std_backend);
                let mut req = [0u8; 23];
                tls.read_exact(&mut req).unwrap();
                assert_eq!(&req, b"EHLO mail.example.test\n");
                tls.write_all(b"250 mail.example.test ready\n").unwrap();
                tls.flush().unwrap();
            })
            .await
            .unwrap();
        });

        tokio::task::spawn_blocking(move || {
            let conn =
                rustls::ClientConnection::new(client_cfg, "mail.example.test".try_into().unwrap())
                    .unwrap();
            let mut tls = rustls::StreamOwned::new(conn, std_client);
            tls.write_all(b"EHLO mail.example.test\n").unwrap();
            tls.flush().unwrap();
            let mut reply = [0u8; 28];
            tls.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"250 mail.example.test ready\n");
        })
        .await
        .unwrap();

        backend_task.await.unwrap();
        server.stop();
    })
    .await
    .unwrap();
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🚦 Real listener admission survives reload and releases capacity after disconnect.

use super::*;

#[tokio::test]
async fn incomplete_client_hello_occupies_admission_until_timeout() {
    timeout(Duration::from_secs(20), async {
        let origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let routes = format!(
            "@hello {{\n tls\n remote_ip 127.0.0.0/8\n }}\n route @hello {{\n proxy {}\n }}",
            origin.local_addr().unwrap(),
        );
        // 📊 Metrics on, and served at `/metrics`, so the test can watch the
        // admission gauge.
        let config = fixture("max_connections 1\n preread_timeout 2s", &routes)
            .replace(
                "    grace_period 5s\n",
                "    grace_period 5s\n    metrics\n",
            )
            .replace(
                "    respond @ready \"__PINGCLAIR_TEST_READINESS_TOKEN__\"\n",
                "    respond @ready \"__PINGCLAIR_TEST_READINESS_TOKEN__\"\n    metrics /metrics\n",
            );
        let mut server = TestServer::new_pingclairfile(&config);
        assert!(server.wait_until_ready().await);
        while metrics::value(
            &metrics::scrape(&server).await,
            "l4_active_connections",
            &[],
        ) != 0.0
        {
            tokio::task::yield_now().await;
        }
        let mut slow = TcpStream::connect(server.listener_address(0, 1))
            .await
            .unwrap();
        slow.write_all(&[22]).await.unwrap();
        loop {
            if metrics::value(
                &metrics::scrape(&server).await,
                "l4_active_connections",
                &[],
            ) == 1.0
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        let mut refused = TcpStream::connect(server.listener_address(0, 1))
            .await
            .unwrap();
        assert_eq!(refused.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(
            metrics::value(
                &metrics::scrape(&server).await,
                "l4_admission_rejections_total",
                &[]
            ),
            1.0
        );
        assert_eq!(slow.read(&mut [0]).await.unwrap(), 0);
        // ♻️ EOF can arrive before the session drops its admission permit.
        loop {
            let mut next = TcpStream::connect(server.listener_address(0, 1))
                .await
                .unwrap();
            if next.write_all(&hello()).await.is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
            let mut byte = [0];
            tokio::select! {
                accepted = origin.accept() => {
                    let _accepted = accepted.unwrap();
                    break;
                }
                result = next.read(&mut byte) => {
                    assert!(matches!(result, Ok(0)) || result.is_err());
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    })
    .await
    .unwrap();
}

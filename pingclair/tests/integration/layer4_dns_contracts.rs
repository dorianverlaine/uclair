// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌐 Real-binary boundaries for TTL zero, whole-answer rejection and DNS job cleanup.

use super::super::metrics::{scrape, value};
use super::metrics::observed;
use super::*;

async fn wait_reason(server: &TestServer, reason: &str, previous: f64) {
    timeout(Duration::from_secs(12), async {
        loop {
            if value(&scrape(server).await, "l4_dns_refreshes_total", &[reason]) > previous {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("DNS refresh reason was not observed");
}

#[tokio::test]
async fn excessive_cnames_addresses_and_empty_answers_revoke_the_whole_live_pool() {
    timeout(Duration::from_secs(45), async {
        let mode = Arc::new(AtomicU8::new(0));
        let control = mode.clone();
        let dns = dns::Dns::new(move |query| {
            let mut reply = dns::response(query);
            let mut name = query.queries[0].name().clone();
            match control.load(Ordering::Acquire) {
                0 => {
                    reply.add_answer(Record::from_rdata(
                        name,
                        30,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    ));
                }
                1 => {
                    for hop in 0..9 {
                        let target = Name::from_ascii(format!("c{hop}.test.")).unwrap();
                        reply.add_answer(Record::from_rdata(
                            name,
                            30,
                            RData::CNAME(CNAME(target.clone())),
                        ));
                        name = target;
                    }
                    reply.add_answer(Record::from_rdata(
                        name,
                        30,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    ));
                }
                2 => {
                    for last in 1..=65 {
                        reply.add_answer(Record::from_rdata(
                            name.clone(),
                            30,
                            RData::A(A(Ipv4Addr::new(127, 0, 0, last))),
                        ));
                    }
                }
                3 => {}
                other => panic!("unexpected DNS mode {other}"),
            }
            reply
        })
        .await;
        let origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let address = origin.local_addr().unwrap();
        let _origin = Echo::new(origin, b'A');
        let config = observed(dns_pool(dns.address, address, address, 60))
            .replace("versions ip\n", "versions ipv4\n")
            .replace("allow_ip 127.0.0.1/32 ::1/128", "allow_ip 127.0.0.0/8");
        let mut server = TestServer::new_pingclairfile(&config);
        assert!(server.wait_until_ready().await);
        let l4 = server.listener_address(0, 1);
        let mut old = wait_tag(l4, b'A').await;
        for (bad, reason) in [
            (1, "reason=\"invalid\""),
            (2, "reason=\"invalid\""),
            (3, "reason=\"empty\""),
        ] {
            let previous = value(&scrape(&server).await, "l4_dns_refreshes_total", &[reason]);
            mode.store(bad, Ordering::Release);
            wait_unavailable(l4).await;
            wait_reason(&server, reason, previous).await;
            retained(&mut old).await;
            mode.store(0, Ordering::Release);
            drop(wait_tag(l4, b'A').await);
        }
    })
    .await
    .unwrap();
}

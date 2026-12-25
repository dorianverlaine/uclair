// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌐 Controlled DNS drives real-binary TCP routes.

use super::*;
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{
    Name, RData, Record, RecordType,
    rdata::{A, AAAA, CNAME},
};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU8, Ordering};
use tokio::task::{JoinHandle, JoinSet};

#[path = "../../../pingclair-l4/tests/support/dns.rs"]
mod dns;

struct Echo(JoinHandle<()>);

impl Echo {
    fn new(listener: AsyncListener, tag: u8) -> Self {
        Self(tokio::spawn(async move {
            let mut sessions = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break; };
                        sessions.spawn(async move {
                            if stream.read_exact(&mut [0]).await.is_err() { return; }
                            if stream.write_all(&[tag]).await.is_err() { return; }
                            let (mut read, mut write) = stream.split();
                            let _ = tokio::io::copy(&mut read, &mut write).await;
                        });
                    }
                    _ = sessions.join_next(), if !sessions.is_empty() => {}
                }
            }
        }))
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn origins() -> (AsyncListener, AsyncListener) {
    for _ in 0..8 {
        let first = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(second) =
            AsyncListener::bind((Ipv6Addr::LOCALHOST, first.local_addr().unwrap().port())).await
        {
            return (first, second);
        }
    }
    panic!("could not reserve dual-family origin port");
}

async fn controlled(mode: Arc<AtomicU8>) -> dns::Dns {
    dns::Dns::new(move |query| {
        let mut reply = dns::response(query);
        let mode = mode.load(Ordering::Acquire);
        if mode == 0 {
            reply.metadata.response_code = ResponseCode::ServFail;
            return reply;
        }
        if mode == 3 {
            reply.metadata.response_code = ResponseCode::NXDomain;
            return reply;
        }
        let name = query.queries[0].name().clone();
        let target = Name::from_ascii("target.test.").unwrap();
        if name != target {
            reply.add_answer(Record::from_rdata(name, 30, RData::CNAME(CNAME(target))));
            return reply;
        }
        match query.queries[0].query_type() {
            RecordType::A if mode == 1 || mode == 4 => {
                reply.add_answer(Record::from_rdata(
                    name.clone(),
                    30,
                    RData::A(A(Ipv4Addr::LOCALHOST)),
                ));
                if mode == 4 {
                    dns::address(&mut reply, name, 30, RecordType::A);
                }
            }
            RecordType::AAAA if mode == 2 => {
                reply.add_answer(Record::from_rdata(
                    name,
                    30,
                    RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                ));
            }
            _ => {}
        }
        reply
    })
    .await
}

/// 🌐 One TCP listener: SNI `example.test` goes to `local`, and everything
/// else to the pool `pool.test` resolves to. Tests vary the pool by replacing
/// one of its lines (`versions ip`, `valid 1s`, `allow_ip …`).
fn dns_pool(resolver: SocketAddr, origin: SocketAddr, local: SocketAddr, stale: u64) -> String {
    let routes = format!(
        "@secure {{\n tls {{\n sni example.test\n }}\n }}\n\
         route @secure {{\n proxy {local}\n }}\n\
         route {{\n proxy {{\n dynamic a {{\n name pool.test\n port {}\n resolvers {resolver}\n \
         versions ip\n valid 1s\n stale {stale}s\n allow_ip 127.0.0.1/32 ::1/128\n }}\n }}\n }}",
        origin.port()
    );
    fixture(
        "preread_timeout 1s\n proxy_connect_timeout 1s\n proxy_timeout 30s",
        &routes,
    )
}

async fn tunnel(address: SocketAddr) -> io::Result<(TcpStream, u8)> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(b"p").await?;
    let mut tag = [0];
    stream.read_exact(&mut tag).await?;
    Ok((stream, tag[0]))
}

async fn wait_tag(address: SocketAddr, expected: u8) -> TcpStream {
    timeout(Duration::from_secs(15), async {
        loop {
            if let Ok((stream, tag)) = tunnel(address).await
                && tag == expected
            {
                return stream;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("DNS pool did not recover to the expected origin")
}

async fn wait_unavailable(address: SocketAddr) {
    timeout(Duration::from_secs(5), async {
        loop {
            if tunnel(address).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("DNS pool continued admitting new connections")
}

async fn retained(stream: &mut TcpStream) {
    stream.write_all(b"z").await.unwrap();
    let mut byte = [0];
    stream.read_exact(&mut byte).await.unwrap();
    assert_eq!(byte, [b'z']);
}

#[tokio::test]
async fn dns_transient_failures_cannot_extend_the_stale_deadline() {
    timeout(Duration::from_secs(30), async {
        let mode = Arc::new(AtomicU8::new(1));
        let dns = controlled(mode.clone()).await;
        let first = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let origin = first.local_addr().unwrap();
        let _origin = Echo::new(first, b'A');
        let mut server = TestServer::new_pingclairfile(&dns_pool(dns.address, origin, origin, 1));
        assert!(server.wait_until_ready().await);
        let address = server.listener_address(0, 1);
        let mut old = wait_tag(address, b'A').await;
        mode.store(0, Ordering::Release);
        assert_eq!(tunnel(address).await.unwrap().1, b'A');
        wait_unavailable(address).await;
        retained(&mut old).await;
        mode.store(1, Ordering::Release);
        drop(wait_tag(address, b'A').await);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dns_truncation_uses_tcp_and_closes_its_scoped_socket() {
    timeout(Duration::from_secs(15), async {
        let (dns, tcp) = dns::truncated_dns().await;
        let origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let address = origin.local_addr().unwrap();
        let _origin = Echo::new(origin, b'A');
        let dns_peer = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let query = dns::tcp_query(&mut stream).await;
            let mut reply = dns::response(&query);
            reply.add_answer(Record::from_rdata(query.queries[0].name().clone(), 30, RData::A(A(Ipv4Addr::LOCALHOST))));
            let wire = reply.to_vec().unwrap();
            stream.write_u16(wire.len().try_into().unwrap()).await.unwrap();
            stream.write_all(&wire).await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        });
        let routes = format!("route {{\n proxy {{\n dynamic a {{\n name pool.test\n port {}\n resolvers {}\n versions ipv4\n allow_ip 127.0.0.1/32\n }}\n }}\n }}", address.port(), dns.address);
        let mut server = TestServer::new_pingclairfile(&fixture("", &routes));
        assert!(server.wait_until_ready().await);
        drop(wait_tag(server.listener_address(0, 1), b'A').await);
        dns_peer.await.unwrap();
        assert_eq!(dns.queries.lock().unwrap().len(), 1);
    }).await.unwrap();
}

#[path = "layer4_dns_metrics.rs"]
mod metrics;

#[path = "layer4_dns_contracts.rs"]
mod contracts;

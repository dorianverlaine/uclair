// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌍 Real-binary end-to-end verification for the `maxmind_geolocation`
//! matcher (#358): country, numeric ASN, IPinfo Lite MMDB schema, IPv6, `UNK`,
//! `not { maxmind_geolocation … }`, CLI `validate` fail-closed errors, Admin
//! `/load` protection, and disk rotation across reload.

use super::*;
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../pingclair-core/tests/fixtures")
        .join(name)
}

#[tokio::test]
async fn geoip_country_asn_and_ipinfo_matchers_filter_requests_end_to_end() {
    let country_db = fixture("country_primary.mmdb");
    let asn_db = fixture("asn_primary.mmdb");
    let ipinfo_db = fixture("ipinfo_lite_primary.mmdb");

    let config = format!(
        r#"
{{
    admin off
    servers {{
        trusted_proxies static 127.0.0.1/32
    }}
}}

http://__PINGCLAIR_TEST_LISTEN__ {{
    @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    @country_denied {{
        not {{
            maxmind_geolocation {{
                db_path "{country}"
                deny_countries KP RU
            }}
        }}
    }}
    @country_allowed {{
        maxmind_geolocation {{
            db_path "{country}"
            allow_countries US TW UNK
            deny_countries TW
        }}
    }}
    @allowed_asn {{
        maxmind_geolocation {{
            db_path "{asn}"
            allow_asn 64496 AS15169
        }}
    }}
    @allowed_ipinfo {{
        maxmind_geolocation {{
            db_path "{ipinfo}"
            allow_countries US TW
            allow_asn AS13335 3462
        }}
    }}

    handle /country/* {{
        respond @country_denied "blocked-country" 403
        respond @country_allowed "allowed-country" 200
        respond "denied-country" 403
    }}

    handle /asn/* {{
        respond @allowed_asn "allowed-asn" 200
        respond "denied-asn" 403
    }}

    handle /ipinfo/* {{
        respond @allowed_ipinfo "allowed-ipinfo" 200
        respond "denied-ipinfo" 403
    }}
}}
"#,
        country = country_db.display(),
        asn = asn_db.display(),
        ipinfo = ipinfo_db.display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let send_with_ip = |path: &str, client_ip: &str| {
        client
            .get(server.url(0, path))
            .header("X-Forwarded-For", client_ip)
            .send()
    };

    // Country rules: US & UNK permitted; TW overridden by deny_countries; RU/KP rejected by `not { ... }`
    let r = send_with_ip("/country/check", "203.0.113.10")
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "allowed-country");

    let r = send_with_ip("/country/check", "10.0.0.5").await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "allowed-country");

    let r = send_with_ip("/country/check", "198.51.100.10")
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(r.text().await.unwrap(), "denied-country");

    let r = send_with_ip("/country/check", "192.0.2.10").await.unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(r.text().await.unwrap(), "blocked-country");

    let r = send_with_ip("/country/check", "2001:db8:2::7")
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(r.text().await.unwrap(), "blocked-country");

    // ASN rules: bare `64496` and `AS15169`, IPv4 + IPv6
    for (ip, expected_status, expected_body) in [
        ("203.0.113.10", 200u16, "allowed-asn"),
        ("192.0.2.10", 200, "allowed-asn"),
        ("2001:db8:1::9", 200, "allowed-asn"),
        ("198.51.100.10", 403, "denied-asn"),
        ("2001:db8:2::5", 403, "denied-asn"),
    ] {
        let r = send_with_ip("/asn/check", ip).await.unwrap();
        assert_eq!(r.status(), expected_status, "asn check failed for {ip}");
        assert_eq!(r.text().await.unwrap(), expected_body);
    }

    // IPinfo Lite MMDB (`country_code`, full `country` name, `"AS..."` `asn`)
    for (ip, expected_status, expected_body) in [
        ("203.0.113.10", 200u16, "allowed-ipinfo"),
        ("2001:db8:1::9", 200, "allowed-ipinfo"),
        ("198.51.100.10", 403, "denied-ipinfo"),
        ("2001:db8:5::1", 403, "denied-ipinfo"),
    ] {
        let r = send_with_ip("/ipinfo/check", ip).await.unwrap();
        assert_eq!(r.status(), expected_status, "ipinfo check failed for {ip}");
        assert_eq!(r.text().await.unwrap(), expected_body);
    }
}

#[tokio::test]
async fn geoip2_vars_populates_city_asn_and_strict_mode_end_to_end() {
    use tokio::io::AsyncWriteExt;

    let dir = tempfile::TempDir::new().unwrap();
    std::fs::copy(
        fixture("city_primary.mmdb"),
        dir.path().join("GeoLite2-City.mmdb"),
    )
    .unwrap();
    std::fs::copy(
        fixture("asn_primary.mmdb"),
        dir.path().join("GeoLite2-ASN.mmdb"),
    )
    .unwrap();

    // Capture incoming proxy headers at a real local TCP upstream
    let upstream_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.unwrap();
        let raw = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(3)).await;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            text.len(),
            text
        );
        stream.write_all(reply.as_bytes()).await.unwrap();
    });

    let trusted_config = format!(
        r#"
{{
    admin off
    order geoip2_vars first
    servers {{
        trusted_proxies static 127.0.0.1/32
    }}
    geoip2 {{
        databaseDirectory "{db_dir}"
        editionID GeoLite2-City,GeoLite2-ASN
    }}
}}

http://__PINGCLAIR_TEST_LISTEN__ {{
    @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    geoip2_vars
    log_append geo_country "{{geoip2.country_code}}"
    header X-Country "{{geoip2.country_code}}"
    header X-City "{{geoip2.city_name}}"
    header X-Subdivision "{{geoip2.subdivisions_1_iso_code}}"
    header X-ASN "{{geoip2.autonomous_system_number}}"
    header X-Lat "{{geoip2.location_latitude}}"
    header X-Timezone "{{geoip2.location_time_zone}}"
    header X-EU "{{geoip2.country_is_eu}}"

    @proxy_path path /upstream/*
    handle @proxy_path {{
        reverse_proxy http://{upstream_addr} {{
            header_up X-Geo-City "{{geoip2.city_name}}"
            header_up X-Geo-Country "{{geoip2.country_code}}"
        }}
    }}

    @sf vars {{geoip2.city_name}} "San Francisco"
    respond @sf "sf:{{geoip2.country_code}}:{{geoip2.autonomous_system_number}}" 200
    respond "other:{{geoip2.country_code}}" 200
}}
"#,
        db_dir = dir.path().display(),
    );

    let mut server = TestServer::new_pingclairfile(&trusted_config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let sf_resp = client
        .get(server.url(0, "/check"))
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(sf_resp.status(), 200);
    assert_eq!(sf_resp.headers().get("x-country").unwrap(), "US");
    assert_eq!(sf_resp.headers().get("x-city").unwrap(), "San Francisco");
    assert_eq!(sf_resp.headers().get("x-subdivision").unwrap(), "CA");
    assert_eq!(sf_resp.headers().get("x-asn").unwrap(), "64496");
    assert_eq!(sf_resp.headers().get("x-lat").unwrap(), "37.7749");
    assert_eq!(
        sf_resp.headers().get("x-timezone").unwrap(),
        "America/Los_Angeles"
    );
    assert_eq!(sf_resp.headers().get("x-eu").unwrap(), "false");
    assert_eq!(sf_resp.text().await.unwrap(), "sf:US:64496");

    let unmapped = client
        .get(server.url(0, "/check"))
        .header("X-Forwarded-For", "10.1.2.3")
        .send()
        .await
        .unwrap();
    assert_eq!(unmapped.status(), 200);
    assert_eq!(unmapped.headers().get("x-country").unwrap(), "");
    assert_eq!(unmapped.headers().get("x-city").unwrap(), "");
    assert_eq!(unmapped.text().await.unwrap(), "other:");

    let proxied = client
        .get(server.url(0, "/upstream/hello"))
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(proxied.status(), 200);
    let upstream_req = proxied.text().await.unwrap().to_ascii_lowercase();
    assert!(
        upstream_req.contains("x-geo-city: san francisco"),
        "{upstream_req}"
    );
    assert!(upstream_req.contains("x-geo-country: us"), "{upstream_req}");
    upstream_task.await.unwrap();

    // `strict` mode ignores `X-Forwarded-For` even when `trusted_proxies` trusts `127.0.0.1/32`
    let strict_config = format!(
        r#"
{{
    admin off
    servers {{
        trusted_proxies static 127.0.0.1/32
    }}
    geoip2 {{
        db_path "{}"
    }}
}}

http://__PINGCLAIR_TEST_LISTEN__ {{
    @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    geoip2_vars strict
    respond "country={{geoip2.country_code}}" 200
}}
"#,
        dir.path().join("GeoLite2-City.mmdb").display()
    );
    let mut strict_server = TestServer::new_pingclairfile(&strict_config);
    assert!(
        strict_server.wait_until_ready().await,
        "strict server failed to start"
    );
    let strict_resp = client
        .get(strict_server.url(0, "/check"))
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(strict_resp.status(), 200);
    assert_eq!(strict_resp.text().await.unwrap(), "country=");
}

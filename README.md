<div align="center">

# uclair

**A lightweight, memory-safe OpenWrt `uhttpd` replacement in Rust — built on `hyper 1.12`, `tokio-rustls`, and `uclair-static`.**

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

</div>

---

> 🚧 **`uclair` is a work in progress.** P0 (static/TLS/UCI), P1 (CGI/ucode),
> and P2 (hardened `/ubus` JSON-RPC) are implemented in code and tested locally;
> P3 (OpenWrt `procd` and live `xr30` cutover verification) is next. Read
> [docs/UCLAIR.md](docs/UCLAIR.md) for the charter and
> [docs/plans/uhttpd-compat.md](docs/plans/uhttpd-compat.md) for the OpenWrt
> compatibility roadmap.

## 🧭 What `uclair` is

`uclair` is a down-sized, memory-safe Rust HTTP/HTTPS server targeting OpenWrt
routers (`aarch64-unknown-linux-musl`). Forked from
[Pingclair](https://github.com/dorianverlaine/pingclair), it preserves the
battle-tested static file server (`uclair-static`) and manual TLS certificate
validation (`uclair-tls`), replaces the heavy reverse-proxy stack with
`hyper 1.12` (HTTP/1.1 + HTTP/2) and `tokio-rustls` (`ring`), and natively reads
OpenWrt's `/etc/config/uhttpd` UCI format.

## 📊 Measurements (`alpine:3.21` `aarch64-unknown-linux-musl`)

| Metric | Value |
| --- | ---: |
| Static `aarch64-musl` binary (uncompressed) | **`3.32 MB`** (`3,485,600` B) |
| Static `aarch64-musl` binary (`gzip -9`) | **`1.68 MB`** (`1,762,469` B) |
| Cold start → first HTTP 200 | **`7.8 ms`** |
| Idle `VmRSS` (single-threaded Tokio) | **`2.48 MB`** (`2,544 kB`, 1 thread) |
| `VmRSS` after 100 requests | **`2.49 MB`** (`2,548 kB`) |

## 🛠️ Build & Run

```bash
cargo +1.100.1 build --release --bin uclair
```

Run directly with an OpenWrt UCI `/etc/config/uhttpd` file:

```bash
uclair run /etc/config/uhttpd
```

Or serve a directory quickly:

```bash
uclair file-server --root /www --listen 0.0.0.0:8080
```

## 🗺️ Roadmap

- **P0 (done)**: Static file server + manual TLS (`/etc/uhttpd.crt` / `/etc/uhttpd.key`) + native `/etc/config/uhttpd` UCI reader on `hyper 1.12` + `tokio-rustls`.
- **P1 (done)**: `/cgi-bin/*` and `ucode` LuCI handler (`/cgi-bin/luci=/usr/share/ucode/luci/uhttpd.uc`).
- **P2 (done)**: Memory-safe `/ubus` JSON-RPC 2.0 endpoint and pure-Rust `ubusd` wire client with strict body, nesting depth, response size, path-count, deduplication, ACL, and batch bounds.
- **P3 (next)**: OpenWrt `procd` init script, reload semantics, and live `xr30` cutover verification.

## 📚 Documentation

- [docs/UCLAIR.md](docs/UCLAIR.md) — fork charter, target hardware, and cut status.
- [docs/plans/uhttpd-compat.md](docs/plans/uhttpd-compat.md) — P0–P3 OpenWrt `uhttpd` compatibility plan.
- [Upstream Pingclair](https://github.com/dorianverlaine/pingclair) — upstream project this fork started from.

## 📄 License

`uclair` is a fork of Pingclair under the [Apache License 2.0](LICENSE). See
[NOTICE](NOTICE) for upstream attribution and third-party notices.

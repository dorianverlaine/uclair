<div align="center">

# uclair

**A lightweight OpenWrt `uhttpd` replacement in Rust, forked from [Pingclair](https://github.com/dorianverlaine/pingclair) and rebuilt on `hyper 1.12`, `tokio-rustls`, and `uclair-static`.**

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

</div>

---

> 🚧 **uclair is a work in progress.** It is not a production web server yet
> and has no releases. Read [docs/UCLAIR.md](docs/UCLAIR.md) for the fork
> charter and [docs/plans/uhttpd-compat.md](docs/plans/uhttpd-compat.md) for
> the OpenWrt compatibility plan.

## 🧭 What uclair is

`uclair` is a slim, memory-safe Rust HTTP/HTTPS server targeting OpenWrt
routers (`aarch64-unknown-linux-musl`). It keeps the battle-tested static file
handler (`uclair-static`) and manual TLS validation (`uclair-tls`) from
upstream [Pingclair](https://github.com/dorianverlaine/pingclair), runs on
`hyper 1.12` (HTTP/1.1 + HTTP/2) and `tokio-rustls` (`ring`), and reads
OpenWrt's `/etc/config/uhttpd` UCI format natively.

## 📊 Current measurements (`alpine:3.21` `aarch64-unknown-linux-musl`)

- **Static musl binary**: `3.32 MB` uncompressed (`1.68 MB` gzip-9)
- **Cold start → first HTTP 200**: `7.8 ms`
- **Idle `VmRSS` (single-threaded Tokio)**: `2.48 MB` (`2,544 kB`, 1 thread)

## 🛠️ Build from source

```bash
cargo +1.100.1 build --release --bin uclair
```

Run against an OpenWrt UCI file:

```bash
uclair run /etc/config/uhttpd
```

## 📚 Documentation

- [docs/UCLAIR.md](docs/UCLAIR.md) — fork charter, target, and cut status.
- [docs/plans/uhttpd-compat.md](docs/plans/uhttpd-compat.md) — P0–P3 OpenWrt `uhttpd` compatibility plan (static files, CGI/ucode, `/ubus`, UCI/procd).
- [Upstream Pingclair](https://github.com/dorianverlaine/pingclair) — upstream project this fork started from.

## 📄 License

`uclair` is a fork of Pingclair under the [Apache License 2.0](LICENSE). See
[NOTICE](NOTICE) for upstream attribution and third-party notices.

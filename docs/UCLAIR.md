# uclair charter

`uclair` (formerly Petitclair) is a down-sized fork of
[Pingclair](https://github.com/dorianverlaine/pingclair) aimed at replacing
OpenWrt's `uhttpd`. It is a work in progress, not a production web server yet.

## Starting point

- Upstream: Pingclair at `d9da1494` (`main`, 2026-12-25).
- Git history is preserved. `upstream` is Pingclair; `origin` is `uclair`.

## Target

OpenWrt `aarch64-unknown-linux-musl` routers — starting with `xr30` (226 MB
MemAvailable, 146 MB free overlay), and now small enough (~2.5 MB idle RSS,
3.3 MB static musl binary) to fit constrained 31 MB RAM targets like AX3000T as
well.

A replacement for `uhttpd` needs at least:

- static files and the LuCI assets under `/www`;
- TLS with the existing `/etc/uhttpd.crt` and `/etc/uhttpd.key`;
- `cgi_prefix` (`/cgi-bin/*`) and the ucode LuCI handler
  (`/cgi-bin/luci=/usr/share/ucode/luci/uhttpd.uc`);
- the `/ubus` JSON-RPC endpoint with its session/ACL behaviour (in memory-safe
  Rust with explicit bounds);
- native UCI reading for `/etc/config/uhttpd` and procd lifecycle.

## Cut status (completed)

- **Layer 4, Admin API, HTTP/3 / QUIC**: removed.
- **ACME, DNS-01, Internal CA, certificate store, mTLS (`client_auth`), BoringSSL**:
  removed; replaced by `rustls` (`ring` only, `aws-lc-sys` removed).
- **Caddyfile (`pingclair-config`)**: removed in favor of native OpenWrt UCI
  (`/etc/config/uhttpd`) reader in `uclair/src/uci.rs`.
- **Pingora (`vendor/`, `pingclair-proxy`, `pingclair-runtime`, `pingclair-fastcgi`)**:
  replaced by `hyper 1.12` (HTTP/1.1 + HTTP/2) + `tokio-rustls` +
  `uclair-static`.
- **Heavy dependencies removed**: `tikv-jemallocator`, `zstd-sys`, `brotli`,
  `prometheus`, `protobuf`, `hickory-resolver`, `maxminddb`, `minijinja`,
  `idna` (`icu_*`), `toml`, `argon2`, `bcrypt`, `clap_complete`, `clap_mangen`,
  `systemd`.
- **Renamed to `uclair`**: crates are `uclair`, `uclair-core`, `uclair-static`,
  and `uclair-tls`.

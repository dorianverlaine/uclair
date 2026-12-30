<div align="center">

# 🎄✨ uclair ✨🎄

**🦀 A tiny, ridiculously fast, memory-safe OpenWrt `uhttpd` replacement in Rust — powered by `hyper 1.12`, `tokio-rustls`, `uclair-static`, and pure-Rust `/ubus`. 🚀**

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![OpenWrt 25.12.1 E2E](https://img.shields.io/badge/OpenWrt%2025.12.1%20E2E-byte--for--byte%20LuCI-brightgreen.svg)](scripts/test-openwrt-e2e.sh)
[![Security](https://img.shields.io/badge/GHSA--788h--w5m4--j5xv-hardened%20parser%20(memory--safe)-ff69b4.svg)](uclair/src/ubus.rs)

*🎅 Ho ho ho — written on **Christmas Day (Dec 25, 2026 PST)** because nothing says holiday spirit like evicting a 2013 C bug from your router with Rust. 🎁*

</div>

---

> 🚧 **Heads up before you flash it on your grandma's router:** `uclair` is a
> fast-moving work in progress. P0 (static/TLS/UCI), P1 (streaming CGI/ucode),
> and P2 (hardened `/ubus`) are all ✅ shipped, tested in **real OpenWrt 25.12.1**
> CI containers, and smoke-tested on a real **`AX3000T-AP`**. P3 `procd`
> init, `.apk` packaging, and one-command cutover/rollback tooling are in place;
> live `80`/`443` router cutover verification is up next. Check
> [docs/UCLAIR.md](docs/UCLAIR.md) and
> [docs/plans/uhttpd-compat.md](docs/plans/uhttpd-compat.md) for the serious
> grown-up charter.

## 🤔 Wait, what even IS `uclair`?

Ever looked at `uhttpd-mod-ubus` (`GHSA-788h-w5m4-j5xv`, CVSS **9.8**, chilling
in OpenWrt since **2013** 🍷) and thought *"huh, maybe a 24-bit blob length
overflow shouldn't hand root shell access to anyone on the LAN"*?

Same. So we took [Pingclair](https://github.com/dorianverlaine/pingclair),
put it on an aggressive holiday diet ✂️ (**23.4 MB → 3.51 MiB**, **-85%**),
ripped out Pingora, ACME, H3, L4, and the 43k-line Caddyfile compiler, bolted on:

- 🧭 **Native `/etc/config/uhttpd` UCI reader** (handles stock OpenWrt 25.12.1
  files straight up — including the dead default `lua_prefix` 👻 and dual-stack
  `0.0.0.0` + `[::]` with `IPV6_V6ONLY`!)
- ⚡ **`hyper 1.12` (HTTP/1.1 + HTTP/2) + `tokio-rustls` (`ring` only)** — zero
  OpenSSL, zero BoringSSL, zero `aws-lc-sys`!
- 📦 **Battle-tested `uclair-static`** — Range, ETag, LRU cache, cached `gzip`
  compression!
- 🐚 **Full-duplex streaming RFC 3875 CGI/1.1 + `ucode_prefix`** — streams
  HTTP request bodies straight into child `stdin` (cumulative 16 MiB cap, zero
  48 MiB buffering OOM risk on 31 MB routers!) and streams `stdout` back in
  bounded 16 KiB chunks, with scrubbed env, `kill_on_drop`, `DOCUMENT_ROOT`,
  `{%` template auto-detection in `UcodeBridge`, and `max_requests` permit
  held until EOF!
- 🛡️ **Zero-`unsafe` `/ubus` JSON-RPC 2.0 + pure-Rust `ubusd` wire client** —
  designed to eliminate the `GHSA-788h-w5m4-j5xv` bug class (never claiming
  "unhackable"!): 64 KiB body cap, JSON nesting depth cap (16), batch cap (16),
  `list` path cap (64) + deduplication, incremental 1 MiB response ceiling,
  anti-spoofing `ubus_rpc_session` rejection, fail-closed `rpcd` ACL check
  (`-32002`), concurrency limit (`16`), and a deterministic 2,000-iteration
  adversarial TLV fuzz test in `ubus_wire.rs`. *(Note: `GET /ubus/subscribe/<path>`
  SSE event streaming is **not yet implemented** and returns `404`.)*

## 📊 Real Hardware Numbers (`AX3000T-AP`, `aarch64_cortex-a53`, kernel `6.18.55`)

Wait — wasn't a 31 MB RAM router supposed to be *"too small for Rust"*? Plot
twist. Running straight out of `/tmp` alongside live `uhttpd` on OpenWrt
SNAPSHOT (`MemAvailable: 30.7 MB`, `/overlay: 55.2 MB`):

| Metric | 🦀 `uclair` (`3.51 MiB` static) | 🦕 `uhttpd` (`61K` + `20.1K` dynamic) |
| --- | ---: | ---: |
| `gzip -9` binary size | **`1.77 MiB`** (`1,858,066` B) | dynamically linked |
| Idle `VmRSS` | **`2.49 MiB`** (`2,552` kB, 1 thread) | `1.05 MiB` (`1,072` kB, 1 thread) |
| Post-request `VmRSS` / `VmHWM` | **`2.70 MiB`** (`2,764` kB, 1 thread) | — |
| `/cgi-bin/luci` login page | `HTTP 403`, **`2,803 B`** | `HTTP 403`, **`2,803 B`** |
| Diff vs `uhttpd` LuCI HTML | **🎯 0 bytes (byte-for-byte identical!)** | baseline |
| `/ubus` `POST list` | **34 live objects (identical!)** | baseline |
| `cascade.css` (gzip, browser total) | **`15.43 ms`** (`9,945 B` cached!) | `16.77 ms` (`44,437 B` raw) |
| `index.html` (total median, 20 runs) | **`10.24 ms`** | `10.38 ms` |

*(No, it still doesn't belong on a 1999 mipsel toaster with 8 MB RAM — keep
your `uhttpd` there! 🍞)*

## 😈 Completely Unnecessary `wrk` Torture Test (for science & fun!)

Would any home router ever face 200 concurrent clients hammering `/ubus`?
**Absolutely not.** Did we run `wrk 4.2.0` against both single-threaded servers
inside `openwrt-armsr:25.12.1` anyway? **Absolutely yes.**

| Scenario (`openwrt-armsr:25.12.1`, 1 thread each) | 🦀 `uclair` (`:18080`) | 🦕 `uhttpd` (`:18081`) | Ratio |
| --- | ---: | ---: | ---: |
| `index.html` (`664 B`, `c=64`, 5s) | **`45,357 req/s`** (`38.8 MB/s`) | `1,273 req/s` (`1.1 MB/s`) | **35.6×** |
| `cascade.css` identity (`44 KB`, `c=64`, 5s) | **`35,261 req/s`** (**`1.45 GB/s`!**) | `18,779 req/s` (`793 MB/s`) | **1.9×** |
| `cascade.css` gzip (`9.9 KB` cached, `c=64`, 5s) | **`39,747 req/s`** (`384 MB/s`) | `18,271 req/s` (`771 MB/s`, raw) | **2.2×** |
| `index.html` burst (`664 B`, `c=200`, 5s) | **`48,642 req/s`** (`41.6 MB/s`) | `3,564 req/s` (`3.0 MB/s`) | **13.6×** |
| `/ubus POST list` (`c=8`, real `ubusd`, **0 errors**) | **`8,915 req/s`** (`0.91 ms` avg) | `178 req/s` (`44.6 ms` avg) | **50.1×** |
| `/ubus POST list` (`c=16`, real `ubusd`, **0 errors**) | **`10,583 req/s`** (`1.52 ms` avg) | `352 req/s` (`45.1 ms` avg) | **30.0×** |
| `/ubus POST list` (`c=32`, overload guard test) | `20,216 req/s` (`57,551` safe `503`s) | `710 req/s` (`45.7 ms` avg) | 🛡️ |
| Post-torture `VmRSS` | **`2.82 MiB`** (`2,888` kB) | `1.21 MiB` (`1,244` kB) | +1.6 MiB |
| Peak `VmHWM` (at `c=200`) | `11.17 MiB` (`11,440` kB) | `2.34 MiB` (`2,396` kB) | +8.8 MiB |

### Controlled `TCP_NODELAY` Check (`uclair` `1` vs `0` vs `uhttpd`)

We checked whether `TCP_NODELAY` alone explained the gap using
`UCLAIR_TCP_NODELAY=0` vs `1` inside the same OpenWrt 25.12.1 container:

| Scenario | `uclair` (`TCP_NODELAY=1`) | `uclair` (`TCP_NODELAY=0`) | `uhttpd` (default) |
| --- | ---: | ---: | ---: |
| `index.html` (`664 B`, `c=64`, 5s) | **`45,610 req/s`** (`33.35 ms`) | **`43,722 req/s`** (`35.91 ms`) | `1,254 req/s` (`56.34 ms`) |
| `/ubus POST list` (`c=16`, 0 errors) | **`9,806 req/s`** (`1.62 ms`) | **`11,069 req/s`** (`1.45 ms`) | `356 req/s` (`44.74 ms`) |

> 🤓 **Actual root cause:** turning `TCP_NODELAY` **off** barely moved `uclair`
> at all! `hyper` coalesces HTTP headers + body into one write, whereas
> `uhttpd`'s `ustream` performs separate writes for headers, chunk framing, and
> body — triggering Linux's 40 ms delayed ACK on `uhttpd`, not on `uclair`.
> And `uclair` still opens a **brand-new Unix socket per `/ubus` RPC** so a
> timed-out call can never corrupt another caller's state; at `c=32`,
> `MAX_CONCURRENT_RPCS = 16` cleanly sheds overload with `503`s. 💥

## 🛠️ Build & Run

```bash
# 🦀 Build the release binary (exact CI toolchain!)
cargo +1.100.1 build --release --bin uclair

# 🧭 Validate your stock OpenWrt UCI config
uclair validate /etc/config/uhttpd

# 🚀 Run directly against /etc/config/uhttpd
uclair run /etc/config/uhttpd

# 📁 Or serve a plain directory like it's 1995 (but memory-safe!)
uclair file-server --root /www --listen 0.0.0.0:8080
```

Want to run the exact **OpenWrt 25.12.1 (`armsr/armv8`) differential E2E suite**
that gates every push in GitHub Actions?

```bash
scripts/test-openwrt-e2e.sh /path/to/uclair-aarch64-musl
```

It spins up real `ubusd`, `rpcd`, `ucode`, LuCI, and `uhttpd` in a 4.8 MB
official OpenWrt container and checks EC P-256 HTTPS, `307` redirects,
byte-for-byte LuCI HTML parity, HTTP/HTTPS form login + logout, a SHA-256
verified 2 MiB streamed CGI download, direct **`UcodeBridge`** execution
(both a custom `uhttpd.recv`/`uhttpd.send` handler and real
`/usr/share/ucode/luci/uhttpd.uc`), `GHSA-788h-w5m4-j5xv` deduplication,
batch JSON-RPC, UCI staging, and `rpcd` ACL enforcement. 🧪

## 📦 OpenWrt 25.12+ APK Package & `procd` Cutover

Build an APK v3 package and `packages.adb` feed index from a static musl binary:

```bash
scripts/build-openwrt-apk.sh \
  --bin target/aarch64-unknown-linux-musl/release/uclair \
  --version 0.3.0-alpha.6 \
  --index
```

The package installs `/usr/sbin/uclair`, `/etc/init.d/uclair` (`procd`), and
`/usr/sbin/uclair-cutover` alongside `uhttpd` without stopping it or modifying
`/etc/config/uhttpd`:

```bash
# Install from a local package or feed
apk add --allow-untrusted ./uclair-0.3.0_alpha6-r1.apk

# Inspect current service state
uclair-cutover status

# Validate /etc/config/uhttpd, switch 80/443 to uclair (auto-rollback on failure)
uclair-cutover enable

# Revert immediately to uhttpd
uclair-cutover rollback
```

## 🗺️ Roadmap

- ✅ **P0**: Static file server + manual TLS (`/etc/uhttpd.crt` / `/etc/uhttpd.key`) + native `/etc/config/uhttpd` UCI reader on `hyper 1.12` + `tokio-rustls`.
- ✅ **P1**: Streaming `/cgi-bin/*` + `ucode_prefix` LuCI handler + byte-for-byte LuCI login page parity.
- ✅ **P2**: Hardened pure-Rust `/ubus` JSON-RPC 2.0 + `ubusd` wire client + live `openwrt-armsr:25.12.1` E2E CI gate + `AX3000T-AP` hardware canary.
- 🚧 **P3**: OpenWrt APK v3 packaging (`scripts/build-openwrt-apk.sh`), `procd` init script (`/etc/init.d/uclair`), and `uclair-cutover` rollback helper are implemented; live router `80`/`443` cutover and reboot soak are still pending.

## 📚 Docs

- [docs/UCLAIR.md](docs/UCLAIR.md) — fork charter, target hardware, and cut status.
- [docs/plans/uhttpd-compat.md](docs/plans/uhttpd-compat.md) — P0–P3 OpenWrt `uhttpd` compatibility plan.
- [Upstream Pingclair](https://github.com/dorianverlaine/pingclair) — the awesome project this fork trimmed down from.

## 📄 License

`uclair` is forked from Pingclair under the [Apache License 2.0](LICENSE). See
[NOTICE](NOTICE) for upstream attribution and third-party notices.

---

<div align="center">

*🎄 Merry Christmas, happy hacking, and may your routers stay memory-safe in 2027! 🎅🎁🦀*

</div>

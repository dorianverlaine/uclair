# Petitclair charter

Petitclair is a down-sized fork of [Pingclair](https://github.com/dorianverlaine/pingclair)
aimed at replacing OpenWrt's `uhttpd`. It is a work in progress, not a production
web server yet.

## Starting point

- Upstream: Pingclair at `d9da1494` (`main`, 2026-12-25).
- Git history is preserved. `upstream` is Pingclair; `origin` is the future
  Petitclair repository.
- The first Petitclair change is this charter.

## Target

Start with the `xr30` gateway (aarch64, musl, 226 MB MemAvailable, 146 MB free
overlay). The AX3000T has only ~31 MB available and the r3g is mipsel, so they
are not initial targets.

A replacement for `uhttpd` needs at least:

- static files and the LuCI assets under `/www`;
- TLS with the existing `/etc/uhttpd.crt` and `/etc/uhttpd.key`;
- `cgi_prefix` (`/cgi-bin/*`) and the ucode LuCI handler
  (`/cgi-bin/luci=/usr/share/ucode/luci/uhttpd.uc`);
- the `/ubus` JSON-RPC endpoint with its session/ACL behaviour;
- a UCI mapping for `uhttpd.*`, procd lifecycle, and package size/memory small
  enough for a router.

Pingclair currently has none of the CGI/ucode/ubus plumbing. Those are design
work, not just deletions.

## First cut (this phase)

Remove code and surface that a small `uhttpd` replacement does not need:

- Layer 4 routing (`pingclair-l4`);
- the Admin API (`pingclair-api`);
- HTTP/3 / QUIC / BoringSSL (`quiche`, `tokio-quiche`, `boring`, quic modules);
- ACME / DNS-01 and the ACME state store;
- the public web site, benchmarks, release workflow and unrelated CI.

Keep for now: the Pingclairfile parser/compiler, the static file handler, the
proxy core (useful for development), and the runtime crate.

## Rules

- Work only in the Petitclair checkout (or subagent worktrees under it).
- Do not change the upstream Pingclair repository.
- Record rejected cuts in this file or a linked note; a capable feature that is
  cut is not deleted from history.
- No `pingclair.com` links become `petitclair.com`; that domain does not exist.
  Keep upstream references where they are true.

## Cut status

- **HTTP/3 / QUIC is cut.** quiche, tokio-quiche, the H3 proxy/runtime code,
  its config surface and its test/CI tooling are gone; see
  [`plans/http3-cut.md`](plans/http3-cut.md) for the inventory, verification
  and remaining work.
- **BoringSSL is still linked for TLS.** The rustls switch is feasible only
  after deciding what happens to per-SNI `client_auth`, and needs a rustls
  replacement for the asynchronous certificate resolver. The blockers, the
  APIs that cause them and the proposed order are in the same plan.
- **Rejected for now:** flipping Pingora to its `rustls` feature while keeping
  client auth as it is. rustls's client verifier is per listener and has no
  SNI, so that flip would silently weaken the documented per-site mTLS modes.

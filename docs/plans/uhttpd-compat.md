# uhttpd compatibility: what Petitclair has to grow

Status: design note for `uclair`'s OpenWrt compatibility surface. P0 (static/TLS/UCI), P1 (CGI/ucode), and P2 (hardened `/ubus` JSON-RPC + pure-Rust `ubusd` wire client) are implemented and verified in OpenWrt 25.12.1 CI containers; P3 APK v3 packaging (`scripts/build-openwrt-apk.sh`), `procd` init (`/etc/init.d/uclair`), and `uclair-cutover` are implemented; live `xr30` / router `80`/`443` cutover verification is still pending.

The first target is the `xr30` gateway (ImmortalWrt 25.12.1, aarch64, musl).
The observed `uhttpd` is 62,418 bytes and listens on `0.0.0.0:80` and
`[::]:80`. Its configuration includes:

```
home=/www
cgi_prefix=/cgi-bin
ucode_prefix=/cgi-bin/luci=/usr/share/ucode/luci/uhttpd.uc
ubus_prefix=/ubus
cert=/etc/uhttpd.crt
key=/etc/uhttpd.key
```

`/www` holds `index.html`, `luci-static/`, and `cgi-bin/` with `luci`,
`cgi-backup`, `cgi-download`, `cgi-upload`, and `cgi-exec`. This file is a
snapshot of the compatibility surface, not a commitment to every uhttpd option.

## 1. HTTP surface

Must work:

- IPv4 and IPv6 listeners on 80 and 443, TLS with the existing certificate and
  key paths.
- Static files from `/www`, including the paths used by LuCI (`/luci-static/`).
- Conditional and range requests, and content compression where already
  provided by `pingclair-static`.
- The redirects and canonical file/directory handling already in
  `pingclair-static`.

Can be deferred: HTTP/2, HTTP/3, ACME, Layer 4, the Admin API, load balancing and
general reverse proxying. HTTP/2 is probably nearly free if it is part of the
Pingora/hyper dependency, but it is not an acceptance requirement for the first
`uhttpd` replacement.

## 2. CGI and the ucode LuCI handler

This is the first large gap. Pingclair's configuration adapter explicitly
refuses a Caddy `cgi` directive; it does not spawn per-request CGI children
(`pingclair-config/src/caddyfile/adapter/registry.rs`).

On xr30, `/usr/share/ucode/luci/uhttpd.uc` is a small entry point:

```js
import dispatch from 'luci.dispatcher';
import request from 'luci.http';

global.handle_request = function(env) {
    let req = request(env, uhttpd.recv, uhttpd.send);
    dispatch(req);
    req.close();
};
```

`/www/cgi-bin/luci` is another small ucode entry point with the same shape. The
important part is that the `uhttpd.recv` and `uhttpd.send` globals are supplied
by uhttpd's embedded ucode integration; they are not generic CGI functions.
`/www/cgi-bin/cgi-{backup,download,upload,exec}` are the other CGI helpers the
LuCI file-management features use.

uhttpd's own ucode handler is in-process, so a replacement has to pick one of:

1. **uCode runner bridge** — expose the `uhttpd.recv`/`uhttpd.send` pair and the
   CGI request environment to `/usr/bin/ucode` (or a FastCGI wrapper) and feed
   the rendered bytes to the HTTP response. Probe whether the generic `ucode`
   binary can load the same module without uhttpd symbols; do not assume it can.
2. **LuCI adapter** — make `luci.http` use a normal CGI/FastCGI contract and
   run LuCI under an existing FastCGI helper. This touches LuCI, so it is more
   than a Petitclair-only change.
3. **Process-per-request CGI** — the Caddy `cgi` model. Simple, but it is the
   model Pingclair explicitly rejected on privilege-boundary grounds. If used,
   define the environment scrubbing and timeout rules explicitly.

The contract needs at least: `REQUEST_METHOD`, `SCRIPT_NAME`, `PATH_INFO`,
`QUERY_STRING`, `CONTENT_TYPE`, `CONTENT_LENGTH`, `REMOTE_ADDR`, `HTTP_*`,
`SERVER_PROTOCOL`, request body streaming, response header/body split, `Status:`
handling, and a `script_timeout`-like bound. The CHANGELOG has several past
CGI-environment fixes worth reusing as test fixtures.

## 3. `/ubus` JSON-RPC

LuCI uses this endpoint for authentication, sessions, ACL checks and most
backend RPCs. It is the surface that produced the uhttpd 9.8 vulnerability, so
proxying `/ubus` back to uhttpd is not a fix. The replacement must implement it
independently (source: openwrt/uhttpd `ubus.c`).

Observed HTTP forms in uhttpd's module:

- `POST /ubus`: JSON-RPC 2.0 request object; methods `list` and `call`.
  `call` takes `[session_id, object, method, data]`; `list` takes object paths.
- `POST /ubus/call/<object>` and `GET /ubus/list[/<path>]` are also
  routed by the module. `GET /ubus/subscribe/<path>` (SSE event streaming) is
  **not implemented yet** and intentionally returns `404 Not Found`.
- `Authorization: Bearer <sid>` selects the session; the default session is
  `00000000000000000000000000000000`.
- CORS `OPTIONS` handling is part of the module.
- The body limit is 65,536 bytes, list inputs are bounded and duplicate paths
  are ignored in the post-fix code. JSON-RPC errors use the usual -326xx codes
  plus uhttpd's own (-32000 object, -32001 session, -32002 access denied,
  -32003 timeout).

The replacement should be written in memory-safe code and enforce its own
bounds on request size, path count, response size and batch length. The
current ACL semantics (sessions and object/method access) live in ubus/rpcd;
find the exact implementation before copying any policy. A Rust process can
reach ubusd either through a small libubus FFI layer or by talking the ubus
binary protocol on its Unix socket; choose after a spike. Do not shell out to
the `ubus` CLI on every lookup.

The `list` response has two shapes: a plain array when no paths are given, and
an object keyed by path with signatures for path-qualified requests. LuCI
depends on this shape. Write differential tests against the current uhttpd
before implementing the Rust encoder.

## 4. UCI configuration and procd

The existing `/etc/config/uhttpd` keys above should be mapped without asking the
operator to rewrite the web configuration (the LuCI app writes this UCI file).
Decide between a thin UCI -> Pingclairfile translator and a native UCI reader.
`listen_http`, `listen_https`, `home`, `cert`, `key`, `cgi_prefix`,
`ucode_prefix`, `ubus_prefix`, `script_timeout` are the first set.

The init script must use procd, support start/stop/reload, and return quickly;
uhttpd's `max_requests` / per-source limits need equivalent bounded admission or
explicit documentation. Nothing needs the uhttpd binary or its plugins at
runtime.

## 5. Constraints

The current fork has these measurements (2026-12-25): xr30: 226 MB MemAvailable,
146 MB free overlay; AX3000T: 31 MB MemAvailable, 55 MB free overlay; r3g:
mipsel and unsupported. Pingclair's aarch64 release is 23.4 MB uncompressed and
its idle file-server RSS was 22.6 MB on macOS, before adding ucode/ubus.
Therefore xr30 is the only realistic first host. Keep HTTP/3, BoringSSL, L4,
Admin API and ACME out. A build must be a musl aarch64 target; the published
glibc artifact will not run on OpenWrt.

## 6. Phased plan

### P0 — static server spike (no LuCI yet)

Build a static-only aarch64-musl binary, run it on a spare port on xr30, and
compare file responses (GET, HEAD, Range, If-Modified-Since, 404, directories)
with the real uhttpd. Measure RSS, binary size, startup time. Acceptance:
same status/headers/body for the static fixture set and no impact on the live
uhttpd.

### P1 — ucode/CGI adapter

Pick one option from section 2. Get `/cgi-bin/luci` to return the LuCI login
page. Acceptance: login page and static assets load from a non-80 port with
the production `/www` tree; no `.uc` code is modified.

### P2 — `/ubus` and login

Implement the JSON-RPC endpoint and session flow. Acceptance: log in through a
browser, read the status page, change and roll back a harmless setting, list
and invoke one protected method via ACL, logout; compare responses with
uhttpd for malformed input, duplicates, large bodies and batch requests.

### P3 — cutover readiness

UCI mapping, procd init, reload semantics, TLS files. Acceptance: stop uhttpd,
start Petitclair on :80/:443, run the LuCI acceptance list from P2, survive a
reboot, and roll back by starting uhttpd alone. This must be tested on xr30
with a serial console or the documented recovery path available.

## Open questions

- Exact libubus ACL implementation and the session object flow (verify in
  ubus/rpcd, not from memory).
- Whether a standalone ucode process can supply the LuCI handler globals.
- Acceptable idle memory for xr30 after ucode/ubus are present.
- Which uhttpd behaviours LuCI actually exercises, by tracing real requests; do
  not port uhttpd options only because they exist.

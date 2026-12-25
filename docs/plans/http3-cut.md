# HTTP/3 cut — landed scope and the BoringSSL remainder

Status: **HTTP/3 and QUIC are removed; BoringSSL is still the TLS backend.**
This branch (`cut/h3`, based on `cffaf54e`) keeps the tree compiling, tests the
HTTP/1.1 and HTTP/2 surface, and records the remaining BoringSSL work below.
The rustls switch is not a mechanical feature flip in this tree; the reasons
are concrete and are listed with the APIs that cause them.

## What was cut

### Dependencies and vendored sources

- `tokio-quiche = "=0.23.0"` removed from the workspace dependencies and
  `pingclair-proxy`; `quiche = { path = "vendor/quiche" }` and the
  `foundations` compatibility patch removed.
- `vendor/quiche` (92 tracked files) and `vendor/foundations-compat` (2 files)
  deleted, together with their workspace `exclude` entries.
- `Cargo.lock` went from 5,665 to 4,768 lines. `cargo tree -i quiche`,
  `cargo tree -i tokio-quiche`, `cargo tree -i foundations` and
  `cargo tree -i openssl-sys` now match nothing. `boring-sys` remains one
  graph, used by Pingora's BoringSSL listener and the mTLS code.
- The now-unreachable advisory ignores for `yaml-rust` (came through
  `foundations`) and `humantime` (came through `quiche/qlog`) were removed from
  `deny.toml`, and the audit helper no longer checks a `vendor/quiche`
  provenance file.

### Proxy and runtime

- Deleted `pingclair-proxy/src/quic.rs` (11,618 lines),
  `src/quic/response_wakeup_tests.rs`, `src/alt_svc.rs` (235 lines) and
  `src/h3_header_deadline.rs` (181 lines).
- Removed the `Alt-Svc` downstream module and the `PingclairProxy::alt_svc`
  field/`set_alt_svc`/`clear_alt_svc`; removed the H3 metrics
  (`pingclair_h3_connections`, `pingclair_h3_requests_total`).
- Removed the quiche-only response-encoding helpers, the raw H3 framing check
  and the H3-only `RequestVars`/`ResponseHeaderPolicy` accessors. The shared
  HTTP policy code that H1/H2 use is unchanged.
- Removed the QUIC-only drain state (`OPEN`, `CLOSING`, `OpenConnection`,
  `is_closing`, `closing`, `close_connections`) and the `unclosed` shutdown
  report; the request `InFlight` count and `begin_stopping`/`stopping` remain
  for H1/H2 and L4.
- Deleted `pingclair/src/run/http3.rs` (157 lines) and its `mod`; removed the
  UDP socket bind and `https_ports` collection from `run/listeners.rs`, the
  `h3_cert_table` plumbing from `runtime_listeners.rs`, the H3 certificate
  seed/refresh helpers from `certs.rs`, the `h3_ports` descriptor estimate,
  and the temporary TLS runtime that only seeded the H3 certificate table.

### Configuration and CLI surface

- Removed `GlobalConfig.http3`, `TlsConfig.http3`, `ListenerOptions.http3` and
  the parser's duplicate `ListenerOptions.http3`; removed `Protocol::H3`.
- `servers { protocols … h3 }` is rejected by the adapter (as an unknown
  protocol) rather than silently accepted; `tls { http3 … }` is now an unknown
  TLS directive. `protocols h1 h2` still parses, but it has no effect now:
  H1/H2 are the only protocols this build has.
- Removed the compiler/merge logic for the three config fields and regenerated
  all 22 golden `.pingclairtest` fixtures so the frozen output no longer
  contains `"http3"`.
- Examples and JSON fixtures that carried `"http3": false`/`"http3": true` were
  cleaned up (`examples/`, integration fixtures, `validate-linux-commit.sh`,
  `remote-production-fixture.sh`).
- Removed the H3-only paths from `pingclair-config`/`pingclair-src` tests and
  added refusal tests for `tls { http3 off }` and `protocols h1 h2 h3`.

### Tests, scripts and CI

- Deleted the H3 test harness (`pingclair-proxy/tests/h3_end_to_end.rs`,
  2,886 lines plus 33 files), `h3_in_memory_certs` (450 lines plus its module),
  `integration/h3_bind.rs` and `integration/alt_svc_opt_out.rs`, and the three
  `#[ignore]` ngtcp2-curl tests in `encode*.rs`.
- Deleted `scripts/h3-go/` and all `scripts/test-h3*` clients; removed the
  `h3`, `h3spec`, `h3-go`, `h3-go-check` and `h3-go-test` recipes from the
  justfile; deleted `.github/workflows/h3.yml` and the postmerge `h3` job.
- Cleaning out the dead code also removed the H3 helpers that the
  compiler/clippy reported as unused; no `#[allow(dead_code)]` was added.

## Verification (rustc 1.100.1, macOS aarch64)

Run from the worktree root; none of these claims is about Linux.

```text
cargo +1.100.1 check --workspace --all-targets        passed (no warnings)
cargo +1.100.1 clippy --workspace --all-targets -- -D warnings   passed
cargo +1.100.1 fmt --all -- --check                    passed
cargo +1.100.1 nextest run -p pingclair-config --no-fail-fast    711 passed
cargo +1.100.1 nextest run -p pingclair-proxy --no-fail-fast     403 passed
cargo +1.100.1 nextest run -p pingclair --no-fail-fast -E 'kind(lib) | kind(bin)'   66 passed
cargo +1.100.1 nextest run -p pingclair --test integration --no-fail-fast   543 passed, 6 skipped (3 slow)
```

The integration run includes the TLS/mTLS, SNI-alert, reload, admin and
restart-boundary suites. `UPDATE_GOLDEN=1 cargo +1.100.1 test -p pingclair-config --test golden`
was used once to regenerate the 22 fixtures; the normal golden test then
passed. Not run here: `just ci` (bench smoke), Linux builds, `just audit`,
docs lint.

## Remaining: BoringSSL → rustls

This is the second half of the task and is **not** a one-line feature flip.
The BoringSSL dependency is used on four paths:

1. `pingclair`: `pingora` with `features = ["proxy", "boringssl"]` and a
   direct `boring` dependency; `pingclair/src/certs.rs` implements Pingora's
   `TlsAccept::certificate_callback` with `SslRef::set_certificate`,
   `add_chain_cert`, `set_private_key`, and `DynamicCertResolver` records the
   listener-security revision in BoringSSL ex-data. `tls_name_alert.rs`
   installs a `SslContextBuilder::set_servername_callback`.
   `run/listeners.rs` disables tickets/session cache for mTLS listeners
   through `SslOptions::NO_TICKET` and `SslSessionCacheMode::OFF`.
2. `pingclair-proxy`: `pingora-core` and `pingora-cache` both enable
   `boringssl`; `client_auth.rs` is a BoringSSL verification implementation
   (custom `SslVerifyMode`/verify callback, `X509Store`, ex-data for the
   handshake revision, and `boring_sys::X509_STORE_CTX_set_purpose` for the
   client-certificate purpose check).
3. `pingclair-api`: `config_etag.rs` calls `boring::sha::sha256` (the easy
   one to replace with `ring` or `sha2`).
4. `pingclair-proxy`: `boring`, `boring-sys` and `foreign-types` are direct
   dependencies, and `pingclair` has a direct `boring`.

Pingora 0.9.1 does have a `rustls` feature (it forwards to
`pingora-core`, `pingora-proxy`, `pingora-cache` and
`pingora-load-balancing`), and the rustls `TlsSettings` exposes
`set_cert_resolver(Arc<dyn ResolvesServerCert>)` and
`set_client_cert_verifier(Arc<dyn ClientCertVerifier>)`. The blockers are
below.

### Blocker 1 — dynamic SNI certificate resolution is async and BoringSSL-shaped

`DynamicCertResolver::certificate_callback` is async: it
`await`s `TlsManager::resolve_pem`, which can trigger internal-CA issuance or
ACME issuance, and installs the resulting chain/key directly on `SslRef`.
rustls's `ResolvesServerCert::resolve(&self, ClientHello)` is synchronous.
`TlsManager::resolve_cert` is also async and its cache is behind async
issuance. Turning this into a rustls resolver needs a design decision:

- a pre-seeded snapshot table refreshed in the background (the pattern the
  removed H3 `CertTable` used), returning no certificate for a name until the
  first background issuance completes; or
- a blocking boundary (for example `block_in_place` + a runtime handle) around
  the async resolver, with its own deadlock/cancellation analysis.

It also has to preserve manual certificates, internal wildcard coverage,
`default_sni` (no-SNI clients), full-chain installation, reload rotation and
the exact SNI refusal alerts. The BoringSSL servername callback used by
`tls_name_alert.rs` has no rustls `TlsSettings` equivalent: rustls's
`TlsRef` exposes only post-handshake fields (`peer_certificate_der`,
`server_name`, cipher/version); it has no ex-data slot and Pingora's
`TlsAccept::certificate_callback` is documented as OpenSSL/BoringSSL-only.

`handshake_complete_callback` is still available in the rustls listener, so
the downstream identity can be rebuilt from `TlsRef::server_name()`, but the
security revision currently travels in BoringSSL ex-data and would need a new
representation or the removal of revision-based invalidation.

### Blocker 2 — client_auth is per-SNI BoringSSL policy

`CompiledClientAuth` supports four modes per site (`request`, `require`,
`verify_if_given`, `require_and_verify`), per-site pinned leaves, combined
trust pools and system roots, and it installs the chosen mode in the SNI
callback so that two names on one listener can demand different things.
A rustls `ClientCertVerifier` is attached to the listener's `ServerConfig`
and is not given the SNI, so it cannot reproduce that policy. Porting means
either:

- changing the contract to one verifier per listener (a fail-closed semantic
  change and a test rewrite), or
- cutting the `tls client_auth` feature and its config types
  (`ClientAuthConfig`, `ClientAuthMode`, `TrustPool`), compiler/adapter
  surface, route admission and tests — a separate product decision and a
  large cut of its own.

The BoringSSL-only client-purpose check (`X509_STORE_CTX_set_purpose`) and
the custom `SslVerifyError`/`SslAlert` responses have to be re-expressed in
rustls terms (webpki verification errors and rustls alerts) either way.
Resumption must also stay disabled for any listener with mTLS; that is a
BoringSSL context setting today with no direct Pingora-rustls setter.

### Proposed order for the rustls cut (separate branch/PR)

1. **Decide the mTLS contract first.** Either cut `client_auth` from Petitclair
   (and document the rejected capability), or accept per-listener rustls
   verifiers and rewrite the four modes' tests. Do not flip the backend while
   pretending the per-SNI behavior is unchanged.
2. Replace `pingclair-api/src/config_etag.rs`'s `boring::sha::sha256` with
   `ring::digest::SHA256` or `sha2` (independent, small).
3. Build a rustls `ResolvesServerCert` replacement for `DynamicCertResolver`
   (decide snapshot/background refresh versus blocking) and port the
   `tls_name_alert` refusal semantics. Keep the H1/H2 TLS integration tests
   as the acceptance gate (`sni_alerts`, `two_name_sites`,
   `custom_acme_ca`, `cert_export_dir`, `service_reload`, the mTLS tests if
   they survive step 1).
4. Remove ex-data/revision plumbing, `SslOptions`/session-cache calls and the
   `foreign-types`/`boring-sys` purpose check from `client_auth.rs` (or delete
   the module if step 1 cut the feature).
5. Flip the features in the manifests:
   - `pingclair`: `pingora = { workspace = true, features = ["proxy", "rustls"] }`
   - `pingclair-proxy`: `pingora-core` features `["rustls", "connection_filter"]`,
     `pingora-cache` feature `["rustls"]`
   - remove `boring`, `boring-sys`, `foreign-types` from the workspace and
     every crate; remove remaining `boring` mentions from `listeners.rs`,
     `certs.rs`, `err` handling.
   `cargo tree -i boring-sys` and `cargo tree -i openssl-sys` must both match
   nothing.
6. Re-run `cargo check --workspace --all-targets`, clippy, fmt and the full
   `pingclair` integration suite; run a Linux build before claiming TLS is
   portable. `just h3` no longer exists — there is no H3 gate to run.
7. Rewrite the BoringSSL-specific parts of `docs/guardrails/tls.md`,
   `docs/guardrails/proxy.md`, `AGENTS.md` and `CLAUDE.md` once the backend
   actually changes (they currently describe the pre-cut invariants).

## Deliberate follow-ups left outside this branch

- `benchmarks/aws-h3/` still exists and is H3-only; it belongs to the
  benchmarks/web cut (or a direct delete after this branch merges).
- README, CHANGELOG, `docs/guardrails/*`, `AGENTS.md` and `CLAUDE.md` still
  describe HTTP/3, `just h3` and the BoringSSL/QUIC coupling. They were not
  rewritten here to keep this cut to the build and tests; they must be pruned
  before Petitclair is described as shipped.
- `scripts/setup-tracker.sh` still has the historical `h3` label and
  `.github/actions/setup-rust-cache/action.yml` still mentions `h3.yml`
  (labels are churn-sensitive; update deliberately).
- `protocols h1 h2` in the Caddyfile is accepted but no longer has anything to
  toggle. The `protocols` directive can be removed or documented as a no-op
  in a later config cut.
- Residual `HTTP/3`/`QUIC` mentions in comments (for example policy parity
  notes and the FastCGI `HTTP/3.0` protocol string) are documentation, not
  live code; they are harmless but should be cleaned up with the docs pass.

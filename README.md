<div align="center">

# Petitclair

**A work-in-progress fork of [Pingclair](https://github.com/dorianverlaine/pingclair), being cut down for the OpenWrt `uhttpd` replacement role.**

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

</div>

---

> 🚧 **Petitclair is a work in progress.** It is not a production web server,
> has no releases, and is not a `uhttpd` replacement yet. Read
> [docs/PETITCLAIR.md](docs/PETITCLAIR.md) for the fork charter and the
> [upstream Pingclair repository](https://github.com/dorianverlaine/pingclair)
> for the project it is forked from. The `pingclair` binary and `Pingclairfile`
> format keep their upstream names for now; renaming is pending.

## 🧭 What Petitclair is

Petitclair starts from [Pingclair](https://github.com/dorianverlaine/pingclair),
a Rust web server and reverse proxy built on Cloudflare Pingora, and removes the
parts a small `uhttpd` replacement for OpenWrt does not need. The first target is
the `xr30` gateway (aarch64, musl). The [fork charter](docs/PETITCLAIR.md)
records the target, the first-cut scope, and the functions a `uhttpd` replacement
must eventually provide: static files and LuCI assets under `/www`, TLS with the
existing `/etc/uhttpd.crt` and `/etc/uhttpd.key`, `cgi_prefix` and the ucode LuCI
handler, the `/ubus` JSON-RPC endpoint, and UCI and procd integration.

Those CGI, ucode, and ubus pieces do not exist in upstream Pingclair. Adding them
is design work, not deletion. The first cut removes the Layer 4 router, the Admin
API, HTTP/3/QUIC and BoringSSL, ACME, and the upstream public site, benchmarks,
and release surface. The Pingclairfile parser and compiler, static file handler,
proxy core, and runtime crate are kept for now, as the charter records.

## 🚧 Current state

Petitclair is in its first cut. It inherits upstream Pingclair's full-size code
and documentation, so features the charter removes may still be present in the tree;
their presence is not a Petitclair commitment. There are no Petitclair releases,
installers, container images, published benchmarks, or production support, and
upstream Pingclair's documentation, downloads, and support do not apply to this
fork.

The upstream names are retained for now: the command is still `pingclair`, the
configuration format is still `Pingclairfile` and `*.pingclair`, the crates are
still `pingclair-*`, and references to `pingclair.com` point at upstream
Pingclair. Renaming is pending.

## 🛠️ Build from source

At this starting point the inherited Cargo build applies; the
[upstream installation guide](https://pingclair.com/start/install/) describes its
prerequisites, some of which change as the cut proceeds. From this checkout:

```bash
cargo +1.100.1 install --locked --path pingclair
```

The installed binary is still named `pingclair`; this command and the build
instructions are inherited from upstream Pingclair.

## 📚 Documentation

- [docs/PETITCLAIR.md](docs/PETITCLAIR.md) — the fork charter: starting point, target, first cut, and rules.
- [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md), and [CLAUDE.md](CLAUDE.md) — inherited development and contribution guidance.
- [Upstream Pingclair](https://github.com/dorianverlaine/pingclair) and its [documentation](https://pingclair.com) — upstream project resources; they describe upstream Pingclair, not this fork.

Inherited material in `CHANGELOG.md` and `docs/guardrails/` also describes upstream Pingclair until it is revised or removed by the cut. The first cut deleted the upstream `site/`, `benchmarks/`, release, Docker and HTTP/3 workflows.

## 🤝 Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Keep
changes inside the scope recorded in the [fork charter](docs/PETITCLAIR.md);
inherited release, benchmark, and support process sections do not describe
Petitclair.

## 📄 License

Petitclair is a fork of Pingclair under the [Apache License 2.0](LICENSE). See
[NOTICE](NOTICE) for upstream attribution and third-party notices.

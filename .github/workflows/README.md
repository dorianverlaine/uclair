# Petitclair CI workflow overview

The fork keeps the fast, path-aware gate and the repository guards. The
upstream release, Docker, FreeBSD, HTTP/3 and postmerge full-test workflows
were removed in the first cut. See `docs/PETITCLAIR.md`.

## Entry point

`blocking-ci.yml` is the merge gate for pull requests and pushes to `main`.
It calls the reusable checks below; `CI required` collates their results into
one required status.

## Workflows

| Workflow | Trigger | Responsibility |
| --- | --- | --- |
| `blocking-ci.yml` | PR, push `main` | Merge-gate parent; owns `CI required` |
| `rust-ci.yml` | workflow_call, dispatch | Path-aware fast gate; runs `just ci` on Rust changes |
| `commit-checks.yml` | workflow_call | Whitespace and commit-subject checks |
| `security-audit.yml` | workflow_call, nightly schedule | Resolved-graph dependency audit |
| `cargo-deny.yml` | workflow_call | License, ban and duplicate-version policy |
| `repo-checks.yml` | workflow_call | Repository invariant helpers, blob-size policy |
| `codespell.yml` | workflow_call | Spelling check |
| `docs-lint.yml` | workflow_call | Markdown structure check |
| `blob-size-policy.yml` | workflow_call | 512 KB blob budget with allowlist |
| `codeql.yml` | weekly schedule, dispatch | Advisory CodeQL analysis, outside the merge gate |

Pingclair's builder image `ghcr.io/dorianverlaine/pingclair-builder:v1` is
used by the surviving container jobs. The fork no longer rebuilds that image;
a future Docker/CI toolchain change needs its own workflow again.

## Local gate

`just ci` runs `just check`: formatting, Clippy, cargo-shear, repository lint,
documentation lint and the nextest suite. The benchmark smoke and HTTP/3
matrices are no longer part of the gate because those features were cut.

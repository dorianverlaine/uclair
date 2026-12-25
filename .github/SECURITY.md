# 🔐 Security policy

> 🚧 **Fork note.** Petitclair is a work-in-progress fork of
> [Pingclair](https://github.com/dorianverlaine/pingclair), being cut down for
> the OpenWrt `uhttpd` replacement role. It is not a production web server and
> has no releases. This policy is inherited from upstream Pingclair; the support,
> release, response, and disclosure statements below describe upstream Pingclair,
> not Petitclair. See [docs/PETITCLAIR.md](../docs/PETITCLAIR.md) for the fork
> charter.

Pingclair terminates TLS, authenticates requests, and forwards traffic for
other people's applications. A defect here can remove a layer the operator
believes is protecting them, so security reports are treated as first-class
work rather than as a separate queue.

## 📬 Reporting a vulnerability

Report suspected vulnerabilities **privately**, through GitHub's private
vulnerability reporting:

1. Open the repository's [Security tab](https://github.com/dorianverlaine/pingclair/security).
2. Click **Report a vulnerability**.
3. Describe the problem, the configuration that triggers it, and the version.

That form belongs to upstream Pingclair. No Petitclair-specific private reporting
channel is documented yet; raise fork-specific reports privately with the
maintainer, do not treat the upstream form as a Petitclair contact, and do not
open a public issue with vulnerability details.

Do not open a public issue, pull request, or discussion for a suspected
vulnerability. A public report starts the clock for everyone, including the
people who would use it, and removes the window in which a fix can be prepared.

## 🧰 What makes a report actionable

- The exact version (`pingclair version`), platform, and how it was built.
- The smallest Pingclairfile that reproduces the behaviour.
- A request/response transcript, or the precise sequence of steps.
- Whether this is a crash, an authentication or authorization bypass, a data
  leak, a request-smuggling primitive, or a correctness difference with a
  documented behaviour.

Petitclair has no released versions, so report the commit and how the tree was
built instead.

A clear reproduction is worth more than a severity label; if the two disagree,
the reproduction is what gets investigated.

## ⏱ What to expect

Petitclair has no published security response timelines, advisory process, or
release channel yet. Upstream Pingclair is maintained by one person, so the
targets below are upstream targets rather than a contract, and they are not a
Petitclair promise:

- an acknowledgement within a few days;
- an initial assessment: severity, affected versions, and whether a fix is
  planned;
- a coordinated advisory and a patched release when the report is valid.

Upstream aims never to keep a report private indefinitely. Its ceiling is 90
days from the report, with an advisory and fix well before it.

## 🧭 Supported versions

Petitclair has no releases and no supported versions; it is a work in progress,
not a production web server. Upstream Pingclair's release-support policy is in
the [upstream repository](https://github.com/dorianverlaine/pingclair).

## 📣 Disclosure and credit

Petitclair has no advisory or release process yet. For upstream Pingclair, a
valid report is published as a GitHub security advisory (GHSA), with a CVE
requested when the impact warrants one. The advisory names the affected and
patched versions, and the fix ships in the same release. Reporters are credited
by name and link in the advisory unless they prefer to stay anonymous.

There is no bug bounty. Upstream Pingclair can offer a fix, an advisory, and
public credit, not payment.

## 🎯 Scope

The inherited scope below includes upstream capabilities the fork's charter
removes; the [charter](../docs/PETITCLAIR.md) governs what remains.

In scope:

- request handling on HTTP/1.1, HTTP/2, and HTTP/3;
- configuration parsing, validation, and reloads;
- TLS, certificate handling, and the internal CA;
- authentication and authorization handlers (`basic_auth`, `forward_auth`,
  `jwt`) and the admin API;
- static file serving, proxying, and FastCGI.

Out of scope:

- findings that require the attacker to already control the host, the
  configuration, or the upstream;
- deliberate, documented compatibility differences with Caddy or nginx;
- automated scanner output without a demonstrated impact;
- missing hardening that has no consequence for confidentiality, integrity, or
  availability in a default or documented configuration.

Please test only systems you own or are authorised to test, do not access other
people's data, and do not degrade service while researching. Good-faith
research on your own deployment is welcome, and this policy exists so that it
has somewhere to go.

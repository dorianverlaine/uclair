#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Dorian Verlaine

# 🧪 Run the nextest suite once; every enabled test must pass.
#
# 📌 Arguments are passed straight to nextest. CI names the host target
# explicitly so the target directory and cache keys use the same architecture
# triple; the fork runs its CI on GitHub-hosted ARM64 runners.

set -Eeuo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly repository_root

cd "${repository_root}"
exec just test "$@"

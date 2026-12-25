#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Dorian Verlaine

"""🛡️ Audit the resolved Cargo.lock dependency graph with warnings denied."""

from pathlib import Path
import subprocess


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    # 🛡️ `-D warnings` turns every advisory warning (including unmaintained or
    # yanked crates) into a failed audit so risk acceptance cannot happen
    # silently. Zero advisories are currently ignored in uclair.
    subprocess.run(["cargo", "audit", "-D", "warnings"], cwd=root, check=True)


if __name__ == "__main__":
    main()

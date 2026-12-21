#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# tree-snapshot prints a fingerprint of the working tree: status, a digest of
# all tracked changes and a digest of every untracked, non-ignored file.
# guardrails compares two snapshots to prove that checks changed nothing.

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

git status --porcelain=v1 --untracked-files=all
printf 'tracked-diff %s\n' "$(git diff HEAD --binary | git hash-object --stdin)"

git ls-files --others --exclude-standard -z | while IFS= read -r -d '' f; do
	printf 'untracked %s %s\n' "$(git hash-object -- "$f")" "$f"
done

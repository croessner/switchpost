#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# release-preflight refuses a release candidate unless VERSION is explicit
# and well-formed and the working tree is exactly the committed revision:
# no tracked changes and no untracked files, even ignored ones, outside
# bin/ and $DIST_DIR (default dist/). This binds
# binaries, SBOMs and scan results to one commit.
# With --tree-only only the tree is checked, for steps without a VERSION.

set -euo pipefail

tree_only=false
if [[ "${1:-}" == "--tree-only" ]]; then
	tree_only=true
fi

if ! $tree_only && [[ -z "${VERSION:-}" || "$VERSION" == "dev" ]]; then
	echo "release-preflight: FAIL: an explicit VERSION other than dev is required" >&2
	exit 1
fi

if ! $tree_only && [[ ! "$VERSION" =~ ^[0-9A-Za-z][0-9A-Za-z.+_-]*$ ]]; then
	echo "release-preflight: FAIL: VERSION contains unsupported characters" >&2
	exit 1
fi

cd "$(git rev-parse --show-toplevel)"

if [[ -n "$(git status --porcelain=v1 --untracked-files=no)" ]]; then
	echo "release-preflight: FAIL: tracked files differ from HEAD; commit or revert them:" >&2
	git status --short --untracked-files=no >&2
	exit 1
fi

# Ignore rules (including .git/info/exclude and core.excludesFile) must not
# hide files from the candidate, so every untracked file counts except build
# output and Finder metadata.
stray="$(git ls-files --others -- . ':(exclude)bin/**' ":(exclude)${DIST_DIR:-dist}/**" | grep -v -E '(^|/)\.DS_Store$' || true)"
if [[ -n "$stray" ]]; then
	echo "release-preflight: FAIL: untracked files present (ignored ones included); remove them:" >&2
	echo "$stray" >&2
	exit 1
fi

if $tree_only; then
	echo "release-preflight: clean tree at $(git rev-parse HEAD)"
else
	echo "release-preflight: candidate $VERSION at $(git rev-parse HEAD), clean tree"
fi

#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# check-cli compares docs/cli with the command reference each role program
# prints from its command tree (release gate 10); --write regenerates it.
# A program without a Cobra command tree (the Lua worker) has none.
# Usage: check-cli.sh [--write]

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

write=false
if [ "${1:-}" = "--write" ]; then
	write=true
fi

out=docs/cli
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for dir in cmd/switchpost-*/; do
	role=$(basename "$dir")
	grep -q 'cli.NewRoot(' "$dir"*.go || continue
	go run "./$dir" __cli-reference >"$tmp/$role.md"
done

if $write; then
	mkdir -p "$out"
	rm -f "$out"/switchpost-*.md
	cp "$tmp"/*.md "$out"/
	echo "check-cli: wrote $(find "$tmp" -name '*.md' | wc -l | tr -d ' ') references to $out"
	exit 0
fi

if ! diff -ru --exclude=README.md "$out" "$tmp"; then
	echo "check-cli: FAIL: docs/cli differs from the command trees; run make generate-cli" >&2
	exit 1
fi

echo "check-cli: docs/cli matches the command trees"

#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# man writes the manual page each program prints from its command tree to
# $DIST_DIR/man/man8. It uses the candidate binaries in $DIST_DIR/bin where there are
# any, so that the pages name their version, and builds from the source otherwise.
# Usage: man.sh

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

DIST_DIR="${DIST_DIR:-dist}"
out="$DIST_DIR/man/man8"
mkdir -p "$out"

for dir in cmd/switchpost-*/; do
	name=$(basename "$dir")
	grep -q 'cli.NewRoot(' "$dir"*.go || continue

	if [ -x "$DIST_DIR/bin/$name" ]; then
		"$DIST_DIR/bin/$name" __manpage >"$out/$name.8"
	else
		go run "./$dir" __manpage >"$out/$name.8"
	fi
done

echo "man: wrote $(find "$out" -name '*.8' | wc -l | tr -d ' ') pages to $out"

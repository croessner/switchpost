#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# release-artifacts records the SHA-256 digests of the candidate binaries that
# `make build` placed in $DIST_DIR/bin, together with the version and the
# clean revision they were built from. It publishes nothing.
# Usage: VERSION=1.2.3 release-artifacts.sh <role>...

set -euo pipefail

DIST_DIR="${DIST_DIR:-dist}"
: "${VERSION:?VERSION is required}"

if [[ $# -eq 0 ]]; then
	echo "release-artifacts: no roles given" >&2
	exit 1
fi

VERSION="$VERSION" DIST_DIR="$DIST_DIR" "$(dirname "$0")/release-preflight.sh" >/dev/null

for role in "$@"; do
	if [[ ! -f "$DIST_DIR/bin/$role" ]]; then
		echo "release-artifacts: FAIL: $DIST_DIR/bin/$role missing" >&2
		exit 1
	fi
done

(
	cd "$DIST_DIR/bin"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum -- "$@"
	else
		shasum -a 256 -- "$@"
	fi
) >"$DIST_DIR/SHA256SUMS"

printf 'version %s\nrevision %s\n' "$VERSION" "$(git rev-parse HEAD)" >"$DIST_DIR/CANDIDATE"

cat "$DIST_DIR/CANDIDATE" "$DIST_DIR/SHA256SUMS"

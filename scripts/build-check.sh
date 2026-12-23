#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# build-check exercises the real build path: one `make build` invocation for
# all roles, then `make build ROLES=<role>` for each role on its own, both
# with one unique VERSION, and a build without VERSION for the "dev"
# fallback. Each binary must report "<role> <version>" for --version with an
# empty environment in an empty directory. Finally the import boundaries
# are checked.
# Usage: MAKE=make build-check.sh <role>...

set -euo pipefail

GO="${GO:-go}"
MAKE="${MAKE:-make}"

if [[ $# -eq 0 ]]; then
	echo "build-check: no role programs under cmd/" >&2
	exit 1
fi

tmp="$(mktemp -d)"
cleanup() { rm -rf -- "${tmp:?}"; }
trap cleanup EXIT

echo "==> go build ./..."
"$GO" build ./...

mkdir -p "$tmp/empty"

check_version() {
	local bin="$1" want="$2" got

	# --version must not need configuration files, credentials or services.
	if ! got="$(cd "$tmp/empty" && env -i "$bin" --version)"; then
		printf 'build-check: FAIL: %s --version exited non-zero\n' "$bin" >&2
		exit 1
	fi
	if [[ "$got" != "$want" ]]; then
		printf 'build-check: FAIL: %s --version = %q, want %q\n' "$bin" "$got" "$want" >&2
		exit 1
	fi
	printf 'build-check: %s\n' "$got"
}

version="buildcheck-$(date -u +%Y%m%d%H%M%S)-$$"

echo "==> one make build for all roles, VERSION=$version"
"$MAKE" --no-print-directory build GO="$GO" VERSION="$version" BIN_DIR="$tmp/all"
for role in "$@"; do
	check_version "$tmp/all/$role" "$role $version"
done

echo "==> one make build per role"
for role in "$@"; do
	"$MAKE" --no-print-directory build GO="$GO" ROLES="$role" VERSION="$version" BIN_DIR="$tmp/one-$role"
	built=("$tmp/one-$role"/*)
	if [[ ${#built[@]} -ne 1 || "${built[0]}" != "$tmp/one-$role/$role" ]]; then
		echo "build-check: FAIL: make build ROLES=$role produced: ${built[*]}" >&2
		exit 1
	fi
	check_version "$tmp/one-$role/$role" "$role $version"
	if ! cmp -s "$tmp/all/$role" "$tmp/one-$role/$role"; then
		echo "build-check: FAIL: individual build of $role differs from the total build" >&2
		exit 1
	fi
done

echo "==> local fallback without VERSION"
"$MAKE" --no-print-directory build GO="$GO" VERSION= BIN_DIR="$tmp/dev"
for role in "$@"; do
	check_version "$tmp/dev/$role" "$role dev"
done

echo "==> other systems"
CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 "$GO" build -o /dev/null ./cmd/...
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 "$GO" build -o /dev/null ./cmd/...

echo "==> import boundaries"
"$GO" run ./tools/importcheck

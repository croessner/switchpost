#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# install-shellcheck downloads the ShellCheck release archive pinned in tools/versions.mk,
# verifies its SHA-256 against the pinned digest and installs the binary into
# the given directory. A platform without a pinned digest fails.
# Usage: install-shellcheck.sh <bin-dir>

set -euo pipefail

dest="${1:?usage: install-shellcheck.sh <bin-dir>}"
root="$(cd "$(dirname "$0")/.." && pwd)"

pinned() {
	awk -v key="$1" '$1 == key && $2 == ":=" {print $3; exit}' "$root/tools/versions.mk"
}

case "$(uname -s)/$(uname -m)" in
	Linux/x86_64 | Linux/amd64) platform=linux_amd64 asset=linux.x86_64 ;;
	Linux/aarch64 | Linux/arm64) platform=linux_arm64 asset=linux.aarch64 ;;
	Darwin/arm64) platform=darwin_arm64 asset=darwin.aarch64 ;;
	*)
		echo "install-shellcheck: no pinned digest for $(uname -s)/$(uname -m)" >&2
		exit 1
		;;
esac

version="$(pinned SHELLCHECK_VERSION)"
key="SHELLCHECK_SHA256_$(echo "$platform" | tr '[:lower:]' '[:upper:]')"
want="$(pinned "$key")"
if [[ -z "$version" || -z "$want" ]]; then
	echo "install-shellcheck: SHELLCHECK_VERSION or $key missing in tools/versions.mk" >&2
	exit 1
fi

archive="shellcheck-${version}.${asset}.tar.xz"
tmp="$(mktemp -d)"
# shellcheck disable=SC2329 # invoked by the trap
cleanup() { rm -rf -- "${tmp:?}"; }
trap cleanup EXIT

curl -sSfL --proto '=https' --tlsv1.2 \
	"https://github.com/koalaman/shellcheck/releases/download/${version}/${archive}" -o "$tmp/$archive"

if command -v sha256sum >/dev/null 2>&1; then
	got="$(sha256sum "$tmp/$archive" | awk '{print $1}')"
else
	got="$(shasum -a 256 "$tmp/$archive" | awk '{print $1}')"
fi

if [[ "$got" != "$want" ]]; then
	echo "install-shellcheck: FAIL: $archive has sha256 $got, pinned $want" >&2
	exit 1
fi

tar -xJf "$tmp/$archive" -C "$tmp" "shellcheck-${version}/shellcheck"
mkdir -p "$dest"
install -m 0755 "$tmp/shellcheck-${version}/shellcheck" "$dest/shellcheck"
echo "install-shellcheck: installed shellcheck $version ($platform, sha256 verified) to $dest"

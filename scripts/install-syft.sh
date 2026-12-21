#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# install-syft downloads the Syft release archive pinned in tools/versions.mk,
# verifies its SHA-256 against the pinned digest and installs the binary into
# the given directory. A platform without a pinned digest fails.
# Usage: install-syft.sh <bin-dir>

set -euo pipefail

dest="${1:?usage: install-syft.sh <bin-dir>}"
root="$(cd "$(dirname "$0")/.." && pwd)"

pinned() {
	awk -v key="$1" '$1 == key && $2 == ":=" {print $3; exit}' "$root/tools/versions.mk"
}

case "$(uname -s)/$(uname -m)" in
	Linux/x86_64 | Linux/amd64) platform=linux_amd64 ;;
	Linux/aarch64 | Linux/arm64) platform=linux_arm64 ;;
	Darwin/arm64) platform=darwin_arm64 ;;
	*)
		echo "install-syft: no pinned digest for $(uname -s)/$(uname -m)" >&2
		exit 1
		;;
esac

version="$(pinned SYFT_VERSION)"
key="SYFT_SHA256_$(echo "$platform" | tr '[:lower:]' '[:upper:]')"
want="$(pinned "$key")"
if [[ -z "$version" || -z "$want" ]]; then
	echo "install-syft: SYFT_VERSION or $key missing in tools/versions.mk" >&2
	exit 1
fi

archive="syft_${version#v}_${platform}.tar.gz"
tmp="$(mktemp -d)"
# shellcheck disable=SC2329 # invoked by the trap
cleanup() { rm -rf -- "${tmp:?}"; }
trap cleanup EXIT

curl -sSfL --proto '=https' --tlsv1.2 \
	"https://github.com/anchore/syft/releases/download/${version}/${archive}" -o "$tmp/$archive"

if command -v sha256sum >/dev/null 2>&1; then
	got="$(sha256sum "$tmp/$archive" | awk '{print $1}')"
else
	got="$(shasum -a 256 "$tmp/$archive" | awk '{print $1}')"
fi

if [[ "$got" != "$want" ]]; then
	echo "install-syft: FAIL: $archive has sha256 $got, pinned $want" >&2
	exit 1
fi

tar -xzf "$tmp/$archive" -C "$tmp" syft
mkdir -p "$dest"
install -m 0755 "$tmp/syft" "$dest/syft"
echo "install-syft: installed syft $version ($platform, sha256 verified) to $dest"

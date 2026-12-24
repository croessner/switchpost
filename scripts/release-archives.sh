#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# release-archives packs the files of a GitHub release into $DIST_DIR/archives: for
# each platform an archive with the programs, their manual pages, the full example
# and the configuration reference, then the source SBOM and the SHA-256 digests. It
# takes the pages and the SBOM of the candidate in $DIST_DIR and publishes nothing.
# Usage: VERSION=1.2.3 release-archives.sh <role>...

set -euo pipefail

DIST_DIR="${DIST_DIR:-dist}"
MAKE="${MAKE:-make}"
PLATFORMS="${PLATFORMS:-linux/amd64 linux/arm64 darwin/arm64}"
: "${VERSION:?VERSION is required}"

cd "$(git rev-parse --show-toplevel)"
VERSION="$VERSION" DIST_DIR="$DIST_DIR" ./scripts/release-preflight.sh

out="$DIST_DIR/archives"
work="$DIST_DIR/archives.work"
rm -rf -- "./$out" "./$work"
mkdir -p "$out" "$work"

# The configuration file and every program with a command tree have a page, and it names
# the version (roff writes a hyphen as \-).
pages=(man5/switchpost.yaml.5)
for role in "$@"; do
	grep -q 'cli.NewRoot(' "cmd/$role/"*.go || continue
	pages+=("man8/$role.8")
done

for page in "${pages[@]}"; do
	if ! grep -qF -- "SwitchPost ${VERSION//-/\\-}\"" "$DIST_DIR/man/$page" 2>/dev/null; then
		echo "release-archives: FAIL: no manual page $page for $VERSION in $DIST_DIR/man" >&2
		exit 1
	fi
done

if [[ "$(tar --version)" == *"GNU tar"* ]]; then
	owner=(--owner=root:0 --group=root:0)
else
	owner=(--uid 0 --gid 0 --uname root --gname root)
fi

for platform in $PLATFORMS; do
	name="switchpost-$VERSION-${platform/\//-}"
	dir="$work/$name"
	mkdir -p "$dir/docs" "$dir/share/man/man5" "$dir/share/man/man8"
	CGO_ENABLED=0 GOOS="${platform%/*}" GOARCH="${platform#*/}" \
		"$MAKE" --no-print-directory build ROLES="$*" BIN_DIR="$dir/bin" VERSION="$VERSION"
	cp LICENSE README.md "$dir/"
	cp docs/switchpost.full.yaml docs/configuration-reference.md "$dir/docs/"
	for page in "${pages[@]}"; do cp "$DIST_DIR/man/$page" "$dir/share/man/$page"; done
	COPYFILE_DISABLE=1 tar "${owner[@]}" -czf "$out/$name.tar.gz" -C "$work" "$name"
done

rm -rf -- "./$work"
cp "$DIST_DIR/sbom/switchpost-source.spdx.json" "$out/switchpost-$VERSION-source.spdx.json"

(
	cd "$out"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum -- *.tar.gz *.json >SHA256SUMS
	else
		shasum -a 256 -- *.tar.gz *.json >SHA256SUMS
	fi
	cat SHA256SUMS
)

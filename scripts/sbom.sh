#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# sbom generates SPDX JSON inventories with the pinned Syft: one for the
# source revision and one for each candidate binary in $DIST_DIR/bin.
# Container images get their SBOM once an image build exists.

set -euo pipefail

SYFT="${SYFT:-syft}"
DIST_DIR="${DIST_DIR:-dist}"

root="$(git rev-parse --show-toplevel)"
DIST_DIR="$DIST_DIR" "$root/scripts/release-preflight.sh" --tree-only
out="$DIST_DIR/sbom"
mkdir -p "$out"

export SYFT_CHECK_FOR_APP_UPDATE=false

echo "==> SBOM source revision $(git rev-parse HEAD)"
"$SYFT" scan "dir:$root" --quiet \
	--exclude "./.git" --exclude "./bin" --exclude "./$DIST_DIR" \
	--source-name switchpost --source-version "$(git rev-parse HEAD)" \
	-o "spdx-json=$out/switchpost-source.spdx.json"

shopt -s nullglob
bins=("$DIST_DIR"/bin/*)
if [[ ${#bins[@]} -eq 0 ]]; then
	echo "sbom: FAIL: no candidate binaries in $DIST_DIR/bin" >&2
	exit 1
fi

for bin in "${bins[@]}"; do
	name="$(basename "$bin")"
	echo "==> SBOM $name"
	"$SYFT" scan "file:$bin" --quiet \
		--source-name "$name" \
		-o "spdx-json=$out/$name.spdx.json"
done

echo "sbom: images: NOT APPLICABLE: no container image build yet"

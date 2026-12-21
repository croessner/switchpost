#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# check-uml renders every PlantUML source under docs/developers/uml with the
# pinned PlantUML image into a temporary copy and compares the SVGs with the
# tracked files. With --write it replaces the tracked SVGs instead.
# The container runs without network access and sees only the copy.
# A missing Docker daemon or image is a failure, never a pass.

set -euo pipefail

DOCKER="${DOCKER:-docker}"
: "${PLANTUML_IMAGE:?PLANTUML_IMAGE is required (see tools/versions.mk)}"

write=false
if [[ "${1:-}" == "--write" ]]; then
	write=true
fi

root="$(git rev-parse --show-toplevel)"
src="$root/docs/developers/uml"

shopt -s nullglob
fail=0
for svg in "$src"/*.svg; do
	if [[ ! -f "${svg%.svg}.puml" ]]; then
		echo "check-uml: FAIL: $(basename "$svg") has no PlantUML source" >&2
		fail=1
	fi
done

sources=("$src"/*.puml)
if [[ ${#sources[@]} -eq 0 ]]; then
	if [[ $fail -ne 0 ]]; then
		exit 1
	fi
	echo "check-uml: NOT APPLICABLE: no PlantUML sources"
	exit 0
fi

if ! "$DOCKER" info >/dev/null 2>&1; then
	echo "check-uml: FAIL: Docker daemon unavailable; cannot render ${#sources[@]} PlantUML sources" >&2
	exit 1
fi

tmp="$(mktemp -d)"
# shellcheck disable=SC2329 # invoked by the trap
cleanup() { rm -rf -- "${tmp:?}"; }
trap cleanup EXIT

cp "${sources[@]}" "$tmp/"
names=()
for puml in "${sources[@]}"; do
	names+=("$(basename "$puml")")
done
chmod -R a+rwX "$tmp"

"$DOCKER" run --rm --network=none --user "$(id -u):$(id -g)" \
	-v "$tmp:/work" -w /work "$PLANTUML_IMAGE" \
	-charset UTF-8 -checkonly "${names[@]}" >/dev/null

"$DOCKER" run --rm --network=none --user "$(id -u):$(id -g)" \
	-v "$tmp:/work" -w /work "$PLANTUML_IMAGE" \
	-charset UTF-8 -tsvg -nometadata "${names[@]}"

for puml in "${sources[@]}"; do
	name="$(basename "${puml%.puml}").svg"
	if [[ ! -f "$tmp/$name" ]]; then
		echo "check-uml: FAIL: $name was not rendered" >&2
		fail=1
		continue
	fi
	if $write; then
		cp "$tmp/$name" "$src/$name"
		echo "check-uml: wrote docs/developers/uml/$name"
	elif ! cmp -s "$tmp/$name" "$src/$name"; then
		echo "check-uml: FAIL: docs/developers/uml/$name is stale (run make generate-uml)" >&2
		fail=1
	fi
done


if [[ $fail -eq 0 ]] && ! $write; then
	echo "check-uml: ok (${#sources[@]} diagrams match $PLANTUML_IMAGE)"
fi

exit "$fail"

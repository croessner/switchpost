#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# fmt-check fails on unformatted or unparsable Go files, including files
# excluded from the build by tags or GOOS, and on an untidy go.mod/go.sum.
# It uses gofmt from the pinned Go toolchain and never changes a file.

set -euo pipefail

GO="${GO:-go}"

cd "$(git rev-parse --show-toplevel)"

goroot="$("$GO" env GOROOT)"
gofmt="$goroot/bin/gofmt"
if [[ ! -x "$gofmt" ]]; then
	echo "fmt-check: FAIL: $gofmt not found" >&2
	exit 1
fi

files=()
while IFS= read -r -d '' f; do
	# A tracked file deleted in the working tree has nothing to format.
	if [[ -e "$f" ]]; then
		files+=("$f")
	fi
done < <(git ls-files -z --cached --others --exclude-standard -- '*.go')

if [[ ${#files[@]} -eq 0 ]]; then
	echo "fmt-check: FAIL: no Go files found" >&2
	exit 1
fi

if ! out="$("$gofmt" -l -- "${files[@]}" 2>&1)"; then
	echo "fmt-check: FAIL: gofmt reported errors:" >&2
	echo "$out" >&2
	exit 1
fi

if [[ -n "$out" ]]; then
	echo "fmt-check: FAIL: unformatted files (run make fix):" >&2
	echo "$out" >&2
	exit 1
fi

if ! "$GO" mod tidy -diff >/dev/null 2>&1; then
	echo "fmt-check: FAIL: go.mod/go.sum not tidy (run make fix):" >&2
	"$GO" mod tidy -diff >&2 || true
	exit 1
fi

echo "fmt-check: ok (${#files[@]} files)"

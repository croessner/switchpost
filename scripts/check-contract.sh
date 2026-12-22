#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# check-contract reports a contract kind as not applicable while no contract
# exists. Detection is deliberately broad:
#   openapi:  any file under api/ (the documented contract location), any
#             YAML or JSON file whose name contains "openapi" or "swagger",
#             and any YAML or JSON file declaring an openapi/swagger version.
#   protobuf: any *.proto file or generated *.pb.go file.
# Once a contract exists, a dedicated compatibility check must replace this
# placeholder in the same change; OpenAPI contracts docs/api/<name>.yaml
# with a reviewed baseline docs/api/<name>.surface are checked by
# tools/openapicheck. Until then the script fails, because a
# missing baseline for an existing contract can never count as success.
# Usage: check-contract.sh openapi|protobuf

set -euo pipefail

kind="${1:?usage: check-contract.sh openapi|protobuf}"

cd "$(git rev-parse --show-toplevel)"

list() {
	git ls-files --cached --others --exclude-standard -- "$@"
}

# grep_ok runs a grep-like command and treats "no match" (exit 1) as an
# empty result, but any real error (exit > 1) as a failure.
grep_ok() {
	local rc=0
	"$@" || rc=$?
	if [[ $rc -gt 1 ]]; then
		echo "check-contract: FAIL: $1 exited with status $rc" >&2
		exit 1
	fi
}

bom=$'\xef\xbb\xbf'

case "$kind" in
	openapi)
		# Contracts belong under api/. Any file there counts.
		exts=(':(glob)**/*.yaml' ':(glob)**/*.yml' ':(glob)**/*.json')
		in_api="$(list ':(glob)api/**')"
		by_name="$(list "${exts[@]}" | grep_ok grep -i -E '(openapi|swagger)[^/]*$')"
		yaml_decl="$(grep_ok git grep -l --untracked -i -E "^(${bom})?[\"']?(openapi|swagger)[\"']?[[:space:]]*:[[:space:]]*[\"']?[0-9]" -- "${exts[@]}")"
		json_decl="$(grep_ok git grep -l --untracked -i -E "\"(openapi|swagger)\"[[:space:]]*:[[:space:]]*\"[0-9]" -- ':(glob)**/*.json')"
		files="$(printf '%s\n%s\n%s\n%s\n' "$in_api" "$by_name" "$yaml_decl" "$json_decl" | sed '/^$/d' | sort -u)"
		# A contract that tools/openapicheck compares, docs/api/<name>.yaml
		# with its baseline docs/api/<name>.surface, is checked there; any
		# other contract, a baseline elsewhere or a JSON contract included,
		# still fails here.
		uncovered=""
		while IFS= read -r f; do
			[[ -z "$f" ]] && continue
			if [[ "$f" =~ ^docs/api/[^/]+\.yaml$ && -f "${f%.yaml}.surface" ]]; then
				continue
			fi
			uncovered+="$f"$'\n'
		done <<<"$files"
		if [[ -n "$files" && -z "$uncovered" ]]; then
			echo "check-openapi: every contract has a reviewed baseline"
			exit 0
		fi
		files="${uncovered%$'\n'}"
		;;
	protobuf)
		files="$(list ':(glob)**/*.proto' ':(glob)**/*.pb.go')"
		;;
	*)
		echo "check-contract: unknown kind $kind" >&2
		exit 1
		;;
esac

if [[ -z "$files" ]]; then
	echo "check-$kind: NOT APPLICABLE: no $kind contract in the repository"
	exit 0
fi

echo "check-$kind: FAIL: $kind contract present but no compatibility check is configured:" >&2
echo "$files" >&2
exit 1

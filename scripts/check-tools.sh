#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# check-tools verifies that each requested tool is installed in its pinned
# version from tools/versions.mk and prints the effective versions.
# Usage: check-tools.sh [go] [golangci-lint] [govulncheck] [syft] [actionlint] [shellcheck]
# Without arguments every tool is checked.

set -euo pipefail

tools=("$@")
if [[ ${#tools[@]} -eq 0 ]]; then
	tools=(go golangci-lint govulncheck syft actionlint shellcheck)
fi

fail=0

need() {
	local name="$1" bin="$2" want="$3" got="$4"

	if [[ -n "$got" && "$got" == "$want" ]]; then
		printf 'check-tools: %-14s %s (pinned)\n' "$name" "$got"
	else
		printf 'check-tools: %-14s FAIL: found %s, pinned %s (binary %s)\n' "$name" "${got:-none}" "$want" "$bin" >&2
		fail=1
	fi
}

for tool in "${tools[@]}"; do
	case "$tool" in
		go)
			bin="${GO:-go}"
			got="$("$bin" env GOVERSION 2>/dev/null || true)"
			need go "$bin" "go${GO_VERSION}" "$got"
			moddir="$(git rev-parse --show-toplevel)"
			modgo="$(awk '$1 == "go" {print $2; exit}' "$moddir/go.mod")"
			need go.mod "$moddir/go.mod" "$GO_VERSION" "$modgo"
			;;
		golangci-lint)
			bin="${GOLANGCI_LINT:-golangci-lint}"
			got="$("$bin" version --short 2>/dev/null || true)"
			need golangci-lint "$bin" "${GOLANGCI_LINT_VERSION#v}" "${got#v}"
			;;
		govulncheck)
			bin="${GOVULNCHECK:-govulncheck}"
			got="$("$bin" -version 2>/dev/null | awk '/^Scanner:/ {sub(/.*@/, ""); print}' || true)"
			need govulncheck "$bin" "$GOVULNCHECK_VERSION" "$got"
			;;
		syft)
			bin="${SYFT:-syft}"
			got="$("$bin" version 2>/dev/null | awk '/^Version:/ {print $2}' || true)"
			need syft "$bin" "${SYFT_VERSION#v}" "${got#v}"
			;;
		shellcheck)
			bin="${SHELLCHECK:-shellcheck}"
			got="$("$bin" --version 2>/dev/null | awk '/^version:/ {print $2}' || true)"
			need shellcheck "$bin" "${SHELLCHECK_VERSION#v}" "${got#v}"
			;;
		actionlint)
			bin="${ACTIONLINT:-actionlint}"
			got="$("$bin" -version 2>/dev/null | head -n 1 || true)"
			need actionlint "$bin" "${ACTIONLINT_VERSION#v}" "${got#v}"
			;;
		*)
			printf 'check-tools: unknown tool %s\n' "$tool" >&2
			fail=1
			;;
	esac
done

exit "$fail"

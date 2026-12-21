#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# install-hooks installs optional local Git hooks for fast checks:
#   pre-commit: make fmt-check vet
#   pre-push:   make test
# An existing hook that SwitchPost did not install is preserved and reported
# as a conflict. CI runs all checks regardless of local hooks.

set -euo pipefail

root="$(git rev-parse --show-toplevel)"
if hooks_path="$(git config --get core.hooksPath)"; then
	echo "install-hooks: core.hooksPath is set to '$hooks_path'; refusing to write shared hooks. Add the checks there manually." >&2
	exit 1
fi
hooks="$(git rev-parse --git-common-dir)/hooks"
marker="# switchpost-managed-hook"
mkdir -p "$hooks"

conflicts=0

install_hook() {
	local name="$1" targets="$2" path="$hooks/$1"

	if [[ -e "$path" ]] && ! grep -qF "$marker" "$path"; then
		echo "install-hooks: CONFLICT: $path exists and was not installed by SwitchPost; left unchanged" >&2
		conflicts=1
		return
	fi

	cat >"$path" <<EOF
#!/usr/bin/env bash
$marker
# Fast local checks. Bypass once with --no-verify; CI still runs guardrails.
set -euo pipefail
cd "\$(git rev-parse --show-toplevel)"
exec make --no-print-directory $targets
EOF
	chmod +x "$path"
	echo "install-hooks: $name runs: make $targets"
}

install_hook pre-commit "fmt-check vet"
install_hook pre-push "test"

if [[ $conflicts -ne 0 ]]; then
	echo "install-hooks: resolve the conflicts above by merging the hooks manually" >&2
	exit 1
fi

echo "install-hooks: done (repository $root)"

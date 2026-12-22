#!/bin/sh
# Release gate 10: the management program and the queue manager of
# different versions. SKEW_REV (a commit or tag) is exported with git
# archive and its programs are built; the management tests then run with
# the old program against the new roles and with the new program against
# the old roles. On demand, not part of guardrails. Only synthetic
# messages on loopback addresses; the run directory is removed on exit.
set -eu
cd "$(dirname "$0")/../.."

: "${SKEW_REV:?set SKEW_REV to the other version}"

run=$(mktemp -d "${TMPDIR:-/tmp}/spskew.XXXXXX")
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() { rm -rf "$run"; }
trap cleanup EXIT
trap 'exit 1' INT TERM

rev=$(git rev-parse --verify "$SKEW_REV^{commit}")
echo "skew: building $rev"
mkdir "$run/src" "$run/bin"
git archive --format=tar "$rev" | tar -x -C "$run/src"

for r in receive cleanup queue deliver lua; do
	(cd "$run/src" && go build -buildvcs=false -o "$run/bin/switchpost-$r" "./cmd/switchpost-$r")
done

tests='TestAdminHoldRelease|TestAdminActivate|TestAdminRemote'
echo "skew: program $rev, roles of this checkout"
SWITCHPOST_E2E_CLIENT="$run/bin/switchpost-queue" go test -tags e2e -count=1 -run "$tests" ./internal/e2e/
echo "skew: program of this checkout, roles $rev"
SWITCHPOST_E2E_ROLES="$run/bin" go test -tags e2e -count=1 -run "$tests" ./internal/e2e/
echo "skew: $rev and $(git rev-parse HEAD) manage each other"

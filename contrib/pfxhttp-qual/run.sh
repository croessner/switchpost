#!/bin/sh
# M3.2 WP-2 and M3.3 WP-2: qualify SwitchPost's Socketmap and policy
# service clients against a real pfxhttp.
#
# PFXHTTP_SRC is a pfxhttp checkout and PFXHTTP_REV the revision to test.
# The checkout is only read: the revision is exported with git archive and
# built from its vendor directory in a container without network. The
# tests run in a second container without network; they start pfxhttp as
# a child process on a Unix socket and serve its HTTP backend on a
# loopback port. Every value is synthetic. The run directory is removed
# on exit.
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
PFXHTTP_REV=${PFXHTTP_REV:-356cebb5251616ae27b704c3437a4cdc4b199804}
# Pinned by index digest (2026-12-19), as for nauthilus-qual and pgtest.
BUILD_IMAGE=${QUAL_BUILD_IMAGE:-golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868}
GO_IMAGE=${QUAL_GO_IMAGE:-golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c}
# Every image runs on the Docker host architecture, never emulated.
PLATFORM=${QUAL_PLATFORM:-linux/$("$DOCKER" version -f '{{.Server.Arch}}')}
: "${PFXHTTP_SRC:?set PFXHTTP_SRC to a pfxhttp checkout}"

run=$(mktemp -d "${TMPDIR:-/tmp}/pfxqual.XXXXXX")
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() { rm -rf "$run"; }
trap cleanup EXIT
trap 'exit 1' INT TERM

echo "qual: exporting pfxhttp $PFXHTTP_REV"
mkdir "$run/src" "$run/bin"
git -C "$PFXHTTP_SRC" archive --format=tar "$PFXHTTP_REV" | tar -x -C "$run/src"
chmod -R a+rX "$run"
chmod 0777 "$run/bin"

echo "qual: building pfxhttp (no network, uid 1000)"
"$DOCKER" run --rm --platform "$PLATFORM" --network none --user 1000:1000 -v "$run/src":/src:ro -v "$run/bin":/out \
	-e CGO_ENABLED=0 -e GOFLAGS=-mod=vendor -e GOPROXY=off -e GOTOOLCHAIN=local -e GOCACHE=/tmp/gocache -e HOME=/tmp \
	-w /src "$BUILD_IMAGE" go build -trimpath -buildvcs=false -o /out/pfxhttp .

echo "qual: tests (no network, uid 1000)"
"$DOCKER" run --rm --platform "$PLATFORM" --network none --user 1000:1000 \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro -v "$run/bin":/pfx:ro \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS="-mod=readonly -buildvcs=false" \
	-e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local -e SWITCHPOST_PFXHTTP=/pfx/pfxhttp \
	-w /src "$GO_IMAGE" go test -count=1 -tags pfxhttpqual -run 'TestPfxhttp' -v ./internal/lookup/ ./internal/receive/policysvc/ >"$run/test.out" 2>&1 &&
	status=0 || status=$?
grep -E '^(=== RUN|[[:space:]]*--- |PASS|FAIL|ok|[[:space:]]+[^[:space:]]+_test\.go)' "$run/test.out" || true
exit "$status"

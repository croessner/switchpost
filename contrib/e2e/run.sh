#!/bin/sh
# M1 acceptance: the four role programs as separate processes on one
# synthetic configuration, with an independent client and independent
# SMTP and LMTP peers on loopback and a Unix socket (internal/e2e).
#
# It runs twice: on the host with the race detector, then in a Linux
# container without network access, as an unprivileged user, from a
# read-only checkout and module cache (no downloads; GOPROXY=off). The
# container run has no race detector (no C toolchain in the image).
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
# The image's Go matches GO_VERSION in tools/versions.mk (index digest in
# docs/developers/toolchain.md). The platform is the Docker host's, so the
# run is native: an emulated run is slow enough to disturb timing.
E2E_IMAGE=${E2E_IMAGE:-golang:1.27.5-alpine3.24}
E2E_PLATFORM=${E2E_PLATFORM:-linux/$("$DOCKER" version --format '{{.Server.Arch}}')}

echo "e2e: host"
CGO_ENABLED=1 go test -timeout "${E2E_TIMEOUT:-60m}" -tags e2e -count=1 -race ./internal/e2e/...

# A 4 MiB tmpfs of its own is the file system TestDiskFull fills up
# (release gate 6).
echo "e2e: docker ($E2E_PLATFORM, no network, uid 1000)"
"$DOCKER" run --rm --network none --platform "$E2E_PLATFORM" --user 1000:1000 \
	--tmpfs /full:size=4m,uid=1000,mode=0700 -e SWITCHPOST_E2E_FULL_FS=/full \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS=-mod=readonly \
	-e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local \
	-w /src "$E2E_IMAGE" go test -timeout "${E2E_TIMEOUT:-60m}" -tags e2e -count=1 ./internal/e2e/...

# Roles as separate users (M1 exit evidence shown, not inspected): a root
# container, still without network, creates one user per role in a shared
# instance group and runs TestRolesAsSeparateUsers, which starts each role
# as its user and checks the operating system's denials.
echo "e2e: docker ($E2E_PLATFORM, no network, roles as separate users)"
"$DOCKER" run --rm --network none --platform "$E2E_PLATFORM" \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS=-mod=readonly \
	-e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local \
	-e SWITCHPOST_E2E_USERS=1 \
	-w /src "$E2E_IMAGE" sh -euc '
		addgroup -g 2000 switchpost
		for u in receive:2001 cleanup:2002 queue:2003 deliver:2004; do
			adduser -D -H -s /sbin/nologin -u "${u#*:}" -G switchpost "sp-${u%%:*}"
		done
		go test -tags e2e -count=1 -run TestRolesAsSeparateUsers -v ./internal/e2e/...
	'

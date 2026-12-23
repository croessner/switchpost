#!/bin/sh
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# M17.3: lua.jit on one Linux platform. Every Lua test runs with native code in
# the restricted worker, in a container without network: the comparison with the
# interpreter, the deadline inside a compiled loop, the memory bound, a stuck
# worker, and the stages of receive, cleanup, the queue manager and deliver. A
# platform joins the list in internal/luavm/jit.go only when this passes there.
#
# Usage: PLATFORM=linux/amd64 contrib/lua-jit-qual/run.sh

set -eu

cd "$(dirname "$0")/../.."

: "${DOCKER:=docker}" "${LUA_JIT_GO_IMAGE:=golang:1.27.5-trixie}"
: "${PLATFORM:=linux/$(go env GOARCH)}"

go mod download

echo "lua-jit-qual: $PLATFORM"
"$DOCKER" run --rm --network none --platform "$PLATFORM" --user 70:70 \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS="-mod=readonly -buildvcs=false" -e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local \
	-e SWITCHPOST_LUA_JIT=1 -w /src "$LUA_JIT_GO_IMAGE" sh -c '
		set -e
		go test -count=1 -timeout 10m ./internal/luavm ./internal/luaapi
		go test -count=1 -timeout 10m -run "Lua|Native" ./internal/receive ./internal/cleanup ./internal/queue/role ./internal/deliver
		go test -count=1 -timeout 10m -tags e2e -run Lua ./internal/e2e'
echo "lua-jit-qual: ok"

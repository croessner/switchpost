#!/bin/sh
# M3.5 WP-7c5a: qualify SwitchPost's dkim2d client against the pinned
# daemon; M4.3 WP-3: then a chain through two SwitchPost forwarders, each
# running the four role programs with its own daemon.
#
# DKIM2_SRC is a dkim2 checkout and DKIM2_REV the revision to test. The
# checkout is only read: the revision is exported with git archive and
# dkim2d is built from its vendor directory in a container without
# network. The test runs in a second container without a way out as the
# invoking user; it starts one dkim2d per synthetic domain and a DNS authority on
# 127.0.0.1:53 for their keys. Every key, address and message is
# synthetic. The run directory is removed on exit.
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
DKIM2_REV=${DKIM2_REV:-v0.5.0}
# Pinned by index digest (2026-12-19), as for pfxhttp-qual.
GO_IMAGE=${QUAL_GO_IMAGE:-golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c}
# Every image runs on the Docker host architecture, never emulated.
PLATFORM=${QUAL_PLATFORM:-linux/$("$DOCKER" version -f '{{.Server.Arch}}')}
: "${DKIM2_SRC:?set DKIM2_SRC to a dkim2 checkout}"

net=switchpost-dkim2qual-$$
run=$(mktemp -d "${TMPDIR:-/tmp}/dkim2qual.XXXXXX")
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	"$DOCKER" network rm "$net" >/dev/null 2>&1 || true
	rm -rf "$run"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

echo "qual: exporting dkim2 $DKIM2_REV"
mkdir "$run/src" "$run/bin"
git -C "$DKIM2_SRC" archive --format=tar "$DKIM2_REV" | tar -x -C "$run/src"
# The containers run as the invoking user, so the run directory stays
# private.
chmod 0700 "$run"
user="$(id -u):$(id -g)"
printf 'nameserver 127.0.0.1\noptions ndots:1 timeout:1 attempts:2\n' >"$run/resolv.conf"

echo "qual: building dkim2d (no network)"
"$DOCKER" run --rm --platform "$PLATFORM" --network none --user "$user" -v "$run/src":/src:ro -v "$run/bin":/out \
	-e CGO_ENABLED=0 -e GOFLAGS="-mod=vendor -buildvcs=false" -e GOPROXY=off -e GOTOOLCHAIN=local -e GOCACHE=/tmp/gocache -e HOME=/tmp \
	-w /src "$GO_IMAGE" sh -c 'go build -trimpath -o /out/dkim2d ./cmd/dkim2d && go build -trimpath -o /out/propagator ./cmd/dkim2-dsn-propagator'

# An internal network has no way out; it only gives the container the private
# address the daemon's TLS listener needs (M12.5).
echo "qual: tests (internal network)"
"$DOCKER" network create --internal "$net" >/dev/null
"$DOCKER" run --rm --platform "$PLATFORM" --network "$net" --user "$user" \
	--sysctl net.ipv4.ip_unprivileged_port_start=53 --tmpfs "/run/dkim2:uid=$(id -u),gid=$(id -g),mode=0700" \
	-v "$run/resolv.conf":/etc/resolv.conf:ro \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro -v "$run/bin":/dkim2:ro \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS="-mod=readonly -buildvcs=false" \
	-e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local \
	-e SWITCHPOST_DKIM2D=/dkim2/dkim2d -e SWITCHPOST_DKIM2_PROPAGATOR=/dkim2/propagator -e SWITCHPOST_DKIM2D_ROOT=/run/dkim2 \
	-w /src "$GO_IMAGE" sh -c "go test -count=1 -tags dkim2qual -run 'TestDKIM2Qualification' -v ./internal/dkim2/ &&
		go test -count=1 -timeout 15m -tags 'e2e dkim2qual' -run 'TestDKIM2RoleChain' -v ./internal/e2e/" >"$run/test.out" 2>&1 &&
	status=0 || status=$?
if [ "$status" = 0 ]; then
	grep -E '^(=== RUN|[[:space:]]*--- |PASS|ok)' "$run/test.out" || true
else
	# Synthetic data only: the whole output, daemon logs included.
	cat "$run/test.out"
fi

exit "$status"

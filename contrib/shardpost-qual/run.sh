#!/bin/sh
# M4.1 WP-2: qualify SwitchPost's LMTP delivery against ShardPost's own
# LMTP front-end and delivery service.
#
# SHARDPOST_SRC is a ShardPost checkout and SHARDPOST_REV the revision to
# test (default HEAD). The checkout is only read: the revision is
# exported with git archive, the qualification server (harness.go) is
# added to the export and built from its vendor directory in a container
# without network. The tests run in a second container without network
# as the invoking user. Every address and message is synthetic. The run
# directory is removed on exit.
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
SHARDPOST_REV=${SHARDPOST_REV:-HEAD}
PLATFORM=${QUAL_PLATFORM:-linux/$("$DOCKER" version -f '{{.Server.Arch}}')}
IMAGE=switchpost-shardpost-qual:$(cksum <contrib/shardpost-qual/Dockerfile | cut -d' ' -f1)
: "${SHARDPOST_SRC:?set SHARDPOST_SRC to a ShardPost checkout}"

run=$(mktemp -d "${TMPDIR:-/tmp}/spqual.XXXXXX")
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() { rm -rf "$run"; }
trap cleanup EXIT
trap 'exit 1' INT TERM

if ! "$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1; then
	echo "qual: building $IMAGE (network for the base image and librados-devel)"
	"$DOCKER" build --platform "$PLATFORM" -t "$IMAGE" -f contrib/shardpost-qual/Dockerfile contrib/shardpost-qual
fi

rev=$(git -C "$SHARDPOST_SRC" rev-parse --verify "$SHARDPOST_REV^{commit}")
echo "qual: exporting shardpost $rev"
mkdir "$run/src" "$run/bin"
git -C "$SHARDPOST_SRC" archive --format=tar "$rev" | tar -x -C "$run/src"
mkdir -p "$run/src/cmd/spqual"
sed '1{/^\/\/go:build ignore$/d;}' contrib/shardpost-qual/harness.go >"$run/src/cmd/spqual/main.go"
sed '1{/^\/\/go:build ignore$/d;}' contrib/shardpost-qual/submit.go >"$run/src/cmd/spqual/submit.go"
# The PLAIN authorization identity client (jmap.submission.authzid) exists
# from the ShardPost revision that added outbound.Relay.AuthzID on.
authzid=0
if grep -q 'AuthzID bool' "$run/src/internal/outbound/outbound.go"; then
	authzid=1
	sed '1{/^\/\/go:build ignore$/d;}' contrib/shardpost-qual/authzid_on.go >"$run/src/cmd/spqual/authzid.go"
else
	sed '1{/^\/\/go:build ignore$/d;}' contrib/shardpost-qual/authzid_off.go >"$run/src/cmd/spqual/authzid.go"
fi
echo "qual: authorization identity client: $authzid"
# ShardPost's own throwaway single-node cluster (one monitor, one OSD on
# the in-memory object store, no authentication) runs inside the test
# container for the restart qualification on its RADOS store.
set -- env
if [ -f "$run/src/hack/ceph-test-cluster.sh" ]; then
	set -- sh /spsrc/hack/ceph-test-cluster.sh
fi
echo "qual: test cluster: $*"
chmod 0700 "$run"
user="$(id -u):$(id -g)"

echo "qual: building the qualification server (no network)"
"$DOCKER" run --rm --platform "$PLATFORM" --network none --user "$user" -v "$run/src":/src:ro -v "$run/bin":/out \
	-e CGO_ENABLED=1 -e GOFLAGS="-mod=vendor -buildvcs=false" -e GOPROXY=off -e GOTOOLCHAIN=local -e GOCACHE=/tmp/gocache -e HOME=/tmp \
	-w /src "$IMAGE" go build -tags tentacle -trimpath -o /out/spqual ./cmd/spqual

echo "qual: tests (no network)"
"$DOCKER" run --rm --platform "$PLATFORM" --network none --user "$user" \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro -v "$run/bin":/sp:ro -v "$run/src":/spsrc:ro \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS="-mod=readonly -buildvcs=false" -e CGO_ENABLED=0 \
	-e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local -e SWITCHPOST_SPQUAL=/sp/spqual -e SWITCHPOST_SPQUAL_AUTHZID="$authzid" \
	-w /src "$IMAGE" "$@" go test -count=1 -tags shardpostqual -run 'TestShardPost' -v ./internal/deliver/ ./internal/receive/ >"$run/test.out" 2>&1 &&
	status=0 || status=$?
if [ "$status" = 0 ]; then
	grep -E '^(=== RUN|--- |PASS|ok)|ShardPost Delivered-To' "$run/test.out" || true
else
	# Synthetic data only: the whole output, server logs included.
	cat "$run/test.out"
fi
echo "qual: shardpost $rev"

exit "$status"

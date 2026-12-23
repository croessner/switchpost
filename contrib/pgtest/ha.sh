#!/bin/sh
# M15.4: the PostgreSQL store on a primary with a streaming standby: commits
# confirmed by the standby, its loss, and a promotion. Both servers and the tests
# run in one throwaway container without a network; every message is synthetic.
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
PG_IMAGE=${PG_IMAGE:-postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5}
arch=$("$DOCKER" version --format '{{.Server.Arch}}')

run=$(mktemp -d "${TMPDIR:-/tmp}/spha.XXXXXX")
trap 'rm -rf "$run"' EXIT
trap 'exit 1' INT TERM

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go test -c -tags pgtest -o "$run/pgstore.test" ./internal/queue/pgstore
chmod 0755 "$run" "$run/pgstore.test"

echo "pgha: primary and standby (no network)"
"$DOCKER" run --rm --init --network none --platform "linux/$arch" --user 70:70 --tmpfs /tmp:exec,mode=1777 \
	-v "$run":/t:ro -e SWITCHPOST_PG_HA=1 --entrypoint /t/pgstore.test "$PG_IMAGE" -test.v -test.timeout 5m -test.run '^TestFailover'

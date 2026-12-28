#!/bin/sh
# M2.1: PostgreSQLQueueStore tests (internal/queue/pgstore, build tag
# pgtest) against an isolated PostgreSQL: a throwaway volume, no network in
# either container, no TCP listener, trust only on the Unix socket inside
# the volume. Only synthetic messages are written. The containers and the
# volume are removed on exit.
#
# The tests run in a Debian Go image with a C toolchain, so the race
# detector covers the store.
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
# Pinned by index digest (docs/developers/toolchain.md).
PG_IMAGE=${PG_IMAGE:-postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5}
PG_GO_IMAGE=${PG_GO_IMAGE:-golang:1.27.5-trixie}
PG_HELPER_IMAGE=${PG_HELPER_IMAGE:-alpine:3.24}
PLATFORM=${PG_PLATFORM:-linux/$("$DOCKER" version --format '{{.Server.Arch}}')}

name=switchpost-pgtest-$$
cleanup() {
	"$DOCKER" rm -f "$name" >/dev/null 2>&1 || true
	"$DOCKER" volume rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM

"$DOCKER" volume create "$name" >/dev/null
# Durability settings stay at their defaults (on): a command-line value
# would override ALTER SYSTEM, which TestDurabilityRequired uses. The store
# itself refuses a server without them.
# The server's user is uid 70; the data and socket directories are its own.
"$DOCKER" run --rm --network none -v "$name":/v "$PG_HELPER_IMAGE" \
	sh -euc 'mkdir -p /v/data /v/sock; chown 70:70 /v/data /v/sock; chmod 0700 /v/data /v/sock'

echo "pgtest: postgresql (no network, socket only)"
"$DOCKER" run -d --name "$name" --network none --platform "$PLATFORM" -v "$name":/v \
	-e PGDATA=/v/data -e POSTGRES_USER=switchpost -e POSTGRES_HOST_AUTH_METHOD=trust \
	"$PG_IMAGE" -c listen_addresses='' -c unix_socket_directories=/var/run/postgresql,/v/sock >/dev/null

# The entrypoint initializes with a temporary server, then starts the
# final one: wait for the end of initialization, then for readiness.
i=0
until "$DOCKER" logs "$name" 2>&1 | grep -q 'init process complete' &&
	"$DOCKER" exec "$name" pg_isready -q -h /v/sock -U switchpost; do
	i=$((i + 1))
	if [ "$i" -ge 90 ]; then
		echo "pgtest: the server did not become ready" >&2
		"$DOCKER" logs "$name" 2>&1 | tail -20 >&2
		exit 1
	fi
	sleep 1
done

# The checkout belongs to another user than uid 70 (in CI the runner), so
# git refuses it; the e2e builds then fail on VCS stamping. The version
# stamp is not under test here.
# The store connects as an ordinary role that may create in the public
# schema only; the tests' own connections (durability changes, killing
# backends) use the superuser.
"$DOCKER" exec "$name" psql -q -v ON_ERROR_STOP=1 -h /v/sock -U switchpost -d switchpost \
	-c 'CREATE ROLE sp_queue LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE' \
	-c 'GRANT USAGE, CREATE ON SCHEMA public TO sp_queue'

# Measurements (M2.5) run on request: SWITCHPOST_MEASURE for the store
# measurements, SWITCHPOST_LOAD_OUT (a file on the host, whose directory
# uid 70 may write) for the load run. Both run without the race detector,
# which would distort the numbers.
race=-race
verbose=-v=false
outdir=
loadout=
if [ -n "${SWITCHPOST_MEASURE:-}" ] || [ -n "${SWITCHPOST_LOAD_OUT:-}" ]; then
	race=
	verbose=-v=true
fi
if [ -n "${SWITCHPOST_LOAD_OUT:-}" ]; then
	outdir=$(cd "$(dirname "$SWITCHPOST_LOAD_OUT")" && pwd)
	loadout=/out/$(basename "$SWITCHPOST_LOAD_OUT")
fi

echo "pgtest: tests ($PLATFORM, no network, uid 70${race:+, race detector})"
"$DOCKER" run --rm --network none --platform "$PLATFORM" --user 70:70 \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro -v "$name":/v \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS="-mod=readonly -buildvcs=false" \
	-e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local -e CGO_ENABLED=1 \
	-e SWITCHPOST_PG_SOCKET=/v/sock/.s.PGSQL.5432 -e SWITCHPOST_PG_USER=sp_queue \
	-e PGTEST_RUN="${PGTEST_RUN:-.}" -e RACE="$race" -e VERBOSE="$verbose" -e SWITCHPOST_MEASURE="${SWITCHPOST_MEASURE:-}" \
	-w /src "$PG_GO_IMAGE" sh -c 'exec go test $RACE $VERBOSE -tags pgtest -count=1 -run "$PGTEST_RUN" ./internal/queue/pgstore/... ./internal/lookuphelper/... ./internal/mtasts/... ./internal/tlsrpt/service/... ./internal/jmapserver/...'

# M2.1 A5: the acceptance suite (four role programs, crash boundaries, the
# Q17 trace) with the queue on this database.
echo "pgtest: e2e with the PostgreSQL store ($PLATFORM, no network, uid 70${race:+, race detector})"
"$DOCKER" run --rm --network none --platform "$PLATFORM" --user 70:70 \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro -v "$name":/v \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS="-mod=readonly -buildvcs=false" \
	-e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local -e CGO_ENABLED=1 \
	-e SWITCHPOST_PG_SOCKET=/v/sock/.s.PGSQL.5432 -e SWITCHPOST_PG_USER=sp_queue -e SWITCHPOST_E2E_STORE=postgresql \
	-e E2E_RUN="${E2E_RUN:-.}" -e RACE="$race" -e VERBOSE="$verbose" -e SWITCHPOST_LOAD_OUT="$loadout" \
	-e SWITCHPOST_SUSTAIN="${SWITCHPOST_SUSTAIN:-}" -e E2E_TIMEOUT="${E2E_TIMEOUT:-60m}" ${outdir:+-v} ${outdir:+"$outdir:/out"} \
	-w /src "$PG_GO_IMAGE" sh -c 'exec go test $RACE $VERBOSE -timeout "${E2E_TIMEOUT:-60m}" -tags e2e -count=1 -run "$E2E_RUN" ./internal/e2e/...'

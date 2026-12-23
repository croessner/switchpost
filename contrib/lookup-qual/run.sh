#!/bin/sh
# M10.5: qualify the lookup helper's LDAP, MySQL, MariaDB and Redis maps
# against real servers, through SwitchPost's own Socketmap client, and the
# PostgreSQL connection over TCP (M12.3) with a queue store on it (M15.3).
#
# OpenLDAP (built from contrib/lookup-qual/Dockerfile, the only step with
# outside access), MySQL, MariaDB, Redis and the tests run on an internal
# Docker network. Every server speaks TLS with a certificate of a throwaway
# CA and refuses a login without it; passwords are generated per run and
# every address is synthetic. Containers, network and run directory are
# removed on exit; the image switchpost-qual-ldap stays as a build cache.
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
# Pinned by index digest (2026-12-22).
GO_IMAGE=${QUAL_GO_IMAGE:-golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c}
REDIS_IMAGE=${QUAL_REDIS_IMAGE:-redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe}
MYSQL_IMAGE=${QUAL_MYSQL_IMAGE:-mysql:8.4@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea}
MARIADB_IMAGE=${QUAL_MARIADB_IMAGE:-mariadb:11.8@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8}
POSTGRES_IMAGE=${QUAL_POSTGRES_IMAGE:-postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5}
# Every image runs on the Docker host architecture, never emulated.
PLATFORM=${QUAL_PLATFORM:-linux/$("$DOCKER" version -f '{{.Server.Arch}}')}

name=switchpost-qual-$$
run=$(mktemp -d "${TMPDIR:-/tmp}/spqual.XXXXXX")

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	"$DOCKER" rm -f -v "$name-ldap" "$name-mysql" "$name-mariadb" "$name-redis" "$name-postgres" >/dev/null 2>&1 || true
	"$DOCKER" network rm "$name" >/dev/null 2>&1 || true
	rm -rf "$run"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

echo "qual: building OpenLDAP"
"$DOCKER" build --platform "$PLATFORM" -q -t switchpost-qual-ldap contrib/lookup-qual >/dev/null

password=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
mkdir "$run/q" "$run/sql"
go run ./contrib/nauthilus-qual/certgen "$run/q" ldap mysql mariadb redis postgres
printf %s "$password" >"$run/q/password"
cp contrib/lookup-qual/slapd.conf.in "$run/q/slapd.conf"
sed -e "s/@PASSWORD@/$password/" contrib/lookup-qual/directory.ldif.in >"$run/q/directory.ldif"
sed -e "s/@PASSWORD@/$password/" contrib/lookup-qual/maps.sql.in >"$run/sql/maps.sql"
printf 'user default off\nuser maps on >%s ~* +get +hget +smembers +lrange +select +auth\nuser admin on >%s ~* +@all\n' "$password" "$password" >"$run/q/users.acl"
# The containers run as other users; the directory lives for one run.
chmod 0755 "$run" "$run/q" "$run/sql"
chmod 0644 "$run/q"/* "$run/sql"/*

echo "qual: starting the servers (internal network)"
"$DOCKER" network create --internal "$name" >/dev/null
start() {
	server=$1
	shift
	"$DOCKER" run -d --platform "$PLATFORM" --name "$name-$server" --network "$name" --network-alias "$server" -v "$run/q":/q:ro "$@" >/dev/null
}
start ldap switchpost-qual-ldap sh -c 'mkdir -p /tmp/ldap && slapadd -f /q/slapd.conf -l /q/directory.ldif && exec slapd -d 0 -f /q/slapd.conf -h "ldap:/// ldaps:///"'
# The key must belong to the server's user.
own='cp /q/server.pem /q/server-key.pem /q/ca.pem /tmp/ && chown mysql /tmp/*.pem && chmod 0600 /tmp/server-key.pem && exec docker-entrypoint.sh'
tls='--ssl-cert=/tmp/server.pem --ssl-key=/tmp/server-key.pem --ssl-ca=/tmp/ca.pem --require-secure-transport=ON'
start mysql -e MYSQL_RANDOM_ROOT_PASSWORD=1 -v "$run/sql":/docker-entrypoint-initdb.d:ro --entrypoint sh "$MYSQL_IMAGE" -c "$own mysqld $tls"
start mariadb -e MARIADB_RANDOM_ROOT_PASSWORD=1 -v "$run/sql":/docker-entrypoint-initdb.d:ro --entrypoint sh "$MARIADB_IMAGE" -c "$own mariadbd $tls"
# Only TLS connections with a password reach the database.
printf 'local all all trust\nhostssl maps maps all scram-sha-256\n' >"$run/q/pg_hba.conf"
printf "CREATE ROLE maps LOGIN PASSWORD '%s';\nGRANT USAGE, CREATE ON SCHEMA public TO maps;\n" "$password" >"$run/q/role.sql"
chmod 0644 "$run/q/pg_hba.conf" "$run/q/role.sql"
start postgres --network-alias postgres-alias -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=maps -v "$run/q/role.sql":/docker-entrypoint-initdb.d/role.sql:ro --entrypoint sh "$POSTGRES_IMAGE" -c 'cp /q/server.pem /q/server-key.pem /tmp/ && chown postgres /tmp/*.pem && chmod 0600 /tmp/server-key.pem && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.pem -c ssl_key_file=/tmp/server-key.pem -c hba_file=/q/pg_hba.conf'
start redis "$REDIS_IMAGE" redis-server --port 0 --tls-port 6379 --tls-cert-file /q/server.pem --tls-key-file /q/server-key.pem --tls-ca-cert-file /q/ca.pem --tls-auth-clients no --aclfile /q/users.acl --save ''

echo "qual: tests (uid 1000, internal network)"
"$DOCKER" run --rm --platform "$PLATFORM" --network "$name" --user 1000:1000 \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro -v "$run/q":/qdir:ro \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS="-mod=readonly -buildvcs=false" \
	-e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local -e SWITCHPOST_QUAL_DIR=/qdir \
	-w /src "$GO_IMAGE" go test -count=1 -tags lookupqual -run 'TestReal' -v ./internal/lookuphelper/ ./internal/pgpool/ ./internal/queue/pgstore/ >"$run/test.out" 2>&1 &&
	status=0 || status=$?
grep -E '^(=== RUN|[[:space:]]*--- |PASS|FAIL|ok|[[:space:]]+[^[:space:]]+_test\.go)' "$run/test.out" || tail -20 "$run/test.out"
exit "$status"

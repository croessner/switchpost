#!/bin/sh
# M3.1 WP-6 and M3.3 WP-3: qualify SwitchPost's SMTP AUTH (passwords, and
# XOAUTH2 and OAUTHBEARER with user access tokens Nauthilus issues as the
# run's identity provider) and its Generic Policy API client against a
# real Nauthilus.
#
# NAUTHILUS_SRC is a Nauthilus checkout and NAUTHILUS_REV the revision to
# test (default: the commit the copied protobuf contracts come from). The
# checkout is only read: the revision is exported with git archive and
# built offline from its vendor directory. Nauthilus, Redis and the tests
# run on an internal Docker network without outside access; every
# credential is generated for this run, the identities are synthetic, and
# all containers, the network and the run directory are removed on exit.
# The built image switchpost-qual-nauthilus:<rev> stays as a build cache;
# remove it with docker image rm.
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
NAUTHILUS_REV=${NAUTHILUS_REV:-9a100b2611775deb5cded2ec88e3d3b29a140d7e}
# Pinned by index digest (2026-12-19), as for pgtest.
GO_IMAGE=${QUAL_GO_IMAGE:-golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c}
REDIS_IMAGE=${QUAL_REDIS_IMAGE:-redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe}
# Every image runs on the Docker host architecture, never emulated.
PLATFORM=${QUAL_PLATFORM:-linux/$("$DOCKER" version -f '{{.Server.Arch}}')}
: "${NAUTHILUS_SRC:?set NAUTHILUS_SRC to a Nauthilus checkout}"

name=switchpost-qual-$$
run=$(mktemp -d "${TMPDIR:-/tmp}/spqual.XXXXXX")
image=switchpost-qual-nauthilus:$(printf %s "$NAUTHILUS_REV" | cut -c1-12)

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	"$DOCKER" rm -f "$name-nauthilus" "$name-redis" >/dev/null 2>&1 || true
	"$DOCKER" network rm "$name" >/dev/null 2>&1 || true
	rm -rf "$run"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

echo "qual: exporting Nauthilus $NAUTHILUS_REV"
mkdir "$run/src" "$run/q"
git -C "$NAUTHILUS_SRC" archive --format=tar "$NAUTHILUS_REV" | tar -x -C "$run/src"
cp contrib/nauthilus-qual/Dockerfile "$run/src/Dockerfile.switchpost-qual"

echo "qual: building $image (no network)"
"$DOCKER" build --platform "$PLATFORM" --network none -q -f "$run/src/Dockerfile.switchpost-qual" -t "$image" "$run/src" >/dev/null

# The secrets are synthetic and live for this run only: they pass through
# sed arguments and sit in world-readable files of the run directory so
# that the containers, which run as other users, can read them.
secret() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
service=$(secret)
anna=$(secret)
policy=$(secret)
introspect=$(secret)
go run ./contrib/nauthilus-qual/certgen "$run/q" nauthilus
sed -e "s/@SERVICE_PASSWORD@/$service/" -e "s/@PASSWORD_NONCE@/$(secret)/" -e "s/@ENCRYPTION_SECRET@/$(secret)/" -e "s/@POLICY_PASSWORD@/$policy/" \
	-e "s/@FRONTEND_SECRET@/$(secret)/" -e "s/@INTROSPECT_SECRET@/$introspect/" \
	contrib/nauthilus-qual/nauthilus.yml.in >"$run/q/nauthilus.yml.tmp"
# Every OIDC client of the run has its own secret (client-<id>).
for c in mail jwt short other service login; do
	v=$(secret)
	sed -i.bak "s/@SECRET_$(echo "$c" | tr '[:lower:]' '[:upper:]')@/$v/" "$run/q/nauthilus.yml.tmp"
	printf %s "$v" >"$run/q/client-qual-$c"
done
mv "$run/q/nauthilus.yml.tmp" "$run/q/nauthilus.yml"
rm -f "$run/q/nauthilus.yml.tmp.bak"
sed -e "s/@ANNA_PASSWORD@/$anna/" contrib/nauthilus-qual/backend.lua.in >"$run/q/backend.lua"
# The second tenant's backend knows another synthetic user only.
sed -e 's/qual-anna@/qual-two@/' -e 's/qual-annika@/qual-twice@/' -e 's/u-qual-anna/u-qual-two/g' "$run/q/backend.lua" >"$run/q/backend-second.lua"
printf %s "$service" >"$run/q/service-pass"
printf %s "$anna" >"$run/q/anna-pass"
printf %s "$policy" >"$run/q/policy-pass"
printf %s "$introspect" >"$run/q/introspect-secret"
# The containers run as other users; the directory lives for one run.
chmod 0755 "$run" "$run/q"
chmod 0644 "$run/q"/*

echo "qual: starting Redis and Nauthilus (internal network)"
"$DOCKER" network create --internal "$name" >/dev/null
"$DOCKER" run -d --platform "$PLATFORM" --name "$name-redis" --network "$name" --network-alias redis "$REDIS_IMAGE" >/dev/null
"$DOCKER" run -d --platform "$PLATFORM" --name "$name-nauthilus" --network "$name" --network-alias nauthilus -v "$run/q":/q:ro \
	"$image" -config /q/nauthilus.yml -config-format yaml >/dev/null

i=0
until "$DOCKER" logs "$name-nauthilus" 2>&1 | grep -q 'Starting Nauthilus gRPC authority server'; do
	i=$((i + 1))
	if [ "$i" -ge 60 ] || [ "$("$DOCKER" inspect -f '{{.State.Running}}' "$name-nauthilus")" != true ]; then
		echo "qual: Nauthilus did not start" >&2
		"$DOCKER" logs "$name-nauthilus" 2>&1 | tail -5 >&2
		exit 1
	fi
	sleep 1
done

echo "qual: tests (uid 1000, internal network)"
"$DOCKER" run --rm --platform "$PLATFORM" --network "$name" --user 1000:1000 \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro -v "$run/q":/qdir:ro \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS="-mod=readonly -buildvcs=false" \
	-e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local \
	-e SWITCHPOST_QUAL_ENDPOINT=nauthilus:9444 -e SWITCHPOST_QUAL_DIR=/qdir \
	-e SWITCHPOST_QUAL_ISSUER=https://nauthilus:9443 -e SWITCHPOST_QUAL_POLICY_GRPC=nauthilus:9444 -e SWITCHPOST_QUAL_POLICY_URL=https://nauthilus:9443/api/v1/policy/decisions \
	-w /src "$GO_IMAGE" go test -count=1 -tags e2e,nauthilusqual -run 'TestRealNauthilus' -v ./internal/e2e/ ./internal/nauthilus/ ./internal/receive/ >"$run/test.out" 2>&1 &&
	status=0 || status=$?
grep -E '^(=== RUN|[[:space:]]*--- |PASS|FAIL|ok|[[:space:]]+[^[:space:]]+_test\.go)' "$run/test.out" || true

# Only the messages of error lines: the server's log is not copied out
# of the run.
echo "qual: Nauthilus error messages (count, message):"
"$DOCKER" logs "$name-nauthilus" 2>&1 | grep '"level":"ERROR"' | sed -n 's/.*"msg":"\([^"]*\)".*/\1/p' | sort | uniq -c || true
exit "$status"

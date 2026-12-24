#!/bin/sh
# M3.3 WP-4: qualify SwitchPost's Milter adapter against OpenDKIM 2.11
# (libmilter 1.0.1), a real filter that signs with SMFIR_ADDHEADER.
#
# MILTER_QUAL_IMAGE is an OpenDKIM image present on the Docker host; its
# image ID must equal MILTER_QUAL_IMAGE_ID, so no other build is tested.
# OpenDKIM runs without network and listens on a Unix socket in a Docker
# volume; the tests run in a second container without network and reach
# it there. The signing key is generated for the run and is synthetic, as
# is every message. The volume and the run directory are removed on exit.
# QUAL_VERBOSE=1 prints the whole test output.
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
IMAGE=${MILTER_QUAL_IMAGE:?set MILTER_QUAL_IMAGE to a local OpenDKIM 2.11 image}
IMAGE_ID=${MILTER_QUAL_IMAGE_ID:?set MILTER_QUAL_IMAGE_ID to the ID of that image}
# The OpenDKIM image exists for linux/amd64 only; the tests run natively.
IMAGE_PLATFORM=${MILTER_QUAL_IMAGE_PLATFORM:-linux/amd64}
GO_IMAGE=${QUAL_GO_IMAGE:-golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c}
PLATFORM=${QUAL_PLATFORM:-linux/$("$DOCKER" version -f '{{.Server.Arch}}')}

name=switchpost-milterqual-$$
run=$(mktemp -d "${TMPDIR:-/tmp}/spmilter.XXXXXX")

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	"$DOCKER" rm -f "$name" >/dev/null 2>&1 || true
	"$DOCKER" volume rm "$name" >/dev/null 2>&1 || true
	rm -rf "$run"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

got=$("$DOCKER" image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null || true)
if [ "$got" != "$IMAGE_ID" ]; then
	echo "milter-qual: FAIL: $IMAGE is ${got:-absent}, want $IMAGE_ID" >&2
	exit 1
fi

mkdir "$run/q"
cat >"$run/q/opendkim.conf" <<'CONF'
Syslog			no
Mode			s
Domain			example.test
Selector		qual
KeyFile			/sock/qual.private
Canonicalization	relaxed/relaxed
SignatureAlgorithm	rsa-sha256
Socket			local:/sock/opendkim.sock
UMask			000
RequireSafeKeys		no
InternalHosts		127.0.0.1
CONF
chmod 0755 "$run" "$run/q"
chmod 0644 "$run/q/opendkim.conf"

"$DOCKER" volume create "$name" >/dev/null

echo "qual: generating a synthetic signing key (no network)"
"$DOCKER" run --rm --platform "$IMAGE_PLATFORM" --network none -v "$name":/sock --entrypoint sh "$IMAGE" -c \
	'opendkim-genkey -D /sock -d example.test -s qual -b 2048 && chmod 0644 /sock/qual.private /sock/qual.txt' >/dev/null

echo "qual: starting OpenDKIM (no network)"
"$DOCKER" run -d --platform "$IMAGE_PLATFORM" --name "$name" --network none -v "$name":/sock -v "$run/q":/q:ro \
	--entrypoint /usr/sbin/opendkim "$IMAGE" -f -x /q/opendkim.conf >/dev/null

i=0
until "$DOCKER" exec "$name" test -S /sock/opendkim.sock 2>/dev/null; do
	i=$((i + 1))
	if [ "$i" -ge 60 ] || [ "$("$DOCKER" inspect -f '{{.State.Running}}' "$name")" != true ]; then
		echo "qual: OpenDKIM did not start" >&2
		"$DOCKER" logs "$name" 2>&1 | tail -5 >&2
		exit 1
	fi
	sleep 1
done

echo "qual: tests (uid 1000, no network)"
"$DOCKER" run --rm --platform "$PLATFORM" --network none --user 1000:1000 \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro -v "$name":/sock \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS="-mod=readonly -buildvcs=false" \
	-e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local \
	-e SWITCHPOST_QUAL_MILTER=/sock/opendkim.sock -e SWITCHPOST_QUAL_DKIM_KEY=/sock/qual.txt \
	-w /src "$GO_IMAGE" go test -count=1 -tags milterqual -run 'TestRealMilter' -v ./internal/receive/ >"$run/test.out" 2>&1 &&
	status=0 || status=$?

if [ -n "${QUAL_VERBOSE:-}" ]; then cat "$run/test.out"; else grep -E '^(=== RUN|[[:space:]]*--- |PASS|FAIL|ok|[[:space:]]+[^[:space:]]+_test\.go)' "$run/test.out" || true; fi
[ "$status" -eq 0 ] || exit "$status"

# M12.4: OpenDKIM verifies the signature SwitchPost puts on a TLS report,
# and refuses the report once a signed field has changed.
echo "qual: verifying a signed TLS report (no network)"
mkdir "$run/dkim"
SWITCHPOST_DKIM_OUT="$run/dkim" go test -count=1 -run '^TestWriteMail$' ./internal/tlsrpt/service/ >/dev/null
printf 'Mode v\nTestPublicKeys /q/keys\nSyslog no\nRequireSafeKeys no\nSocket inet:8891@localhost\n' >"$run/dkim/conf"
chmod 0755 "$run/dkim"

verify() {
	"$DOCKER" run --rm --platform "$IMAGE_PLATFORM" --network none -v "$run/dkim":/q:ro --entrypoint /usr/sbin/opendkim "$IMAGE" \
		-x /q/conf -vvv -t "/q/$1" 2>&1 | grep -E -o 'dkim=(pass|fail reason="[^"]*")' | head -1
}

good=$(verify good.eml)
bad=$(verify bad.eml)
echo "qual: signed report $good, changed report $bad"
[ "$good" = dkim=pass ] && [ "$bad" = 'dkim=fail reason="signature verification failed"' ]

#!/bin/sh
# M11: qualify BDAT, session reuse, XCLIENT and XFORWARD against a real
# Postfix, which takes the client's messages and relays them to the test's
# own server.
#
# Postfix (built from contrib/postfix-qual/Dockerfile, the only step with
# outside access) and the test run on an internal Docker network; every
# address is synthetic. Containers and network are removed on exit; the
# image switchpost-qual-postfix stays as a build cache.
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
# Pinned by index digest (2026-12-22).
GO_IMAGE=${QUAL_GO_IMAGE:-golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c}
PLATFORM=${QUAL_PLATFORM:-linux/$("$DOCKER" version -f '{{.Server.Arch}}')}

name=switchpost-qual-$$
out=$(mktemp "${TMPDIR:-/tmp}/spqual.XXXXXX")

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	"$DOCKER" rm -f -v "$name-postfix" >/dev/null 2>&1 || true
	"$DOCKER" network rm "$name" >/dev/null 2>&1 || true
	rm -f "$out"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

echo "qual: building Postfix"
"$DOCKER" build --platform "$PLATFORM" -q -t switchpost-qual-postfix contrib/postfix-qual >/dev/null

echo "qual: starting Postfix (internal network)"
"$DOCKER" network create --internal "$name" >/dev/null
# "static:all" authorizes every peer: only the test shares the network. A
# client XCLIENT named may relay to example.org like any other.
"$DOCKER" run -d --platform "$PLATFORM" --name "$name-postfix" --network "$name" --network-alias postfix switchpost-qual-postfix sh -c '
	postconf -e "inet_interfaces = all" "inet_protocols = all" "myhostname = postfix.example.test" "mydestination =" \
		"relay_domains = example.org" "relayhost = [sink]:2525" "smtp_host_lookup = native" "maillog_file = /dev/stdout" \
		"smtpd_authorized_xclient_hosts = static:all" "smtpd_authorized_xforward_hosts = static:all" "smtp_send_xforward_command = yes" &&
	newaliases && exec postfix start-fg' >/dev/null

"$DOCKER" exec "$name-postfix" postconf mail_version

echo "qual: tests (uid 1000, internal network)"
"$DOCKER" run --rm --platform "$PLATFORM" --network "$name" --network-alias sink --user 1000:1000 \
	-v "$PWD":/src:ro -v "$(go env GOMODCACHE)":/gomod:ro \
	-e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS="-mod=readonly -buildvcs=false" \
	-e GOCACHE=/tmp/gocache -e HOME=/tmp -e GOTOOLCHAIN=local -e SWITCHPOST_QUAL_POSTFIX=postfix:25 \
	-w /src "$GO_IMAGE" go test -count=1 -tags postfixqual -run 'TestRealPostfix' -v ./smtp/ >"$out" 2>&1 &&
	status=0 || status=$?
grep -E '^(=== RUN|[[:space:]]*--- |PASS|FAIL|ok|[[:space:]]+[^[:space:]]+_test\.go)' "$out" || tail -20 "$out"
[ "$status" -eq 0 ] || "$DOCKER" logs --tail 30 "$name-postfix"
exit "$status"

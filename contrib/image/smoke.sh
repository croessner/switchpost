#!/bin/sh
# Container smoke test of the image (docs/deployment.md): the example in
# contrib/image/example with one container per role, PostgreSQL on a socket,
# and a synthetic LMTP peer (tools/mailprobe). Synthetic messages only; the
# stack has no external network peers and is removed on exit.
#
#   1. 200 messages arrive exactly once.
#   2. Drain: with the peer deferring, 40 messages are accepted; receive is
#      stopped (new work goes elsewhere), queue and deliver restart, and once
#      the peer accepts again every one of them arrives exactly once, no
#      open work remains, and no message of either step arrived twice.
#
# SWITCHPOST_IMAGE names the image under test (default switchpost:dev).
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
IMAGE=${SWITCHPOST_IMAGE:-switchpost:dev}
ARCH=$("$DOCKER" version -f '{{.Server.Arch}}')

"$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1 || { echo "image-smoke: FAIL: $IMAGE missing (make image)" >&2; exit 1; }

run=$(mktemp -d "${TMPDIR:-/tmp}/spimage.XXXXXX")
project=switchpost-smoke-$$
compose() { SWITCHPOST_IMAGE="$IMAGE" COMPOSE_PROJECT_NAME="$project" SMOKE_DIR=./smoke "$DOCKER" compose -f "$run/compose.yaml" "$@"; }

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	if [ "${ok:-}" != 1 ]; then
		compose logs --no-color --tail 20 >&2 2>/dev/null || true
	fi
	compose down -v >/dev/null 2>&1 || true
	rm -rf "$run"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

cp contrib/image/example/* "$run/"
# A short retry interval, so the drain step does not wait five minutes.
sed 's/queue.initial_interval: "5m"/queue.initial_interval: "5s"/' contrib/image/example/switchpost.yaml >"$run/switchpost.yaml"
mkdir -m 0777 "$run/smoke"
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$run/smoke/mailprobe" ./tools/mailprobe
go build -o "$run/mailprobe" ./tools/mailprobe
probe="$run/mailprobe"

compose up -d --quiet-pull >/dev/null 2>&1
i=0
until compose logs receive 2>/dev/null | grep -q 'receive role ready' && compose logs queue 2>/dev/null | grep -q 'queue role ready'; do
	i=$((i + 1))
	[ "$i" -lt 90 ] || { echo "image-smoke: FAIL: the roles did not become ready" >&2; exit 1; }
	sleep 1
done
addr=$(compose port receive 25)

echo "image-smoke: delivery ($IMAGE, $ARCH)"
"$probe" send -server "$addr" -run s1 -to a@example.test,b@example.test -count 200 -workers 8 -size 20000 -out "$run/sent.jsonl" >/dev/null
waitfor() {
	i=0
	until "$probe" check -sent "$run/sent.jsonl" -run "$1" "$run/smoke/received.jsonl" >/dev/null 2>&1; do
		i=$((i + 1))
		[ "$i" -lt "$2" ] || break
		sleep 1
	done
	"$probe" check -sent "$run/sent.jsonl" -run "$1" "$run/smoke/received.jsonl"
}
waitfor s1 30

echo "image-smoke: drain after receive stops"
touch "$run/smoke/defer"
"$probe" send -server "$addr" -run s2 -to a@example.test -count 40 -workers 4 -out "$run/sent.jsonl" >/dev/null
compose stop receive >/dev/null 2>&1
if "$probe" send -server "$addr" -run s3 -to a@example.test -count 1 -retry-for 1s -out "$run/sent3.jsonl" >/dev/null 2>&1; then
	echo "image-smoke: FAIL: a stopped receive accepted a message" >&2
	exit 1
fi
compose restart queue deliver >/dev/null 2>&1
sleep 3
rm "$run/smoke/defer"
waitfor s2 120

# No open work may remain, and after the restart every recipient of both
# runs must still have arrived exactly once: a replay would show here.
i=0
until jobs=$(compose exec -T queue switchpost-queue admin list --json --config /etc/switchpost/switchpost.yaml --instance mx 2>&1) &&
	printf '%s' "$jobs" | grep -q '"jobs": *\(\[\]\|null\)'; do
	i=$((i + 1))
	[ "$i" -lt 30 ] || { echo "image-smoke: FAIL: open work remains: $jobs" >&2; exit 1; }
	sleep 1
done
echo "image-smoke: no open work; all runs"
"$probe" check -sent "$run/sent.jsonl" "$run/smoke/received.jsonl"

ok=1
echo "image-smoke: PASS"

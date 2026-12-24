#!/bin/sh
# Memory exhaustion of one tenant beside another (release gate 6,
# docs/deployment.md): two copies of the example on one host, each role with a
# memory limit of its own (cgroup). The receive and queue processes of the
# tenant "hot" get less than their work needs and are killed by the kernel
# while messages are offered; the tenant "calm" has to accept every message at
# its first offer and deliver it meanwhile. With its memory back, the hot
# tenant takes the messages it could not, and everything either tenant
# accepted arrives exactly once at its own peer.
#
# SWITCHPOST_IMAGE names the image under test (default switchpost:dev).
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
IMAGE=${SWITCHPOST_IMAGE:-switchpost:dev}
ARCH=$("$DOCKER" version -f '{{.Server.Arch}}')

"$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1 || { echo "memory: FAIL: $IMAGE missing (make image)" >&2; exit 1; }

run=$(mktemp -d "${TMPDIR:-/tmp}/spmemory.XXXXXX")
tag=$$
compose() { tenant=$1; shift; SWITCHPOST_IMAGE="$IMAGE" COMPOSE_PROJECT_NAME="switchpost-memory-$tenant-$tag" SMOKE_DIR=./smoke "$DOCKER" compose -f "$run/$tenant/compose.yaml" "$@"; }
fail() { echo "memory: FAIL: $*" >&2; exit 1; }

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	for t in hot calm; do
		[ "${ok:-}" = 1 ] || compose "$t" logs --no-color --tail 15 >&2 2>/dev/null || true
		compose "$t" down -v >/dev/null 2>&1 || true
	done
	rm -rf "$run"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

for t in hot calm; do
	mkdir "$run/$t"
	cp contrib/image/example/* "$run/$t/"
	sed 's/queue.initial_interval: "5m"/queue.initial_interval: "5s"/' contrib/image/example/switchpost.yaml >"$run/$t/switchpost.yaml"
	mkdir -m 0777 "$run/$t/smoke"
	CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$run/$t/smoke/mailprobe" ./tools/mailprobe
done
# Docker gives a published port a new number when its container starts again; the
# senders to the hot tenant need the same one throughout.
hotport=$((15000 + $$ % 17000))
sed "s/127.0.0.1::25/127.0.0.1:$hotport:25/" contrib/image/example/compose.yaml >"$run/hot/compose.yaml"
go build -o "$run/mailprobe" ./tools/mailprobe
probe="$run/mailprobe"

for t in hot calm; do
	compose "$t" up -d --quiet-pull >/dev/null 2>&1
done
ready() {
	i=0
	until compose "$1" logs receive 2>/dev/null | grep -q 'receive role ready' && compose "$1" logs queue 2>/dev/null | grep -q 'queue role ready'; do
		i=$((i + 1))
		[ "$i" -lt 90 ] || fail "the roles of the $1 tenant did not become ready"
		sleep 1
	done
}
ready hot
ready calm

# limit sets the memory of a role; the kernel kills what goes beyond it.
limit() { "$DOCKER" update --memory "$3" --memory-swap "$3" "$(compose "$1" ps -q "$2")" >/dev/null; }
for r in receive cleanup queue deliver; do
	limit hot "$r" 256m
	limit calm "$r" 256m
done
restarts() { "$DOCKER" inspect -f '{{.RestartCount}}' "$(compose "$1" ps -q "$2")"; }

# Accepted before the exhaustion and still in the queue during it.
touch "$run/hot/smoke/defer"
"$probe" send -server "127.0.0.1:$hotport" -run h0 -to a@example.test -count 20 -size 200000 -out "$run/sent-h0.jsonl" >/dev/null || fail "the hot tenant refused a message before the exhaustion"

echo "memory: exhaustion of the hot tenant ($IMAGE, $ARCH)"
"$probe" send -server "127.0.0.1:$hotport" -run h1 -to a@example.test -count 200 -workers 20 -size 200000 -retry-for 4m -out "$run/sent-h1.jsonl" >"$run/hot.log" 2>&1 &
hot=$!
for r in receive queue; do
	limit hot "$r" "${HOT_MEMORY:-12m}"
done

"$probe" send -server "$(compose calm port receive 25)" -run c1 -to a@example.test -count 300 -workers 8 -size 16000 -retry-for 1ms -out "$run/sent-c1.jsonl" >"$run/calm.log" 2>&1 || { cat "$run/calm.log" >&2; fail "the calm tenant refused a message"; }

# The hot tenant has to have run out of memory while the other one worked.
i=0
until [ "$(($(restarts hot receive) + $(restarts hot queue)))" -gt 0 ]; do
	i=$((i + 1))
	[ "$i" -lt 60 ] || fail "no role of the hot tenant ran out of memory"
	sleep 1
done
echo "memory: hot restarts: receive $(restarts hot receive), queue $(restarts hot queue)"
for r in receive cleanup queue deliver; do
	[ "$(restarts calm "$r")" = 0 ] || fail "the calm tenant's $r restarted"
done

arrived() {
	i=0
	until "$probe" check -sent "$run/sent-$2.jsonl" -run "$2" "$run/$1/smoke/received.jsonl" >/dev/null 2>&1; do
		i=$((i + 1))
		[ "$i" -lt "$3" ] || break
		sleep 1
	done
	"$probe" check -sent "$run/sent-$2.jsonl" -run "$2" "$run/$1/smoke/received.jsonl" || fail "run $2 at the $1 tenant"
}
arrived calm c1 60
sed 's/^/memory: calm: /' "$run/calm.log" | tail -3

echo "memory: the hot tenant gets its memory back"
rm "$run/hot/smoke/defer"
for r in receive queue; do
	limit hot "$r" 256m
	compose hot up -d "$r" >/dev/null 2>&1
done
# A sender whose final reply was lost with the killed process does not know the
# outcome: such a message may arrive, once.
wait "$hot" || true
lost=$(grep -c 'attempts: final reply lost$' "$run/hot.log" || true)
accepted=$(sed -n 's/^sent run=h1 accepted=\([0-9]*\) failed=.*/\1/p' "$run/hot.log")
[ "$((${accepted:-0} + lost))" = 200 ] || { cat "$run/hot.log" >&2; fail "the hot tenant did not take the messages after it recovered"; }
arrived hot h0 180
i=0
while :; do
	r=$("$probe" check -sent "$run/sent-h1.jsonl" -run h1 "$run/hot/smoke/received.jsonl" 2>/dev/null) || true
	case $r in *" missing=0 duplicated=0 "*) break ;; esac
	i=$((i + 1))
	[ "$i" -lt 180 ] || fail "run h1 at the hot tenant: $r"
	sleep 1
done
r=$(echo "$r" | head -1) # the messages concerned follow
[ "${r##*unexpected=}" -le "$lost" ] || fail "run h1 at the hot tenant: $r, lost replies $lost"
echo "memory: hot: $r, lost replies $lost"
grep -q '"<h[01]\.' "$run/calm/smoke/received.jsonl" && fail "a message of the hot tenant arrived at the calm one"
grep -q '"<c1\.' "$run/hot/smoke/received.jsonl" && fail "a message of the calm tenant arrived at the hot one"

ok=1
echo "memory: PASS"

#!/bin/sh
# Short run on a target host (M5.2, M5.3, docs/deployment.md): one copy of
# contrib/image/example with its own PostgreSQL and a synthetic LMTP peer
# (tools/mailprobe), loopback only and removed on exit. Synthetic messages
# only.
#
#   1. Load: LOAD_COUNT messages of 16 KB from LOAD_WORKERS senders; every accepted
#      message arrives exactly once. Reports the acceptance rate.
#   2. Size limit: three messages just below SIZE_LIMIT bytes arrive.
#   3. Crash: the queue process is killed while messages are offered and
#      restarts; every accepted message arrives exactly once and the queue
#      ends empty.
#   4. Reports the peak resident memory of each role, sampled each second.
#
# SWITCHPOST_IMAGE names the image under test (default switchpost:dev).
# MAILPROBE names a prebuilt Linux mailprobe of the server's architecture for
# a host without Go. SIZE_LIMIT (default 104857600) is the listener's
# smtpd.max_message_bytes, LOAD_COUNT (default 2000) and LOAD_WORKERS (default
# 8) the load phase's messages and concurrent senders; with one sender the
# rate is the inverse of the mean acceptance latency.
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
IMAGE=${SWITCHPOST_IMAGE:-switchpost:dev}
SIZE_LIMIT=${SIZE_LIMIT:-104857600}
LOAD_COUNT=${LOAD_COUNT:-2000}
LOAD_WORKERS=${LOAD_WORKERS:-8}
ARCH=$("$DOCKER" version -f '{{.Server.Arch}}')

"$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1 || { echo "hostrun: FAIL: $IMAGE missing (make image)" >&2; exit 1; }

run=$(mktemp -d "${TMPDIR:-/tmp}/sphostrun.XXXXXX")
project="switchpost-hostrun-$$"
compose() { SWITCHPOST_IMAGE="$IMAGE" COMPOSE_PROJECT_NAME="$project" SMOKE_DIR=./smoke "$DOCKER" compose -f "$run/compose.yaml" "$@"; }
fail() { echo "hostrun: FAIL: $*" >&2; exit 1; }

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	[ -z "${sampler:-}" ] || kill "$sampler" 2>/dev/null || true
	if [ "${ok:-}" != 1 ]; then
		compose logs --no-color --tail 20 >&2 2>/dev/null || true
	fi
	compose down -v >/dev/null 2>&1 || true
	rm -rf "$run"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

cp contrib/image/example/* "$run/"
# A short retry interval, so the crash phase does not wait five minutes, and
# the size limit under test.
sed -e 's/queue.initial_interval: "5m"/queue.initial_interval: "5s"/' \
	-e "s/^    smtp.ehlo_name: \"mx.example.test\"\$/&\\
    smtpd.limits:\\
      smtpd.max_message_bytes: $SIZE_LIMIT/" \
	contrib/image/example/switchpost.yaml >"$run/switchpost.yaml"
grep -q 'initial_interval: "5s"' "$run/switchpost.yaml" || fail "the example has no retry interval to shorten"
grep -q "max_message_bytes: $SIZE_LIMIT" "$run/switchpost.yaml" || fail "the size limit was not set"
# The peer announces the same limit, or the messages would fail locally.
sed "s|\"-defer-file\", \"/out/defer\"\]|\"-defer-file\", \"/out/defer\", \"-max-size\", \"$SIZE_LIMIT\"]|" \
	contrib/image/example/compose.yaml >"$run/compose.yaml"
grep -q "max-size" "$run/compose.yaml" || fail "the example's peer takes no size limit"
mkdir -m 0777 "$run/smoke"
if [ -n "${MAILPROBE:-}" ]; then
	cp "$MAILPROBE" "$run/smoke/mailprobe"
	cp "$MAILPROBE" "$run/mailprobe"
else
	CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$run/smoke/mailprobe" ./tools/mailprobe
	go build -o "$run/mailprobe" ./tools/mailprobe
fi
probe="$run/mailprobe"

compose up -d --quiet-pull >/dev/null 2>&1
i=0
until compose logs receive 2>/dev/null | grep -q 'receive role ready' && compose logs queue 2>/dev/null | grep -q 'queue role ready'; do
	i=$((i + 1))
	[ "$i" -lt 90 ] || fail "the roles did not become ready"
	sleep 1
done
addr=$(compose port receive 25)
i=0
until [ -r "$run/smoke/received.jsonl" ]; do
	i=$((i + 1))
	[ "$i" -lt 30 ] || fail "the peer did not create its journal"
	sleep 1
done

# Resident memory of each role, one sample per second. A killed and
# restarted container keeps its ID.
roles=$(compose ps -q queue cleanup deliver receive)
(
	while :; do
		# shellcheck disable=SC2086 # one argument per container ID
		"$DOCKER" stats --no-stream --format '{{.Name}} {{.MemUsage}}' $roles 2>/dev/null >>"$run/mem.txt" || true
		sleep 1
	done
) &
sampler=$!

# arrived waits until every recipient of run $1 arrived exactly once.
arrived() {
	i=0
	until "$probe" check -sent "$run/sent-$1.jsonl" -run "$1" "$run/smoke/received.jsonl" >/dev/null 2>&1; do
		i=$((i + 1))
		[ "$i" -lt "$2" ] || break
		sleep 1
	done
	"$probe" check -sent "$run/sent-$1.jsonl" -run "$1" "$run/smoke/received.jsonl" || fail "run $1 did not arrive exactly once"
}

# openjobs prints the number of jobs the queue holds.
openjobs() {
	out=$(compose exec -T queue switchpost-queue admin list --limit 100 --json --config /etc/switchpost/switchpost.yaml --instance mx 2>/dev/null) || return 1
	printf '%s' "$out" | grep -q '"jobs"' || return 1
	printf '%s' "$out" | grep -o '"queue_id"' | wc -l | tr -d ' '
}

echo "hostrun: load, $LOAD_COUNT messages from $LOAD_WORKERS senders ($IMAGE, $ARCH)"
start=$(date +%s)
"$probe" send -server "$addr" -run l1 -to a@example.test -count "$LOAD_COUNT" -workers "$LOAD_WORKERS" -size 16000 -out "$run/sent-l1.jsonl" >/dev/null
took=$(($(date +%s) - start))
accepted=$(wc -l <"$run/sent-l1.jsonl" | tr -d ' ')
[ "$accepted" = "$LOAD_COUNT" ] || fail "accepted $accepted of $LOAD_COUNT"
echo "hostrun: accepted $accepted in ${took}s"
arrived l1 300

echo "hostrun: three messages just below $SIZE_LIMIT bytes"
"$probe" send -server "$addr" -run s1 -to a@example.test -count 3 -workers 1 -size $((SIZE_LIMIT - 1048576)) -out "$run/sent-s1.jsonl" >/dev/null
[ "$(wc -l <"$run/sent-s1.jsonl" | tr -d ' ')" = 3 ] || fail "a message below the size limit was refused"
arrived s1 300

echo "hostrun: the queue process is killed while messages are offered"
"$probe" send -server "$addr" -run c1 -to a@example.test,b@example.test -count 400 -workers 4 -size 16000 -out "$run/sent-c1.jsonl" >/dev/null 2>&1 &
sender=$!
sleep 2
"$DOCKER" kill -s KILL "$(compose ps -q queue)" >/dev/null
sleep 2
compose start queue >/dev/null 2>&1
wait "$sender" || true
arrived c1 300
i=0
until n=$(openjobs) && [ "$n" = 0 ]; do
	i=$((i + 1))
	[ "$i" -lt 120 ] || fail "the queue holds ${n:-unknown} jobs after the crash phase"
	sleep 1
done
echo "hostrun: accepted $(wc -l <"$run/sent-c1.jsonl" | tr -d ' ') of 400 around the crash, all delivered once"

kill "$sampler" 2>/dev/null || true
sampler=""
echo "hostrun: peak resident memory per role"
for r in queue cleanup deliver receive; do
	# MemUsage reads "12.3MiB / 1.9GiB"; the peak in MiB, from KiB, MiB or GiB.
	grep -- "-$r-" "$run/mem.txt" | awk '{ v = $2; u = v; sub(/[0-9.]+/, "", u); sub(/[A-Za-z]+/, "", v);
		if (u == "KiB") v /= 1024; else if (u == "GiB") v *= 1024; else if (u == "B") v /= 1048576;
		if (v > m) m = v } END { printf "hostrun:   %s %.0f MiB\n", r, m }' r="$r"
done

ok=1
echo "hostrun: OK"

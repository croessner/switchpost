#!/bin/sh
# Cutover and rollback rehearsal (M5.3, docs/deployment.md): two owners, the
# old one and the new one, each a copy of contrib/image/example with its own
# PostgreSQL and its own synthetic LMTP peer (tools/mailprobe). Synthetic
# messages only; both stacks have no external network peers and are removed
# on exit.
#
#   1. The old owner accepts while its peer defers: 20 messages, one of
#      8 MB, one to a recipient the peer will refuse, and one held by an
#      operator.
#   2. Cutover: the old owner's receive stops (no new assignments) and
#      refuses; new traffic goes to the new owner and arrives.
#   3. The old owner drains: its queue and deliver restart, the peer accepts,
#      every message arrives exactly once, the refused recipient's report
#      reaches the sender, and the held job stays held until it is released.
#   4. Rollback: the new owner holds deferred work, its receive stops, the
#      old owner's receive starts again and takes new traffic, and the new
#      owner drains at its own peer.
#   5. Neither owner keeps open work, and no message of any run arrived twice
#      or at the other owner.
#
# SWITCHPOST_IMAGE names the image under test (default switchpost:dev).
# MAILPROBE names a prebuilt Linux mailprobe of the server's architecture for
# a host without Go, used in the containers and on the host alike.
set -eu
cd "$(dirname "$0")/../.."

DOCKER=${DOCKER:-docker}
IMAGE=${SWITCHPOST_IMAGE:-switchpost:dev}
ARCH=$("$DOCKER" version -f '{{.Server.Arch}}')

"$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1 || { echo "rehearsal: FAIL: $IMAGE missing (make image)" >&2; exit 1; }

run=$(mktemp -d "${TMPDIR:-/tmp}/sprehearsal.XXXXXX")
tag=$$
compose() { owner=$1; shift; SWITCHPOST_IMAGE="$IMAGE" COMPOSE_PROJECT_NAME="switchpost-rehearsal-$owner-$tag" SMOKE_DIR=./smoke "$DOCKER" compose -f "$run/$owner/compose.yaml" "$@"; }
fail() { echo "rehearsal: FAIL: $*" >&2; exit 1; }

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	for o in old new; do
		if [ "${ok:-}" != 1 ]; then
			compose "$o" logs --no-color --tail 20 >&2 2>/dev/null || true
		fi
		compose "$o" down -v >/dev/null 2>&1 || true
	done
	rm -rf "$run"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

for o in old new; do
	mkdir "$run/$o"
	cp contrib/image/example/* "$run/$o/"
	# A short retry interval, so a drain does not wait five minutes; the
	# queue's user may hold and release jobs for step 3.
	sed -e 's/queue.initial_interval: "5m"/queue.initial_interval: "5s"/' \
		-e 's/admin.permissions: \[inspect\]/admin.permissions: [inspect, queue_mutate]/' \
		contrib/image/example/switchpost.yaml >"$run/$o/switchpost.yaml"
	grep -q 'queue_mutate' "$run/$o/switchpost.yaml" || fail "the example grants no admin role to edit"
	grep -q 'initial_interval: "5s"' "$run/$o/switchpost.yaml" || fail "the example has no retry interval to shorten"
	# The peer refuses the local part "bounce", so a report is owed.
	sed 's|"-defer-file", "/out/defer"\]|"-defer-file", "/out/defer", "-refuse-local", "bounce"]|' \
		contrib/image/example/compose.yaml >"$run/$o/compose.yaml"
	grep -q 'refuse-local' "$run/$o/compose.yaml" || fail "the example's peer takes no refusal"
	mkdir -m 0777 "$run/$o/smoke"
done
if [ -n "${MAILPROBE:-}" ]; then
	cp "$MAILPROBE" "$run/old/smoke/mailprobe"
	cp "$MAILPROBE" "$run/mailprobe"
else
	CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$run/old/smoke/mailprobe" ./tools/mailprobe
	go build -o "$run/mailprobe" ./tools/mailprobe
fi
cp "$run/old/smoke/mailprobe" "$run/new/smoke/mailprobe"
probe="$run/mailprobe"

# The peers defer from the start, so each owner's first work stays queued.
touch "$run/old/smoke/defer"
for o in old new; do
	compose "$o" up -d --quiet-pull >/dev/null 2>&1
done
for o in old new; do
	i=0
	until compose "$o" logs receive 2>/dev/null | grep -q 'receive role ready' && compose "$o" logs queue 2>/dev/null | grep -q 'queue role ready'; do
		i=$((i + 1))
		[ "$i" -lt 90 ] || fail "the roles of the $o owner did not become ready"
		sleep 1
	done
done
oldaddr=$(compose old port receive 25)
newaddr=$(compose new port receive 25)

# admin runs the queue's management client of an owner.
admin() { owner=$1; shift; compose "$owner" exec -T queue switchpost-queue admin "$@" --json --config /etc/switchpost/switchpost.yaml --instance mx; }

# openjobs prints the number of jobs an owner still holds; it fails when the
# queue cannot be asked, so a failure never reads as an empty queue.
openjobs() {
	out=$(admin "$1" list --limit 100 2>/dev/null) || return 1
	printf '%s' "$out" | grep -q '"jobs"' || return 1
	printf '%s' "$out" | grep -o '"queue_id"' | wc -l | tr -d ' '
}

# drained waits until an owner holds exactly $2 jobs.
drained() {
	i=0
	until n=$(openjobs "$1") && [ "$n" = "$2" ]; do
		i=$((i + 1))
		[ "$i" -lt "$3" ] || fail "the $1 owner holds ${n:-unknown} jobs, want $2"
		sleep 1
	done
}

# arrived waits until every recipient of run $1 arrived, then checks the
# runs exactly once over both peers' journals.
arrived() {
	i=0
	until "$probe" check -sent "$run/sent-$1.jsonl" -run "$1" "$run/old/smoke/received.jsonl" "$run/new/smoke/received.jsonl" >/dev/null 2>&1; do
		i=$((i + 1))
		[ "$i" -lt "$2" ] || break
		sleep 1
	done
	"$probe" check -sent "$run/sent-$1.jsonl" -run "$1" "$run/old/smoke/received.jsonl" "$run/new/smoke/received.jsonl"
}

# at checks that every record of run $1 came from the peer of owner $2.
at() {
	if grep "\"<$1\\." "$run/$3/smoke/received.jsonl" 2>/dev/null | grep -q .; then
		fail "run $1 arrived at the $3 owner, want only the $2 owner"
	fi
}

# Each sink creates its own journal when it starts: on Linux bind mounts the
# file belongs to the sink's user, so the host only reads it.
i=0
until [ -r "$run/old/smoke/received.jsonl" ] && [ -r "$run/new/smoke/received.jsonl" ]; do
	i=$((i + 1))
	[ "$i" -lt 30 ] || fail "the peers did not create their journals"
	sleep 1
done

echo "rehearsal: work at the old owner ($IMAGE, $ARCH)"
"$probe" send -server "$oldaddr" -run o1 -to a@example.test,b@example.test -count 18 -workers 4 -size 20000 -out "$run/sent-o1.jsonl" >/dev/null
"$probe" send -server "$oldaddr" -run o2 -to a@example.test -count 1 -size 8000000 -out "$run/sent-o2.jsonl" >/dev/null
"$probe" send -server "$oldaddr" -run o3 -from sender@example.test -to bounce@example.test -count 1 -out "$run/sent-o3.jsonl" >/dev/null
"$probe" send -server "$oldaddr" -run o4 -to c@example.test -count 1 -out "$run/sent-o4.jsonl" >/dev/null
drained old 21 30
grep -q '"<o' "$run/old/smoke/received.jsonl" && fail "a message arrived while the old owner's peer deferred"

# The operator holds the job of run o4 (the only one to c@example.test).
held=""
for id in $(admin old list --limit 100 | grep -o '"queue_id": *"[^"]*"' | cut -d'"' -f4); do
	if admin old inspect "$id" | grep -q '"address": *"c@example.test"'; then
		held=$id
	fi
done
[ -n "$held" ] || fail "the job of run o4 is not listed"
version=$(admin old inspect "$held" | grep -o '"version": *"[0-9a-f]*"' | head -1 | cut -d'"' -f4)
admin old hold "$held" --reason "rehearsal hold before the cutover" --version "$version" >/dev/null || fail "the hold was refused"
admin old list --held true --limit 100 | grep -q "\"$held\"" || fail "the held job is not listed as held"

echo "rehearsal: cutover"
compose old stop receive >/dev/null 2>&1
if "$probe" send -server "$oldaddr" -run x1 -to a@example.test -count 1 -retry-for 1s -out "$run/sent-x1.jsonl" >/dev/null 2>&1; then
	fail "the old owner's stopped receive accepted a message"
fi
"$probe" send -server "$newaddr" -run n1 -to a@example.test,b@example.test -count 20 -workers 4 -size 20000 -out "$run/sent-n1.jsonl" >/dev/null
arrived n1 60
at n1 new old

echo "rehearsal: drain at the old owner"
compose old restart queue deliver >/dev/null 2>&1
sleep 3
rm "$run/old/smoke/defer"
arrived o1 120
arrived o2 120
at o1 old new
at o2 old new
# The refused recipient never arrives; its report reaches the sender.
i=0
until grep -q '"to":\["sender@example.test"\]' "$run/old/smoke/received.jsonl"; do
	i=$((i + 1))
	[ "$i" -lt 60 ] || fail "no report reached the sender of the refused recipient"
	sleep 1
done
[ "$(grep -c '"to":\["sender@example.test"\]' "$run/old/smoke/received.jsonl")" = 1 ] || fail "the sender got more than one report"
grep -q '"<o3\.' "$run/old/smoke/received.jsonl" && fail "the refused recipient arrived"
# Only the held job remains, held across the restart and the drain.
drained old 1 60
admin old list --held true --limit 100 | grep -q "\"$held\"" || fail "the hold did not survive the restart"
grep -q '"<o4\.' "$run/old/smoke/received.jsonl" && fail "the held job was delivered"
version=$(admin old inspect "$held" | grep -o '"version": *"[0-9a-f]*"' | head -1 | cut -d'"' -f4)
admin old release "$held" --reason "rehearsal release after the drain" --version "$version" >/dev/null || fail "the release was refused"
arrived o4 60
at o4 old new
drained old 0 60

echo "rehearsal: rollback"
touch "$run/new/smoke/defer"
"$probe" send -server "$newaddr" -run n2 -to a@example.test -count 10 -workers 2 -out "$run/sent-n2.jsonl" >/dev/null
drained new 10 30
compose old start receive >/dev/null 2>&1
i=0
until [ "$(compose old logs receive 2>/dev/null | grep -c 'receive role ready')" -ge 2 ]; do
	i=$((i + 1))
	[ "$i" -lt 60 ] || fail "the old owner's receive did not start again"
	sleep 1
done
oldaddr=$(compose old port receive 25)
compose new stop receive >/dev/null 2>&1
if "$probe" send -server "$newaddr" -run x2 -to a@example.test -count 1 -retry-for 1s -out "$run/sent-x2.jsonl" >/dev/null 2>&1; then
	fail "the new owner's stopped receive accepted a message"
fi
"$probe" send -server "$oldaddr" -run r1 -to a@example.test,b@example.test -count 20 -workers 4 -size 20000 -out "$run/sent-r1.jsonl" >/dev/null
arrived r1 60
at r1 old new
rm "$run/new/smoke/defer"
arrived n2 120
at n2 new old
drained new 0 60
drained old 0 30

echo "rehearsal: no open work; every run exactly once"
# After both drains: the refused recipient arrived nowhere, and its sender
# got exactly one report, at the old owner's peer.
grep -q '"<o3\.' "$run/old/smoke/received.jsonl" "$run/new/smoke/received.jsonl" && fail "the refused recipient arrived"
[ "$(grep -c '"to":\["sender@example.test"\]' "$run/old/smoke/received.jsonl")" = 1 ] || fail "the sender got other than one report at the old owner"
grep -q '"to":\["sender@example.test"\]' "$run/new/smoke/received.jsonl" && fail "a report arrived at the new owner"
for r in o1 o2 o4 n1 n2 r1; do
	"$probe" check -sent "$run/sent-$r.jsonl" -run "$r" "$run/old/smoke/received.jsonl" "$run/new/smoke/received.jsonl" >/dev/null || fail "run $r"
done

ok=1
echo "rehearsal: PASS"

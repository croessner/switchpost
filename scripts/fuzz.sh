#!/usr/bin/env bash
# Run every Go fuzz target for a bounded time. Seed corpora already run in
# `make test`; this adds coverage-guided exploration. A failure leaves the
# crashing input under testdata/fuzz for review.
#
# Minimization is bounded: with Go's default of 60 s per input, a target
# can spend its whole budget minimizing one input while reporting success.
set -euo pipefail

go_bin=${GO:-go}
fuzztime=${FUZZTIME:-10s}
minimize=${FUZZMINIMIZETIME:-1s}
count=0

packages=$("$go_bin" list ./...)

for pkg in $packages; do
	# A package whose tests do not compile must fail here, not be skipped.
	if ! listing=$("$go_bin" test -list '^Fuzz' "$pkg"); then
		echo "fuzz: FAIL: cannot list fuzz targets in $pkg" >&2
		exit 1
	fi

	for target in $(printf '%s\n' "$listing" | grep '^Fuzz' || true); do
		echo "fuzz: $pkg $target ($fuzztime, minimize $minimize)"
		"$go_bin" test -run '^$' -fuzz "^${target}\$" -fuzztime "$fuzztime" \
			-fuzzminimizetime "$minimize" "$pkg"
		count=$((count + 1))
	done
done

if [ "$count" -eq 0 ]; then
	# Fuzz functions in the sources but none listed means the run is broken.
	if git grep -q -E '^func Fuzz[A-Z0-9_]' -- '*_test.go'; then
		echo "fuzz: FAIL: fuzz functions exist but no target was run" >&2
		exit 1
	fi
	echo "fuzz: NOT APPLICABLE: no fuzz targets"
else
	echo "fuzz: ok ($count targets, $fuzztime each)"
fi

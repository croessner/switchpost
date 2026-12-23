#!/bin/sh
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# M17.4: dkimpy, an independent implementation, verifies the DKIM signatures and
# the ARC chains cleanup stores. The messages and keys are synthetic and made for
# the run; the verifier runs without network and gets the keys as a file.

set -eu

cd "$(dirname "$0")/../.."

: "${DOCKER:=docker}"
image=switchpost-sign-qual
out=$(mktemp -d "${TMPDIR:-/tmp}/spsign.XXXXXX")
trap 'rm -rf "$out"' EXIT
trap 'exit 1' INT TERM

"$DOCKER" build -q -t "$image" contrib/sign-qual >/dev/null

SIGN_QUAL_OUT="$out" go test -count=1 -run '^TestSignQual$' ./internal/cleanup
chmod 0755 "$out"

"$DOCKER" run --rm --network none --user 65534:65534 -v "$out":/out:ro -v "$PWD/contrib/sign-qual/verify.py":/verify.py:ro "$image" python -I /verify.py /out
echo "sign-qual: ok"

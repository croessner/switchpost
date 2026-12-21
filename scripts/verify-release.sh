#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# verify-release checks a local release candidate in $DIST_DIR before any
# publication. The tree must still be the clean commit recorded in
# CANDIDATE, with the expected VERSION. Every role binary must exist, match
# SHA256SUMS, exit 0 and report "<role> $VERSION" for --version, and have an
# SBOM whose file checksum equals the binary digest. The source SBOM must
# name the same revision, and the govulncheck result must be complete and
# free of reachable findings. Any missing piece fails. It publishes nothing.
# Usage: VERSION=1.2.3 verify-release.sh <role>...

set -euo pipefail

DIST_DIR="${DIST_DIR:-dist}"
: "${VERSION:?VERSION is required}"

if [[ $# -eq 0 ]]; then
	echo "verify-release: no roles given" >&2
	exit 1
fi

script_dir="$(cd "$(dirname "$0")" && pwd)"
VERSION="$VERSION" DIST_DIR="$DIST_DIR" "$script_dir/release-preflight.sh" >/dev/null
head="$(git rev-parse HEAD)"

if [[ "$(cat "$DIST_DIR/govulncheck.revision" 2>/dev/null || true)" != "$(printf 'revision %s\nclean true' "$head")" ]]; then
	echo "verify-release: FAIL: govulncheck result was not produced for the clean revision $head" >&2
	exit 1
fi

if ! "$script_dir/govulncheck-report.sh" "$DIST_DIR/govulncheck.json" >/dev/null; then
	echo "verify-release: FAIL: govulncheck result missing, incomplete or with reachable findings" >&2
	exit 1
fi

python3 - "$DIST_DIR" "$VERSION" "$head" "$@" <<'PY'
import hashlib
import json
import os
import subprocess
import sys

dist, version, head, roles = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
errors = []


def fail(msg):
    errors.append(msg)
    print("verify-release: FAIL: " + msg, file=sys.stderr)


def load_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


candidate = {}
try:
    with open(os.path.join(dist, "CANDIDATE"), encoding="utf-8") as fh:
        for line in fh:
            key, _, value = line.strip().partition(" ")
            candidate[key] = value
except OSError:
    fail("CANDIDATE missing")
if candidate and set(candidate) != {"version", "revision"}:
    fail("CANDIDATE has unexpected fields %s" % sorted(candidate))
if candidate.get("version") != version:
    fail("CANDIDATE version %r differs from %r" % (candidate.get("version"), version))
if candidate.get("revision") != head:
    fail("CANDIDATE revision %r differs from HEAD %s" % (candidate.get("revision"), head))

sums = {}
try:
    with open(os.path.join(dist, "SHA256SUMS"), encoding="utf-8") as fh:
        for line in fh:
            digest, name = line.split()
            sums[name] = digest
except (OSError, ValueError):
    fail("SHA256SUMS missing or malformed")

for role in roles:
    path = os.path.join(dist, "bin", role)
    if not os.path.isfile(path):
        fail("%s: binary missing" % role)
        continue
    with open(path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    if sums.get(role) != digest:
        fail("%s: digest %s does not match SHA256SUMS" % (role, digest))
    proc = subprocess.run([os.path.abspath(path), "--version"], capture_output=True, text=True,
                          env={}, cwd="/", check=False)
    if proc.returncode != 0 or proc.stdout != "%s %s\n" % (role, version):
        fail("%s: --version exit %d output %r" % (role, proc.returncode, proc.stdout))
    sbom = load_json(os.path.join(dist, "sbom", role + ".spdx.json"))
    if sbom is None:
        fail("%s: SBOM missing or invalid" % role)
        continue
    checksums = {c.get("checksumValue") for f in sbom.get("files", []) for c in f.get("checksums", [])
                 if c.get("algorithm") == "SHA256"}
    if digest not in checksums:
        fail("%s: SBOM does not describe digest %s" % (role, digest))
    if "github.com/croessner/switchpost" not in {p.get("name") for p in sbom.get("packages", [])}:
        fail("%s: SBOM lacks the SwitchPost module" % role)
    print("verify-release: %s %s sha256:%s sbom ok" % (role, version, digest))

for name in sorted(set(sums) - set(roles)):
    fail("unexpected artifact %s in SHA256SUMS" % name)

source = load_json(os.path.join(dist, "sbom", "switchpost-source.spdx.json"))
if source is None:
    fail("source SBOM missing or invalid")
elif not any(p.get("versionInfo") == head for p in source.get("packages", [])):
    fail("source SBOM does not name revision %s" % head)

if errors:
    sys.exit(1)
print("verify-release: candidate %s at %s verified (%d roles). Nothing was published." % (version, head, len(roles)))
PY

#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: GPL-3.0-only
#
# govulncheck-report summarizes a govulncheck JSON stream: the scanner and
# database snapshot used and every finding. It fails when a vulnerable
# symbol is reachable from SwitchPost code.
# Usage: govulncheck-report.sh <govulncheck.json>

set -euo pipefail

python3 - "$1" <<'PY'
import json
import sys

dec = json.JSONDecoder()
text = open(sys.argv[1], encoding="utf-8").read()
pos, cfg, called, imported = 0, None, set(), set()
while True:
    while pos < len(text) and text[pos].isspace():
        pos += 1
    if pos >= len(text):
        break
    obj, pos = dec.raw_decode(text, pos)
    if "config" in obj:
        cfg = obj["config"]
    finding = obj.get("finding")
    if finding:
        trace = finding.get("trace") or [{}]
        (called if trace[0].get("function") else imported).add(finding["osv"])

if cfg is None:
    print("govulncheck: FAIL: no scanner configuration in output", file=sys.stderr)
    sys.exit(1)

print("govulncheck: scanner %s, db %s, db_last_modified %s, %s" % (
    cfg.get("scanner_version"), cfg.get("db"), cfg.get("db_last_modified"), cfg.get("go_version")))
for osv in sorted(imported - called):
    print("govulncheck: note: %s affects a dependency but is not called" % osv)
if called:
    for osv in sorted(called):
        print("govulncheck: FAIL: %s is reachable from SwitchPost code" % osv, file=sys.stderr)
    sys.exit(1)
print("govulncheck: no reachable vulnerabilities")
PY

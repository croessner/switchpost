"""Verifies what TestSignQual stored, with dkimpy and the keys it wrote.

A file sN-*.eml carries N DKIM signatures, aN-*.eml an ARC chain of N sets, and
xs-*.eml or xa-*.eml one that must not verify.
"""

import pathlib
import sys

import dkim

out = pathlib.Path(sys.argv[1])
keys = {}

for line in (out / "keys").read_text().splitlines():
    name, record = line.split(" ", 1)
    keys[name.encode() + b"."] = record.encode()


def dns(name, timeout=5):
    return keys.get(name)


def signature(d, idx):
    try:
        return d.verify(idx=idx, dnsfunc=dns)
    except dkim.DKIMException:
        return False


failed = 0

for f in sorted(out.glob("*.eml")):
    msg = f.read_bytes()
    kind = f.name.split("-")[0]

    if "a" in kind:
        cv, results, reason = dkim.arc_verify(msg, dnsfunc=dns)
        ok = cv == dkim.CV_Pass and (kind[0] == "x" or len(results) == int(kind[1:]))
        said = f"{cv} {reason}"
    else:
        n = msg.split(b"\r\n\r\n")[0].count(b"DKIM-Signature:")
        d = dkim.DKIM(msg)
        good = [signature(d, i) for i in range(n)]
        ok = all(good) and (kind[0] == "x" or n == int(kind[1:]))
        said = str(good)

    if ok == (kind[0] == "x"):
        failed += 1
        print(f"sign-qual: FAIL: {f.name}: {said}")
    else:
        print(f"sign-qual: {f.name}: {said}")

sys.exit(1 if failed or len(keys) < 2 else 0)

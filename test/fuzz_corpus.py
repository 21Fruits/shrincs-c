#!/usr/bin/env python3
"""Seed corpus for the SHRINCS fuzz targets (fuzz/), from the vectors in test/vectors/.
Writes build/fuzz/corpus/<target>/ (not in the repository). Standard library only.

    python3 -I test/fuzz_corpus.py build/fuzz/corpus
Copyright (c) 2026 21 Fruits. MIT License.
"""
import csv
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VEC = os.path.join(ROOT, "test", "vectors")


def write(d, data):
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, hashlib.sha256(data).hexdigest()[:16]), "wb") as f:
        f.write(data)


def verify_input(pk, ctx, msg, sig):
    return pk + bytes([len(ctx)]) + ctx + len(msg).to_bytes(2, "big") + msg + sig


def main(out):
    with open(os.path.join(VEC, "authors", "signatures_valid.csv"), encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    with open(os.path.join(VEC, "extra.json"), encoding="utf-8") as f:
        ex = json.load(f)
    keys = {k["label"]: k for k in ex["keys"]}
    sigs = [(r["pubkey"], r["ctx"], r["message"], r["signature"]) for r in rows]
    sigs += [(keys[s["key"]]["pubkey"], s["ctx"], s["message"], s["signature"]) for s in ex["signatures"]]
    for pk, ctx, msg, sig in sigs:
        write(os.path.join(out, "verify"), verify_input(*(bytes.fromhex(x) for x in (pk, ctx, msg, sig))))
    for k in range(8):
        for c in (0, 1, 2, 0x8001, 0xFFFE):
            write(os.path.join(out, "roundtrip"), bytes([k]) + c.to_bytes(2, "big") + b"\x00\x10\x03abc" + b"msg")
    for n in (0, 1, 55, 56, 63, 64, 65, 119, 120, 200):
        write(os.path.join(out, "sha256"), bytes([n % 7]) + bytes(range(n % 256)) * (1 + n // 256))
    # cache target: mode || structure(2) || length mode || ctr || secret key(82) || cache bytes. Mode 0/1 with the
    # vectors' keys and a cache of zeros in the right size; mode 2 picks one of the target's own keys.
    for k in ex["keys"]:
        st = bytes.fromhex(k["structure"])
        size = 32 * st[1] if st[0] == 0 else 16 * ((2 << st[1]) - 2)
        if 0 < size <= 4000:
            body = st + bytes([1, 0]) + bytes.fromhex(k["seckey"]) + bytes(size)
            for mode in (0, 1):
                write(os.path.join(out, "cache"), bytes([mode]) + body)
    for key in range(3):
        write(os.path.join(out, "cache"), bytes([2, key, 0, 0, 1]) + bytes(82))
        write(os.path.join(out, "cache"), bytes([2, key, 0, 0, 0]) + bytes(82) + bytes([0, 5, 1]))
        write(os.path.join(out, "cache"), bytes([6, key, 0, 0, 0]) + bytes(82))               # top tree cache
        write(os.path.join(out, "cache"), bytes([6, key, 0, 0, 0]) + bytes(82) + bytes([0x20, 5, 1]))
    print("corpus:", out)


if __name__ == "__main__":
    main(sys.argv[1])

#!/usr/bin/env python3
"""Extra SHRINCS vectors from the authors' Python reference (github.com/SHRINCS/shrincs-bip, commit f6ec72b,
impl/shrincs.py, CC0-1.0 OR MIT), beyond their own test_vectors/: message lengths across SHA-256 block borders,
non-empty and maximal ctx, opt_rand, every leaf of small trees, out-of-range counters, depth 0, and an unbalanced
tree deeper than 64 (8-byte leaf index). Seeds are derived from public labels, as in the authors' generator.

Run it inside a checkout of github.com/SHRINCS/shrincs-bip at commit f6ec72b (the reference is the authors' code;
we run it in a separate environment):
    cd <shrincs-bip checkout> && python3 <this file> > extra.json
Output: test/vectors/extra.json
Copyright (c) 2026 21 Fruits. MIT License.
"""
import json
import os
import sys

sys.path.insert(0, os.getcwd())
from impl import shrincs  # noqa: E402

KEYS = [  # label, shape, depth
    ("extra-u3", shrincs.FXMSS_SHAPE_UNBALANCED, 3),
    ("extra-b3", shrincs.FXMSS_SHAPE_BALANCED, 3),
    ("extra-u0", shrincs.FXMSS_SHAPE_UNBALANCED, 0),
    ("extra-b1", shrincs.FXMSS_SHAPE_BALANCED, 1),
    ("extra-u70", shrincs.FXMSS_SHAPE_UNBALANCED, 70),
    ("p4-u31", shrincs.FXMSS_SHAPE_UNBALANCED, 31),   # device measurement (ESP32-P4)
    ("p4-b10", shrincs.FXMSS_SHAPE_BALANCED, 10),     # device measurement
]

# key label, state_ctr or None, message length, ctx length, opt_rand label or None
SIGNS = [
    ("extra-u3", 0, 0, 0, None),
    ("extra-u3", 1, 55, 1, None),
    ("extra-u3", 2, 56, 255, None),
    ("extra-u3", 3, 64, 0, None),
    ("extra-u3", 4, 300, 3, "r1"),        # counter past the last leaf: stateless
    ("extra-b3", 0, 1, 0, None),
    ("extra-b3", 1, 119, 0, None),
    ("extra-b3", 5, 120, 17, None),
    ("extra-b3", 7, 32, 0, None),
    ("extra-b3", 8, 10, 255, None),       # stateless
    ("extra-u0", 0, 5, 0, None),          # depth 0: stateless only
    ("extra-b1", 0, 5, 0, None),
    ("extra-b1", 1, 5, 0, None),
    ("extra-b1", None, 64, 0, "r2"),      # explicit stateless with opt_rand
    ("extra-u70", 63, 7, 0, None),        # leaf depth 64: 8-byte index
    ("extra-u70", 64, 7, 0, None),        # leaf depth 65
    ("extra-u70", 69, 7, 0, None),        # leaf depth 70, index 1
    ("extra-u70", 70, 7, 0, None),        # leaf depth 70, index 0
    ("p4-u31", 0, 32, 14, None),        # device measurement: first leaf (548 bytes)
    ("p4-u31", 31, 32, 14, None),       # device measurement: last leaf (depth 31)
    ("p4-u31", None, 32, 14, None),     # device measurement: stateless
    ("p4-b10", 0, 32, 14, None),        # device measurement: balanced depth 10
]


def label_bytes(label, n):
    out = b""
    i = 0
    while len(out) < n:
        out += shrincs.sha256(label.encode() + bytes([i]))
        i += 1
    return out[:n]


def main():
    keys = {}
    out = {"source": "SHRINCS reference impl/shrincs.py, commit f6ec72bce4835a4b881a759c464c34c1aeb6d7a8",
           "keys": [], "signatures": []}
    for label, shape, depth in KEYS:
        seed = label_bytes(label, 48)
        sk, pk = shrincs.shrincs_keygen(seed, bytes([shape, depth]))
        keys[label] = (sk, pk)
        out["keys"].append({"label": label, "seed": seed.hex(), "structure": bytes([shape, depth]).hex(),
                            "seckey": sk.hex(), "pubkey": pk.hex()})
    for label, ctr, mlen, clen, rlabel in SIGNS:
        sk, pk = keys[label]
        msg = label_bytes("msg-%s-%s" % (label, ctr), mlen)
        ctx = label_bytes("ctx-%s-%s" % (label, ctr), clen)
        rnd = label_bytes(rlabel, 16) if rlabel else None
        sig = shrincs.shrincs_sign(msg, ctx, sk, ctr, rnd)
        assert not isinstance(sig, shrincs.Err), sig
        assert shrincs.shrincs_verify(msg, sig, ctx, pk)
        out["signatures"].append({"key": label, "state_ctr": ctr, "message": msg.hex(), "ctx": ctx.hex(),
                                  "opt_rand": rnd.hex() if rnd else None, "signature": sig.hex()})
        print("signed", label, ctr, len(sig), file=sys.stderr)
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Invalid SHRINCS vectors that isolate the WOTS+C constant-sum check, from the authors' Python reference
(github.com/SHRINCS/shrincs-bip, main at commit e31cdfe (after pull request #167), impl/shrincs.py, CC0-1.0 OR MIT).

Each signature is made by the reference with its grinding replaced: it takes the lowest counter whose index set does
NOT have the constant sum and signs the chains for exactly that index set. Everything else (R, leaf index, chains,
authentication path) is what an honest signer would produce. The generator checks that
  1. the unchanged reference rejects the signature, and
  2. the reference ACCEPTS it once the constant-sum check is removed from its verifier,
so a verifier that forgets the check would accept these vectors, and a test with them catches that mistake.
The published vectors do not: a verifier without the check still rejects all of them.

Run it inside a checkout of github.com/SHRINCS/shrincs-bip at commit e31cdfe (the authors' code; we run it in a
separate environment), with the keys of test/vectors/extra.json next to it:
    cd <shrincs-bip checkout> && python3 <this file> <extra.json> > sumcheck.json
Output: test/vectors/sumcheck.json
Copyright (c) 2026 21 Fruits. MIT License.
"""
import json
import os
import sys

sys.path.insert(0, os.getcwd())
from impl import shrincs  # noqa: E402

CASES = [("extra-u3", 0), ("extra-u3", 2), ("extra-b3", 5), ("extra-u70", 63)]   # key label, state_ctr

honest_grind = shrincs.wots_c_grind_to_constant_sum
honest_map = shrincs.wots_c_map_digest


def wrong_sum_grind(pk_seed, message_digest, node_height, node_index):
    adrs = shrincs.WotsCGrind(node_height, node_index)
    for i in range(2**16):
        idx = shrincs.base_2b(shrincs.H_grind(pk_seed, adrs, message_digest, i), shrincs.WOTS_C_CHAIN_BITS,
                              shrincs.WOTS_C_CHAIN_COUNT)
        if sum(idx) != shrincs.WOTS_C_CONSTANT_SUM:
            return (i, idx)
    raise AssertionError("no counter with a wrong sum")


def map_without_sum(pk_seed, message_digest, node_height, node_index, counter):
    h = shrincs.H_grind(pk_seed, shrincs.WotsCGrind(node_height, node_index), message_digest, counter)
    return shrincs.base_2b(h, shrincs.WOTS_C_CHAIN_BITS, shrincs.WOTS_C_CHAIN_COUNT)


def label_bytes(label, n):
    out = b""
    i = 0
    while len(out) < n:
        out += shrincs.sha256(label.encode() + bytes([i]))
        i += 1
    return out[:n]


def main():
    keys = {k["label"]: k for k in json.load(open(sys.argv[1]))["keys"]}
    out = {"source": "SHRINCS reference impl/shrincs.py, SHRINCS/shrincs-bip main at commit e31cdfe, "
                     "grinding replaced by test/gen_sum_vectors.py",
           "note": "every signature must be rejected: its WOTS+C index set does not have the constant sum",
           "signatures": []}
    for label, ctr in CASES:
        sk, pk = bytes.fromhex(keys[label]["seckey"]), bytes.fromhex(keys[label]["pubkey"])
        msg = label_bytes("sum-msg-%s-%d" % (label, ctr), 32)
        ctx = label_bytes("sum-ctx-%s-%d" % (label, ctr), 3)
        shrincs.wots_c_grind_to_constant_sum = wrong_sum_grind
        sig = shrincs.shrincs_sign(msg, ctx, sk, ctr, None)
        shrincs.wots_c_grind_to_constant_sum = honest_grind
        assert not isinstance(sig, shrincs.Err), sig
        assert not shrincs.shrincs_verify(msg, sig, ctx, pk), "honest reference accepted a wrong-sum signature"
        shrincs.wots_c_map_digest = map_without_sum
        accepted = shrincs.shrincs_verify(msg, sig, ctx, pk)
        shrincs.wots_c_map_digest = honest_map
        assert accepted, "without the sum check the signature should verify; then it would not isolate the check"
        out["signatures"].append({"key": label, "state_ctr": ctr, "pubkey": pk.hex(), "message": msg.hex(),
                                  "ctx": ctx.hex(), "signature": sig.hex()})
        print("wrong-sum signature", label, ctr, len(sig), file=sys.stderr)
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

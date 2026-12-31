#!/usr/bin/env python3
"""Invalid SHRINCS vectors that isolate the leaf-index range check, from the authors' Python reference
(github.com/SHRINCS/shrincs-bip, main at commit e31cdfe (after pull request #167), impl/shrincs.py, CC0-1.0 OR MIT).

Each signature is made by the reference for leaf index 2^depth, the first one past the end of the tree. That needs no
hash collision, because the key is made to fit: the root in the public key is the one that follows from this leaf and
an arbitrary authentication path. Everything else (R, index encoding, WOTS+C signature) is what an honest signer would
produce for that leaf. The generator checks that
  1. the unchanged reference rejects the signature, and
  2. the reference ACCEPTS it once the range check is removed from its verifier,
so a verifier that forgets the check would accept these vectors, and a test with them catches that mistake.

Run it inside a checkout of github.com/SHRINCS/shrincs-bip at commit e31cdfe (the authors' code), with the keys of
test/vectors/extra.json:
    cd <shrincs-bip checkout> && python3 <this file> <extra.json> > indexcheck.json
Output: test/vectors/indexcheck.json
MIT License.
"""
import inspect
import json
import os
import sys

sys.path.insert(0, os.getcwd())
from impl import shrincs  # noqa: E402

KEY = "extra-u3"           # its seeds and stateless root; the stateful root is replaced
DEPTHS = [1, 9, 17, 31]    # an index of 1, 2, 3 and 4 bytes; from depth 32 on every encoded index is in range
RANGE_CHECK = "leaf_depth < FXMSS_INDEX_BITS and leaf_index >= 2**leaf_depth"


def verifier_without_range_check():
    source = inspect.getsource(shrincs.shrincs_verify)
    assert source.count(RANGE_CHECK) == 1
    names = dict(vars(shrincs))
    exec(source.replace(RANGE_CHECK, "False"), names)
    return names["shrincs_verify"]


def label_bytes(label, n):
    out = b""
    i = 0
    while len(out) < n:
        out += shrincs.sha256(label.encode() + bytes([i]))
        i += 1
    return out[:n]


def main():
    keys = {k["label"]: k for k in json.load(open(sys.argv[1]))["keys"]}
    base = bytes.fromhex(keys[KEY]["seckey"])
    sk_seed, pk_seed = base[:16], base[32:48]
    unchecked = verifier_without_range_check()
    out = {"source": "SHRINCS reference impl/shrincs.py, SHRINCS/shrincs-bip main at commit e31cdfe, "
                     "leaf choice and authentication path replaced by test/gen_index_vectors.py",
           "note": "every signature must be rejected: its leaf index is 2^leaf_depth, one past the last leaf",
           "signatures": []}
    for depth in DEPTHS:
        height, index = shrincs.FXMSS_HEIGHT - depth, 2**depth
        path = label_bytes("index-path-%d" % depth, 16 * depth)

        def fxmss_sign(digest, sk_seed, leaf_index, leaf_height, pk_seed, shape, tree_depth):
            return shrincs.wots_c_sign(digest, sk_seed, pk_seed, leaf_height, leaf_index, shape, tree_depth) + path

        shrincs.shrincs_sf_leaf_select = lambda structure, state_ctr: (index, height)
        shrincs.fxmss_sign = fxmss_sign
        # The root follows from the leaf and the path, not from what is signed, so any digest gives it.
        structure = bytes([shrincs.FXMSS_SHAPE_UNBALANCED, depth])
        root = shrincs.fxmss_pubkey_from_sig(
            index, height, fxmss_sign(bytes(32), sk_seed, index, height, pk_seed, *structure), bytes(32), pk_seed)
        sk = base[:64] + structure + root
        pk = shrincs.shrincs_pubkey_from_seckey(sk)
        msg = label_bytes("index-msg-%d" % depth, 32)
        ctx = label_bytes("index-ctx-%d" % depth, 3)
        sig = shrincs.shrincs_sign(msg, ctx, sk, 0, None)
        assert not isinstance(sig, shrincs.Err), sig
        assert not shrincs.shrincs_verify(msg, sig, ctx, pk), "the reference accepted an index out of range"
        assert unchecked(msg, sig, ctx, pk), "without the range check the signature should verify"
        out["signatures"].append({"leaf_depth": depth, "leaf_index": index, "pubkey": pk.hex(), "message": msg.hex(),
                                  "ctx": ctx.hex(), "signature": sig.hex()})
        print("index out of range", depth, hex(index), len(sig), file=sys.stderr)
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

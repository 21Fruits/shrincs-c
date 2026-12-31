#!/usr/bin/env python3
"""Tests the SHRINCS C implementation (src/) against values that do not come from it:

1. SHA-256: FIPS 180-4 examples and Python's hashlib on every length 0..300 plus a few long inputs.
2. The authors' test vectors (test/vectors/authors/keygen.csv, signatures_valid.csv), regenerated from their
   reference at commit 4a01ad5; the SHA-256 of each file must equal the fingerprint they committed.
3. Extra vectors from the same reference (test/vectors/extra.json, test/gen_extra_vectors.py).
4. Rejection: every valid signature, changed in one byte, shortened, lengthened, or checked against another message,
   ctx or key, must fail.
   Stateless signatures must also be the same bytes with the top tree cache; that cache with one changed byte is
   rejected by its check.
5. Rejections that isolate single checks of the verifier: signatures from the reference whose WOTS+C index set
   does not have the constant sum (test/vectors/sumcheck.json, test/gen_sum_vectors.py), signatures at the first
   leaf index past the end of the tree (test/vectors/indexcheck.json, test/gen_index_vectors.py), and a ctx of 256
   bytes (built so that, without the length check, it would hash exactly like a valid signature with an empty ctx).
6. Calling conventions: an empty message and an empty ctx passed as NULL pointers give the same signature as empty
   buffers; a cache pointer with length 0 is refused, also for structures that have no node cache; the cost
   commands of the test driver run (they pass a NULL ctx).

    python3 -I test/test_shrincs.py build/shrincs_cli
Copyright (c) 2026 21 Fruits. MIT License.
"""
import csv
import hashlib
import json
import os
import random
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VEC = os.path.join(ROOT, "test", "vectors")
FINGERPRINTS = {  # vectors/*.csv.fp in github.com/SHRINCS/shrincs-bip at commit e31cdfe (main, after #167)
    "keygen.csv": "bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a",
    "signatures_valid.csv": "7db1e21015b7bba6b8b70dc9e547038472ef9c86644086ffaf93d5c8154cd279",
}
# Negative vectors from the open pull request SHRINCS/shrincs-bip#144 at commit eec73d1 (provisional, replaced by the
# merged state once it lands): vectors/*.csv.fp of that commit.
FINGERPRINTS_PR144 = {
    "signatures_valid.csv": "7bb32efe92b6e2f54fceb21a0cba7c570c4c67b7891a3e15cd5473a3fdde179b",
    "signatures_invalid.csv": "9340b708a3a6e8b9eacd75416ea1ae9b19f0512b7176f31d8ed0af439b0f6a06",
}

passed = 0
failed = 0


def check(cond, what):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", what)


class Cli:
    def __init__(self, path):
        self.p = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def run(self, *args):
        self.p.stdin.write(" ".join(a if a != "" else "-" for a in args) + "\n")
        self.p.stdin.flush()
        return self.p.stdout.readline().strip()

    def verify(self, pk, msg, ctx, sig):
        return self.run("verify", pk, msg, ctx, sig) == "1"


def h(b):
    return b.hex()


def test_sha256(cli):
    nist = [(b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
             "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")]
    for m, d in nist:
        check(cli.run("sha256", h(m)) == d, "sha256 FIPS 180-4 %r" % m[:8])
    rnd = random.Random(21)
    for n in list(range(0, 301)) + [1000, 4095, 4096, 20000]:
        m = bytes(rnd.getrandbits(8) for _ in range(n))
        check(cli.run("sha256", h(m)) == hashlib.sha256(m).hexdigest(), "sha256 len %d" % n)


def read_csv(name):
    path = os.path.join(VEC, "authors", name)
    with open(path, "rb") as f:
        check(hashlib.sha256(f.read()).hexdigest() == FINGERPRINTS[name], "fingerprint " + name)
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def test_pr144(cli):
    """Valid signatures must be reproduced and accepted, every invalid one rejected (an argument the interface refuses,
    such as an empty public key, counts as rejected)."""
    rows = {}
    for name, fp in FINGERPRINTS_PR144.items():
        path = os.path.join(VEC, "pr144", name)
        with open(path, "rb") as f:
            check(hashlib.sha256(f.read()).hexdigest() == fp, "fingerprint pr144/" + name)
        with open(path, encoding="utf-8", newline="") as f:
            rows[name] = list(csv.DictReader(f))
    old_width = 0
    for i, row in enumerate(rows["signatures_valid.csv"], 1):
        ctr = row["state_ctr"] if row["state_ctr"] != "" else "-"
        sig = bytes.fromhex(row["signature"])
        if sig[0] != 255 and 255 - sig[0] > 32:
            # #144 predates #167: a leaf deeper than 32 carries an 8-byte index there, a 4-byte one here. Such a
            # signature must now be refused; it is checked again once #144 is rebased onto #167.
            check(not cli.verify(row["pubkey"], row["message"], row["ctx"], row["signature"]),
                  "PR 144 valid signature %d with an 8-byte leaf index accepted" % i)
            old_width += 1
            continue
        check(cli.run("sign", row["seckey"], row["message"], row["ctx"], row["opt_rand"], ctr) == row["signature"],
              "PR 144 valid signature %d reproduced" % i)
        check(cli.verify(row["pubkey"], row["message"], row["ctx"], row["signature"]), "PR 144 valid signature %d" % i)
    print("PR 144 vectors: %d valid signatures with a leaf deeper than 32 use the old 8-byte index and are refused"
          % old_width)
    for i, row in enumerate(rows["signatures_invalid.csv"], 1):
        out = cli.run("verify", row["pubkey"], row["message"], row["ctx"], row["signature"])
        check(out != "1", "PR 144 invalid vector %d accepted: %s" % (i, row["comment"]))


def rejections(cli, pk, msg, ctx, sig, other_pk, label):
    """Every manipulation must fail. Byte positions: indicator, R, index, counter, chains, path, last."""
    s = bytes.fromhex(sig)
    positions = sorted({0, 1, 17, 18, 20, 100, len(s) // 2, len(s) - 17, len(s) - 1})
    for p in positions:
        t = bytearray(s)
        t[p] ^= 0x01
        check(not cli.verify(pk, msg, ctx, h(t)), "%s: flipped byte %d accepted" % (label, p))
    check(not cli.verify(pk, msg, ctx, h(s[:-1])), label + ": truncated accepted")
    check(not cli.verify(pk, msg, ctx, h(s + b"\x00")), label + ": extended accepted")
    check(not cli.verify(pk, msg + "00", ctx, sig), label + ": other message accepted")
    check(not cli.verify(pk, msg, ctx + "00" if len(ctx) < 510 else ctx[:-2], sig), label + ": other ctx accepted")
    check(not cli.verify(other_pk, msg, ctx, sig), label + ": other key accepted")
    check(not cli.verify(pk, msg, ctx, ""), label + ": empty signature accepted")


def test_authors(cli):
    pubkeys = []
    for row in read_csv("keygen.csv"):
        out = cli.run("keygen", row["seed"], row["structure"]).split()
        check(out == [row["seckey"], row["pubkey"]], "keygen structure %s" % row["structure"])
        pubkeys.append(row["pubkey"])
    for i, row in enumerate(read_csv("signatures_valid.csv"), 1):
        other_pk = next(p for p in pubkeys if p != row["pubkey"])
        ctr = row["state_ctr"] if row["state_ctr"] != "" else "-"
        sig = cli.run("sign", row["seckey"], row["message"], row["ctx"], row["opt_rand"], ctr)
        check(sig == row["signature"], "authors' signature %d (ctr %s)" % (i, ctr))
        sigc = cli.run("signc", row["seckey"], row["message"], row["ctx"], row["opt_rand"], ctr)
        check(sigc == row["signature"], "authors' signature %d with node cache (ctr %s)" % (i, ctr))
        if row["signature"].startswith("ff"):          # stateless: the same bytes with the top tree cache
            sigt = cli.run("signt", row["seckey"], row["message"], row["ctx"], row["opt_rand"], ctr)
            check(sigt == row["signature"], "authors' signature %d with top tree cache (ctr %s)" % (i, ctr))
        check(cli.verify(row["pubkey"], row["message"], row["ctx"], row["signature"]), "authors' verify %d" % i)
        rejections(cli, row["pubkey"], row["message"], row["ctx"], row["signature"], other_pk, "authors' %d" % i)


def test_extra(cli):
    with open(os.path.join(VEC, "extra.json"), encoding="utf-8") as f:
        data = json.load(f)
    keys = {}
    for k in data["keys"]:
        out = cli.run("keygen", k["seed"], k["structure"]).split()
        check(out == [k["seckey"], k["pubkey"]], "extra keygen " + k["label"])
        keys[k["label"]] = k
    for s in data["signatures"]:
        k = keys[s["key"]]
        ctr = "-" if s["state_ctr"] is None else str(s["state_ctr"])
        label = "extra %s ctr %s" % (s["key"], ctr)
        sig = cli.run("sign", k["seckey"], s["message"], s["ctx"], s["opt_rand"] or "", ctr)
        check(sig == s["signature"], label)
        sigc = cli.run("signc", k["seckey"], s["message"], s["ctx"], s["opt_rand"] or "", ctr)
        check(sigc == s["signature"], label + " with node cache")
        if s["signature"].startswith("ff"):
            sigt = cli.run("signt", k["seckey"], s["message"], s["ctx"], s["opt_rand"] or "", ctr)
            check(sigt == s["signature"], label + " with top tree cache")
        check(cli.verify(k["pubkey"], s["message"], s["ctx"], s["signature"]), label + " verify")
        other = keys["extra-b3" if s["key"] != "extra-b3" else "extra-u3"]["pubkey"]
        rejections(cli, k["pubkey"], s["message"], s["ctx"], s["signature"], other, label)
    # Node cache: valid as built, rejected after any one changed byte.
    for lbl, k in keys.items():
        if bytes.fromhex(k["structure"])[1] == 0:
            continue
        for flip in (0, 15, 16, 31, 100003):
            check(cli.run("cachecheck", k["seckey"], str(flip)) == "1 0", "node cache check %s flip %d" % (lbl, flip))
    # Top tree cache: valid as built, rejected after any one changed byte (leaves, inner nodes, last byte).
    for lbl in ("extra-u3", "extra-b3"):
        for flip in (0, 15, 16, 8175, 8176, 16335, 16351):
            check(cli.run("topcheck", keys[lbl]["seckey"], str(flip)) == "1 0",
                  "top tree cache check %s flip %d" % (lbl, flip))
    # A top tree cache with every node wrong: rejected by the check, and signing with it unchecked is refused too
    # (since 2026-12-13 the signature's root is compared with the public key: SHRINCS_ERR_CACHE, output wiped).
    check(cli.run("topbad", keys["extra-u3"]["seckey"], "0") == "1 1 1", "unchanged top tree cache")
    for x in (1, 128, 255):
        check(cli.run("topbad", keys["extra-u3"]["seckey"], str(x)) == "ERR -4", "wrong top tree cache, xor %d" % x)
        check(cli.run("sigzero", "2000") == "1", "output not wiped after a wrong top tree cache, xor %d" % x)
    # The top tree cache does not change a stateful signature.
    first = next(s for s in data["signatures"] if not s["signature"].startswith("ff"))
    check(cli.run("signt", keys[first["key"]]["seckey"], first["message"], first["ctx"], first["opt_rand"] or "",
                  str(first["state_ctr"])) == first["signature"], "stateful signature with top tree cache")
    # Structural rejections on the signer side.
    sk = keys["extra-u3"]["seckey"]
    check(cli.run("keygen", "00" * 48, "0200").startswith("ERR -1"), "unknown shape accepted")
    for structure in ("0121", "0141"):                # BXMSS_MAX_DEPTH is 32 (upstream #167)
        check(cli.run("keygen", "00" * 48, structure).startswith("ERR -1"), "balanced depth above 32 accepted, " + structure)
    for structure in ("0000", "0100"):                # depth 0 is forbidden for both shapes (upstream #157)
        check(cli.run("keygen", "00" * 48, structure).startswith("ERR -1"), "depth 0 accepted, " + structure)
        zero = sk[:128] + structure + sk[132:]
        for ctr in ("0", "-"):
            check(cli.run("sign", zero, "00", "", "", ctr).startswith("ERR -1"),
                  "signing with depth 0 accepted, %s ctr %s" % (structure, ctr))
    check(cli.run("sign", sk, "00", "00" * 256, "", "0").startswith("ERR"), "ctx of 256 bytes accepted")
    # Verifier side of the ctx limit. The bound message is 0x00 || len(ctx) || ctx || root || message, and a length
    # of 256 would be written as the byte 0. With X = root || Y (256 bytes) and M = Y || root || m, the pair
    # (ctx X, message m) then hashes exactly like (empty ctx, message M). A valid signature on the latter must not
    # verify on the former.
    pk = keys["extra-u3"]["pubkey"]
    root, y, m = pk[32:64], "ab" * 240, "cd" * 8      # stateful signatures bind sl_root (pubkey bytes 16..31)
    x, big = root + y, y + root + m
    sig = cli.run("sign", sk, big, "", "", "1")
    check(cli.verify(pk, big, "", sig), "ctx 256: base signature valid")
    check(not cli.verify(pk, m, x, sig), "ctx of 256 bytes accepted by the verifier")
    return keys


def test_sumcheck(cli):
    with open(os.path.join(VEC, "sumcheck.json"), encoding="utf-8") as f:
        data = json.load(f)
    for s in data["signatures"]:
        check(not cli.verify(s["pubkey"], s["message"], s["ctx"], s["signature"]),
              "wrong WOTS+C sum accepted: %s ctr %s" % (s["key"], s["state_ctr"]))


def test_indexcheck(cli):
    with open(os.path.join(VEC, "indexcheck.json"), encoding="utf-8") as f:
        data = json.load(f)
    for s in data["signatures"]:
        check(not cli.verify(s["pubkey"], s["message"], s["ctx"], s["signature"]),
              "leaf index out of range accepted: depth %d index %d" % (s["leaf_depth"], s["leaf_index"]))


def test_calls(cli, keys):
    sk = keys["extra-u3"]["seckey"]
    # NULL pointers for an empty message and an empty ctx: same bytes as with empty buffers, and valid.
    for ctr in ("1", "-"):
        ref = cli.run("sign", sk, "", "", "", ctr)
        check(not ref.startswith("ERR") and cli.run("signnull", sk, ctr) == ref + " 1",
              "NULL message and ctx, ctr %s" % ctr)
    # The cost commands pass a NULL ctx; the lengths must be those of a real signature.
    siglen = len(cli.run("sign", sk, "00", "", "", "1")) // 2
    out = cli.run("cost", sk, "1").split()
    check(len(out) == 3 and out[0] == str(siglen), "cost command")
    out = cli.run("costc", sk, "1").split()
    check(len(out) == 5 and out[:2] == ["96", str(siglen)], "costc command")
    # A cache pointer with length 0 must be refused. Balanced trees deeper than 16 have no node cache
    # (size 0), so the length alone would match there; the key material of these secret keys is arbitrary.
    for structure in ("0003", "0111", "0120"):
        odd = sk[:128] + structure + sk[132:]
        check(cli.run("signc0", odd, "0") == "ERR -4", "cache of length 0 accepted, structure " + structure)


def test_checked(cli, keys):
    """shrincs_sign_checked gives the same bytes as shrincs_sign. In a fault-test build (SHRINCS_FAULT_TEST) one
    tweakable hash at a time is corrupted: the checked call must then return ERR -5 or the correct signature, never
    other bytes. The plain call is run with the same faults as a control."""
    with open(os.path.join(VEC, "extra.json"), encoding="utf-8") as f:
        data = json.load(f)
    def args(s):
        k = keys[s["key"]]
        ctr = "-" if s["state_ctr"] is None else str(s["state_ctr"])
        return k, [k["seckey"], s["message"], s["ctx"], s["opt_rand"] or "", ctr]
    stateless = next(s for s in data["signatures"] if s["signature"].startswith("ff") and s["key"] == "extra-u3")
    stateful = next(s for s in data["signatures"] if not s["signature"].startswith("ff") and s["key"] == "extra-b3")
    for s in (stateless, stateful):
        _, a = args(s)
        check(cli.run("signchk", *a) == s["signature"], "checked signing, %s ctr %s" % (s["key"], s["state_ctr"]))
        check(cli.run("signchkt", *a) == s["signature"],
              "checked signing with top tree cache, %s ctr %s" % (s["key"], s["state_ctr"]))
    # A permanently wrong hash: both computations repeat it, so only the known-answer test notices it.
    check(cli.run("selftest") == "1", "hash self-test fails on a correct hash")
    _, a = args(stateful)
    check(cli.run("faultsha", "1") == "1", "faultsha command")
    check(cli.run("selftest") == "0", "hash self-test passes a defective hash")
    first, second = cli.run("sign", *a), cli.run("sign", *a)
    # Both computations agree (on wrong bytes; with SHRINCS_GENERIC_THASH signing does not use the short hash).
    check(first == second, "defective hash: two plain computations should agree")
    for s in (stateful, stateless):
        check(cli.run("signchk", *args(s)[1]) == "ERR -5", "checked signing with a defective hash, %s" % s["key"])
    cli.run("faultsha", "0")
    check(cli.run("selftest") == "1" and cli.run("signchk", *a) == stateful["signature"], "hash restored")
    if cli.run("faultarm", "0") != "1":
        return
    rnd = random.Random(144)
    n_sl, n_sf = (int(x) for x in os.environ.get("SHRINCS_FAULT_SAMPLES", "24,60").split(","))
    for s, samples in ((stateless, n_sl), (stateful, n_sf)):
        k, a = args(s)
        cli.run("faultarm", "0")
        cli.run("sign", *a)
        calls = int(cli.run("faultcalls"))
        caught = harmless = dangerous = invalid = 0
        for _ in range(samples):
            n = rnd.randrange(1, 2 * calls + 1)          # a fault in the first or in the second computation
            cli.run("faultarm", str(n))
            out = cli.run("signchk", *a)
            check(out == "ERR -5" or out == s["signature"],
                  "checked signing released other bytes, fault at %d, %s" % (n, s["key"]))
            caught += out == "ERR -5"
            if n <= calls:                               # control: the same fault in a plain signing call
                cli.run("faultarm", str(n))
                plain = cli.run("sign", *a)
                cli.run("faultarm", "0")
                if plain == s["signature"]:
                    harmless += 1
                elif cli.verify(k["pubkey"], s["message"], s["ctx"], plain):
                    dangerous += 1
                else:
                    invalid += 1
        cli.run("faultarm", "0")
        check(caught > 0, "no injected fault caught, %s" % s["key"])
        print("fault test %s ctr %s: %d tweakable hashes per signing; %d faults, %d caught by the check; "
              "control without check (%d faults in the first computation): %d gave a different signature that still "
              "verifies, %d an invalid one, %d had no effect"
              % (s["key"], s["state_ctr"], calls, samples, caught, dangerous + invalid + harmless, dangerous,
                 invalid, harmless))


def test_checked_grind(cli, keys):
    """Fault-test builds only: flip one bit of one WOTS+C grinding hash. Hitting the hash of the smallest valid counter
    makes the signer skip it and take the next valid one: a different stateful signature for the same leaf that still
    verifies, which verifying before release does not catch. shrincs_sign_checked must refuse every such fault."""
    if cli.run("faultgrind", "0") != "1":
        return
    with open(os.path.join(VEC, "extra.json"), encoding="utf-8") as f:
        data = json.load(f)
    rnd = random.Random(162)
    per_sig = int(os.environ.get("SHRINCS_GRIND_SAMPLES", "60"))
    total = caught = harmless = dangerous = invalid = 0
    sigs = [s for s in data["signatures"] if not s["signature"].startswith("ff")]
    for s in sigs:
        k = keys[s["key"]]
        a = [k["seckey"], s["message"], s["ctx"], s["opt_rand"] or "", str(s["state_ctr"])]
        cli.run("faultgrind", "0")
        cli.run("sign", *a)
        calls = int(cli.run("faultgrindcalls"))
        positions = range(1, 2 * calls + 1)              # a fault in the first or in the second computation
        for n in sorted(rnd.sample(positions, min(per_sig, len(positions)))):
            cli.run("faultgrind", str(n))
            out = cli.run("signchk", *a)
            check(out == "ERR -5" or out == s["signature"],
                  "checked signing released other bytes, grinding fault at %d, %s ctr %s" % (n, s["key"], s["state_ctr"]))
            total += 1
            if n > calls:                                # second computation: no plain control
                caught += out == "ERR -5"
                continue
            cli.run("faultgrind", str(n))
            plain = cli.run("sign", *a)
            if plain == s["signature"]:
                harmless += 1
                check(out == s["signature"], "checked signing refused a fault without effect, %s" % s["key"])
            else:
                check(out == "ERR -5", "checked signing missed an effective grinding fault, %s" % s["key"])
                caught += 1
                if cli.verify(k["pubkey"], s["message"], s["ctx"], plain):
                    dangerous += 1
                else:
                    invalid += 1
    cli.run("faultgrind", "0")
    check(dangerous > 0, "no grinding fault gave a different valid signature (control)")
    print("grinding fault test: %d stateful signatures, %d faults, %d caught by the check; control without check: "
          "%d gave a different signature that still verifies, %d an invalid one, %d had no effect"
          % (len(sigs), total, caught, dangerous, invalid, harmless))


def test_parallel(cli, keys):
    """With a parallel runner (shrincs_set_parallel; the CLI's test runner reverses the order of the jobs and runs every
    second one as if on another core) keygen, the top tree cache and stateless signatures stay byte-identical, and the
    progress callback still stops a stateless signature."""
    with open(os.path.join(VEC, "extra.json"), encoding="utf-8") as f:
        data = json.load(f)
    kb = keys["extra-b3"]
    cli.run("parallel", "1")
    check(cli.run("keygen", kb["seed"], kb["structure"]).split() == [kb["seckey"], kb["pubkey"]], "keygen, parallel")
    check(cli.run("topbuild", kb["seckey"]) == "0 0", "top tree cache build, parallel")
    n = 0
    for s in data["signatures"]:
        if not s["signature"].startswith("ff"):
            continue
        k = keys[s["key"]]
        a = [k["seckey"], s["message"], s["ctx"], s["opt_rand"] or "", "-"]
        check(cli.run("sign", *a) == s["signature"], "stateless signature, parallel (%s)" % s["key"])
        check(cli.run("signt", *a) == s["signature"], "stateless signature with top cache, parallel (%s)" % s["key"])
        n += 1
        if n == 3:
            break
    check(n == 3, "three stateless vectors")
    cli.run("progress", "5")
    check(cli.run("sign", *a) == "ERR -6", "stateless signing not stopped, parallel")
    check(int(cli.run("progcalls")) == 5, "called back after the stop, parallel")
    cli.run("progress", "-")
    cli.run("parallel", "0")


def test_mid_cache(cli, keys):
    """Middle cache (experiment): with all trees of the second-highest layer cached, stateless signatures stay
    byte-identical; one flipped byte in the cache (a leaf or an inner node, in every tree) makes the check fail and
    signing return SHRINCS_ERR_CACHE (-4) with the output wiped; flipped back, signing works again."""
    with open(os.path.join(VEC, "extra.json"), encoding="utf-8") as f:
        data = json.load(f)
    sls = [s for s in data["signatures"] if s["signature"].startswith("ff")]
    key = sls[0]["key"]
    k = keys[key]
    check(cli.run("midbuild", k["seckey"]) == "0 1", "middle cache build and check")
    vecs = [s for s in sls if s["key"] == key]
    for s in vecs:
        a = [k["seckey"], s["message"], s["ctx"], s["opt_rand"] or "", "-"]
        check(cli.run("signm", *a) == s["signature"], "stateless signature with middle cache")
    a = [k["seckey"], vecs[0]["message"], vecs[0]["ctx"], vecs[0]["opt_rand"] or "", "-"]
    for off, what in ((16 * 1000, "leaf"), (0, "inner node"), (16352, "MAC tag")):   # slots 510.. are leaves, 0 is height 8, 16352.. is MAC tag
        check(cli.run("midflip", str(off)) == "0", "middle cache check misses a flipped %s" % what)
        check(cli.run("signm", *a) == "ERR -4", "signing with a flipped %s not refused" % what)
        check(cli.run("sigzero", str(len(vecs[0]["signature"]) // 2)) == "1", "output not wiped (%s)" % what)
        check(cli.run("midflip", str(off)) == "1", "middle cache not right again after flipping back")
        check(cli.run("signm", *a) == vecs[0]["signature"], "signing after flipping back (%s)" % what)
    # A leaf flipped and refolded with only public pk_seed preserves internal Merkle consistency and must still fail MAC check.
    check(cli.run("midrefold", str(16 * 1000)) == "0", "middle cache check misses a refolded forged leaf")
    check(cli.run("signm", *a) == "ERR -4", "signing with a refolded forged leaf not refused")
    check(cli.run("sigzero", str(len(vecs[0]["signature"]) // 2)) == "1", "output not wiped (refolded forged leaf)")
    check(cli.run("midrefold", str(16 * 1000)) == "1", "middle cache not right again after restoring refolded leaf")
    check(cli.run("signm", *a) == vecs[0]["signature"], "signing after restoring refolded leaf")
    # Live signing-time TOCTOU mutation (after mid_tree_ok, before xmss_sign reads auth path) must fail with 0 top-layer WOTS calls.
    check(cli.run("midtoctou", k["seckey"], vecs[0]["message"], vecs[0]["ctx"], vecs[0]["opt_rand"] or "") == "-4 0 1 1 0",
          "signing-time TOCTOU tamper not caught before top-layer WOTS signing")
    # Build-time external memory mutation (after half 0 is written out) must not corrupt the generated MAC tag.
    check(cli.run("midbuildtamper", k["seckey"], "0") == "0 1 1 0 0",
          "build-time external memory tamper leaked into generated MAC")
    print("middle cache: %d stateless vectors of key %s" % (len(vecs), key))


def test_progress(cli, keys):
    """The progress callback must not change any output, must be called during long computations, and must stop them
    with SHRINCS_ERR_ABORT (-6) and a wiped output when it asks to; the next call runs normally again."""
    with open(os.path.join(VEC, "extra.json"), encoding="utf-8") as f:
        data = json.load(f)
    def args(s):
        k = keys[s["key"]]
        ctr = "-" if s["state_ctr"] is None else str(s["state_ctr"])
        return k, [k["seckey"], s["message"], s["ctx"], s["opt_rand"] or "", ctr]
    stateless = next(s for s in data["signatures"] if s["signature"].startswith("ff") and s["key"] == "extra-u3")
    stateful = next(s for s in data["signatures"] if not s["signature"].startswith("ff") and s["key"] == "extra-b3")
    kb = keys["extra-b3"]
    calls = {}
    cli.run("progress", "0")
    check(cli.run("keygen", kb["seed"], kb["structure"]).split() == [kb["seckey"], kb["pubkey"]], "keygen with callback")
    calls["keygen"] = int(cli.run("progcalls"))
    for name, s in (("stateless", stateless), ("stateful", stateful)):
        _, a = args(s)
        cli.run("progress", "0")
        check(cli.run("sign", *a) == s["signature"], "%s signature with callback" % name)
        calls[name] = int(cli.run("progcalls"))
        cli.run("progress", "0")
        check(cli.run("signt", *a) == s["signature"], "%s signature with callback and top tree cache" % name)
    for name, n in calls.items():
        check(n > 0, "callback not called during " + name)
    # Stop at the first call, in the middle, and at the very last call; one call later nothing stops.
    for name, s in (("stateless", stateless), ("stateful", stateful)):
        _, a = args(s)
        n = calls[name]
        for stop in (1, n // 2, n):
            cli.run("progress", str(stop))
            check(cli.run("sign", *a) == "ERR -6", "%s signing not stopped at call %d" % (name, stop))
            check(cli.run("sigzero", str(len(s["signature"]) // 2)) == "1", "%s signature not wiped" % name)
            check(int(cli.run("progcalls")) == stop, "%s signing called back after the stop" % name)
        cli.run("progress", str(n + 1))
        check(cli.run("sign", *a) == s["signature"], "%s signing stopped without being asked" % name)
        cli.run("progress", "2")
        check(cli.run("signchk", *a) == "ERR -6", "checked %s signing not stopped" % name)
    cli.run("progress", "3")
    check(cli.run("keygen", kb["seed"], kb["structure"]) == "ERR -6", "keygen not stopped")
    cli.run("progress", "3")
    check(cli.run("topbuild", kb["seckey"]) == "-6 1", "top tree cache build not stopped or not wiped")
    cli.run("progress", "3")
    check(cli.run("nodebuild", kb["seckey"]) == "-6 1", "node cache build not stopped or not wiped")
    cli.run("progress", "-")
    check(cli.run("topbuild", kb["seckey"]) == "0 0", "top tree cache build after a stop")
    check(cli.run("nodebuild", kb["seckey"]) == "0 0", "node cache build after a stop")
    check(cli.run("sign", *args(stateless)[1]) == stateless["signature"], "signing after a stop")
    print("progress callback: %s calls" % ", ".join("%s %d" % kv for kv in calls.items()))


def main():
    cli = Cli(sys.argv[1])
    test_sha256(cli)
    test_authors(cli)
    keys = test_extra(cli)
    test_calls(cli, keys)
    test_sumcheck(cli)
    test_indexcheck(cli)
    test_pr144(cli)
    test_checked(cli, keys)
    test_checked_grind(cli, keys)
    test_progress(cli, keys)
    test_parallel(cli, keys)
    test_mid_cache(cli, keys)
    print("RESULT: %d passed, %d failed" % (passed, failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

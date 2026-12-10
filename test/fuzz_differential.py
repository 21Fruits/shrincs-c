#!/usr/bin/env python3
"""Differential check of the fuzz corpora against the SHRINCS authors' reference.

verify corpus: our C shrincs_verify and the reference must give the same answer on every input.
roundtrip corpus: every signature our C code makes for the fuzzer's inputs (same keys and counter mapping as
fuzz/fuzz_roundtrip.c) must be byte-identical to the reference's own signature and verify there.

Step 1 (WSL, our side, standard library only): decode every corpus file of the verify fuzzer exactly as
fuzz/fuzz_verify.c does, ask the C test driver, write one JSON line per input.
    python3 -I test/fuzz_differential.py export build/shrincs_cli build/fuzz/run/verify > build/fuzz/differential.jsonl
Step 2 (inside a checkout of github.com/SHRINCS/shrincs-bip at f6ec72b, preferably in a separate environment):
    python3 fuzz_differential.py check < differential.jsonl
prints every input where the reference disagrees or raises, and a summary line. Roundtrip:
    python3 -I test/fuzz_differential.py export-rt build/shrincs_cli build/fuzz/run/roundtrip > build/fuzz/rt.jsonl
    python3 fuzz_differential.py check-rt < rt.jsonl
Copyright (c) 2026 21 Fruits. MIT License.
"""
import json
import os
import subprocess
import sys


def decode(d):
    """Same field split as fuzz_verify.c."""
    n = len(d)
    pk = d[:48].ljust(48, b"\0")
    p = min(n, 48)
    ctxlen = d[p] if p < n else 0
    p += 1 if p < n else 0
    ctxlen = min(ctxlen, n - p)
    ctx = d[p:p + ctxlen]
    p += ctxlen
    msglen = 0
    if p + 2 <= n:
        msglen = d[p] << 8 | d[p + 1]
        p += 2
    msglen = min(msglen, n - p)
    msg = d[p:p + msglen]
    p += msglen
    return pk, ctx, msg, d[p:]


def export(cli_path, corpus):
    cli = subprocess.Popen([cli_path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    for name in sorted(os.listdir(corpus)):
        with open(os.path.join(corpus, name), "rb") as f:
            pk, ctx, msg, sig = decode(f.read())
        cli.stdin.write("verify %s %s %s %s\n" % tuple(x.hex() or "-" for x in (pk, msg, ctx, sig)))
        cli.stdin.flush()
        r = cli.stdout.readline().strip()
        print(json.dumps({"name": name, "pk": pk.hex(), "ctx": ctx.hex(), "msg": msg.hex(), "sig": sig.hex(),
                          "c": r}))


STRUCTS = [(0, 0), (0, 1), (0, 3), (0, 9), (0, 70), (1, 1), (1, 2), (1, 4)]   # as fuzz_roundtrip.c


def fuzz_seed(i):
    import hashlib
    label = b"fuzz-key-" + bytes([ord("0") + i])
    return hashlib.sha256(label).digest() + hashlib.sha256(label + b"b").digest()[:16]


def decode_rt(d):
    """Same mapping as fuzz_roundtrip.c; None where the target returns early."""
    if len(d) < 6:
        return None
    k = d[0] % len(STRUCTS)
    c = d[1] << 8 | d[2]
    shape, depth = STRUCTS[k]
    leaves = (depth + 1 if depth else 0) if shape == 0 else 1 << depth
    if leaves == 0 and c < 0xFFFE:
        return None
    ctr = None if c == 0xFFFF else (leaves if c == 0xFFFE else c % leaves)
    ctxlen = min(d[5], len(d) - 6)
    return k, ctr, d[6:6 + ctxlen], d[6 + ctxlen:]


def export_rt(cli_path, corpus, max_stateless=3):
    cli = subprocess.Popen([cli_path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    def run(*a):
        cli.stdin.write(" ".join(x or "-" for x in a) + "\n")
        cli.stdin.flush()
        return cli.stdout.readline().split()
    sks = [run("keygen", fuzz_seed(i).hex(), bytes(s).hex())[0] for i, s in enumerate(STRUCTS)]
    stateless = 0
    for name in sorted(os.listdir(corpus)):
        with open(os.path.join(corpus, name), "rb") as f:
            r = decode_rt(f.read())
        if r is None:
            continue
        k, ctr, ctx, msg = r
        sl = ctr is None or (STRUCTS[k][0] == 0 and ctr > STRUCTS[k][1]) or (STRUCTS[k][0] == 1 and ctr >= 1 << STRUCTS[k][1])
        if sl:
            stateless += 1
            if stateless > max_stateless:   # the reference needs ~10 s per stateless signature
                continue
        sig = run("sign", sks[k], msg.hex(), ctx.hex(), "", "-" if ctr is None else str(ctr))[0]
        print(json.dumps({"name": name, "key": k, "ctr": ctr, "ctx": ctx.hex(), "msg": msg.hex(), "sig": sig}))


def check_rt():
    sys.path.insert(0, os.getcwd())
    from impl import shrincs
    keys = [shrincs.shrincs_keygen(fuzz_seed(i), bytes(s)) for i, s in enumerate(STRUCTS)]
    n = same = 0
    for line in sys.stdin:
        e = json.loads(line)
        n += 1
        sk, pk = keys[e["key"]]
        msg, ctx, sig = (bytes.fromhex(e[x]) for x in ("msg", "ctx", "sig"))
        ref = shrincs.shrincs_sign(msg, ctx, sk, e["ctr"], None)
        ok = ref == sig and shrincs.shrincs_verify(msg, sig, ctx, pk)
        same += ok
        if not ok:
            print("MISMATCH", e["name"], "key", e["key"], "counter", e["ctr"])
    print("RESULT: %d signatures, %d byte-identical and valid, %d mismatches" % (n, same, n - same))


def check():
    sys.path.insert(0, os.getcwd())
    from impl import shrincs  # the authors' reference
    n = same = valid = 0
    for line in sys.stdin:
        e = json.loads(line)
        n += 1
        try:
            py = shrincs.shrincs_verify(bytes.fromhex(e["msg"]), bytes.fromhex(e["sig"]), bytes.fromhex(e["ctx"]),
                                        bytes.fromhex(e["pk"]))
            py = "1" if py else "0"
        except Exception as ex:  # the reference asserts on some malformed inputs
            py = "exception " + type(ex).__name__
        if py == e["c"]:
            same += 1
            valid += py == "1"
        else:
            print("MISMATCH", e["name"], "C", e["c"], "reference", py)
    print("RESULT: %d inputs, %d same answer (%d of them valid), %d mismatches" % (n, same, valid, n - same))


if __name__ == "__main__":
    if sys.argv[1] == "export":
        export(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "export-rt":
        export_rt(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "check-rt":
        check_rt()
    else:
        check()

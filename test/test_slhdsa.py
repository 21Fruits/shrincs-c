#!/usr/bin/env python3
"""Checks the stateless part against NIST's ACVP vectors for SLH-DSA-SHA2-128s (make test-slhdsa).

The C library is built with -DSHRINCS_SLH_DSA_128S, which swaps in the FIPS 205 parameter set; tools/slhdsa_cli.c
drives it. Every key pair must be reproduced from its seeds, every signature byte for byte (deterministic and with
the given additional randomness), and every verification result must match NIST's expected one. The vectors come
from test/vectors/nist/slh_dsa_sha2_128s.json (see test/extract_acvp.py for the source and its SHA-256).
Standard library only.
Copyright (c) 2026 21 Fruits. MIT License.
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VEC = os.path.join(ROOT, "test", "vectors", "nist", "slh_dsa_sha2_128s.json")

passed = failed = 0


def check(cond, what):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", what)


def main():
    cli = subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def run(*args):
        cli.stdin.write(" ".join(x if x else "-" for x in args) + "\n")
        cli.stdin.flush()
        return cli.stdout.readline().strip()

    with open(VEC, encoding="utf-8") as f:
        data = json.load(f)
    for t in data["keygen"]:
        check(run("keygen", t["skSeed"], t["skPrf"], t["pkSeed"]).split() == [t["sk"], t["pk"]],
              "keyGen tcId %d" % t["tcId"])
    for t in data["siggen"]:
        rnd = "" if t["deterministic"] else t["additionalRandomness"]
        check(run("sign", t["sk"], t["message"], t["context"], rnd) == t["signature"],
              "sigGen tcId %d (%s)" % (t["tcId"], "deterministic" if t["deterministic"] else "randomized"))
    for t in data["sigver"]:
        got = run("verify", t["pk"], t["message"], t["context"], t["signature"])
        check(got == ("1" if t["testPassed"] else "0"), "sigVer tcId %d (%s)" % (t["tcId"], t["reason"] or "valid"))
    print("RESULT: %d passed, %d failed (keyGen %d, sigGen %d, sigVer %d)"
          % (passed, failed, len(data["keygen"]), len(data["siggen"]), len(data["sigver"])))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

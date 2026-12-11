#!/usr/bin/env python3
"""Extract the SLH-DSA-SHA2-128s vectors of NIST's ACVP server (pure, external interface) for make test-slhdsa.

Source: github.com/usnistgov/ACVP-Server, commit c719d09ba78c58c8a2083f0967c23fafb2e088bc, files
gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json (about 69 MB together; not part of
this repository). Download them yourself, then:
    python3 -I test/extract_acvp.py <keyGen.json> <sigGen.json> <sigVer.json> > test/vectors/nist/slh_dsa_sha2_128s.json
The output records the SHA-256 of each source file. Only the groups this implementation can run are kept: key
generation, and signing and verification with the external, pure interface (FIPS 205 Algorithms 22 and 24); the
internal and pre-hash interfaces are not implemented. Standard library only.
Copyright (c) 2026 21 Fruits. MIT License.
"""
import hashlib
import json
import sys

PSET = "SLH-DSA-SHA2-128s"
SOURCE = "github.com/usnistgov/ACVP-Server, commit c719d09ba78c58c8a2083f0967c23fafb2e088bc"


def load(path):
    with open(path, "rb") as f:
        raw = f.read()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def lo(x):
    return (x or "").lower()


def main(kg_path, sg_path, sv_path):
    kg, kg_sha = load(kg_path)
    sg, sg_sha = load(sg_path)
    sv, sv_sha = load(sv_path)
    out = {"source": SOURCE, "parameter_set": PSET,
           "files": {"SLH-DSA-keyGen-FIPS205/internalProjection.json": kg_sha,
                     "SLH-DSA-sigGen-FIPS205/internalProjection.json": sg_sha,
                     "SLH-DSA-sigVer-FIPS205/internalProjection.json": sv_sha},
           "keygen": [], "siggen": [], "sigver": []}
    for g in kg["testGroups"]:
        if g["parameterSet"] == PSET:
            for t in g["tests"]:
                out["keygen"].append({"tcId": t["tcId"], "skSeed": lo(t["skSeed"]), "skPrf": lo(t["skPrf"]),
                                      "pkSeed": lo(t["pkSeed"]), "sk": lo(t["sk"]), "pk": lo(t["pk"])})
    for g in sg["testGroups"]:
        if g["parameterSet"] == PSET and g["signatureInterface"] == "external" and g["preHash"] == "pure":
            for t in g["tests"]:
                out["siggen"].append({"tcId": t["tcId"], "deterministic": g["deterministic"], "sk": lo(t["sk"]),
                                      "message": lo(t["message"]), "context": lo(t.get("context")),
                                      "additionalRandomness": lo(t.get("additionalRandomness")),
                                      "signature": lo(t["signature"])})
    for g in sv["testGroups"]:
        if g["parameterSet"] == PSET and g["signatureInterface"] == "external" and g["preHash"] == "pure":
            for t in g["tests"]:
                out["sigver"].append({"tcId": t["tcId"], "pk": lo(t["pk"]), "message": lo(t["message"]),
                                      "context": lo(t.get("context")), "signature": lo(t["signature"]),
                                      "testPassed": t["testPassed"], "reason": t.get("reason", "")})
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(*sys.argv[1:4])

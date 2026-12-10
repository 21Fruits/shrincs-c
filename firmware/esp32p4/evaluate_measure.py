#!/usr/bin/env python3
"""Evaluates a console log of the measurement program (main/measure.c): checks that the run is complete and free of
errors, and prints the results as a Markdown table. The run can be on a board (idf.py monitor, saved to a file) or in
the emulator; emulator times are not device times.

Exit code 0 only if the log has the start line, the hardware self-test, every key and signature for both SHA
backends (with and without node cache, stateless ones also with the top tree cache), heap, stack and
"end errors 0". Logs of older firmware without the top tree cache are still accepted. Standard library only.

    python3 firmware/esp32p4/evaluate_measure.py <console log>
Copyright (c) 2026 21 Fruits. MIT License.
"""
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
RE = {
    "start": re.compile(r"SHRINCS start cpu (\d+) MHz opt (\S+) keys (\d+) signatures (\d+) cached (\d+)"
                        r"(?: repeat (\d+))?(?: top (\d+))?(?: hash (\S+))?"),
    "repeat": re.compile(r"SHRINCS repeat (sw|hw) (\S+) (sign|cached|topcached|verify) value (\S+) runs (\d+) \| "
                         r"us (\d+) (\d+) (\d+) \| compressions (\d+) (\d+) (\d+)"),
    "selftest": re.compile(r"SHRINCS selftest hw (\S+) blocks (\d+) mismatches (\d+)"),
    "keygen": re.compile(r"SHRINCS keygen (sw|hw) (\S+) value (\S+) \| us (\d+) compressions (\d+)"),
    "sign": re.compile(r"SHRINCS sign (sw|hw) (\S+) value (\S+) verify (\S+) reject (\S+) \| bytes (\d+) us (\d+) "
                       r"compressions (\d+) \| verify us (\d+) compressions (\d+)"),
    "cache": re.compile(r"SHRINCS cache (sw|hw) (\S+) value (\S+) \| bytes (\d+) build us (\d+) compressions (\d+) \| "
                        r"sign us (\d+) compressions (\d+)"),
    "top": re.compile(r"SHRINCS top (sw|hw) (\S+) value (\S+) \| bytes (\d+) build us (\d+) compressions (\d+) \| "
                      r"sign us (\d+) compressions (\d+)"),
    "heap": re.compile(r"SHRINCS heap stateless_sign internal (\d+) psram (\d+)"),
    "stack": re.compile(r"SHRINCS stack used (\d+) of (\d+)"),
    "end": re.compile(r"SHRINCS end errors (-?\d+)"),
}


def parse(text):
    r = None
    for raw in text.splitlines():
        line = ANSI.sub("", raw)
        i = line.find("SHRINCS ")
        if i < 0 or line[i:].startswith("SHRINCS st "):
            continue
        line = line[i:].strip()
        if m := RE["start"].match(line):       # a new run: the last one counts
            r = {"start": m.groups(), "selftest": None, "keygen": {}, "sign": {}, "cache": {}, "top": {},
                 "repeat": {}, "heap": None, "stack": None, "end": None, "unknown": []}
        elif r is None:
            continue
        elif m := RE["selftest"].match(line):
            r["selftest"] = m.groups()
        elif m := RE["keygen"].match(line):
            r["keygen"][(m[1], m[2])] = {"ok": m[3], "us": int(m[4]), "c": int(m[5])}
        elif m := RE["sign"].match(line):
            r["sign"][(m[1], m[2])] = {"ok": [m[3], m[4], m[5]], "bytes": int(m[6]), "us": int(m[7]), "c": int(m[8]),
                                       "vus": int(m[9]), "vc": int(m[10])}
        elif m := RE["cache"].match(line):
            r["cache"][(m[1], m[2])] = {"ok": m[3], "bytes": int(m[4]), "bus": int(m[5]), "bc": int(m[6]),
                                        "us": int(m[7]), "c": int(m[8])}
        elif m := RE["top"].match(line):
            r["top"][(m[1], m[2])] = {"ok": m[3], "bytes": int(m[4]), "bus": int(m[5]), "bc": int(m[6]),
                                      "us": int(m[7]), "c": int(m[8])}
        elif m := RE["repeat"].match(line):
            r["repeat"][(m[1], m[2], m[3])] = {"ok": m[4], "runs": int(m[5]), "us": tuple(map(int, m.group(6, 7, 8))),
                                               "c": tuple(map(int, m.group(9, 10, 11)))}
        elif m := RE["heap"].match(line):
            r["heap"] = (int(m[1]), int(m[2]))
        elif m := RE["stack"].match(line):
            r["stack"] = (int(m[1]), int(m[2]))
        elif m := RE["end"].match(line):
            r["end"] = int(m[1])
        else:
            r["unknown"].append(line)
    return r


def problems(r):
    if r is None:
        return ["no start line"]
    p = []
    _, _, nk, ns, nc, nrep, ntop, _ = r["start"]
    ntop = int(ntop or 0)                                # older firmware: no top tree cache
    if not r["selftest"] or r["selftest"][0] != "ok":
        p.append("hardware self-test missing or failed")
    for be in ("sw", "hw"):
        for kind, n in (("keygen", int(nk)), ("sign", int(ns)), ("cache", int(nc)), ("top", ntop)):
            got = {k: v for (b, k), v in r[kind].items() if b == be}
            if len(got) != n:
                p.append(f"{be}: {len(got)} of {n} {kind} lines")
            for name, v in got.items():
                oks = v["ok"] if isinstance(v["ok"], list) else [v["ok"]]
                if any(o != "ok" for o in oks):
                    p.append(f"{be} {kind} {name}: {'/'.join(oks)}")
        if nrep and int(nrep):
            # sign and verify for every vector, cached for stateful ones, topcached for stateless ones
            want = 2 * int(ns) + int(nc) + ntop
            got = [v for (b, _, _), v in r["repeat"].items() if b == be]
            if len(got) != want:
                p.append(f"{be}: {len(got)} of {want} repeat lines")
            p += [f"{be} repeat {k[1]} {k[2]}: {v['ok']}" for k, v in r["repeat"].items()
                  if k[0] == be and v["ok"] != "ok"]
    if not r["heap"]:
        p.append("heap line missing")
    if not r["stack"]:
        p.append("stack line missing")
    if r["end"] is None:
        p.append("end line missing (run cut short?)")
    elif r["end"] != 0:
        p.append(f"device reports {r['end']} errors")
    p += [f"unknown line: {u}" for u in r["unknown"]]
    return p


def table(r):
    def n(x):
        return f"{x:,}".replace(",", " ")

    rows = ["| Operation | Bytes | µs, software SHA-256 | µs, SHA peripheral | SHA-256 compressions |",
            "|---|---|---|---|---|"]
    for (be, name), v in r["keygen"].items():
        if be == "sw":
            h = r["keygen"].get(("hw", name))
            rows.append(f"| keygen {name} | – | {n(v['us'])} | {n(h['us']) if h else '–'} | {n(v['c'])} |")
    for (be, name), v in r["sign"].items():
        if be != "sw":
            continue
        h = r["sign"].get(("hw", name))
        rows.append(f"| sign {name} | {v['bytes']} | {n(v['us'])} | {n(h['us']) if h else '–'} | {n(v['c'])} |")
        rows.append(f"| verify {name} | | {n(v['vus'])} | {n(h['vus']) if h else '–'} | {n(v['vc'])} |")
        c, ch = r["cache"].get(("sw", name)), r["cache"].get(("hw", name))
        if c:
            rows.append(f"| build node cache {name} | {c['bytes']} | {n(c['bus'])} | {n(ch['bus']) if ch else '–'} "
                        f"| {n(c['bc'])} |")
            rows.append(f"| sign {name} with node cache | {v['bytes']} | {n(c['us'])} | {n(ch['us']) if ch else '–'} "
                        f"| {n(c['c'])} |")
        t, th = r["top"].get(("sw", name)), r["top"].get(("hw", name))
        if t:
            rows.append(f"| build top tree cache {name} | {t['bytes']} | {n(t['bus'])} | "
                        f"{n(th['bus']) if th else '–'} | {n(t['bc'])} |")
            rows.append(f"| sign {name} with top tree cache | {v['bytes']} | {n(t['us'])} | "
                        f"{n(th['us']) if th else '–'} | {n(t['c'])} |")
    if r["repeat"]:
        rows += ["", f"Spread over {next(iter(r['repeat'].values()))['runs']} runs with random messages, µs as "
                     "min / median / max:", "",
                 "| Operation | software SHA-256 | SHA peripheral | SHA-256 compressions, median |",
                 "|---|---|---|---|"]
        for (be, name, kind), v in r["repeat"].items():
            if be != "sw":
                continue
            h = r["repeat"].get(("hw", name, kind))
            fmt = lambda t: " / ".join(n(x) for x in t)
            rows.append(f"| {kind} {name} | {fmt(v['us'])} | {fmt(h['us']) if h else '–'} | {n(v['c'][1])} |")
    cpu, opt, path = r["start"][0], r["start"][1], r["start"][7] or "generic"
    note = (f"\nClock {cpu} MHz, compiler {opt}, hash path {path}. Heap of one stateless signature: {r['heap'][0]} bytes internal, "
            f"{r['heap'][1]} bytes PSRAM. Stack used: {r['stack'][0]} of {r['stack'][1]} bytes."
            if r["heap"] and r["stack"] else "")
    return "\n".join(rows) + "\n" + note


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
        r = parse(f.read())
    p = problems(r)
    if r:
        print(table(r))
    print("PROBLEMS:\n" + "\n".join(" - " + x for x in p) if p else "Run complete, the device reports 0 errors.")
    return 1 if p else 0


if __name__ == "__main__":
    sys.exit(main())

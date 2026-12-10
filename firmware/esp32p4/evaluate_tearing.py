#!/usr/bin/env python3
"""Evaluates a power-cut run of the store-then-sign program (main/tearing.c) in the emulator: the firmware's console
and the counter model's event log (emulator/counter_model.py).

A signature counts as released only if its whole line reached the console; a power cut during the output leaves a
cut line, which is not counted. Checks:
  1. No index released for two different messages (the property store-then-sign must keep).
  2. Every released signature has the length of its leaf and verifies under its key (C driver build/shrincs_cli).
  3. No released index lies above the counter's highest value.
Exit code 0 only if 1-3 hold. With --expect-reuse the run is a negative control (forbidden order, or no high-water
mark with a rollback) and passes only if check 1 FAILS: a test that cannot fail proves nothing.

    python3 firmware/esp32p4/evaluate_tearing.py build/shrincs_cli \\
        firmware/esp32p4/build-emu/run1.console firmware/esp32p4/build-emu/run1.model.jsonl
Copyright (c) 2026 21 Fruits. MIT License.
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KEYS_H = os.path.join(HERE, "main", "tearing_keys.h")
CTX = b"shrincs-c/tearing-test/v0"
LEAVES, DEPTH = 16, 15
RE_SIG = re.compile(r"SHRINCS st sig (\d+) (\d+) (\d+) ([0-9a-f]{64}) ([0-9a-f]+)$")
RE_BOOT = re.compile(r"SHRINCS st boot (\d+)")
RE_STOP = re.compile(r"SHRINCS st (error.*|idle)$")
RE_OFF = re.compile(r"SHRINCS st stateless (\w+)$")
RE_SL = re.compile(r"SHRINCS st sigsl (\d+) ([0-9a-f]{64}) ([0-9a-f]+)$")


def public_keys():
    with open(KEYS_H, encoding="utf-8") as f:
        rows = re.findall(r"\{ (0x[0-9a-f]{2}(?:, 0x[0-9a-f]{2}){81}) \}", f.read())
    sks = [bytes(int(x, 16) for x in r.split(", ")) for r in rows]
    return [sk[32:64] + sk[66:82] for sk in sks]


def sig_len(ctr):
    depth = DEPTH if ctr == DEPTH else ctr + 1        # UXMSS: leaf (1, depth ctr+1); the last one at the full depth
    return 1 + 16 + (depth + 7) // 8 + 2 + 512 + 16 * depth


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    negative = "--expect-reuse" in sys.argv
    cli_path, console, model = args
    pks = public_keys()
    released, cut_lines, boots, stops, off, sl = [], 0, [], [], [], []
    with open(console, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            i = line.find("SHRINCS st ")
            if i < 0:
                continue
            line = line[i:]
            if m := RE_SIG.match(line):
                released.append((int(m[1]), int(m[2]), int(m[3]), m[4], m[5]))
            elif line.startswith("SHRINCS st sig "):
                cut_lines += 1
            elif m := RE_SL.match(line):
                sl.append((int(m[1]), m[2], m[3]))
            elif m := RE_OFF.match(line):
                off.append(m[1])
            elif m := RE_BOOT.match(line):
                boots.append(int(m[1]))
            elif (m := RE_STOP.match(line)) and boots:   # before the first boot the model was not attached yet
                stops.append(m[1])
    events = [json.loads(x) for x in open(model, encoding="utf-8")]
    count = lambda e, **kw: sum(1 for x in events if x["e"] == e and all(x.get(k) == v for k, v in kw.items()))
    highest = max([x["v"] for x in events if x["e"] == "commit"] + [0])

    problems = []
    by_index = {}
    complete = []
    for i, k, ctr, msg, sig in released:
        if k != i // LEAVES or ctr != i % LEAVES:
            problems.append(f"index {i}: key/counter {k}/{ctr} do not match")
        if len(sig) != 2 * sig_len(ctr):       # a cut line can end on a hex boundary: the length decides
            cut_lines += 1
            continue
        complete.append((i, k, ctr, msg, sig))
        by_index.setdefault(i, set()).add(msg)
    reused = {i: m for i, m in by_index.items() if len(m) > 1}

    cli = subprocess.Popen([cli_path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def verify(k, msg, sig):
        cli.stdin.write("verify %s %s %s %s\n" % (pks[k].hex(), msg, CTX.hex(), sig))
        cli.stdin.flush()
        return cli.stdout.readline().strip() == "1"

    invalid = sum(1 for i, k, ctr, msg, sig in complete if not verify(k, msg, sig))
    sl_ok = 0
    for k, msg, sig in sl:
        if len(sig) != 2 * 5777:
            cut_lines += 1
        elif verify(k, msg, sig):
            sl_ok += 1
        else:
            invalid += 1
    if invalid:
        problems.append(f"{invalid} invalid signatures")
    above = sorted({r[0] for r in complete if r[0] >= highest + (1 if negative else 0)})
    if above:
        problems.append(f"indices above the highest counter value {highest}: {above[:10]}")

    used = {r[0] for r in complete}
    print(f"firmware starts: {len(boots)} (counter at start: {boots[:8]}{' ...' if len(boots) > 8 else ''})")
    print(f"power cuts: {count('cut')} (during programming {count('cut', phase='programming')}, "
          f"during signing {count('cut', phase='signing')}); increments lost: {count('lost')}")
    print(f"highest counter value: {highest}; released stateful signatures: {len(complete)} on {len(used)} indices; "
          f"cut lines: {cut_lines}; indices without signature: {highest - len(used & set(range(highest)))}")
    if off:
        print(f"stateful path switched off: {', '.join(sorted(set(off)))}; valid stateless signatures: {sl_ok}")
    if stops:
        print(f"firmware stopped: {', '.join(sorted(set(stops)))}")
    print(f"index used for two different messages: {len(reused)}" + (f" (e.g. {sorted(reused)[:5]})" if reused else ""))
    print(f"invalid signatures: {invalid}")
    if negative:
        ok = bool(reused) and not problems
        print("NEGATIVE CONTROL:", "reuse detected (expected)" if reused else "NO reuse detected")
    else:
        if reused:
            problems.append(f"{len(reused)} indices reused")
        ok = not problems
    for p in problems:
        print(" -", p)
    print("RESULT:", "passed" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

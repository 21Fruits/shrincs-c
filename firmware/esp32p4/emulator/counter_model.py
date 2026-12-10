#!/usr/bin/env python3
"""Counter model of a secure element on the emulator's I2C bus, with power cuts (EN) at chosen moments. For the
store-then-sign program of the test firmware (main/tearing.c; README.md one folder up).

The model is ours, not a vendor's: a monotonic 32-bit counter behind a minimal protocol (one command byte, a 5-byte
answer status || value). An increment needs PROG_NS of emulated time (2.3 ms, the typical erase+program time in the
NXP SE050 data sheet) and becomes durable only then; while it runs, reads answer "busy". If power is cut before that,
the increment is lost; after that it stays. This is an ASSUMPTION about a real element, not a measurement: the test
checks the signer's sequence, not a chip.

Power cuts: after each increment command, with probability --p-prog, at a random moment within its programming time
(plus 0.5 ms); after each completed increment, with probability --p-sign, at a random moment within the signing cycle
that follows (estimated from the previous cycles). EN is held low --hold-ms. Host and element lose power together.
With --delete-at V the counter object disappears once it reaches V (what a delete without a protective policy would
do); with --rollback-at V --rollback-to W it silently jumps back to W (a delete-all and re-creation, or a fault).
Events go to --log (JSON lines). The model finishes after --cuts cuts and --after more increments.

    esp-emu --chip esp32p4 --firmware build-tearing/merged-binary.bin --cosim-tcp 127.0.0.1:5596 > console.txt &
    python3 emulator/counter_model.py 5596 --cuts 200 --log model.jsonl
(emulator/run_tearing.sh does both.)
ESP_EMU_SRC: a checkout of github.com/espressif/esp-emulator for its tools/cosim_tcp (Apache-2.0).
Copyright (c) 2026 21 Fruits. MIT License.
"""
import argparse
import json
import os
import random
import sys

sys.path.insert(0, os.path.join(os.environ.get("ESP_EMU_SRC", os.path.expanduser("~/esp-emulator")), "tools"))
from cosim_tcp import wire  # noqa: E402
from cosim_tcp.device import Device, Session  # noqa: E402

ADDR, SDA, SCL = 0x48, 7, 8
MS = 1_000_000
PROG_NS = 2_300_000
ST_OK, ST_BUSY, ST_MISSING = 0x90, 0x01, 0x02


class Counter(Device):
    name = "shrincs-counter"

    def __init__(self, a):
        super().__init__(a)
        self.a = a
        self.rng = random.Random(a.seed)
        self.value = a.start
        self.pending = None            # (commit_at_ns, new_value)
        self.missing = False
        self.jumped = False
        self.last = None               # last command byte
        self.answered = True           # the completed increment was already reported once
        self.cut_at = None             # scheduled power cut (ns)
        self.cut_phase = None
        self.cuts = 0
        self.after = 0                 # increments after the last cut
        self.last_done = None
        self.cycle = 300 * MS          # estimated time between completed increments
        self.first = True              # the first EN pulse only restarts the firmware with the model attached
        self.end_at = None
        self.log = open(a.log, "w", encoding="utf-8")

    def claims(self):
        return [wire.i2c_claim(ADDR, SCL, SDA), wire.en_claim()]

    def note(self, **e):
        e["t"] = self.bus.now
        self.log.write(json.dumps(e) + "\n")
        self.log.flush()

    def commit(self, now):
        if self.pending and now >= self.pending[0]:
            self.value = self.pending[1]
            self.pending = None
            self.note(e="commit", v=self.value)
            if self.a.delete_at is not None and self.value >= self.a.delete_at and not self.missing:
                self.missing = True
                self.note(e="deleted", v=self.value)
            if self.a.rollback_at is not None and self.value >= self.a.rollback_at and not self.jumped:
                self.jumped = True
                self.value = self.a.rollback_to
                self.note(e="rollback", v=self.value)

    def cut(self, at, phase):
        if self.cut_at is not None or self.cuts >= self.a.cuts:
            return
        self.cut_at, self.cut_phase = at, phase
        self.bus.send(wire.en_drive(at, False))
        self.bus.send(wire.en_drive(at + int(self.a.hold_ms * MS), True))

    def i2c(self, t):
        now = self.bus.now
        self.commit(now)
        if t.write:
            self.last = t.write[0]
            if self.last == 0x02 and not self.missing and self.pending is None:
                self.pending = (now + PROG_NS, self.value + 1)
                self.answered = False
                self.note(e="inc_start", v=self.value)
                if self.rng.random() < self.a.p_prog:
                    self.cut(now + self.rng.randrange(PROG_NS + MS // 2), "programming")
        if not t.read_len:
            return True, b""
        if self.missing:
            out = bytes([ST_MISSING]) + bytes(4)
        elif self.last == 0x02 and self.pending:
            out = bytes([ST_BUSY]) + self.value.to_bytes(4, "big")
        else:
            out = bytes([ST_OK]) + self.value.to_bytes(4, "big")
            if self.last == 0x02 and not self.answered:
                self.answered = True
                self.note(e="inc_done", v=self.value)
                if self.last_done is not None:
                    self.cycle = int(0.7 * self.cycle + 0.3 * (now - self.last_done))
                self.last_done = now
                if self.cuts >= self.a.cuts:
                    self.after += 1
                    if self.after >= self.a.after:
                        self.note(e="end")
                        self.finish()
                elif self.rng.random() < self.a.p_sign:
                    self.cut(now + self.rng.randrange(max(self.cycle, MS)), "signing")
        return True, (out * (t.read_len // 5 + 1))[:t.read_len]

    def start(self, now):
        # The emulator does not wait for this script: restart the chip once the model is attached, so the firmware
        # finds the element at boot.
        self.bus.send(wire.en_drive(now, False))
        self.bus.send(wire.en_drive(now + 20 * MS, True))

    def en(self, at, level):
        if level:
            return
        if self.first:
            self.first = False
            self.note(e="restart_attached", at=at)
            return
        lost = bool(self.pending and self.pending[0] > at)
        if self.pending and not lost:
            self.commit(self.pending[0])
        if lost:
            self.note(e="lost", v=self.pending[1])
            self.pending = None
        self.cuts += 1
        self.note(e="cut", at=at, phase=self.cut_phase or "other", n=self.cuts)
        self.cut_at = self.cut_phase = None
        self.last_done = None

    def tick(self, now):
        self.commit(now)
        if self.missing or self.jumped:
            if self.end_at is None:
                self.end_at = now + int(self.a.after_fault_ms * MS)   # give the firmware time to react, then stop
            elif now > self.end_at:
                self.note(e="end")
                self.finish()

    def closed(self):
        self.note(e="closed", v=self.value, cuts=self.cuts)
        self.log.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("port", type=int)
    ap.add_argument("--cuts", type=int, default=100, help="number of power cuts")
    ap.add_argument("--after", type=int, default=5, help="increments after the last cut before finishing")
    ap.add_argument("--p-prog", type=float, default=0.3, help="cut during programming, per increment")
    ap.add_argument("--p-sign", type=float, default=0.5, help="cut during the signing cycle, per increment")
    ap.add_argument("--hold-ms", type=float, default=20)
    ap.add_argument("--start", type=int, default=0, help="counter value at the start")
    ap.add_argument("--delete-at", type=int, default=None, help="the counter object disappears at this value")
    ap.add_argument("--rollback-at", type=int, default=None, help="at this value the counter jumps back ...")
    ap.add_argument("--rollback-to", type=int, default=0, help="... to this value")
    ap.add_argument("--after-fault-ms", type=float, default=30000, help="emulated time after a fault before stopping")
    ap.add_argument("--seed", type=int, default=21)
    ap.add_argument("--log", default="model.jsonl")
    a = ap.parse_args()
    errors = Session(a.port, [Counter(a)], name="shrincs-counter").run()
    if errors:
        sys.exit("\n".join(errors))


if __name__ == "__main__":
    main()

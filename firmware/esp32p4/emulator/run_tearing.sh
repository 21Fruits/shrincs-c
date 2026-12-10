#!/bin/bash
# Power-cut test in Espressif's emulator: starts esp-emu with a merged firmware image, attaches the counter model
# (counter_model.py) and stops the emulator when the model finishes. Output: build-emu/<name>.console, .model.jsonl
#   emulator/run_tearing.sh build-tearing/merged-binary.bin run1 --cuts 300 --seed 21     (from firmware/esp32p4)
# Needs: esp-emu on PATH (or ESP_EMU), ESP_EMU_SRC = checkout of github.com/espressif/esp-emulator, Python 3.
# Copyright (c) 2026 21 Fruits. MIT License.
set -u
cd "$(dirname "$0")/.."
mkdir -p build-emu
FW=$1; NAME=$2; shift 2
EMU=${ESP_EMU:-esp-emu}
PORT=$((5600 + RANDOM % 300))
"$EMU" --chip esp32p4 --firmware "$FW" --cosim-tcp 127.0.0.1:$PORT --timeout 20000s \
    > build-emu/$NAME.console 2> build-emu/$NAME.emu.err &
EP=$!
sleep 2
python3 -u emulator/counter_model.py $PORT --log build-emu/$NAME.model.jsonl "$@" > build-emu/$NAME.model.out 2>&1
echo "model exit $?"
kill $EP 2>/dev/null; wait $EP 2>/dev/null
echo "released signature lines: $(grep -ac 'SHRINCS st sig ' build-emu/$NAME.console), power cuts: $(grep -ac '"cut"' build-emu/$NAME.model.jsonl)"

#!/usr/bin/env python3
"""Makes a copy of a merged firmware image whose flash storage (NVS partition at 0x9000, 0x6000 bytes, as in the
partition table of this firmware) cannot be opened: its first page claims a newer format version, so nvs_flash_init
fails. The store-then-sign program must then switch to the stateless path ("SHRINCS st stateless flash") instead of
erasing the storage. Standard library only.

    python3 emulator/unreadable_nvs.py build-tearing/merged-binary.bin build-emu/unreadable.bin
    esp-emu --chip esp32p4 --firmware build-emu/unreadable.bin
Copyright (c) 2026 21 Fruits. MIT License.
"""
import struct
import sys
import zlib

NVS_OFFSET, NVS_SIZE = 0x9000, 0x6000
STATE_ACTIVE = 0xFFFFFFFE
VERSION_NEWER = 0xFD          # NVS format versions count down; ESP-IDF v6.1.1 writes 0xFE


def main(src, dst):
    with open(src, "rb") as f:
        image = bytearray(f.read())
    if len(image) < NVS_OFFSET + NVS_SIZE:
        sys.exit("image too short: is this a merged image starting at flash address 0?")
    body = struct.pack("<I", 0) + bytes([VERSION_NEWER]) + b"\xff" * 19      # sequence number, version, reserved
    header = struct.pack("<I", STATE_ACTIVE) + body + struct.pack("<I", zlib.crc32(body, 0xFFFFFFFF))
    image[NVS_OFFSET:NVS_OFFSET + NVS_SIZE] = b"\xff" * NVS_SIZE
    image[NVS_OFFSET:NVS_OFFSET + len(header)] = header
    with open(dst, "wb") as f:
        f.write(image)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

# Test firmware for the ESP32-P4

Runs the SHRINCS code of this repository (`src/`, unchanged) on an ESP32-P4: on a board, or without hardware in
Espressif's emulator. It contains these programs, chosen at build time:

| Program | What it does | Output |
|---|---|---|
| `measure` (default) | Keygen, sign and verify against the SHRINCS reference values, timed, once with software SHA-256 and once with the chip's SHA peripheral; also with the node cache. Then each case again with random messages (5 runs by default), for min / median / max, since the time depends on the grinding counter and, stateless, on the message | lines `SHRINCS ...`, evaluated by `evaluate_measure.py` |
| `tearing` | Store-then-sign: a stateful signer that takes its leaf index from a monotonic counter on I2C. For the power-cut test in the emulator | lines `SHRINCS st ...`, evaluated by `evaluate_tearing.py` |
| `checked` | Cost of `shrincs_sign_checked` against the plain signature (below) | lines `SHRINCS ck ...` |
| `progress` | The progress callback with the task watchdog on (below) | lines `SHRINCS pg ...` |
| `midcache` | Stateless signing with the middle cache (an experiment, 8.4 MB in PSRAM), both cores; also the checked signature (below) | lines `SHRINCS mc ...` |
| `speculative` | Speculative signing while the user confirms (a demonstration, below) | lines `SHRINCS sp ...` |

**This is test firmware, not a signing device.**
- All keys are public test values.
- It switches off the task watchdog.
- It does no secure boot or flash encryption and burns no eFuses.
- Use a development board.

## Build

ESP-IDF v6.1.1. From this folder:

```sh
python3 gen_headers.py ../../build/shrincs_cli      # only if test/vectors/ changed; needs `make` at the repo root
idf.py build                                         # measure, ESP-IDF default -Og
idf.py -B build-o2 -DSDKCONFIG=build-o2/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2" build
                                                     # measure, compiled with -O2
idf.py -B build-generic -DSDKCONFIG=build-generic/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2" -DSHRINCS_FW_GENERIC=1 build
                                                     # measure, -O2, comparison build (general hash path, below)
idf.py -B build-dual -DSDKCONFIG=build-dual/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2" -DSHRINCS_FW_DUAL=1 build
                                                     # measure, -O2, the SHA peripheral runs on both cores (below)
idf.py -B build-checked -DSDKCONFIG=build-checked/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2" -DSHRINCS_FW_MODE=checked build
                                                     # cost of shrincs_sign_checked, -O2 (checked.c, below)
idf.py -B build-progress -DSDKCONFIG=build-progress/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2" -DSHRINCS_FW_MODE=progress build
                                                     # progress callback with the task watchdog on (progress.c)
idf.py -B build-mid -DSDKCONFIG=build-mid/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2" -DSHRINCS_FW_MODE=midcache build
                                                     # middle cache, both cores, -O2 (midcache.c, below)
idf.py -B build-spec -DSDKCONFIG=build-spec/sdkconfig "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.o2" -DSHRINCS_FW_MODE=speculative build
                                                     # speculative signing, both cores, -O2 (speculative.c, below)
idf.py -B build-tearing -DSHRINCS_FW_MODE=tearing build
idf.py -B build-wrong   -DSHRINCS_FW_MODE=tearing_wrong_order build   # negative control: sign before incrementing
idf.py -B build-nohwm   -DSHRINCS_FW_MODE=tearing_no_hwm build        # negative control: no high-water mark
idf.py merge-bin                                     # (per build folder) one image for the emulator
```

`-DSHRINCS_FW_REPEAT=n` sets the number of runs per case in the spread section (default 5).

**Two hash paths.** Almost every compression in SHRINCS is a short hash from the key's midstate. By default the
library computes it as one block (see the main README, *Cost*), and with the SHA peripheral the firmware does it with
direct register access (`main/sha_hw.c`): 8 words of state in, only the block words that changed since the last hash
in, 4 words of digest out. The self-test at start checks on the chip that the peripheral keeps the other words. The
comparison build (`-DSHRINCS_FW_GENERIC=1`) sends every hash through the general streaming code and the SHA core API
of ESP-IDF instead, as the firmware did before 2026-12-09. Both give the same signatures and the same number of
compressions; the builds exist to measure the difference in time on a board. The start line of the log names the
path (`hash one-block`, `hash one-block-dual` or `hash generic`).

**Chains, batches and the second core (since 2026-12-13).** `sha_hw.c` also takes whole WOTS chains
(`shr_sha256_set_chains`) and batches of independent short hashes (`shr_sha256_set_many`) and runs two of them in
turn: while the peripheral hashes one block, the firmware writes the words of the next one, then the 8 state words
once the hash is done. We found on the chip that the peripheral takes the message block when a hash starts; the
self-test at start compares chains and batches with software. With `-DSHRINCS_FW_DUAL=1`, `sha_hw_dual()` starts a
worker on core 1 and installs it as the library's parallel runner (`shrincs_set_parallel`): the worker takes leaf
jobs while at least 4 are left (`sha_hw_set_slow_ratio`), hashing in software, while core 0 keeps the peripheral;
every hook checks the core and falls back to software on core 1. The measuring task is pinned to core 0.

**With a secure element on the same chip (e.g. an NXP SE05x over SCP03):** on the ESP32-P4 the SHA and AES
peripherals share one lock in ESP-IDF (`esp_security/src/esp_crypto_lock.c` in v6.1.1, "sharing a reserved GDMA
channel"; `mbedtls/port/sha/core/sha.c` and `mbedtls/port/aes/esp_aes.c` both take it). `sha_hw_start()` holds the SHA
peripheral, and with it that lock, until `sha_hw_stop()`. A firmware that also talks to a secure element through an
encrypted channel (AES) must therefore keep this window around the signing call only, never around counter commands:
in our internal emulator test of such a combination the firmware hung without an error message when the window was
open during the secure element's session setup. The direct register path must never run outside the window either,
or SHA and AES could share the GDMA channel unlocked. This firmware itself uses no secure element.

**Reproducible build:** the image carries no build time and no paths (`CONFIG_APP_REPRODUCIBLE_BUILD`, fixed version
in `version.txt`, the path of `src/` mapped to a fixed name). With the same ESP-IDF version (v6.1.1) and its
toolchain, a rebuild gives the same bytes. We checked this on 2026-12-08 by building in two different folders: the
SHA-256 of `build/merged-binary.bin` and of `build/shrincs_fw.bin` matched. Whether a different machine with the same
ESP-IDF gives the same bytes we have not checked yet.

`main/vectors.h` and `main/tearing_keys.h` are generated by `gen_headers.py` and checked in. Every expected value in
`vectors.h` comes from the SHRINCS authors' reference (`test/vectors/`), not from this code.

## On a board

```sh
python -m espefuse --chip esp32p4 -p PORT summary   # check first: secure boot and flash encryption must be off
idf.py -p PORT flash monitor                       # save the monitor output to a file (Ctrl+T, Ctrl+L)
python3 evaluate_measure.py <log file>
```

The measurement program runs for several minutes on a board; wait for `SHRINCS end errors 0`.

## In the emulator

Install [esp-emu](https://github.com/espressif/esp-emulator) (Espressif, Apache-2.0):

```sh
esp-emu --chip esp32p4 --firmware build/merged-binary.bin > measure.console
python3 evaluate_measure.py measure.console
```

Espressif also offers the emulator **in the browser**, with nothing to install
(<https://espressif.github.io/esp-emulator/>). Choose "ESP32-P4", load `build/merged-binary.bin` and press Run.

We tried this on 2026-12-08 with the browser version ESP-EMU v1.5.0 (the command-line runs below used
esp-emu 1.3.0):
- The measurement program (then without the spread section) ran to `SHRINCS end errors 0` in about 8 minutes, at
  roughly 0.4 times real time. With the spread section it takes several times as long.
- All values were the same as in the command-line emulator.

The browser console keeps only the last lines, so for a full log and `evaluate_measure.py` use the command-line
emulator or a board.

**Emulator times are not device times.** The emulator shows that the code runs correctly on the target: the same
bytes as the reference, with both SHA backends, and the stack use. Time on the chip needs a board.

## Power-cut test (store-then-sign)

`emulator/counter_model.py` attaches a counter to the emulator's I2C bus and cuts power (EN) at chosen moments: while
the counter is being written, and while the firmware signs and outputs. It uses the co-simulation tools of
esp-emulator (`ESP_EMU_SRC`, a checkout of that repository).

```sh
export ESP_EMU_SRC=~/esp-emulator
emulator/run_tearing.sh build-tearing/merged-binary.bin run1 --cuts 300 --seed 21
python3 evaluate_tearing.py ../../build/shrincs_cli build-emu/run1.console build-emu/run1.model.jsonl
emulator/run_tearing.sh build-wrong/merged-binary.bin wrong --cuts 100 --seed 22
python3 evaluate_tearing.py ../../build/shrincs_cli build-emu/wrong.console build-emu/wrong.model.jsonl --expect-reuse
```

The test checks that no leaf index is released for two different messages. The negative controls must fail that
check; otherwise the test proves nothing. Further options of the model: `--delete-at V` (the counter disappears) and
`--rollback-at V --rollback-to W` (it jumps back). In both cases the signer has to switch to the stateless path.
It does the same when the flash storage with the high-water mark cannot be opened (`stateless flash`); it does not
erase that storage, because the mark would then be 0 at the next start. This has a limit: the storage layer (NVS)
itself erases pages it finds corrupt, and a storage without a mark looks like a new device.

**Limits of this test:**
- The counter is **our model**, not a real secure element. It assumes that an interrupted write is either complete
  or lost, after 2.3 ms: the typical flash erase-and-program time (t<sub>EEP</sub>) in the NXP SE050 data sheet
  (revision 3.8 of 2023-10-18, section 14.2, table 13), which covers the SE050E variants. The data sheet gives it
  for information only and as the physical flash access time alone; a real increment, with command processing and
  the I²C transfer, takes longer. We have not measured it.
- Host and element lose power together.
- The model's protocol is a minimal one, not the SE050's.

The test checks the signer's sequence. Whether a real element behaves like the model has to be measured on hardware.

## Results

### In the emulator (esp-emu 1.3.0, ESP32-P4, 2026-12-08)

**Measurement program: complete, 0 errors.**
- All 3 keys and 8 signatures are equal to the reference, with software SHA-256 and with the SHA peripheral.
- The 6 stateful signatures are also equal with the node cache.
- Every copy with one changed byte was rejected, and the hardware self-test passed.
- Stack: 3 432 of 16 384 bytes. Heap of a stateless signature: none from the library.
- 2026-12-09, with the spread section (5 runs per case with random messages): all 44 spread lines ok, every
  signature verified, stack 3 464 of 16 384 bytes. Compressions vary with the grinding counter, e.g. signing with
  the node cache 285 to 526.
- 2026-12-09, repeated with the firmware rebuilt after the library changes listed below, compiled with `-Og` and
  with `-O2`: both runs complete with 0 errors, all values equal to the reference, all 44 spread lines ok in each.
  Stack 3 464 bytes (`-Og`) and 3 704 bytes (`-O2`) of 16 384.
- 2026-12-09, with the top tree cache added to the measurement program (`-Og` and `-O2`): both runs complete with
  0 errors. For the 2 stateless vectors the signature made with the cache equals the reference with both SHA
  backends, and every one of the 5 repeat runs verifies. Compressions per stateless signature: 1 707 518 without
  and 1 415 746 with the cache; building the cache: 292 352. Stack 3 512 bytes (`-Og`) and 3 720 bytes (`-O2`).
  The program now runs longer: the measured sections add up to about 14 minutes of emulated time (`-Og`).
- 2026-12-09, with the one-block hash path and direct register access (three builds: `-Og`, `-O2`, and the `-O2`
  comparison build with the general path): all three runs complete with 0 errors, the same signatures and the same
  numbers of compressions. Stack 3 464 bytes (`-Og`), 4 136 bytes (`-O2`), 3 720 bytes (comparison build). In the
  emulator a stateless signature with the SHA peripheral takes about a third of the time of the comparison build,
  with software SHA-256 about 14 % less. This shows that the path does less work per hash; how much time it saves
  on the chip, where the peripheral itself takes time, has to be measured on a board.
- The emulator's times are not listed here, for the reason given above.

**Power-cut test:**

| Run | Power cuts (programming / signing) | Released stateful signatures | Index used for two messages | Result |
|---|---|---|---|---|
| store-then-sign, seed 21 | 300 (145 / 155) | 238 on 238 indices | **0** | passed |
| counter deleted at 20, seed 23 | 4 | 16 | 0 | stateful path off ("missing"), 2 valid stateless signatures |
| counter rolled back from 40 to 10, seed 24 | 5 | 36 | 0 | stateful path off ("rollback"), 2 valid stateless signatures |
| negative control: forbidden order, seed 22 | 100 (44 / 56) | 170 on 131 indices | **31** | reuse detected, as expected |
| negative control: no high-water mark, rollback as above | 5 | 1017 on 990 indices | **27** | reuse detected, as expected |

The price of the correct order: every power cut after the increment loses a leaf (180 of 418 indices in the first
run). The cuts here are deliberately frequent, so this rate says nothing about everyday use.

**Repeated on 2026-12-09** with the firmware rebuilt after changes to the library (two defects fixed, secrets wiped
more thoroughly, one-block hash path with direct access to the SHA peripheral) and to the flash handling of the
signer:

| Run | Power cuts (programming / signing) | Released stateful signatures | Index used for two messages | Result |
|---|---|---|---|---|
| store-then-sign, `--cuts 300 --seed 21` | 300 (150 / 150) | 227 on 227 indices | **0** | passed |
| counter deleted, `--cuts 4 --delete-at 20 --seed 23` | 4 | 16 | 0 | stateful path off ("missing"), 2 valid stateless signatures |
| counter rolled back, `--cuts 5 --after 40 --rollback-at 40 --rollback-to 10 --seed 24` | 5 | 36 | 0 | stateful path off ("rollback"), 2 valid stateless signatures |
| flash storage with a page of a newer format version, no power cuts | 0 | 0 | 0 | stateful path off ("flash"), 2 valid stateless signatures |
| negative control: forbidden order, `--cuts 100 --seed 22` | 100 (43 / 57) | 167 on 125 indices | **30** | reuse detected, as expected |
| negative control: no high-water mark, rollback as above | 5 | 62 on 39 indices | **23** | reuse detected, as expected |

The image for the flash run comes from `emulator/unreadable_nvs.py build-tearing/merged-binary.bin <output>`; it
runs in the emulator without the counter model.

**The counts are those of one run.** A repetition gives slightly different counts (the firmware signs random
messages; we have not examined what else varies). With the same images and options a second run gave 229
on 229 indices (300 cuts), 17 and 36 released signatures in the deleted and rolled-back cases, and 30 and 23
reused indices in the two negative controls (168 on 124 and 62 on 39). What has to hold in every run is the
result: no index used twice with the correct order, and reuse detected in both negative controls.

**Repeated on 2026-12-10** on the firmware that was measured on the board (end-of-stack watchpoint off, hash code
`-O3` from internal RAM, SHA peripheral fed only the block words that changed), same options:

| Run | Power cuts (programming / signing) | Released stateful signatures | Index used for two messages | Result |
|---|---|---|---|---|
| store-then-sign, `--cuts 300 --seed 21` | 300 (146 / 154) | 204 on 204 indices | **0** | passed |
| counter deleted, `--cuts 4 --delete-at 20 --seed 23` | 1 | 19 | 0 | stateful path off ("missing"), 2 valid stateless signatures |
| counter rolled back, `--cuts 5 --after 40 --rollback-at 40 --rollback-to 10 --seed 24` | 5 | 37 | 0 | stateful path off ("rollback"), 2 valid stateless signatures |
| flash storage with a page of a newer format version, no power cuts | 0 | 0 | 0 | stateful path off ("flash"), 2 valid stateless signatures |
| negative control: forbidden order, `--cuts 100 --seed 22` | 85 (37 / 48), see below | 1065 on 1024 indices | **28** | reuse detected, as expected |
| negative control: no high-water mark, rollback as above | 5 | 66 on 39 indices | **27** | reuse detected, as expected |

The faster firmware signs more between two cuts: in the forbidden-order control it used up all 1024 test leaves
after 85 of the 100 planned cuts and switched to the stateless path, so the model had nothing left to cut; we
stopped the run there. In the deleted-counter run the counter was gone before more than one cut was due.

### On a board, 2026-12-18: 32-bit leaf index (upstream #167)

After SHRINCS/shrincs-bip#167 (merged 2026-12-15, checked against upstream `main` at `e31cdfe`) the FXMSS leaf index
has at most 32 bits, so a stateful signature with a leaf deeper than 32 is 4 bytes shorter: `authors-6-uxmss255-leaf254`
now has 4615 bytes instead of the 4619 in the tables below, which were measured with the earlier 8-byte index.
Program `measure`, `-Og`, same board: all 86 values matched the authors' reference (regenerated from upstream
`main`), every altered copy was rejected, 0 errors. Signing times are unchanged (stateless 2.791 s, median of 5).

### On a board, 2026-12-13: chains, batches, two cores

Same board (Waveshare ESP32-P4-Pico, chip revision v3.2, 400 MHz, ESP-IDF 6.1.1, GCC 15.2.0, hash code `-O3` from
internal RAM, end-of-stack watchpoint off), library with the chain and batch hooks, the parallel runner, the unrolled
software SHA-256 and the middle cache (main README, *Faster on a device* and *Middle cache*). Times from `esp_timer`,
median of 5 runs with random messages. Every key and signature matched the authors' reference, every altered copy was
rejected, the self-test (now also chains and batches against software) passed; each run reported 0 errors.

| Stateless signature | `-Og` | `-O2` | `-O2`, two cores | `-O2`, two cores, middle cache |
|---|---|---|---|---|
| without caches | 2.784 s | 2.790 s | **2.304 s** | – |
| with the top tree cache | 2.314 s | 2.318 s | **1.921 s** | **1.542 s** |
| software SHA-256 only, without caches | 12.14 s | 12.15 s | – | – |

- Before (2026-12-10, below): 4.11 s without caches, 3.42 s with the top tree cache, 16.0 s in software. The
  comparison build with the general hash path (`SHRINCS_FW_GENERIC=1`, `-O2`) takes 9.59 s, as before.
- Key generation `authors-uxmss-5`: 476 ms on one core, 388 ms on two (only the stateless root runs in parallel).
- Stateful signing and verifying are about as before (with the node cache 0.5 to 0.8 ms); their few hashes do not
  gain from batching.
- Stack used by the measuring task: 13 304 of 16 384 bytes (4 232 before): the batch buffers (up to 16 blocks of 64
  bytes) and a 4 KB leaf buffer. The worker on core 1 has 8 KB.
- **Load split** (program `midcache`, median of 5): the worker takes a job only while at least *r* are left.
  *r* = 2 to 5 gave the same times (1.542 s with both caches), 6 took 1.555 s, 8 1.560 s, 12 1.591 s; the default
  is 4.
- **Middle cache** (program `midcache`, vector `measure-u31-stateless`): building all 512 trees took 196.4 s on two
  cores, checking them 0.59 s; signing 1.540 s instead of 1.922 s with the top tree cache alone (median of 5, each
  signature verified and equal to the one without the middle cache). With one byte flipped in a leaf or an inner
  node of every tree, the check failed and signing returned `SHRINCS_ERR_CACHE` with the output wiped; flipped back,
  it signed correctly again.
  These numbers are from 2027-01-01 with the current cache format (0 errors). The format before 2026-12-31, whose
  check of the tree root was not effective (main README, *Middle cache*), took 196.5 s to build, 1.08 s to check and
  1.542 s to sign. The table and the load split above and the speculative demonstration below are still from that
  format; the load split measured again on 2027-01-01 differs by at most 5 ms per value. The run on the board does
  not include a tree changed and refolded with public values; `make test` covers that case on the PC.
- Apps (`shrincs_fw.bin`, SHA-256) built from this repository's state: `build`
  a970678e290196f155ed88bb059134a926d6987c3427e451867cc901d621f58d,
  `build-o2` 0d5c0fd5263ba9760b3d1f66e4bedf4ebf34318a207b402a2c7a835ef72c1a94,
  `build-generic` 01c4e1f803134b50a9e2358b7ea89788f0e01cacb993ba8f6c8ce94b61e72ff8,
  `build-dual` 765895fae7be6f4b35afa61c64aa9991b8f8c0f0023c548d4fc67c50886f2337,
  `build-mid` 9a7b5946863ed17bea3b41aa7df5b17066e2a1861f95443d5765d38247aacb66,
  `build-spec` 5c856fba06b112caec335125f53df7da09a8d1e443b878db0616159c6f959aac. The measured images came from
  our internal working state, which differs from this one by a hook for fault tests (compiled out in these builds),
  by three local arrays that were zero-initialised after the measurement to silence a compiler warning, by
  comments, and by the new check of the middle cache (2026-12-31); since ESP-IDF stores the SHA-256 of the whole ELF
  file (debug information included) in the image, such
  changes alone change these hashes. The numbers on this page were not measured with these images; the middle
  cache run of 2027-01-01 used an image of our internal state with the same cache code. A rebuild of one state in a
  second folder gave the same bytes.

All results with `-O2` on one core:

| Operation | Bytes | µs, software SHA-256 | µs, SHA peripheral | SHA-256 compressions |
|---|---|---|---|---|
| keygen authors-uxmss-5 | – | 2 099 470 | 476 377 | 295 483 |
| keygen p4-u31 | – | 2 195 625 | 498 204 | 309 055 |
| keygen p4-b10 | – | 5 875 440 | 1 331 480 | 826 879 |
| sign authors-1-uxmss6-leaf0 | 548 | 24 518 | 5 647 | 3 443 |
| verify authors-1-uxmss6-leaf0 | | 1 843 | 458 | 256 |
| build node cache authors-1-uxmss6-leaf0 | 192 | 25 957 | 5 882 | 3 654 |
| sign authors-1-uxmss6-leaf0 with node cache | 548 | 2 282 | 612 | 312 |
| sign authors-3-bxmss5-leaf22 | 612 | 116 998 | 26 574 | 16 468 |
| verify authors-3-bxmss5-leaf22 | | 1 862 | 470 | 260 |
| build node cache authors-3-bxmss5-leaf22 | 992 | 118 606 | 26 872 | 16 704 |
| sign authors-3-bxmss5-leaf22 with node cache | 612 | 2 103 | 549 | 291 |
| sign authors-4-stateless | 5777 | 12 143 688 | 2 789 783 | 1 710 507 |
| verify authors-4-stateless | | 12 041 | 3 075 | 1 683 |
| build top tree cache authors-4-stateless | 16352 | 2 076 853 | 471 373 | 292 352 |
| sign authors-4-stateless with top tree cache | 5777 | 10 072 618 | 2 318 502 | 1 418 157 |
| sign authors-6-uxmss255-leaf254 | 4619 | 945 974 | 214 119 | 133 202 |
| verify authors-6-uxmss255-leaf254 | | 3 742 | 1 206 | 510 |
| build node cache authors-6-uxmss255-leaf254 | 8160 | 949 016 | 214 909 | 133 632 |
| sign authors-6-uxmss255-leaf254 with node cache | 4619 | 2 593 | 739 | 347 |
| sign measure-u31-leaf0 | 548 | 116 938 | 26 564 | 16 466 |
| verify measure-u31-leaf0 | | 1 843 | 459 | 257 |
| build node cache measure-u31-leaf0 | 992 | 118 655 | 26 867 | 16 704 |
| sign measure-u31-leaf0 with node cache | 548 | 2 053 | 523 | 285 |
| sign measure-u31-leaf31 | 1031 | 117 365 | 26 660 | 16 493 |
| verify measure-u31-leaf31 | | 2 072 | 558 | 287 |
| build node cache measure-u31-leaf31 | 992 | 118 643 | 26 868 | 16 704 |
| sign measure-u31-leaf31 with node cache | 1031 | 2 537 | 721 | 342 |
| sign measure-u31-stateless | 5777 | 12 146 500 | 2 789 929 | 1 710 508 |
| verify measure-u31-stateless | | 10 134 | 2 676 | 1 413 |
| build top tree cache measure-u31-stateless | 16352 | 2 077 048 | 471 307 | 292 352 |
| sign measure-u31-stateless with top tree cache | 5777 | 10 070 612 | 2 318 539 | 1 418 158 |
| sign measure-b10-leaf0 | 693 | 3 795 946 | 859 932 | 534 316 |
| verify measure-b10-leaf0 | | 1 912 | 491 | 266 |
| build node cache measure-b10-leaf0 | 32736 | 3 795 654 | 859 660 | 534 528 |
| sign measure-b10-leaf0 with node cache | 693 | 2 349 | 643 | 320 |

Spread over 5 runs with random messages, µs as min / median / max:

| Operation | software SHA-256 | SHA peripheral | SHA-256 compressions, median |
|---|---|---|---|
| sign authors-1-uxmss6-leaf0 | 24 326 / 24 862 / 24 989 | 5 621 / 5 766 / 5 922 | 3 484 |
| cached authors-1-uxmss6-leaf0 | 2 093 / 2 620 / 2 753 | 583 / 729 / 884 | 353 |
| verify authors-1-uxmss6-leaf0 | 1 835 / 1 835 / 1 847 | 450 / 453 / 455 | 256 |
| sign authors-3-bxmss5-leaf22 | 116 921 / 117 025 / 117 865 | 26 560 / 26 598 / 26 904 | 16 473 |
| cached authors-3-bxmss5-leaf22 | 2 077 / 2 143 / 2 988 | 532 / 569 / 877 | 296 |
| verify authors-3-bxmss5-leaf22 | 1 866 / 1 866 / 1 866 | 459 / 465 / 470 | 260 |
| sign authors-4-stateless | 12 143 566 / 12 144 901 / 12 146 277 | 2 789 751 / 2 789 837 / 2 789 876 | 1 710 508 |
| topcached authors-4-stateless | 10 067 033 / 10 068 556 / 10 070 552 | 2 318 305 / 2 318 441 / 2 318 727 | 1 418 158 |
| verify authors-4-stateless | 10 766 / 11 086 / 11 511 | 2 883 / 2 926 / 3 068 | 1 548 |
| sign authors-6-uxmss255-leaf254 | 945 896 / 946 177 / 947 165 | 214 052 / 214 128 / 214 285 | 133 175 |
| cached authors-6-uxmss255-leaf254 | 2 175 / 2 360 / 2 907 | 668 / 749 / 905 | 320 |
| verify authors-6-uxmss255-leaf254 | 3 738 / 3 740 / 3 747 | 1 206 / 1 209 / 1 211 | 510 |
| sign measure-u31-leaf0 | 116 993 / 118 034 / 118 188 | 26 615 / 26 954 / 27 302 | 16 590 |
| cached measure-u31-leaf0 | 2 050 / 3 094 / 3 290 | 579 / 919 / 1 271 | 409 |
| verify measure-u31-leaf0 | 1 842 / 1 843 / 1 844 | 454 / 457 / 463 | 257 |
| sign measure-u31-leaf31 | 116 776 / 117 804 / 117 875 | 26 597 / 26 721 / 27 173 | 16 556 |
| cached measure-u31-leaf31 | 2 045 / 3 067 / 3 165 | 657 / 781 / 1 235 | 405 |
| verify measure-u31-leaf31 | 2 070 / 2 071 / 2 073 | 547 / 548 / 557 | 287 |
| sign measure-u31-stateless | 12 144 545 / 12 146 106 / 12 146 642 | 2 789 537 / 2 789 720 / 2 789 942 | 1 710 508 |
| topcached measure-u31-stateless | 10 068 864 / 10 069 170 / 10 073 242 | 2 318 349 / 2 318 488 / 2 318 532 | 1 418 158 |
| verify measure-u31-stateless | 10 450 / 11 089 / 11 513 | 2 900 / 3 048 / 3 114 | 1 548 |
| sign measure-b10-leaf0 | 3 794 865 / 3 796 503 / 3 796 746 | 859 888 / 859 968 / 860 215 | 534 379 |
| cached measure-b10-leaf0 | 2 094 / 2 881 / 3 130 | 582 / 622 / 870 | 383 |
| verify measure-b10-leaf0 | 1 911 / 1 913 / 1 916 | 484 / 487 / 492 | 266 |

Clock 400 MHz, compiler -O2, hash path one-block. Heap of one stateless signature: 0 bytes internal, 28 bytes PSRAM. Stack used: 13304 of 16384 bytes.
Run complete, the device reports 0 errors.

Limits: one chip, one clock, one board, no display or other load; no side-channel, power or temperature evaluation;
with two cores the compression counts may be a few too low (the counter is not atomic).

### On a board (Waveshare ESP32-P4-Pico), 2026-12-10

Measured on 2026-12-10 on a Waveshare ESP32-P4-Pico, chip revision v3.2, 400 MHz, ESP-IDF 6.1.1 (GCC 15.2.0,
`esp-15.2.0_20251204`), project `-O2` (the hash code is always built with `-O3` and runs from internal RAM), FreeRTOS
end-of-stack watchpoint off. Times from `esp_timer`, in µs. The device reported 0 errors: every key and signature
matched the authors' reference, every altered copy was rejected. With the default `-Og` the stateless signature takes
4.13 s instead of 4.11 s on the SHA peripheral. The comparison build with the general hash path
(`SHRINCS_FW_GENERIC=1`, also `-O2`) takes 9.58 s.

These numbers are from the firmware with the leaner short-hash hook in `sha_hw.c` (the same day, later). The first
board run, which our forum posts of 2026-12-10 quote, measured the earlier hook: 4.37 s stateless, 41.3 ms stateful
without and 0.93 ms with the node cache (all `-O2`, SHA peripheral). A cycle count showed about a quarter of the time
per hash in that hook's bookkeeping; the leaner version saves about 6 %. Signatures and compression counts are the
same.

| Operation | Bytes | µs, software SHA-256 | µs, SHA peripheral | SHA-256 compressions |
|---|---|---|---|---|
| keygen authors-uxmss-5 | – | 2 765 888 | 695 630 | 295 483 |
| keygen p4-u31 | – | 2 893 963 | 723 850 | 309 055 |
| keygen p4-b10 | – | 7 739 492 | 1 942 917 | 826 879 |
| sign authors-1-uxmss6-leaf0 | 548 | 32 272 | 8 139 | 3 443 |
| verify authors-1-uxmss6-leaf0 | | 2 406 | 623 | 256 |
| build node cache authors-1-uxmss6-leaf0 | 192 | 34 157 | 8 587 | 3 654 |
| sign authors-1-uxmss6-leaf0 with node cache | 548 | 2 970 | 777 | 312 |
| sign authors-3-bxmss5-leaf22 | 612 | 154 047 | 38 794 | 16 468 |
| verify authors-3-bxmss5-leaf22 | | 2 437 | 634 | 260 |
| build node cache authors-3-bxmss5-leaf22 | 992 | 156 343 | 39 750 | 16 704 |
| sign authors-3-bxmss5-leaf22 with node cache | 612 | 2 747 | 716 | 291 |
| sign authors-4-stateless | 5777 | 16 017 090 | 4 105 072 | 1 707 517 |
| verify authors-4-stateless | | 15 787 | 4 093 | 1 683 |
| build top tree cache authors-4-stateless | 16352 | 2 730 908 | 677 875 | 292 352 |
| sign authors-4-stateless with top tree cache | 5777 | 13 285 740 | 3 420 777 | 1 415 745 |
| sign authors-6-uxmss255-leaf254 | 4619 | 1 246 781 | 313 046 | 133 202 |
| verify authors-6-uxmss255-leaf254 | | 4 802 | 1 326 | 510 |
| build node cache authors-6-uxmss255-leaf254 | 8160 | 1 252 273 | 313 644 | 133 632 |
| sign authors-6-uxmss255-leaf254 with node cache | 4619 | 3 352 | 905 | 347 |
| sign measure-u31-leaf0 | 548 | 154 031 | 38 887 | 16 466 |
| verify measure-u31-leaf0 | | 2 408 | 627 | 257 |
| build node cache measure-u31-leaf0 | 992 | 156 204 | 39 827 | 16 704 |
| sign measure-u31-leaf0 with node cache | 548 | 2 689 | 715 | 285 |
| sign measure-u31-leaf31 | 1031 | 154 456 | 39 118 | 16 493 |
| verify measure-u31-leaf31 | | 2 698 | 706 | 287 |
| build node cache measure-u31-leaf31 | 992 | 156 214 | 39 183 | 16 704 |
| sign measure-u31-leaf31 with node cache | 1031 | 3 284 | 881 | 342 |
| sign measure-u31-stateless | 5777 | 16 007 416 | 4 103 980 | 1 707 518 |
| verify measure-u31-stateless | | 13 239 | 3 495 | 1 413 |
| build top tree cache measure-u31-stateless | 16352 | 2 729 403 | 678 208 | 292 352 |
| sign measure-u31-stateless with top tree cache | 5777 | 13 276 268 | 3 422 802 | 1 415 746 |
| sign measure-b10-leaf0 | 693 | 5 003 000 | 1 255 760 | 534 316 |
| verify measure-b10-leaf0 | | 2 500 | 657 | 266 |
| build node cache measure-b10-leaf0 | 32736 | 4 998 890 | 1 257 146 | 534 528 |
| sign measure-b10-leaf0 with node cache | 693 | 3 063 | 814 | 320 |

Spread over 5 runs with random messages, µs as min / median / max:

| Operation | software SHA-256 | SHA peripheral | SHA-256 compressions, median |
|---|---|---|---|
| sign authors-1-uxmss6-leaf0 | 32 012 / 32 443 / 33 513 | 8 043 / 8 208 / 8 428 | 3 460 |
| cached authors-1-uxmss6-leaf0 | 2 707 / 3 139 / 4 224 | 735 / 896 / 1 120 | 329 |
| verify authors-1-uxmss6-leaf0 | 2 401 / 2 405 / 2 418 | 619 / 622 / 624 | 256 |
| sign authors-3-bxmss5-leaf22 | 154 358 / 154 594 / 155 248 | 38 764 / 38 861 / 39 448 | 16 492 |
| cached authors-3-bxmss5-leaf22 | 2 980 / 2 997 / 3 798 | 694 / 866 / 1 389 | 315 |
| verify authors-3-bxmss5-leaf22 | 2 437 / 2 441 / 2 444 | 628 / 628 / 639 | 260 |
| sign authors-4-stateless | 16 000 557 / 16 011 084 / 16 023 833 | 4 105 197 / 4 108 712 / 4 109 924 | 1 707 518 |
| topcached authors-4-stateless | 13 274 159 / 13 287 396 / 13 295 395 | 3 420 522 / 3 422 986 / 3 426 830 | 1 415 746 |
| verify authors-4-stateless | 13 811 / 14 932 / 15 901 | 3 744 / 3 845 / 3 929 | 1 593 |
| sign authors-6-uxmss255-leaf254 | 1 246 102 / 1 246 471 / 1 247 313 | 312 469 / 312 763 / 313 642 | 133 211 |
| cached authors-6-uxmss255-leaf254 | 2 690 / 3 439 / 3 952 | 718 / 767 / 978 | 356 |
| verify authors-6-uxmss255-leaf254 | 4 793 / 4 795 / 4 797 | 1 316 / 1 324 / 1 329 | 510 |
| sign measure-u31-leaf0 | 153 992 / 154 455 / 155 619 | 38 830 / 38 997 / 39 474 | 16 510 |
| cached measure-u31-leaf0 | 2 697 / 3 136 / 4 323 | 704 / 852 / 1 222 | 329 |
| verify measure-u31-leaf0 | 2 407 / 2 412 / 2 412 | 620 / 626 / 627 | 257 |
| sign measure-u31-leaf31 | 153 771 / 154 037 / 156 421 | 38 728 / 38 797 / 38 870 | 16 459 |
| cached measure-u31-leaf31 | 2 686 / 2 935 / 5 303 | 708 / 788 / 881 | 308 |
| verify measure-u31-leaf31 | 2 694 / 2 698 / 2 700 | 706 / 711 / 714 | 287 |
| sign measure-u31-stateless | 16 000 900 / 16 006 977 / 16 029 772 | 4 105 908 / 4 108 157 / 4 112 077 | 1 707 518 |
| topcached measure-u31-stateless | 13 282 809 / 13 293 718 / 13 295 783 | 3 421 797 / 3 423 617 / 3 424 228 | 1 415 746 |
| verify measure-u31-stateless | 14 234 / 15 481 / 16 075 | 3 674 / 3 746 / 3 853 | 1 653 |
| sign measure-b10-leaf0 | 4 998 359 / 4 999 447 / 5 000 202 | 1 257 267 / 1 257 383 / 1 257 761 | 534 296 |
| cached measure-b10-leaf0 | 2 736 / 2 853 / 3 485 | 722 / 1 034 / 1 476 | 300 |
| verify measure-b10-leaf0 | 2 494 / 2 497 / 2 500 | 648 / 652 / 657 | 266 |

Clock 400 MHz, compiler -O2, hash path one-block. Heap of one stateless signature: 0 bytes internal, 28 bytes PSRAM. Stack used: 4232 of 16384 bytes.

Limits: one chip, one clock, one board; other tasks and the console run in the background; no cycle counts, no
side-channel, power or temperature evaluation.

### Checked signing with the hash path of 2026-12-13

Program `midcache`, extended by `shrincs_sign_checked` (library README, "Fault countermeasure"): two cores, SHA
peripheral, `-O2`, vector key `measure-u31-stateless`, 5 random messages per case, 2026-12-13. Every checked
signature was byte-identical to the plain one and verified; the device reported 0 errors.

| Stateless, two cores | plain (median) | checked (min / median / max) |
|---|---|---|
| without caches | 2.303 s | 4.606 / **4.607** / 4.607 s |
| with the top tree cache | 1.920 s | 3.840 / **3.841** / 3.841 s |
| with the top tree and the middle cache | 1.539 s | 3.079 / **3.079** / 3.080 s |

- Measured again on 2027-01-01 with the current format of the middle cache, 0 errors: 2.305 s plain and 4.610 s
  checked without caches, 1.922 s and 3.844 s with the top tree cache, 1.540 s and 3.080 s with both.
- Exactly twice the plain signature, as expected; the hash self-tests before and after do not show.
- So only the plain signature is under 2 s; checked it takes at least 3.08 s here. Stateful with the node cache,
  checked: about 1.5 ms (2026-12-10, below).

### Speculative signing while the user confirms (demonstration)

A device shows the transaction and the user reads it for some seconds before confirming. Program `speculative`
(`speculative.c`, `-DSHRINCS_FW_MODE=speculative`) starts the stateless, checked signature (both caches, both cores)
when the user opens the transaction and releases it only after the user confirms. The user is simulated by a timer.
Rules the program's state machine enforces:

- a computation starts only on a user action on the device (`spec_review`), never on a host request alone;
- at most one computation per user action: a second start while one runs is refused;
- only the stateless path (no counter, no leaf is used up), always checked;
- nothing leaves the signing task before `spec_confirm`; on `spec_decline` the progress callback aborts the
  computation and the library zeroes the output.

2026-12-13, `-O2`, vector key `measure-u31-stateless`, median of 3 runs per reading time, 0 errors:

| Reading time before confirming | Wait after confirming |
|---|---|
| 0 s | 3.085 s |
| 1 s | 2.084 s |
| 2 s | 1.084 s |
| 3 s | 0.084 s |
| 4 s | 0.00003 s |

- Every released signature was byte-identical to the plain one and verified.
- Declining after 0.1, 1.5 and 2.9 s: the call returned `SHRINCS_ERR_ABORT` 6.3, 5.9 and 5.5 ms after declining,
  nothing was released, the output was zeroed.
- A second start while a computation ran and a host request without a user action were both refused.
- What it changes: if the user confirms, the device computes nothing with the secret key that it would not compute
  without speculation, only earlier. If the user declines, it is one computation more (up to the moment of
  declining). That a host cannot start computations on its own rests only on the rule "start on a user action";
  a device has to enforce it.
- Stack: every task that signs needs about 13.3 KB with the hash path of 2026-12-13 (the batch buffers and the leaf
  buffer). The demonstration overflowed twice while we built it, with an 8 KB signing task and with a reference
  buffer on the stack; it now uses 16 KB tasks and static buffers.

Limits: one board, a simulated user, 3 runs per case; no display, USB or other load; not for the stateful path.

### Checked signing on a board

`shrincs_sign_checked` (library README, "Fault countermeasure") against `shrincs_sign_caches` with the same message
and `opt_rand`, program `checked` (`checked.c`). Same board and settings as above (`-O2`, SHA peripheral unless
noted), 2026-12-10, 5 runs with random messages, µs as min / median / max:

| Case | `shrincs_sign_caches` | `shrincs_sign_checked` |
|---|---|---|
| stateless (measure-u31) | 4 091 881 / 4 099 879 / 4 104 368 | 8 203 118 / 8 204 712 / 8 208 463 |
| stateless with top tree cache | 3 413 714 / 3 416 419 / 3 417 328 | 6 834 890 / 6 836 138 / 6 839 093 |
| stateful, UXMSS 31 leaf 0, node cache | 695 / 733 / 1 803 | 1 446 / 1 518 / 3 646 |
| stateless, software SHA-256 | 16 025 143 / 16 028 730 / 16 029 615 | – |
| stateless with top tree cache, software SHA-256 | 13 296 061 / 13 296 769 / 13 302 586 | – |

- Every checked signature was byte-identical to the plain one and verified; the device reported 0 errors.
- The checked signature takes 2.0 times as long, as expected: it computes the whole signature twice.
- The software rows are the plain signature only. They give the time of a second computation on a different
  SHA-256 implementation (not implemented in the library): hardware plus software would take about 20.1 s, or
  16.7 s with the top tree cache.
- The stateful times scatter more (the number of compressions depends on the grinding counter); one run per
  column took about 1.8 and 3.6 ms.
- Stack used: 3 992 of 16 384 bytes. App `shrincs_fw.bin` of `build-checked`: SHA-256
  `9cd8bb9638b29db39875aa57c70943c35e09e0d0a7b78671a4fea9328b0f9c79`.

**Repeated on 2026-12-11** with the library's known-answer test of the hash (`shrincs_hash_selftest`), which
`shrincs_sign_checked` now runs before and after the two computations. Same program, extended; 0 errors.

| Case | `shrincs_sign_caches` | `shrincs_sign_checked` |
|---|---|---|
| stateless (measure-u31) | 4 097 457 / 4 099 077 / 4 101 305 | 8 202 822 / 8 204 850 / 8 208 079 |
| stateless with top tree cache | 3 411 143 / 3 414 152 / 3 416 191 | 6 826 385 / 6 836 404 / 6 840 157 |
| stateful, UXMSS 31 leaf 0, node cache | 754 / 906 / 1 015 | 1 622 / 1 931 / 2 137 |

- `shrincs_hash_selftest` returned 1 with the SHA peripheral hook installed (and with software). One call takes
  27.8 µs with the peripheral and 68.3 µs in software (mean of 1 000 calls), so the two calls add about 0.06 ms to a
  checked signature; the stateless times are the same as on 2026-12-10.

### Two cores (experiment in the measurement program)

Could the two computations of the check run on the P4's two cores at once? The library's hash hooks and its
compression counter are plain globals, so `checked.c` installs its own hooks for this: every access to the SHA
peripheral runs under one spinlock, with one shadow of the message registers; the counter is not read. Each run
computes the same signature (`shrincs_sign_caches`, same message and `opt_rand`) twice and compares, in three ways:

- **seq:** one after the other on core 0, with these locked hooks (the price of the lock without a second core);
- **A:** both at once on core 0 and core 1, taking turns on the SHA peripheral;
- **B:** both at once, core 0 on the SHA peripheral, core 1 with software SHA-256 (two different implementations).

2026-12-11, `-O2`, 5 runs with random messages, µs as min / median / max for both computations together:

| Case | seq (locked hooks) | A, both on the peripheral | B, core 1 in software | for comparison: `shrincs_sign_checked` |
|---|---|---|---|---|
| stateless | 9 646 556 / 9 665 575 / 9 676 194 | 7 639 586 / 7 643 456 / 7 644 373 | 16 062 331 / 16 064 188 / 16 069 630 | 8 204 850 |
| stateless with top tree cache | 8 026 954 / 8 048 136 / 8 070 345 | 6 339 304 / 6 341 455 / 6 346 408 | 13 323 966 / 13 324 667 / 13 330 175 | 6 836 404 |
| stateful, node cache | 1 798 / 1 943 / 3 072 | 1 161 / 1 274 / 1 838 | 2 881 / 3 116 / 4 820 | 1 931 |

- In every run all results of seq, A and B were byte-identical; the device reported 0 errors.
- **A** is 21 % faster than the same hooks on one core, but only 7 % faster than `shrincs_sign_checked` with the
  library's single-core hook (7.64 s instead of 8.20 s stateless): the lock and the shared shadow cost about as much
  as the second core gains. With the hash path of that day the peripheral set a floor: with both computations taking
  turns on it, the time could not drop below about 5.7 s (cost of the peripheral and its registers per hash, one
  hash after the other, twice 1 707 518 hashes). The chains and batches of 2026-12-13 write the next block while the
  peripheral hashes and lower that cost.
- **B** takes as long as the software computation alone (16.1 s): core 0 is done after about 4.1 s and waits.
- Not measured: faults. Running both computations at the same time on one chip weakens the check against a glitch
  that hits both cores at once, since both are at about the same step of the same signature; one after the other
  they are seconds apart.

### Progress callback with the task watchdog on

Program `progress` (`progress.c`, `-DSHRINCS_FW_MODE=progress`): the library's progress callback
(`shrincs_set_progress`, library README, "Progress callback") on the board, with ESP-IDF's task watchdog left on with
its defaults (5 s timeout, the idle tasks of both cores watched, no panic, a log message per trigger). The measuring
task subscribes itself; the callback calls `esp_task_wdt_reset()`. Same board and settings as above (`-O2`, SHA
peripheral unless noted), 2026-12-12, library at internal commit `203edd5`, 5 runs, the same message and `opt_rand`
with and without the callback. µs as min / median / max:

| Operation | without callback | with callback | calls | one call every |
|---|---|---|---|---|
| stateless sign | 4 096 469 / 4 098 328 / 4 224 642 | 4 100 242 / 4 102 264 / 4 102 447 (+0.10 %) | 3 825 | 1.07 ms |
| stateless sign, top tree cache | 3 414 262 / 3 414 920 / 3 416 008 | 3 417 049 / 3 417 651 / 3 418 692 (+0.08 %) | 3 314 | 1.03 ms |
| key generation `p4-b10` | 1 940 871 / 1 942 552 / 1 943 177 | 1 943 478 / 1 944 168 / 1 944 648 (+0.08 %) | 1 536 | 1.27 ms |
| stateful sign, node cache | 700 / 728 / 1 147 | 696 / 725 / 1 148 | 0 | – |

- Every signature and key was the same with and without the callback and verified; the device reported 0 errors.
- A call costs about 1 µs (watchdog reset included). The one slow run without the callback (4.22 s) had a watchdog
  trigger, logged from the interrupt, inside it; see below.
- **Abort:** the callback returned 1 at call 1000 of a stateless signature (529.5 ms in): the call returned -6 after
  another 7.3 ms, with the signature length 0 and the whole output buffer zeroed.

**Feeding the watchdog is not enough on its own.** A computation that does not yield starves the idle task of its
core, and ESP-IDF watches the idle tasks by default. One stateless signature with the SHA peripheral (4.1 s) stays
under the 5 s timeout, but two in a row without a pause do not, and with software SHA-256 one signature takes 16 s:

| Stateless signature with software SHA-256 (16 s) | watchdog triggers | for |
|---|---|---|
| callback resets the watchdog | 3 | `IDLE0` |
| callback resets the watchdog and yields one tick once a second | **0** | – |
| no callback (negative control) | 3 | the measuring task and `IDLE0` |

The yielding callback costs about 0.1 % more (stateless 4.106 s instead of 4.102 s with the SHA peripheral). So a
device either lets the callback yield now and then, or takes its signing core's idle task out of the watchdog.

Limits: one board, ESP-IDF's default watchdog settings, the measuring task at priority 5 and not pinned to a core;
other tasks of a real device (display, USB) change how often the idle task gets to run. The abort time is one run.

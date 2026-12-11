# shrincs-c: build and test on Linux (gcc, Python 3); fuzzing needs clang with libFuzzer and OpenSSL headers.
#   make              build/shrincs_cli
#   make test         test against the vectors (test/test_shrincs.py)
#   make test-asan    the same with AddressSanitizer and UBSan
#   make test-generic the tests with the one-block hash path switched off (SHRINCS_GENERIC_THASH)
#   make test-fault   the tests with a fault-injection hook (SHRINCS_FAULT_TEST), checks shrincs_sign_checked
#   make test-slhdsa  the stateless part with FIPS 205 SLH-DSA-SHA2-128s parameters against NIST ACVP vectors
#   make test-residue search the stack for secrets after each call (test/residue.c), with the compilers found
#   make fuzz         libFuzzer targets in fuzz/, FUZZ_SEC seconds each (default 600)
#   make clean
# Copyright (c) 2026 21 Fruits. MIT License.
CC      ?= gcc
PY      ?= python3
OUT     := build
SRC     := src/shrincs.c src/sha256.c
HDR     := src/shrincs.h src/sha256.h
CFLAGS  := -std=c99 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror -Isrc

all: $(OUT)/shrincs_cli

$(OUT)/shrincs_cli: $(SRC) $(HDR) tools/shrincs_cli.c
	mkdir -p $(OUT)
	$(CC) -O2 $(CFLAGS) $(SRC) tools/shrincs_cli.c -o $@

$(OUT)/shrincs_cli_asan: $(SRC) $(HDR) tools/shrincs_cli.c
	mkdir -p $(OUT)
	$(CC) -O1 -g $(CFLAGS) -fsanitize=address,undefined -fno-sanitize-recover=all $(SRC) tools/shrincs_cli.c -o $@

test: $(OUT)/shrincs_cli
	$(PY) -I test/test_shrincs.py $(OUT)/shrincs_cli

test-asan: $(OUT)/shrincs_cli_asan
	$(PY) -I test/test_shrincs.py $(OUT)/shrincs_cli_asan

$(OUT)/shrincs_cli_generic: $(SRC) $(HDR) tools/shrincs_cli.c
	mkdir -p $(OUT)
	$(CC) -O2 $(CFLAGS) -DSHRINCS_GENERIC_THASH $(SRC) tools/shrincs_cli.c -o $@

test-generic: $(OUT)/shrincs_cli_generic
	$(PY) -I test/test_shrincs.py $(OUT)/shrincs_cli_generic

$(OUT)/shrincs_cli_fault: $(SRC) $(HDR) tools/shrincs_cli.c
	mkdir -p $(OUT)
	$(CC) -O2 $(CFLAGS) -DSHRINCS_FAULT_TEST $(SRC) tools/shrincs_cli.c -o $@

test-fault: $(OUT)/shrincs_cli_fault
	$(PY) -I test/test_shrincs.py $(OUT)/shrincs_cli_fault

$(OUT)/slhdsa_cli: $(SRC) $(HDR) tools/slhdsa_cli.c
	mkdir -p $(OUT)
	$(CC) -O2 $(CFLAGS) -DSHRINCS_SLH_DSA_128S $(SRC) tools/slhdsa_cli.c -o $@

test-slhdsa: $(OUT)/slhdsa_cli
	$(PY) -I test/test_slhdsa.py $(OUT)/slhdsa_cli

# One build per compiler and optimisation level; a compiler that is not installed is skipped.
RESIDUE_CC   ?= gcc clang
RESIDUE_OPT  ?= -O0 -Og -O2

test-residue:
	mkdir -p $(OUT)
	for c in $(RESIDUE_CC); do command -v $$c >/dev/null || continue; for o in $(RESIDUE_OPT); do \
	  echo "== $$c $$o"; \
	  $$c $$o $(CFLAGS) test/residue.c $(SRC) -o $(OUT)/residue && $(OUT)/residue || exit 1; \
	done; done

FUZZ_SEC     ?= 600
FUZZ_TARGETS := verify roundtrip sha256 cache
FUZZ_FLAGS   := -g -O1 -std=c99 -Isrc -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all

$(OUT)/fuzz/fuzz_%: fuzz/fuzz_%.c $(SRC) $(HDR)
	mkdir -p $(OUT)/fuzz
	clang $(FUZZ_FLAGS) $< $(SRC) -o $@ $(if $(filter sha256,$*),-lcrypto)

fuzz: $(addprefix $(OUT)/fuzz/fuzz_,$(FUZZ_TARGETS))
	$(PY) -I test/fuzz_corpus.py $(OUT)/fuzz/corpus
	for t in $(FUZZ_TARGETS); do \
	  mkdir -p $(OUT)/fuzz/run/$$t $(OUT)/fuzz/findings/$$t; \
	  $(OUT)/fuzz/fuzz_$$t $(OUT)/fuzz/run/$$t $(OUT)/fuzz/corpus/$$t -max_total_time=$(FUZZ_SEC) -max_len=8192 \
	    -artifact_prefix=$(OUT)/fuzz/findings/$$t/ -print_final_stats=1 > $(OUT)/fuzz/$$t.log 2>&1 & \
	done; wait; \
	for t in $(FUZZ_TARGETS); do echo "== $$t"; grep -E "stat::number_of_executed_units|ERROR|SUMMARY|Done" $(OUT)/fuzz/$$t.log; done; \
	! ls $(OUT)/fuzz/findings/*/* >/dev/null 2>&1

clean:
	rm -rf $(OUT)

.PHONY: all test test-asan test-generic test-fault test-slhdsa test-residue fuzz clean

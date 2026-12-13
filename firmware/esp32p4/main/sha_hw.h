/* SHA-256 compression on the ESP32-P4 SHA peripheral (sha_hw.c).
 * Copyright (c) 2026 21 Fruits. MIT License. */
#pragma once
#include <stddef.h>

void sha_hw_start(void);   /* acquire the peripheral and install it as the compression function */
void sha_hw_stop(void);    /* back to software, release the peripheral */
/* Compares hardware and software compression on random states and blocks; returns the number of mismatches. */
int sha_hw_selftest(void (*fill)(void *, size_t), int blocks);
/* Second core on (1) or off (0): installs a parallel runner (shrincs_set_parallel) whose worker on core 1 hashes in
 * software, while the caller, which must run on core 0, keeps the peripheral. */
void sha_hw_dual(int on);
/* The worker takes a job only while at least r are left (default 4): about how many jobs core 0 finishes while the
 * worker does one, so that core 0 does not wait long for the worker's last job. */
void sha_hw_set_slow_ratio(uint32_t r);

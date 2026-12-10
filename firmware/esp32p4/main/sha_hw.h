/* SHA-256 compression on the ESP32-P4 SHA peripheral (sha_hw.c).
 * Copyright (c) 2026 21 Fruits. MIT License. */
#pragma once
#include <stddef.h>

void sha_hw_start(void);   /* acquire the peripheral and install it as the compression function */
void sha_hw_stop(void);    /* back to software, release the peripheral */
/* Compares hardware and software compression on random states and blocks; returns the number of mismatches. */
int sha_hw_selftest(void (*fill)(void *, size_t), int blocks);

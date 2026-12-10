/* libFuzzer target: own SHA-256 against OpenSSL (independent implementation), in one piece and fed in chunks
 * whose sizes come from the input.
 * Input: split(1) || data (rest).
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#include <openssl/sha.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "sha256.h"

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    uint8_t a[32], b[32], ref[32];
    if (n < 1) return 0;
    size_t step = (size_t)d[0] + 1;
    d++; n--;
    SHA256(d, n, ref);
    shr_sha256(a, d, n);
    shr_sha256_ctx c;
    shr_sha256_init(&c);
    for (size_t p = 0; p < n; p += step) shr_sha256_update(&c, d + p, n - p < step ? n - p : step);
    shr_sha256_final(&c, b);
    if (memcmp(a, ref, 32) || memcmp(b, ref, 32)) abort();
    return 0;
}

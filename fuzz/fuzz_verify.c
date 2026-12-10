/* libFuzzer target: shrincs_verify on arbitrary input must never crash, read out of bounds or hit undefined
 * behaviour (AddressSanitizer/UBSan), and must give the same answer twice.
 * Input: pubkey(48) || ctxlen(1) || ctx || msglen(2, big-endian) || msg || signature (rest). Short fields are
 * taken as far as the input reaches. Seed corpus: valid signatures (test/fuzz_corpus.py).
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "shrincs.h"

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    uint8_t pk[SHRINCS_PUBKEY_BYTES] = {0};
    size_t p = 0, ctxlen, msglen, take;
    take = n < sizeof pk ? n : sizeof pk;
    memcpy(pk, d, take);
    p += take;
    ctxlen = p < n ? d[p++] : 0;
    if (ctxlen > n - p) ctxlen = n - p;
    const uint8_t *ctx = d + p;
    p += ctxlen;
    msglen = 0;
    if (p + 2 <= n) { msglen = (size_t)d[p] << 8 | d[p + 1]; p += 2; }
    if (msglen > n - p) msglen = n - p;
    const uint8_t *msg = d + p;
    p += msglen;
    /* copy the signature into an exact-size heap buffer so ASan sees any over-read */
    size_t siglen = n - p;
    uint8_t *sig = malloc(siglen ? siglen : 1);
    if (!sig) return 0;
    memcpy(sig, d + p, siglen);
    int a = shrincs_verify(msg, msglen, sig, siglen, ctx, ctxlen, pk);
    int b = shrincs_verify(msg, msglen, sig, siglen, ctx, ctxlen, pk);
    if (a != b || (a != 0 && a != 1)) abort();
    free(sig);
    return 0;
}

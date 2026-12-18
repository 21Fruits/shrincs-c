/* libFuzzer target: sign and verify with fixed test keys of several tree shapes.
 * Every own signature must verify and equal the one made with the public node cache; the same signature must fail after one changed byte, for another message, another
 * ctx and another key; the length must match the specification (stateful: 1+16+index+2+512+16*depth, stateless 5777).
 * Keys are generated once at start from public labels (keygen is the expensive part).
 * Input: key(1) || ctr(2, big-endian; 0xFFFF = stateless) || flip(2) || ctxlen(1) || ctx || msg (rest).
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "sha256.h"
#include "shrincs.h"

static const uint8_t STRUCTS[][2] = {{0, 2}, {0, 1}, {0, 3}, {0, 9}, {0, 70}, {1, 1}, {1, 2}, {1, 4}};
#define NKEYS (sizeof STRUCTS / sizeof STRUCTS[0])
static uint8_t sk[NKEYS][SHRINCS_SECKEY_BYTES], pk[NKEYS][SHRINCS_PUBKEY_BYTES];
static uint8_t sig[SHRINCS_SIG_BYTES_MAX], sig2[SHRINCS_SIG_BYTES_MAX];
static uint8_t *cache[NKEYS];
static size_t cachelen[NKEYS];

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    for (size_t i = 0; i < NKEYS; i++) {
        uint8_t seed[64], label[16] = "fuzz-key-";     /* 9 characters, then the key number, then "b" */
        label[9] = (uint8_t)('0' + i);
        shr_sha256(seed, label, 10);
        label[10] = 'b';
        shr_sha256(seed + 32, label, 11);
        if (shrincs_keygen(sk[i], pk[i], seed, STRUCTS[i])) abort();
        cachelen[i] = STRUCTS[i][1] ? shrincs_cache_bytes(STRUCTS[i]) : 0;
        if (cachelen[i]) {
            cache[i] = malloc(cachelen[i]);
            if (!cache[i] || shrincs_cache_build(cache[i], cachelen[i], sk[i]) ||
                !shrincs_cache_check(cache[i], cachelen[i], STRUCTS[i], pk[i])) abort();
        }
    }
    return 0;
}

static size_t expected_len(size_t k, const uint64_t *ctr)
{
    unsigned shape = STRUCTS[k][0], depth = STRUCTS[k][1], leaf_depth;
    if (!ctr || depth == 0) return SHRINCS_SL_SIG_BYTES;
    if (shape == 0) {
        if (*ctr > depth) return SHRINCS_SL_SIG_BYTES;
        leaf_depth = *ctr == depth ? depth : (unsigned)*ctr + 1;
    } else {
        if (*ctr >= (1ull << depth)) return SHRINCS_SL_SIG_BYTES;
        leaf_depth = depth;
    }
    unsigned bits = leaf_depth < 32 ? leaf_depth : 32;   /* leaf index of at most 32 bits (upstream #167) */
    return 1 + 16 + (bits + 7) / 8 + 2 + 512 + 16 * (size_t)leaf_depth;
}

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    if (n < 6) return 0;
    size_t k = d[0] % NKEYS;
    unsigned c = (unsigned)d[1] << 8 | d[2];
    size_t flip = (size_t)d[3] << 8 | d[4];
    size_t ctxlen = d[5], p = 6;
    /* Stateless signing costs ~1.7 million compressions, so keep it to two input values: 0xFFFF (no counter) and
     * 0xFFFE (counter one past the last leaf, the stateless fallback). Every other value picks a usable leaf. */
    uint64_t leaves = STRUCTS[k][0] == 0 ? (STRUCTS[k][1] ? STRUCTS[k][1] + 1u : 0) : (1ull << STRUCTS[k][1]);
    if (leaves == 0 && c < 0xFFFE) return 0;
    uint64_t ctr = c == 0xFFFE ? leaves : (leaves ? c % leaves : 0);
    const uint64_t *pctr = c == 0xFFFF ? NULL : &ctr;
    if (ctxlen > n - p) ctxlen = n - p;
    const uint8_t *ctx = d + p;
    p += ctxlen;
    const uint8_t *msg = d + p;
    size_t msglen = n - p, len = 0;

    if (shrincs_sign(sig, &len, msg, msglen, ctx, ctxlen, sk[k], pctr, NULL)) abort();
    if (len != expected_len(k, pctr)) abort();
    if (cache[k] && pctr && len != SHRINCS_SL_SIG_BYTES) {   /* the node cache must give the same signature */
        size_t len2 = 0;
        if (shrincs_sign_cached(sig2, &len2, msg, msglen, ctx, ctxlen, sk[k], pctr, NULL, cache[k], cachelen[k]) ||
            len2 != len || memcmp(sig, sig2, len)) abort();
    }
    if (shrincs_verify(msg, msglen, sig, len, ctx, ctxlen, pk[k]) != 1) abort();

    memcpy(sig2, sig, len);
    sig2[flip % len] ^= (uint8_t)(1u << (flip >> 13));
    if (shrincs_verify(msg, msglen, sig2, len, ctx, ctxlen, pk[k]) != 0) abort();
    if (shrincs_verify(msg, msglen, sig, len - 1, ctx, ctxlen, pk[k]) != 0) abort();
    if (shrincs_verify(msg, msglen, sig, len, ctx, ctxlen, pk[(k + 1) % NKEYS]) != 0) abort();
    if (msglen && shrincs_verify(msg, msglen - 1, sig, len, ctx, ctxlen, pk[k]) != 0) abort();
    if (ctxlen && shrincs_verify(msg, msglen, sig, len, ctx, ctxlen - 1, pk[k]) != 0) abort();
    return 0;
}

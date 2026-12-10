/* libFuzzer target: the node cache functions on untrusted input. The cache may live in untrusted storage, so
 * shrincs_cache_check and shrincs_sign_cached must stay in bounds for every structure, length and content
 * (AddressSanitizer/UBSan), and only an unchanged cache may pass the check.
 * Input: mode(1) || 4 bytes || 82 bytes || rest.
 *   mode bit 1 clear, arbitrary key material: structure(2) || length mode(1) || ctr(1) || secret key(82) || cache.
 *     With mode bit 0 set the key carries the same structure, otherwise the one in its own bytes. The length mode
 *     picks the cache length: all of the rest, the size the structure asks for, 0, or one byte less than the rest.
 *   mode bit 1 set, one of this target's own keys with its correct cache: key(1) || 2 bytes || ctr(1) || 82 bytes ||
 *     patches of offset(2, big-endian) || xor(1). The check must accept the cache exactly when no byte changed; a
 *     signature made with it must either equal the one made without cache or fail verification.
 *   mode bit 2 set as well: the same with the top tree cache of that key (check only; a stateless signature is too
 *     slow for a fuzz target).
 * Keys are generated once at start from public labels.
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "sha256.h"
#include "shrincs.h"

#define HEADER 87
static const uint8_t STRUCTS[][2] = {{0, 5}, {1, 3}, {0, 9}};
#define NKEYS (sizeof STRUCTS / sizeof STRUCTS[0])
static uint8_t own_sk[NKEYS][SHRINCS_SECKEY_BYTES], own_pk[NKEYS][SHRINCS_PUBKEY_BYTES];
static uint8_t *own_cache[NKEYS];
static size_t own_len[NKEYS];
static uint8_t own_top[NKEYS][SHRINCS_TOP_CACHE_BYTES];
static uint8_t sig[SHRINCS_SIG_BYTES_MAX], sig2[SHRINCS_SIG_BYTES_MAX];

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    for (size_t i = 0; i < NKEYS; i++) {
        uint8_t seed[64], label[16] = "fuzz-cache-";   /* 11 characters, then the key number, then "b" */
        label[11] = (uint8_t)('0' + i);
        shr_sha256(seed, label, 12);
        label[12] = 'b';
        shr_sha256(seed + 32, label, 13);
        if (shrincs_keygen(own_sk[i], own_pk[i], seed, STRUCTS[i])) abort();
        own_len[i] = shrincs_cache_bytes(STRUCTS[i]);
        own_cache[i] = malloc(own_len[i]);
        if (!own_cache[i] || shrincs_cache_build(own_cache[i], own_len[i], own_sk[i])) abort();
        if (shrincs_top_cache_build(own_top[i], own_sk[i])) abort();
    }
    return 0;
}

/* a correct top tree cache with some bytes changed: the check must accept it exactly when no byte changed */
static void own_top_cache(const uint8_t *d, size_t n)
{
    size_t k = d[1] % NKEYS;
    uint8_t *cache = malloc(SHRINCS_TOP_CACHE_BYTES);
    if (!cache) return;
    memcpy(cache, own_top[k], SHRINCS_TOP_CACHE_BYTES);
    for (size_t p = HEADER; p + 3 <= n; p += 3)
        cache[((size_t)d[p] << 8 | d[p + 1]) % SHRINCS_TOP_CACHE_BYTES] ^= d[p + 2];
    int unchanged = memcmp(cache, own_top[k], SHRINCS_TOP_CACHE_BYTES) == 0;
    if (shrincs_top_cache_check(cache, own_pk[k]) != unchanged) abort();
    if (shrincs_top_cache_check(cache, own_pk[(k + 1) % NKEYS]) != 0) abort();     /* never valid for another key */
    free(cache);
}

/* a correct cache with some bytes changed */
static void own_key(const uint8_t *d, size_t n)
{
    size_t k = d[1] % NKEYS, cl = own_len[k], len = 0, len2 = 0;
    uint64_t leaves = STRUCTS[k][0] == 0 ? STRUCTS[k][1] + 1u : 1ull << STRUCTS[k][1];
    uint64_t ctr = d[4] % leaves;
    uint8_t *cache = malloc(cl);                  /* exact size, so that ASan sees any over-read */
    if (!cache) return;
    memcpy(cache, own_cache[k], cl);
    for (size_t p = HEADER; p + 3 <= n; p += 3) cache[((size_t)d[p] << 8 | d[p + 1]) % cl] ^= d[p + 2];
    int unchanged = memcmp(cache, own_cache[k], cl) == 0;
    if (shrincs_cache_check(cache, cl, STRUCTS[k], own_pk[k]) != unchanged) abort();
    if (shrincs_sign_cached(sig, &len, d, HEADER, d, 3, own_sk[k], &ctr, NULL, cache, cl)) abort();
    if (shrincs_sign(sig2, &len2, d, HEADER, d, 3, own_sk[k], &ctr, NULL)) abort();
    int same = len == len2 && memcmp(sig, sig2, len) == 0;
    int valid = shrincs_verify(d, HEADER, sig, len, d, 3, own_pk[k]);
    if (valid != same || (unchanged && !same)) abort();
    free(cache);
}

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    uint8_t sk[SHRINCS_SECKEY_BYTES], pk[SHRINCS_PUBKEY_BYTES], st[2];
    if (n < HEADER) return 0;
    if (d[0] & 2) {
        if (d[0] & 4) own_top_cache(d, n); else own_key(d, n);
        return 0;
    }

    st[0] = d[1]; st[1] = d[2];
    memcpy(sk, d + 5, sizeof sk);
    if (d[0] & 1) memcpy(sk + 64, st, 2);
    shrincs_pubkey_from_seckey(pk, sk);
    size_t rest = n - HEADER, need = shrincs_cache_bytes(st), cl;
    switch (d[3] & 3) {
    case 0: cl = rest; break;
    case 1: cl = need <= rest ? need : rest; break;
    case 2: cl = 0; break;
    default: cl = rest ? rest - 1 : 0; break;
    }
    uint8_t *cache = malloc(cl ? cl : 1);         /* exact size; a valid pointer also for length 0 */
    if (!cache) return 0;
    memcpy(cache, d + HEADER, cl);
    int a = shrincs_cache_check(cache, cl, st, pk);
    int b = shrincs_cache_check(cache, cl, st, pk);
    if (a != b || (a != 0 && a != 1)) abort();

    /* Signing with an unchecked cache must stay in bounds. With a cache pointer the call either fails or takes the
     * cheap cached path; left out are the counters that would select the stateless path (1.7 million
     * compressions). */
    unsigned shape = sk[64], depth = sk[65];
    uint64_t ctr = d[4];
    int invalid = shape > 1 || depth == 0 || (shape == 1 && depth > SHRINCS_BXMSS_MAX_DEPTH);
    int stateful = (shape == 0 && depth > 0 && ctr <= depth) ||
                   (shape == 1 && depth > 0 && (depth >= 8 || ctr < (1u << depth)));
    if (invalid || stateful) {
        size_t len = 0;
        int r = shrincs_sign_cached(sig, &len, d, 5, d, 3, sk, &ctr, NULL, cache, cl);
        if (r == SHRINCS_OK && (cl == 0 || cl != shrincs_cache_bytes(sk + 64))) abort();
        if (r == SHRINCS_OK && (len < SHRINCS_SF_SIG_BYTES_MIN || len > SHRINCS_SF_SIG_BYTES_MAX)) abort();
    }
    free(cache);
    return 0;
}

/* Which secrets are still on the stack after a call into the library? (make test-residue; Linux with glibc)
 * Each call runs on a stack of its own (ucontext) that was filled with a pattern before. Afterwards the used part is
 * searched for
 *   - sk_seed and sk_prf, sk_prf xored with the HMAC pads, and the middle-cache MAC key kmac (and kmac xored with pads),
 *   - after a stateful signature: every WOTS+C chain value of the leaf below the one in the signature. These stay
 *     secret; the program computes them itself from the key with SHA-256 and checks them against the signature.
 * Each value is searched as it is, in two halves, and as it lies in the SHA-256 message schedule (32-bit words with
 * swapped bytes, at the four alignments).
 * Limits: this sees the stack only, not registers or other memory, and only the compiler and flags it was built
 * with. It does not search for the secret values of the stateless part other than the two seeds.
 * Prints the stack use of every call. Exit code 0 if nothing was found.
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#define _XOPEN_SOURCE 700
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>
#include "sha256.h"
#include "shrincs.h"

#define STK ((size_t)256 * 1024)
#define FILL 0xA7
static uint8_t *stk;
static ucontext_t mainc, workc;
static uint8_t sk[SHRINCS_SECKEY_BYTES], pk[SHRINCS_PUBKEY_BYTES], seed[SHRINCS_SEED_BYTES], structure[2];
static uint8_t sig[SHRINCS_SIG_BYTES_MAX];
static const uint8_t MSG[] = "message", CTX[] = "ctx";
static size_t siglen, cachelen;
static uint8_t *cache;
static uint64_t ctr;
static int op, rc, found, harness_errors;

enum {
    OP_KEYGEN, OP_SIGN, OP_SIGN_CACHED, OP_SIGN_STATELESS, OP_CACHE_BUILD, OP_VERIFY,
    OP_TOP_BUILD, OP_SIGN_TOP, OP_MID_BUILD, OP_MID_CHECK, OP_SIGN_MID
};
static uint8_t top[SHRINCS_TOP_CACHE_BYTES];
static uint8_t *mid;
static uint32_t mid_tree;

static uint32_t stateless_mid_tree(const uint8_t R[16])
{
    uint8_t hdr[2] = {0, 3}, inner[32], d[32], z[4] = {0};
    shr_sha256_ctx c;
    shr_sha256_init(&c);
    shr_sha256_update(&c, R, 16);
    shr_sha256_update(&c, pk, 16);
    shr_sha256_update(&c, pk + 16, 16);
    shr_sha256_update(&c, hdr, 2);
    shr_sha256_update(&c, CTX, 3);
    shr_sha256_update(&c, pk + 32, 16);
    shr_sha256_update(&c, MSG, 7);
    shr_sha256_final(&c, inner);
    shr_sha256_init(&c);
    shr_sha256_update(&c, R, 16);
    shr_sha256_update(&c, pk, 16);
    shr_sha256_update(&c, inner, 32);
    shr_sha256_update(&c, z, 4);
    shr_sha256_final(&c, d);
    uint64_t tree = 0;
    for (int i = 0; i < 5; i++) tree = (tree << 8) | d[17 + i];
    tree &= (1ull << 36) - 1;
    return (uint32_t)(tree >> 27);
}

static void work(void)
{
    switch (op) {
    case OP_KEYGEN: rc = shrincs_keygen(sk, pk, seed, structure); break;
    case OP_SIGN: rc = shrincs_sign(sig, &siglen, MSG, 7, CTX, 3, sk, &ctr, NULL); break;
    case OP_SIGN_CACHED: rc = shrincs_sign_cached(sig, &siglen, MSG, 7, CTX, 3, sk, &ctr, NULL, cache, cachelen); break;
    case OP_SIGN_STATELESS: rc = shrincs_sign(sig, &siglen, MSG, 7, CTX, 3, sk, NULL, NULL); break;
    case OP_CACHE_BUILD: rc = shrincs_cache_build(cache, cachelen, sk); break;
    case OP_TOP_BUILD: rc = shrincs_top_cache_build(top, sk); break;
    case OP_SIGN_TOP: rc = shrincs_sign_caches(sig, &siglen, MSG, 7, CTX, 3, sk, NULL, NULL, NULL, 0, top); break;
    case OP_MID_BUILD: rc = shrincs_mid_cache_build(mid, sk, mid_tree, 1); break;
    case OP_MID_CHECK: rc = shrincs_mid_cache_check(mid, sk, top, mid_tree, 1) == 1 ? 0 : -1; break;
    case OP_SIGN_MID:
        shrincs_set_mid_cache(mid);
        rc = shrincs_sign_caches(sig, &siglen, MSG, 7, CTX, 3, sk, NULL, NULL, NULL, 0, top);
        shrincs_set_mid_cache(NULL);
        break;
    default: rc = shrincs_verify(MSG, 7, sig, siglen, CTX, 3, pk) == 1 ? 0 : -1; break;
    }
}

static size_t run(int o)
{
    size_t unused = 0;
    op = o;
    memset(stk, FILL, STK);
    getcontext(&workc);
    workc.uc_stack.ss_sp = stk;
    workc.uc_stack.ss_size = STK;
    workc.uc_link = &mainc;
    makecontext(&workc, work, 0);
    swapcontext(&mainc, &workc);
    while (unused < STK && stk[unused] == FILL) unused++;
    return STK - unused;                          /* the stack grows downwards: the used part is at the end */
}

static int find(const uint8_t *pat, size_t n, size_t used, const char *what, const char *form)
{
    int c = 0;
    size_t first = 0;
    for (size_t i = STK - used; i + n <= STK; i++)
        if (stk[i] == pat[0] && !memcmp(stk + i, pat, n)) { if (!c) first = i; c++; }
    if (c) printf("    FOUND %s (%s) x%d, first %zu bytes below the stack top\n", what, form, c, STK - first);
    return c;
}

static int find_secret(const uint8_t s[16], size_t used, const char *what)
{
    static const char *const SHIFT[4] = {"schedule words, shift 0", "schedule words, shift 1",
                                         "schedule words, shift 2", "schedule words, shift 3"};
    int c = find(s, 16, used, what, "16 bytes");
    if (!c) c += find(s, 8, used, what, "first 8 bytes") + find(s + 8, 8, used, what, "last 8 bytes");
    for (int sh = 0; sh < 4; sh++) {
        uint8_t p[12];
        for (int g = 0; g < 3; g++)
            for (int b = 0; b < 4; b++) p[4 * g + b] = s[sh + 4 * g + 3 - b];
        c += find(p, 12, used, what, SHIFT[sh]);
    }
    return c;
}

/* tweaked hash of the specification: sha256(pk_seed || zeros(48) || address(22) || m)[:16] */
static void thash(uint8_t out[16], uint8_t height, uint64_t index, uint8_t type, uint32_t w1, uint32_t w2, uint32_t w3,
                  const uint8_t m[16])
{
    uint8_t buf[64 + 22 + 16] = {0}, h[32];
    const uint32_t w[3] = {w1, w2, w3};
    memcpy(buf, sk + 32, 16);
    buf[64] = height;
    for (int i = 0; i < 8; i++) buf[65 + i] = (uint8_t)(index >> (56 - 8 * i));
    buf[73] = type;
    for (int j = 0; j < 3; j++)
        for (int i = 0; i < 4; i++) buf[74 + 4 * j + i] = (uint8_t)(w[j] >> (24 - 8 * i));
    memcpy(buf + 86, m, 16);
    shr_sha256(h, buf, sizeof buf);
    memcpy(out, h, 16);
}

/* every WOTS+C chain value of the signed leaf below the one in the signature */
static int find_chain_secrets(size_t used)
{
    uint8_t height = sig[0];
    unsigned depth = 255u - height, bits = depth < 64 ? depth : 64;
    size_t isz = (bits + 7) / 8;
    uint64_t index = 0;
    const uint8_t *chains = sig + 1 + 16 + isz + 2;
    int hits = 0, values = 0;
    for (size_t i = 0; i < isz; i++) index = index << 8 | sig[17 + i];
    for (uint32_t ch = 0; ch < 32; ch++) {
        uint8_t v[16];
        unsigned pos = 0;
        thash(v, height, index, 21, ((uint32_t)structure[0] << 24) + ((uint32_t)structure[1] << 16), ch, 0, sk);
        while (pos < 16 && memcmp(v, chains + 16 * ch, 16)) {
            char what[64];
            snprintf(what, sizeof what, "WOTS+C chain %u, position %u", (unsigned)ch, pos);
            hits += find_secret(v, used, what) != 0;
            values++;
            thash(v, height, index, 16, 0, ch, pos, v);
            pos++;
        }
        if (pos == 16) {
            printf("    HARNESS ERROR: chain %u does not lead to the signature\n", (unsigned)ch);
            harness_errors++;
        }
    }
    printf("    %d of %d secret chain values of the leaf found\n", hits, values);   /* 240: the constant sum */
    return hits;
}

static void scan(const char *title, size_t used, int stateful_signature)
{
    uint8_t x[16], kmac[32];
    shr_sha256_ctx mc;
    int c = 0;
    printf("  %-34s stack used %5zu bytes\n", title, used);
    if (rc) { printf("    HARNESS ERROR: call failed (%d)\n", rc); harness_errors++; }
    c += find_secret(sk, used, "sk_seed");
    c += find_secret(sk + 16, used, "sk_prf");
    for (int i = 0; i < 16; i++) x[i] = sk[16 + i] ^ 0x36;
    c += find_secret(x, used, "sk_prf xor ipad");
    for (int i = 0; i < 16; i++) x[i] = sk[16 + i] ^ 0x5c;
    c += find_secret(x, used, "sk_prf xor opad");
    shr_sha256_init(&mc);
    shr_sha256_update(&mc, (const uint8_t *)"SHRINCS-MID-CACHE-KEY-V1", 24);
    shr_sha256_update(&mc, sk, 16);
    shr_sha256_update(&mc, sk + 32, 16);
    shr_sha256_final(&mc, kmac);
    c += find_secret(kmac, used, "mid kmac[0..15]");
    c += find_secret(kmac + 16, used, "mid kmac[16..31]");
    for (int i = 0; i < 16; i++) x[i] = kmac[i] ^ 0x36;
    c += find_secret(x, used, "mid kmac[0..15] xor ipad");
    for (int i = 0; i < 16; i++) x[i] = kmac[16 + i] ^ 0x36;
    c += find_secret(x, used, "mid kmac[16..31] xor ipad");
    for (int i = 0; i < 16; i++) x[i] = kmac[i] ^ 0x5c;
    c += find_secret(x, used, "mid kmac[0..15] xor opad");
    for (int i = 0; i < 16; i++) x[i] = kmac[16 + i] ^ 0x5c;
    c += find_secret(x, used, "mid kmac[16..31] xor opad");
    if (stateful_signature) c += find_chain_secrets(used);
    found += c;
}

int main(void)
{
    static const uint8_t ST[][2] = {{0, 15}, {1, 4}};
    stk = malloc(STK);
    if (!stk) return 2;
    for (size_t s = 0; s < sizeof ST / sizeof ST[0]; s++) {
        uint8_t h[32];
        memcpy(structure, ST[s], 2);
        shr_sha256(h, (const uint8_t *)"residue-a", 9); memcpy(seed, h, 32);
        shr_sha256(h, (const uint8_t *)"residue-b", 9); memcpy(seed + 32, h, 16);
        cachelen = shrincs_cache_bytes(structure);
        cache = malloc(cachelen);
        if (!cache) return 2;
        printf(" structure %u/%u\n", structure[0], structure[1]);
        scan("keygen", run(OP_KEYGEN), 0);
        for (ctr = 0; ctr < 4; ctr++) scan("sign (stateful, path recomputed)", run(OP_SIGN), 1);
        scan("cache_build", run(OP_CACHE_BUILD), 0);
        for (ctr = 0; ctr < 4; ctr++) scan("sign (stateful, node cache)", run(OP_SIGN_CACHED), 1);
        scan("verify", run(OP_VERIFY), 0);
        if (s == 0) {
            scan("sign (stateless)", run(OP_SIGN_STATELESS), 0);
            scan("top_cache_build", run(OP_TOP_BUILD), 0);
            scan("sign (stateless, top tree cache)", run(OP_SIGN_TOP), 0);
            mid = calloc(1, SHRINCS_MID_CACHE_BYTES);
            if (!mid) return 2;
            mid_tree = stateless_mid_tree(sig + 1);
            scan("mid_cache_build (1 tree)", run(OP_MID_BUILD), 0);
            scan("mid_cache_check (1 tree)", run(OP_MID_CHECK), 0);
            scan("sign (stateless, top+mid cache)", run(OP_SIGN_MID), 0);
            free(mid);
            mid = NULL;
        }
        free(cache);
    }
    printf(" result: %d findings, %d harness errors\n", found, harness_errors);
    return harness_errors ? 2 : found ? 1 : 0;
}

/* Line-based test driver for the SHRINCS C implementation (used by test/test_shrincs.py).
 * One command per line on stdin, hex arguments, "-" for an empty or absent value:
 *   sha256 <data>                                   -> digest
 *   keygen <seed48> <structure2>                    -> seckey pubkey
 *   sign <seckey> <msg> <ctx> <opt_rand|-> <ctr|->  -> signature
 *   verify <pubkey> <msg> <ctx> <sig>               -> 1 or 0
 *   cost <seckey> <ctr|->                           -> compressions for one sign of "cost" and one verify
 *   signc <seckey> <msg> <ctx> <opt_rand|-> <ctr|-> -> signature, signed with a freshly built node cache
 *   cachecheck <seckey> <flip>                      -> "1 0": cache valid, and invalid after flipping byte flip%len
 *   costc <seckey> <ctr>                            -> compressions: build cache, sign with it, verify
 *   signnull <seckey> <ctr|->                       -> signature of the empty message with an empty ctx, both passed
 *                                                      as NULL pointers, and the verify result (also with NULL)
 *   signc0 <seckey> <ctr>                           -> signs with a cache pointer that is not NULL but has length 0;
 *                                                      the library must refuse: "ERR -4"
 *   signt <seckey> <msg> <ctx> <opt_rand|-> <ctr|-> -> signature, signed with a freshly built and checked top tree
 *                                                      cache (it matters on the stateless path only)
 *   topcheck <seckey> <flip>                        -> "1 0": top tree cache valid, invalid after one flipped byte
 *   topbad <seckey> <x>                             -> stateless sign with a top tree cache whose every byte is xored
 *                                                      with x: check result, verify result, and 1 if all bytes
 *                                                      before the top layer's path equal the signature without cache
 *   costt <seckey>                                  -> compressions: build the top tree cache, stateless sign with it,
 *                                                      verify
 *   signchk <seckey> <msg> <ctx> <opt_rand|-> <ctr|-> -> signature from shrincs_sign_checked (no caches)
 *   signchkt <seckey> <msg> <ctx> <opt_rand|-> <ctr|-> -> the same with a freshly built top tree cache
 *   faultarm <n>                                    -> fault-test builds (SHRINCS_FAULT_TEST): corrupt the n-th
 *                                                      tweakable hash from now on (0: none), "1"; else "ERR nofault"
 *   faultcalls                                      -> tweakable hashes since the last faultarm
 *   faultgrind <n>                                  -> the same for the n-th WOTS+C grinding hash (separate count)
 *   faultgrindcalls                                 -> grinding hashes since the last faultgrind
 *   selftest                                        -> shrincs_hash_selftest: 1 or 0
 *   faultsha <0|1>                                  -> 1: install a short hash that is permanently wrong (the
 *                                                      software result with one bit flipped), 0: restore; "1"
 *   progress <-|0|n>                                -> progress callback off (-), counting only (0), or asking to
 *                                                      stop at its n-th call; "1"
 *   progcalls                                       -> callback calls since the last progress command
 *   parallel <0|1>                                  -> 1: install a test runner for shrincs_set_parallel that runs
 *                                                      the jobs in reverse order and every second one as if on
 *                                                      another core (no progress calls); 0: none; "1"
 *   sigzero <n>                                     -> 1 if the first n bytes of the signature buffer are zero
 *   topbuild <seckey>                               -> shrincs_top_cache_build: "<result> <1 if cache all zero>"
 *   midbuild <seckey>                               -> top tree cache and the whole middle cache for the key, then
 *                                                      shrincs_mid_cache_check over all trees: "<result> <1|0>"
 *   signm <seckey> <msg> <ctx> <opt_rand|-> <ctr|-> -> as signt, with the middle cache of midbuild installed
 *   midflip <offset>                                -> flips one byte at offset in every tree of the middle cache
 *                                                      and returns shrincs_mid_cache_check over all trees: "1|0"
 *   midrefold <offset>                              -> flips one byte at offset (< SHRINCS_TOP_CACHE_BYTES) in every
 *                                                      tree of the middle cache, recomputes internal nodes from the
 *                                                      leaves using only pk_seed, and returns shrincs_mid_cache_check
 *   midtoctou <seckey> <msg> <ctx> <opt_rand|->     -> mutates active layer-3 auth-path sibling after mid_tree_ok and
 *                                                      before xmss_sign reads mid_cache: "<rc> <len> <wiped> <hit> <l4>"
 *   midbuildtamper <seckey> <tree>                  -> mutates leaf 0 in external mid_cache mid-build (at half 1 start):
 *                                                      "<rc> <hit> <tag_ok> <raw_chk> <refold_chk>"
 *   nodebuild <seckey>                              -> shrincs_cache_build: "<result> <1 if cache all zero>"
 * Errors print "ERR <code>".
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#include "sha256.h"
#include "shrincs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXLINE (64 * 1024)

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Parses hex into out (cap bytes). Returns length, or -1 on error. "-" is empty. */
static long unhex(uint8_t *out, size_t cap, const char *s)
{
    size_t n = strlen(s);
    if (strcmp(s, "-") == 0) return 0;
    if (n % 2 || n / 2 > cap) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        int h = hexval(s[2 * i]), l = hexval(s[2 * i + 1]);
        if (h < 0 || l < 0) return -1;
        out[i] = (uint8_t)(h << 4 | l);
    }
    return (long)(n / 2);
}

static void puthex(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

/* A permanently defective short hash: the software result with the lowest bit of the first byte flipped. */
static void mid16_defective(uint8_t out[16], const uint32_t mid[8], const uint8_t blk[64])
{
    uint32_t h[8];
    memcpy(h, mid, sizeof h);
    shr_sha256_compress_sw(h, blk);
    for (int i = 0; i < 4; i++) {
        out[4 * i] = (uint8_t)(h[i] >> 24); out[4 * i + 1] = (uint8_t)(h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(h[i] >> 8); out[4 * i + 3] = (uint8_t)h[i];
    }
    out[0] ^= 1;
}

static unsigned long prog_calls, prog_stop;

/* Test runner for shrincs_set_parallel: reverse order, odd jobs as if on another core. */
static void reverse_runner(shrincs_job_fn job, void *ctx, uint32_t count)
{
    for (uint32_t i = count; i-- > 0;) job(ctx, i, (i & 1) == 0);
}

static int progress_cb(void *user)
{
    (void)user;
    return ++prog_calls == prog_stop;
}

static int all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

static void refold_mid_tree(uint8_t *tc, const uint8_t pk_seed[16], uint32_t t)
{
    uint8_t blk[64] = {0}, adrs[22], d[32];
    shr_sha256_ctx midstate;
    memcpy(blk, pk_seed, 16);
    shr_sha256_init(&midstate);
    shr_sha256_update(&midstate, blk, 64);
    for (unsigned h = 1; h < 9; h++) {
        uint32_t cnt = 1u << (9 - h);
        size_t ch_base = ((size_t)1 << (9 - (h - 1))) - 2;
        size_t pa_base = ((size_t)1 << (9 - h)) - 2;
        for (uint32_t i = 0; i < cnt; i++) {
            shr_sha256_ctx ctx = midstate;
            memset(adrs, 0, sizeof adrs);
            adrs[0] = 3;
            adrs[5] = (uint8_t)(t >> 24);
            adrs[6] = (uint8_t)(t >> 16);
            adrs[7] = (uint8_t)(t >> 8);
            adrs[8] = (uint8_t)t;
            adrs[9] = 2;
            adrs[17] = (uint8_t)h;
            adrs[18] = (uint8_t)(i >> 24);
            adrs[19] = (uint8_t)(i >> 16);
            adrs[20] = (uint8_t)(i >> 8);
            adrs[21] = (uint8_t)i;
            shr_sha256_update(&ctx, adrs, sizeof adrs);
            shr_sha256_update(&ctx, tc + 16 * (ch_base + 2 * (size_t)i), 32);
            shr_sha256_final(&ctx, d);
            memcpy(tc + 16 * (pa_base + i), d, 16);
        }
    }
}

static uint8_t *mid_hook_byte;
static uint32_t mid_hook_tree, mid_hook_kp;
static int mid_hook_armed, mid_hook_hit, mid_hook_l4_calls;
static uint8_t mid_hook_xor;

static void mid_tamper_compress(uint32_t h[8], const uint8_t blk[64])
{
    /* Match a 102-byte tweaked PRF block (64-byte pk_seed block + 22-byte ADRS + 16-byte sk_seed -> bit len 816). */
    if (blk[9] == 5 && blk[38] == 0x80 && blk[62] == 0x03 && blk[63] == 0x30) {
        if (blk[0] == 4 && blk[1] == 0 && blk[2] == 0 && blk[3] == 0 && blk[4] == 0 &&
            blk[5] == 0 && blk[6] == 0 && blk[7] == 0 && blk[8] == 0) {
            mid_hook_l4_calls++;
        }
        if (mid_hook_armed && !mid_hook_hit && blk[0] == 3 &&
            blk[1] == 0 && blk[2] == 0 && blk[3] == 0 && blk[4] == 0) {
            uint32_t tr = ((uint32_t)blk[5] << 24) | ((uint32_t)blk[6] << 16) |
                          ((uint32_t)blk[7] << 8) | blk[8];
            uint32_t kp = ((uint32_t)blk[10] << 24) | ((uint32_t)blk[11] << 16) |
                          ((uint32_t)blk[12] << 8) | blk[13];
            if (tr == mid_hook_tree && kp == mid_hook_kp) {
                *mid_hook_byte ^= mid_hook_xor;
                mid_hook_hit = 1;
            }
        }
    }
    shr_sha256_compress_sw(h, blk);
}

static void slh_tree_leaf_for(uint32_t *tree3, uint32_t *leaf3, const uint8_t R[16],
                              const uint8_t pk[SHRINCS_PUBKEY_BYTES],
                              const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen)
{
    uint8_t hdr[2] = {0, (uint8_t)ctxlen}, inner[32], dd[32], z[4] = {0};
    shr_sha256_ctx sc;
    shr_sha256_init(&sc);
    shr_sha256_update(&sc, R, 16);
    shr_sha256_update(&sc, pk, 16);
    shr_sha256_update(&sc, pk + 16, 16);
    shr_sha256_update(&sc, hdr, 2);
    shr_sha256_update(&sc, ctx, ctxlen);
    shr_sha256_update(&sc, pk + 32, 16);
    shr_sha256_update(&sc, msg, msglen);
    shr_sha256_final(&sc, inner);
    shr_sha256_init(&sc);
    shr_sha256_update(&sc, R, 16);
    shr_sha256_update(&sc, pk, 16);
    shr_sha256_update(&sc, inner, 32);
    shr_sha256_update(&sc, z, 4);
    shr_sha256_final(&sc, dd);
    uint64_t tr = 0;
    for (int i = 0; i < 5; i++) tr = (tr << 8) | dd[17 + i];
    tr &= (1ull << 36) - 1;
    *tree3 = (uint32_t)(tr >> 27);
    *leaf3 = (uint32_t)((tr >> 18) & 511u);
}

static char line[MAXLINE];
static uint8_t a[MAXLINE / 2], b[MAXLINE / 2], c[MAXLINE / 2], d[MAXLINE / 2], sig[SHRINCS_SIG_BYTES_MAX];
static uint8_t top[SHRINCS_TOP_CACHE_BYTES];
static uint8_t *mid, mid_key[SHRINCS_SECKEY_BYTES];     /* middle cache (malloc, about 8.4 MB) and its key */

int main(void)
{
    /* Flush before every read: the branches that print an error leave the loop body early with continue, and on
     * Windows _IOLBF means full buffering, so a driver waiting for the error line would block. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fflush(stdout) == 0 && fgets(line, sizeof line, stdin)) {
        char *tok[6] = {0};
        int nt = 0;
        for (char *t = strtok(line, " \t\r\n"); t && nt < 6; t = strtok(NULL, " \t\r\n")) tok[nt++] = t;
        if (nt == 0) continue;

        if (!strcmp(tok[0], "sha256") && nt == 2) {
            long n = unhex(a, sizeof a, tok[1]);
            uint8_t h[32];
            if (n < 0) { puts("ERR arg"); continue; }
            shr_sha256(h, a, (size_t)n);
            puthex(h, 32); putchar('\n');
        } else if (!strcmp(tok[0], "keygen") && nt == 3) {
            uint8_t sk[SHRINCS_SECKEY_BYTES], pk[SHRINCS_PUBKEY_BYTES];
            if (unhex(a, sizeof a, tok[1]) != 48 || unhex(b, sizeof b, tok[2]) != 2) { puts("ERR arg"); continue; }
            int r = shrincs_keygen(sk, pk, a, b);
            if (r) { printf("ERR %d\n", r); continue; }
            puthex(sk, sizeof sk); putchar(' '); puthex(pk, sizeof pk); putchar('\n');
        } else if (!strcmp(tok[0], "sign") && nt == 6) {
            long nm, nc, nr;
            size_t sl = 0;
            uint64_t ctr = 0;
            int have_ctr = strcmp(tok[5], "-") != 0;
            if (have_ctr) ctr = strtoull(tok[5], NULL, 10);
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES || (nm = unhex(b, sizeof b, tok[2])) < 0 ||
                (nc = unhex(c, sizeof c, tok[3])) < 0 || (nr = unhex(d, sizeof d, tok[4])) < 0 ||
                (nr != 0 && nr != 16)) { puts("ERR arg"); continue; }
            int r = shrincs_sign(sig, &sl, b, (size_t)nm, c, (size_t)nc, a, have_ctr ? &ctr : NULL, nr ? d : NULL);
            if (r) { printf("ERR %d\n", r); continue; }
            puthex(sig, sl); putchar('\n');
        } else if ((!strcmp(tok[0], "signchk") || !strcmp(tok[0], "signchkt")) && nt == 6) {
            long nm, nc, nr;
            size_t sl = 0;
            uint64_t ctr = 0;
            int have_ctr = strcmp(tok[5], "-") != 0, with_top = !strcmp(tok[0], "signchkt");
            if (have_ctr) ctr = strtoull(tok[5], NULL, 10);
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES || (nm = unhex(b, sizeof b, tok[2])) < 0 ||
                (nc = unhex(c, sizeof c, tok[3])) < 0 || (nr = unhex(d, sizeof d, tok[4])) < 0 ||
                (nr != 0 && nr != 16)) { puts("ERR arg"); continue; }
            if (with_top && shrincs_top_cache_build(top, a)) { puts("ERR build"); continue; }
            int r = shrincs_sign_checked(sig, &sl, b, (size_t)nm, c, (size_t)nc, a, have_ctr ? &ctr : NULL,
                                         nr ? d : NULL, NULL, 0, with_top ? top : NULL);
            if (r) { printf("ERR %d\n", r); continue; }
            puthex(sig, sl); putchar('\n');
        } else if (!strcmp(tok[0], "faultarm") && nt == 2) {
#ifdef SHRINCS_FAULT_TEST
            shrincs_fault_arm(strtoul(tok[1], NULL, 10));
            puts("1");
#else
            puts("ERR nofault");
#endif
        } else if (!strcmp(tok[0], "faultcalls") && nt == 1) {
#ifdef SHRINCS_FAULT_TEST
            printf("%lu\n", shrincs_fault_calls());
#else
            puts("ERR nofault");
#endif
        } else if (!strcmp(tok[0], "faultgrind") && nt == 2) {
#ifdef SHRINCS_FAULT_TEST
            shrincs_fault_arm_grind(strtoul(tok[1], NULL, 10));
            puts("1");
#else
            puts("ERR nofault");
#endif
        } else if (!strcmp(tok[0], "faultgrindcalls") && nt == 1) {
#ifdef SHRINCS_FAULT_TEST
            printf("%lu\n", shrincs_fault_grind_calls());
#else
            puts("ERR nofault");
#endif
        } else if (!strcmp(tok[0], "progress") && nt == 2) {
            prog_calls = 0;
            prog_stop = strcmp(tok[1], "-") ? strtoul(tok[1], NULL, 10) : 0;
            shrincs_set_progress(strcmp(tok[1], "-") ? progress_cb : NULL, NULL);
            puts("1");
        } else if (!strcmp(tok[0], "parallel") && nt == 2) {
            shrincs_set_parallel(strcmp(tok[1], "0") ? reverse_runner : NULL);
            puts("1");
        } else if (!strcmp(tok[0], "progcalls") && nt == 1) {
            printf("%lu\n", prog_calls);
        } else if (!strcmp(tok[0], "sigzero") && nt == 2) {
            unsigned long n = strtoul(tok[1], NULL, 10);
            printf("%d\n", n <= sizeof sig && all_zero(sig, n));
        } else if (!strcmp(tok[0], "midbuild") && nt == 2) {
            uint8_t pk[SHRINCS_PUBKEY_BYTES];
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES) { puts("ERR arg"); continue; }
            if (!mid && !(mid = malloc(SHRINCS_MID_CACHE_BYTES))) { puts("ERR nomem"); continue; }
            memcpy(mid_key, a, sizeof mid_key);
            shrincs_pubkey_from_seckey(pk, a);
            int r = shrincs_top_cache_build(top, a);
            if (!r && !shrincs_top_cache_check(top, pk)) r = -8;
            if (!r) r = shrincs_mid_cache_build(mid, a, 0, SHRINCS_MID_TREES);
            printf("%d %d\n", r, r ? 0 : shrincs_mid_cache_check(mid, a, top, 0, SHRINCS_MID_TREES));
        } else if (!strcmp(tok[0], "midflip") && nt == 2) {
            unsigned long off = strtoul(tok[1], NULL, 10) % SHRINCS_MID_TREE_BYTES;
            if (!mid) { puts("ERR nomid"); continue; }
            for (size_t t = 0; t < SHRINCS_MID_TREES; t++) mid[t * SHRINCS_MID_TREE_BYTES + off] ^= 0x01;
            printf("%d\n", shrincs_mid_cache_check(mid, mid_key, top, 0, SHRINCS_MID_TREES));
        } else if (!strcmp(tok[0], "midrefold") && nt == 2) {
            unsigned long off = strtoul(tok[1], NULL, 10) % SHRINCS_TOP_CACHE_BYTES;
            if (!mid) { puts("ERR nomid"); continue; }
            for (uint32_t t = 0; t < SHRINCS_MID_TREES; t++) {
                uint8_t *tc = mid + (size_t)t * SHRINCS_MID_TREE_BYTES;
                tc[off] ^= 0x01;
                refold_mid_tree(tc, mid_key + 32, t);
            }
            printf("%d\n", shrincs_mid_cache_check(mid, mid_key, top, 0, SHRINCS_MID_TREES));
        } else if (!strcmp(tok[0], "midtoctou") && nt == 5) {
            long nm, nc, nr;
            size_t sl = 0;
            uint8_t pk[SHRINCS_PUBKEY_BYTES];
            uint32_t t3 = 0, l3 = 0;
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES || (nm = unhex(b, sizeof b, tok[2])) < 0 ||
                (nc = unhex(c, sizeof c, tok[3])) < 0 || (nr = unhex(d, sizeof d, tok[4])) < 0 ||
                (nr != 0 && nr != 16)) { puts("ERR arg"); continue; }
            if (!mid || memcmp(a, mid_key, sizeof mid_key)) { puts("ERR nomid"); continue; }
            shrincs_pubkey_from_seckey(pk, a);
            /* Baseline sign without mid_cache to get R and target (tree3, leaf3). */
            int r0 = shrincs_sign_caches(sig, &sl, b, (size_t)nm, c, (size_t)nc, a, NULL,
                                         nr ? d : NULL, NULL, 0, top);
            if (r0 != SHRINCS_OK) { printf("ERR %d\n", r0); continue; }
            slh_tree_leaf_for(&t3, &l3, sig + 1, pk, b, (size_t)nm, c, (size_t)nc);
            mid_hook_byte = &mid[(size_t)t3 * SHRINCS_MID_TREE_BYTES + 16 * (510u + (l3 ^ 1u))];
            mid_hook_tree = t3;
            mid_hook_kp = l3;
            mid_hook_xor = 0x01;
            mid_hook_armed = 1;
            mid_hook_hit = 0;
            mid_hook_l4_calls = 0;
            memset(sig, 0xaa, sizeof sig);
            sl = 999;
            shr_sha256_set_compress(mid_tamper_compress);
            shrincs_set_mid_cache(mid);
            int r = shrincs_sign_caches(sig, &sl, b, (size_t)nm, c, (size_t)nc, a, NULL,
                                        nr ? d : NULL, NULL, 0, top);
            shrincs_set_mid_cache(NULL);
            shr_sha256_set_compress(NULL);
            if (mid_hook_hit) *mid_hook_byte ^= mid_hook_xor;
            mid_hook_armed = 0;
            printf("%d %zu %d %d %d\n", r, sl, all_zero(sig, SHRINCS_SL_SIG_BYTES),
                   mid_hook_hit, mid_hook_l4_calls);
        } else if (!strcmp(tok[0], "midbuildtamper") && nt == 3) {
            unsigned long tval = strtoul(tok[2], NULL, 10);
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES || tval >= SHRINCS_MID_TREES) {
                puts("ERR arg"); continue;
            }
            if (!mid || memcmp(a, mid_key, sizeof mid_key)) { puts("ERR nomid"); continue; }
            uint32_t t = (uint32_t)tval;
            uint8_t *tmp = calloc(1, SHRINCS_MID_CACHE_BYTES);
            if (!tmp) { puts("ERR nomem"); continue; }
            uint8_t *tc = tmp + (size_t)t * SHRINCS_MID_TREE_BYTES;
            mid_hook_byte = &tc[16 * 510u];
            mid_hook_tree = t;
            mid_hook_kp = 256u;
            mid_hook_xor = 0x55;
            mid_hook_armed = 1;
            mid_hook_hit = 0;
            mid_hook_l4_calls = 0;
            shr_sha256_set_compress(mid_tamper_compress);
            int r = shrincs_mid_cache_build(tmp, a, t, 1);
            shr_sha256_set_compress(NULL);
            mid_hook_armed = 0;
            int tag_ok = memcmp(tc + SHRINCS_TOP_CACHE_BYTES,
                                mid + (size_t)t * SHRINCS_MID_TREE_BYTES + SHRINCS_TOP_CACHE_BYTES,
                                SHRINCS_MID_TREE_TAG_BYTES) == 0;
            int raw_chk = shrincs_mid_cache_check(tmp, a, top, t, 1);
            refold_mid_tree(tc, a + 32, t);
            int refold_chk = shrincs_mid_cache_check(tmp, a, top, t, 1);
            free(tmp);
            printf("%d %d %d %d %d\n", r, mid_hook_hit, tag_ok, raw_chk, refold_chk);
        } else if (!strcmp(tok[0], "signm") && nt == 6) {
            long nm, nc, nr;
            size_t sl = 0;
            uint64_t ctr = 0;
            int have_ctr = strcmp(tok[5], "-") != 0;
            if (have_ctr) ctr = strtoull(tok[5], NULL, 10);
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES || (nm = unhex(b, sizeof b, tok[2])) < 0 ||
                (nc = unhex(c, sizeof c, tok[3])) < 0 || (nr = unhex(d, sizeof d, tok[4])) < 0 ||
                (nr != 0 && nr != 16)) { puts("ERR arg"); continue; }
            if (!mid || memcmp(a, mid_key, sizeof mid_key)) { puts("ERR nomid"); continue; }
            shrincs_set_mid_cache(mid);
            int r = shrincs_sign_caches(sig, &sl, b, (size_t)nm, c, (size_t)nc, a, have_ctr ? &ctr : NULL,
                                        nr ? d : NULL, NULL, 0, top);
            shrincs_set_mid_cache(NULL);
            if (r) { printf("ERR %d\n", r); continue; }
            puthex(sig, sl); putchar('\n');
        } else if (!strcmp(tok[0], "topbuild") && nt == 2) {
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES) { puts("ERR arg"); continue; }
            memset(top, 0xa5, sizeof top);
            int r = shrincs_top_cache_build(top, a);
            printf("%d %d\n", r, all_zero(top, sizeof top));
        } else if (!strcmp(tok[0], "nodebuild") && nt == 2) {
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES) { puts("ERR arg"); continue; }
            size_t cl = shrincs_cache_bytes(a + 64);
            uint8_t *cache = cl ? malloc(cl) : NULL;
            if (!cache) { puts("ERR nocache"); continue; }
            memset(cache, 0xa5, cl);
            int r = shrincs_cache_build(cache, cl, a);
            printf("%d %d\n", r, all_zero(cache, cl));
            free(cache);
        } else if (!strcmp(tok[0], "selftest") && nt == 1) {
            printf("%d\n", shrincs_hash_selftest());
        } else if (!strcmp(tok[0], "faultsha") && nt == 2) {
            shr_sha256_set_mid16(strcmp(tok[1], "0") ? mid16_defective : NULL);
            puts("1");
        } else if (!strcmp(tok[0], "signc") && nt == 6) {
            long nm, nc, nr;
            size_t sl = 0, cl;
            uint64_t ctr = 0;
            int have_ctr = strcmp(tok[5], "-") != 0;
            if (have_ctr) ctr = strtoull(tok[5], NULL, 10);
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES || (nm = unhex(b, sizeof b, tok[2])) < 0 ||
                (nc = unhex(c, sizeof c, tok[3])) < 0 || (nr = unhex(d, sizeof d, tok[4])) < 0 ||
                (nr != 0 && nr != 16)) { puts("ERR arg"); continue; }
            cl = shrincs_cache_bytes(a + 64);
            uint8_t *cache = malloc(cl ? cl : 1), pk[SHRINCS_PUBKEY_BYTES];
            int r = cache ? shrincs_cache_build(cache, cl, a) : -9;
            shrincs_pubkey_from_seckey(pk, a);
            if (!r && !shrincs_cache_check(cache, cl, a + 64, pk)) r = -8;
            if (!r) r = shrincs_sign_cached(sig, &sl, b, (size_t)nm, c, (size_t)nc, a, have_ctr ? &ctr : NULL,
                                            nr ? d : NULL, cache, cl);
            free(cache);
            if (r) { printf("ERR %d\n", r); continue; }
            puthex(sig, sl); putchar('\n');
        } else if (!strcmp(tok[0], "cachecheck") && nt == 3) {
            uint8_t pk[SHRINCS_PUBKEY_BYTES];
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES) { puts("ERR arg"); continue; }
            size_t cl = shrincs_cache_bytes(a + 64);
            uint8_t *cache = malloc(cl ? cl : 1);
            if (!cache || shrincs_cache_build(cache, cl, a)) { puts("ERR build"); free(cache); continue; }
            shrincs_pubkey_from_seckey(pk, a);
            int ok1 = shrincs_cache_check(cache, cl, a + 64, pk);
            cache[strtoull(tok[2], NULL, 10) % cl] ^= 0x01;
            int ok2 = shrincs_cache_check(cache, cl, a + 64, pk);
            free(cache);
            printf("%d %d\n", ok1, ok2);
        } else if (!strcmp(tok[0], "costc") && nt == 3) {
            uint8_t pk[SHRINCS_PUBKEY_BYTES];
            static const uint8_t msg[] = "cost";
            size_t sl = 0;
            uint64_t ctr = strtoull(tok[2], NULL, 10), c0, c1, c2, c3;
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES) { puts("ERR arg"); continue; }
            size_t cl = shrincs_cache_bytes(a + 64);
            uint8_t *cache = malloc(cl ? cl : 1);
            shrincs_pubkey_from_seckey(pk, a);
            c0 = shr_sha256_compressions;
            int r = cache ? shrincs_cache_build(cache, cl, a) : -9;
            c1 = shr_sha256_compressions;
            if (!r) r = shrincs_sign_cached(sig, &sl, msg, 4, NULL, 0, a, &ctr, NULL, cache, cl);
            c2 = shr_sha256_compressions;
            int ok = !r && shrincs_verify(msg, 4, sig, sl, NULL, 0, pk);
            c3 = shr_sha256_compressions;
            free(cache);
            if (r || !ok) { printf("ERR %d %d\n", r, ok); continue; }
            printf("%zu %zu %llu %llu %llu\n", cl, sl, (unsigned long long)(c1 - c0), (unsigned long long)(c2 - c1),
                   (unsigned long long)(c3 - c2));
        } else if (!strcmp(tok[0], "signnull") && nt == 3) {
            uint8_t pk[SHRINCS_PUBKEY_BYTES];
            size_t sl = 0;
            uint64_t ctr = 0;
            int have_ctr = strcmp(tok[2], "-") != 0;
            if (have_ctr) ctr = strtoull(tok[2], NULL, 10);
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES) { puts("ERR arg"); continue; }
            shrincs_pubkey_from_seckey(pk, a);
            int r = shrincs_sign(sig, &sl, NULL, 0, NULL, 0, a, have_ctr ? &ctr : NULL, NULL);
            if (r) { printf("ERR %d\n", r); continue; }
            puthex(sig, sl);
            printf(" %d\n", shrincs_verify(NULL, 0, sig, sl, NULL, 0, pk));
        } else if (!strcmp(tok[0], "signc0") && nt == 3) {
            static const uint8_t msg[] = "zero";
            size_t sl = 0;
            uint64_t ctr = strtoull(tok[2], NULL, 10);
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES) { puts("ERR arg"); continue; }
            uint8_t *cache = malloc(1);              /* a valid pointer, but no cache behind it */
            int r = cache ? shrincs_sign_cached(sig, &sl, msg, 4, NULL, 0, a, &ctr, NULL, cache, 0) : -9;
            free(cache);
            if (r) printf("ERR %d\n", r); else puts("signed");
        } else if (!strcmp(tok[0], "signt") && nt == 6) {
            uint8_t pk[SHRINCS_PUBKEY_BYTES];
            long nm, nc, nr;
            size_t sl = 0;
            uint64_t ctr = 0;
            int have_ctr = strcmp(tok[5], "-") != 0;
            if (have_ctr) ctr = strtoull(tok[5], NULL, 10);
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES || (nm = unhex(b, sizeof b, tok[2])) < 0 ||
                (nc = unhex(c, sizeof c, tok[3])) < 0 || (nr = unhex(d, sizeof d, tok[4])) < 0 ||
                (nr != 0 && nr != 16)) { puts("ERR arg"); continue; }
            shrincs_pubkey_from_seckey(pk, a);
            int r = shrincs_top_cache_build(top, a);
            if (!r && !shrincs_top_cache_check(top, pk)) r = -8;
            if (!r) r = shrincs_sign_caches(sig, &sl, b, (size_t)nm, c, (size_t)nc, a, have_ctr ? &ctr : NULL,
                                            nr ? d : NULL, NULL, 0, top);
            if (r) { printf("ERR %d\n", r); continue; }
            puthex(sig, sl); putchar('\n');
        } else if (!strcmp(tok[0], "topcheck") && nt == 3) {
            uint8_t pk[SHRINCS_PUBKEY_BYTES];
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES) { puts("ERR arg"); continue; }
            if (shrincs_top_cache_build(top, a)) { puts("ERR build"); continue; }
            shrincs_pubkey_from_seckey(pk, a);
            int ok1 = shrincs_top_cache_check(top, pk);
            top[strtoull(tok[2], NULL, 10) % sizeof top] ^= 0x01;
            int ok2 = shrincs_top_cache_check(top, pk);
            printf("%d %d\n", ok1, ok2);
        } else if (!strcmp(tok[0], "topbad") && nt == 3) {
            static uint8_t ref[SHRINCS_SIG_BYTES_MAX];
            static const uint8_t msg[] = "bad";
            uint8_t pk[SHRINCS_PUBKEY_BYTES], x = (uint8_t)strtoul(tok[2], NULL, 10);
            size_t sl = 0, rl = 0, path = 9 * 16;        /* the top layer's authentication path ends the signature */
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES) { puts("ERR arg"); continue; }
            shrincs_pubkey_from_seckey(pk, a);
            if (shrincs_top_cache_build(top, a) || shrincs_sign(ref, &rl, msg, 3, NULL, 0, a, NULL, NULL)) {
                puts("ERR build"); continue;
            }
            for (size_t i = 0; i < sizeof top; i++) top[i] ^= x;
            int chk = shrincs_top_cache_check(top, pk);
            int r = shrincs_sign_caches(sig, &sl, msg, 3, NULL, 0, a, NULL, NULL, NULL, 0, top);
            if (r) { printf("ERR %d\n", r); continue; }
            printf("%d %d %d\n", chk, shrincs_verify(msg, 3, sig, sl, NULL, 0, pk),
                   sl == rl && !memcmp(sig, ref, sl - path));
        } else if (!strcmp(tok[0], "costt") && nt == 2) {
            uint8_t pk[SHRINCS_PUBKEY_BYTES];
            static const uint8_t msg[] = "cost";
            size_t sl = 0;
            uint64_t c0, c1, c2, c3;
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES) { puts("ERR arg"); continue; }
            shrincs_pubkey_from_seckey(pk, a);
            c0 = shr_sha256_compressions;
            int r = shrincs_top_cache_build(top, a);
            c1 = shr_sha256_compressions;
            if (!r) r = shrincs_sign_caches(sig, &sl, msg, 4, NULL, 0, a, NULL, NULL, NULL, 0, top);
            c2 = shr_sha256_compressions;
            int ok = !r && shrincs_verify(msg, 4, sig, sl, NULL, 0, pk);
            c3 = shr_sha256_compressions;
            if (r || !ok) { printf("ERR %d %d\n", r, ok); continue; }
            printf("%zu %llu %llu %llu\n", sl, (unsigned long long)(c1 - c0), (unsigned long long)(c2 - c1),
                   (unsigned long long)(c3 - c2));
        } else if (!strcmp(tok[0], "verify") && nt == 5) {
            long nm, nc, ns;
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_PUBKEY_BYTES || (nm = unhex(b, sizeof b, tok[2])) < 0 ||
                (nc = unhex(c, sizeof c, tok[3])) < 0 || (ns = unhex(d, sizeof d, tok[4])) < 0) {
                puts("ERR arg"); continue;
            }
            printf("%d\n", shrincs_verify(b, (size_t)nm, d, (size_t)ns, c, (size_t)nc, a));
        } else if (!strcmp(tok[0], "cost") && nt == 3) {
            uint8_t pk[SHRINCS_PUBKEY_BYTES];
            static const uint8_t msg[] = "cost";
            size_t sl = 0;
            uint64_t ctr = 0, c0, c1, c2;
            int have_ctr = strcmp(tok[2], "-") != 0;
            if (have_ctr) ctr = strtoull(tok[2], NULL, 10);
            if (unhex(a, sizeof a, tok[1]) != SHRINCS_SECKEY_BYTES) { puts("ERR arg"); continue; }
            shrincs_pubkey_from_seckey(pk, a);
            c0 = shr_sha256_compressions;
            int r = shrincs_sign(sig, &sl, msg, 4, NULL, 0, a, have_ctr ? &ctr : NULL, NULL);
            c1 = shr_sha256_compressions;
            int ok = shrincs_verify(msg, 4, sig, sl, NULL, 0, pk);
            c2 = shr_sha256_compressions;
            if (r || !ok) { printf("ERR %d %d\n", r, ok); continue; }
            printf("%zu %llu %llu\n", sl, (unsigned long long)(c1 - c0), (unsigned long long)(c2 - c1));
        } else {
            puts("ERR cmd");
        }
        fflush(stdout);
    }
    return 0;
}

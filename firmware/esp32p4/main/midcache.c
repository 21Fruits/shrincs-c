/*
 * Middle cache program of the shrincs-c test firmware (experiment, 2026-12-13): stateless signing with the top tree
 * cache plus the middle cache (shrincs_set_mid_cache: all 512 trees of the second-highest hypertree layer, about
 * 8.4 MB in PSRAM). Both cores and the SHA peripheral as in the dual build. Public test vector only.
 *
 * Output lines, all starting with "SHRINCS mc ":
 *   start      vector, cache size
 *   top        top tree cache built and checked, time
 *   build      middle cache built (all trees), time
 *   check      middle cache checked against the top tree cache (all trees), time
 *   sign       the vector signed with the top tree cache only and with both caches: equal to the reference, times
 *   repeat     RUNS random messages: time with the top tree cache only and with both caches (min/median/max), each
 *              signature verified and both signatures equal
 *   checked    shrincs_sign_checked (computes every signature twice) against the plain signature, without caches,
 *              with the top tree cache and with both caches: RUNS random messages, min/median/max, both equal and
 *              verified
 *   ratio      for several thresholds of the load split (sha_hw_set_slow_ratio): signing with both caches, RUNS
 *              random messages, median time
 *   corrupt    one byte flipped in every tree (a leaf, then an inner node): check fails, signing refused with
 *              SHRINCS_ERR_CACHE and the output wiped; flipped back, signing works again
 *   end        number of errors
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#if SHRINCS_FW_MIDCACHE
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_heap_caps.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sha256.h"
#include "sha_hw.h"
#include "shrincs.h"
#include "vectors.h"

#define RUNS 5
#define VECTOR "measure-u31-stateless"

static int errors;
static uint8_t sig[SHRINCS_SIG_BYTES_MAX], sig2[SHRINCS_SIG_BYTES_MAX];

static const char *ok(int b)
{
    if (!b) errors++;
    return b ? "ok" : "FAIL";
}

static void fill(void *p, size_t n)
{
    esp_fill_random(p, n);
}

static int cmp_i64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static int all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

static int64_t sign_timed(uint8_t *out, size_t *len, const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                          size_t ctxlen, const fw_sig_t *v, const uint8_t *top, const uint8_t *mid, int *r)
{
    shrincs_set_mid_cache(mid);
    int64_t t0 = esp_timer_get_time();
    *r = shrincs_sign_caches(out, len, msg, msglen, ctx, ctxlen, v->seckey, NULL, NULL, NULL, 0, top);
    int64_t t1 = esp_timer_get_time();
    shrincs_set_mid_cache(NULL);
    return t1 - t0;
}

void midcache_task(void *arg)
{
    (void)arg;
    const fw_sig_t *v = NULL;
    for (size_t i = 0; i < sizeof(FW_SIGS) / sizeof(FW_SIGS[0]); i++)
        if (!strcmp(FW_SIGS[i].name, VECTOR)) v = &FW_SIGS[i];
    uint8_t *top = heap_caps_malloc(SHRINCS_TOP_CACHE_BYTES, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    uint8_t *mid = heap_caps_malloc(SHRINCS_MID_CACHE_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    printf("SHRINCS mc start vector %s bytes %u top %s mid %s\n", VECTOR, (unsigned)SHRINCS_MID_CACHE_BYTES,
           top ? "ok" : "FAIL", mid ? "ok" : "FAIL");
    if (!v || !top || !mid) { printf("SHRINCS mc end errors 1\n"); vTaskDelete(NULL); }
    int st = sha_hw_selftest(fill, 16);
    printf("SHRINCS mc selftest %s\n", ok(st == 0));
    sha_hw_start();
    sha_hw_dual(1);

    int64_t t0 = esp_timer_get_time();
    int r = shrincs_top_cache_build(top, v->seckey);
    int topok = !r && shrincs_top_cache_check(top, v->pubkey);
    printf("SHRINCS mc top %s us %" PRId64 "\n", ok(topok), esp_timer_get_time() - t0);

    t0 = esp_timer_get_time();
    r = 0;
    for (uint32_t t = 0; t < SHRINCS_MID_TREES && !r; t += 64) r = shrincs_mid_cache_build(mid, v->seckey, t, 64);
    printf("SHRINCS mc build %s us %" PRId64 "\n", ok(!r), esp_timer_get_time() - t0);
    t0 = esp_timer_get_time();
    int chk = shrincs_mid_cache_check(mid, v->seckey, top, 0, SHRINCS_MID_TREES);
    printf("SHRINCS mc check %s us %" PRId64 "\n", ok(chk), esp_timer_get_time() - t0);

    /* the vector: top tree cache only, then both caches */
    uint8_t ref[32];
    size_t l1 = 0, l2 = 0;
    int r1, r2;
    int64_t u1 = sign_timed(sig, &l1, v->msg, v->msglen, v->ctx, v->ctxlen, v, top, NULL, &r1);
    int64_t u2 = sign_timed(sig2, &l2, v->msg, v->msglen, v->ctx, v->ctxlen, v, top, mid, &r2);
    shr_sha256(ref, sig2, l2);
    int same = !r1 && !r2 && l1 == v->siglen && l2 == v->siglen && !memcmp(ref, v->sig_sha256, 32) &&
               !memcmp(sig, sig2, l2);
    printf("SHRINCS mc sign value %s | top us %" PRId64 " | top+mid us %" PRId64 "\n", ok(same), u1, u2);

    /* random messages: deterministic signing, so both signatures must be equal */
    int64_t ta[RUNS], tb[RUNS];
    int good = 1;
    for (int i = 0; i < RUNS; i++) {
        uint8_t msg[32];
        fill(msg, sizeof msg);
        ta[i] = sign_timed(sig, &l1, msg, sizeof msg, NULL, 0, v, top, NULL, &r1);
        tb[i] = sign_timed(sig2, &l2, msg, sizeof msg, NULL, 0, v, top, mid, &r2);
        good &= !r1 && !r2 && l1 == l2 && !memcmp(sig, sig2, l2) &&
                shrincs_verify(msg, sizeof msg, sig2, l2, NULL, 0, v->pubkey);
    }
    qsort(ta, RUNS, sizeof ta[0], cmp_i64);
    qsort(tb, RUNS, sizeof tb[0], cmp_i64);
    printf("SHRINCS mc repeat value %s runs %d | top us %" PRId64 " %" PRId64 " %" PRId64 " | top+mid us %" PRId64
           " %" PRId64 " %" PRId64 "\n", ok(good), RUNS, ta[0], ta[RUNS / 2], ta[RUNS - 1], tb[0], tb[RUNS / 2],
           tb[RUNS - 1]);

    /* checked signing: the whole signature twice, released only if both agree */
    static const char *const modes[3] = {"none", "top", "top+mid"};
    for (int md = 0; md < 3; md++) {
        const uint8_t *tc = md ? top : NULL, *mc = md == 2 ? mid : NULL;
        int64_t tp[RUNS], tk[RUNS];
        int gk = 1;
        for (int i = 0; i < RUNS; i++) {
            uint8_t msg[32];
            size_t lk = 0;
            fill(msg, sizeof msg);
            tp[i] = sign_timed(sig, &l1, msg, sizeof msg, NULL, 0, v, tc, mc, &r1);
            shrincs_set_mid_cache(mc);
            int64_t c0 = esp_timer_get_time();
            int rk = shrincs_sign_checked(sig2, &lk, msg, sizeof msg, NULL, 0, v->seckey, NULL, NULL, NULL, 0, tc);
            tk[i] = esp_timer_get_time() - c0;
            shrincs_set_mid_cache(NULL);
            gk &= !r1 && !rk && l1 == lk && !memcmp(sig, sig2, lk) &&
                  shrincs_verify(msg, sizeof msg, sig2, lk, NULL, 0, v->pubkey);
        }
        qsort(tp, RUNS, sizeof tp[0], cmp_i64);
        qsort(tk, RUNS, sizeof tk[0], cmp_i64);
        printf("SHRINCS mc checked %s value %s runs %d | plain us %" PRId64 " | checked us %" PRId64 " %" PRId64
               " %" PRId64 "\n", modes[md], ok(gk), RUNS, tp[RUNS / 2], tk[0], tk[RUNS / 2], tk[RUNS - 1]);
    }

    /* load split between the cores */
    static const uint32_t ratios[] = {2, 3, 4, 5, 6, 8, 12};
    for (size_t q = 0; q < sizeof ratios / sizeof ratios[0]; q++) {
        sha_hw_set_slow_ratio(ratios[q]);
        int64_t tr[RUNS], tt[RUNS];
        int gr = 1;
        for (int i = 0; i < RUNS; i++) {
            uint8_t msg[32];
            fill(msg, sizeof msg);
            tt[i] = sign_timed(sig, &l1, msg, sizeof msg, NULL, 0, v, top, NULL, &r1);
            tr[i] = sign_timed(sig2, &l2, msg, sizeof msg, NULL, 0, v, top, mid, &r2);
            gr &= !r1 && !r2 && l1 == l2 && !memcmp(sig, sig2, l2) &&
                  shrincs_verify(msg, sizeof msg, sig2, l2, NULL, 0, v->pubkey);
        }
        qsort(tr, RUNS, sizeof tr[0], cmp_i64);
        qsort(tt, RUNS, sizeof tt[0], cmp_i64);
        printf("SHRINCS mc ratio %" PRIu32 " value %s | top us %" PRId64 " | top+mid us %" PRId64 "\n", ratios[q],
               ok(gr), tt[RUNS / 2], tr[RUNS / 2]);
    }
    sha_hw_set_slow_ratio(4);

    /* a flipped byte in every tree: a leaf (slot 1000), then an inner node (slot 0) */
    static const size_t offs[2] = {16 * 1000, 0};
    for (int k = 0; k < 2; k++) {
        for (size_t t = 0; t < SHRINCS_MID_TREES; t++) mid[t * SHRINCS_MID_TREE_BYTES + offs[k]] ^= 0x01;
        int c1 = shrincs_mid_cache_check(mid, v->seckey, top, 0, SHRINCS_MID_TREES);
        sign_timed(sig2, &l2, v->msg, v->msglen, v->ctx, v->ctxlen, v, top, mid, &r2);
        int refused = r2 == SHRINCS_ERR_CACHE && l2 == 0 && all_zero(sig2, SHRINCS_SL_SIG_BYTES);
        for (size_t t = 0; t < SHRINCS_MID_TREES; t++) mid[t * SHRINCS_MID_TREE_BYTES + offs[k]] ^= 0x01;
        sign_timed(sig2, &l2, v->msg, v->msglen, v->ctx, v->ctxlen, v, top, mid, &r2);
        shr_sha256(ref, sig2, l2);
        int back = !r2 && l2 == v->siglen && !memcmp(ref, v->sig_sha256, 32);
        printf("SHRINCS mc corrupt %s %s | check %d result %d\n", k ? "node" : "leaf", ok(!c1 && refused && back),
               c1, r2);
    }

    sha_hw_dual(0);
    sha_hw_stop();
    heap_caps_free(mid);
    heap_caps_free(top);
    printf("SHRINCS mc end errors %d\n", errors);
    vTaskDelete(NULL);
}
#endif

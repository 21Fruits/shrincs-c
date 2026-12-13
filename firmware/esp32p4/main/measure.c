/*
 * Measurement program of the shrincs-c test firmware (README.md in this folder): keygen, sign and verify on the
 * ESP32-P4, checked against the SHRINCS authors' reference values (vectors.h) and timed, once with software SHA-256
 * ("sw") and once with the SHA peripheral ("hw", sha_hw.c). All keys are public test vectors.
 *
 * Output lines, all starting with "SHRINCS " (evaluate_measure.py reads them):
 *   start      clock, compiler optimisation, number of keys, signatures and signatures with node cache
 *   selftest   hardware compression equal to software on random blocks
 *   keygen     per backend and key: keys equal to the reference, time, SHA-256 compressions
 *   sign       per backend and vector: signature equal to the reference (SHA-256 of it), own verify, a copy with one
 *              changed byte rejected, length, time and compressions of signing and verifying
 *   cache      per backend and stateful vector: node cache built and checked, signature with it equal to the
 *              reference, time and compressions of building it and of signing with it
 *   top        per backend and stateless vector: top tree cache built and checked, signature with it equal to the
 *              reference, time and compressions of building it and of signing with it
 *   repeat     per backend, vector and kind (sign, cached, topcached, verify): FW_REPEAT runs with random
 *              messages, each
 *              signature verified; time min/median/max in µs and compressions min/median/max. The vectors' keys are
 *              public test keys, so signing different messages on one leaf here is harmless; never do it with a
 *              real key.
 *   heap       peak heap of one stateless signature (the library itself allocates nothing)
 *   stack      bytes of this task's stack used
 *   end        number of errors
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_heap_caps.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include "sha256.h"
#include "sha_hw.h"
#include "shrincs.h"
#include "vectors.h"

#define STACK_BYTES (16 * 1024)       /* as created in main.c */
#define SELFTEST_BLOCKS 64
#define N_KEYS (sizeof(FW_KEYS) / sizeof(FW_KEYS[0]))
#define N_SIGS (sizeof(FW_SIGS) / sizeof(FW_SIGS[0]))
#if SHRINCS_FW_GENERIC
#define HASH_PATH "generic"           /* comparison build: streaming hash code, SHA core API */
#elif SHRINCS_FW_DUAL
#define HASH_PATH "one-block-dual"    /* hw runs: core 0 on the peripheral plus core 1 in software */
#else
#define HASH_PATH "one-block"         /* short hashes as one compression, direct register access */
#endif
#ifndef FW_REPEAT
#define FW_REPEAT 5                   /* runs per case with random messages; time depends on grinding and message */
#endif

#if defined(CONFIG_COMPILER_OPTIMIZATION_DEBUG)
#define OPT "-Og"
#elif defined(CONFIG_COMPILER_OPTIMIZATION_SIZE)
#define OPT "-Os"
#elif defined(CONFIG_COMPILER_OPTIMIZATION_PERF)
#define OPT "-O2"
#else
#define OPT "-O0"
#endif

static int errors;
static uint8_t sig[SHRINCS_SIG_BYTES_MAX], changed[SHRINCS_SIG_BYTES_MAX];
static uint8_t top[SHRINCS_TOP_CACHE_BYTES];       /* top tree cache of the key in use (stateless path) */

static const char *ok(int b)
{
    if (!b) errors++;
    return b ? "ok" : "FAIL";
}

static int equal_to_reference(const uint8_t *s, size_t len, const fw_sig_t *v)
{
    uint8_t h[32];
    if (len != v->siglen) return 0;
    shr_sha256(h, s, len);
    return !memcmp(h, v->sig_sha256, 32);
}

static void keygens(const char *be)
{
    for (size_t i = 0; i < N_KEYS; i++) {
        const fw_key_t *k = &FW_KEYS[i];
        uint8_t sk[SHRINCS_SECKEY_BYTES], pk[SHRINCS_PUBKEY_BYTES];
        uint64_t c0 = shr_sha256_compressions;
        int64_t t0 = esp_timer_get_time();
        int r = shrincs_keygen(sk, pk, k->seed, k->structure);
        int64_t t1 = esp_timer_get_time();
        uint64_t c1 = shr_sha256_compressions;
        printf("SHRINCS keygen %s %s value %s | us %" PRId64 " compressions %" PRIu64 "\n", be, k->name,
               ok(!r && !memcmp(sk, k->seckey, sizeof sk) && !memcmp(pk, k->pubkey, sizeof pk)), t1 - t0, c1 - c0);
        vTaskDelay(1);
    }
}

static void with_cache(const char *be, const fw_sig_t *v)
{
    size_t cl = shrincs_cache_bytes(v->seckey + 64), len = 0;
    uint8_t *cache = cl ? heap_caps_malloc(cl, MALLOC_CAP_8BIT) : NULL;
    uint64_t ctr = v->ctr;
    if (!cache) {
        printf("SHRINCS cache %s %s value %s | bytes %u build us 0 compressions 0 | sign us 0 compressions 0\n", be,
               v->name, ok(0), (unsigned)cl);
        return;
    }
    uint64_t c0 = shr_sha256_compressions;
    int64_t t0 = esp_timer_get_time();
    int r = shrincs_cache_build(cache, cl, v->seckey);
    int64_t t1 = esp_timer_get_time();
    uint64_t c1 = shr_sha256_compressions;
    if (!r && !shrincs_cache_check(cache, cl, v->seckey + 64, v->pubkey)) r = -1;
    int64_t t2 = esp_timer_get_time();
    uint64_t c2 = shr_sha256_compressions;
    if (!r) r = shrincs_sign_cached(sig, &len, v->msg, v->msglen, v->ctx, v->ctxlen, v->seckey, &ctr, NULL, cache, cl);
    int64_t t3 = esp_timer_get_time();
    uint64_t c3 = shr_sha256_compressions;
    heap_caps_free(cache);
    printf("SHRINCS cache %s %s value %s | bytes %u build us %" PRId64 " compressions %" PRIu64 " | sign us %" PRId64
           " compressions %" PRIu64 "\n", be, v->name, ok(!r && equal_to_reference(sig, len, v)), (unsigned)cl,
           t1 - t0, c1 - c0, t3 - t2, c3 - c2);
}

static int is_stateless(const fw_sig_t *v)
{
    return v->siglen == SHRINCS_SL_SIG_BYTES;
}

static void with_top(const char *be, const fw_sig_t *v)
{
    size_t len = 0;
    uint64_t ctr = v->ctr;
    uint64_t c0 = shr_sha256_compressions;
    int64_t t0 = esp_timer_get_time();
    int r = shrincs_top_cache_build(top, v->seckey);
    int64_t t1 = esp_timer_get_time();
    uint64_t c1 = shr_sha256_compressions;
    if (!r && !shrincs_top_cache_check(top, v->pubkey)) r = -1;
    int64_t t2 = esp_timer_get_time();
    uint64_t c2 = shr_sha256_compressions;
    if (!r) r = shrincs_sign_caches(sig, &len, v->msg, v->msglen, v->ctx, v->ctxlen, v->seckey,
                                    v->has_ctr ? &ctr : NULL, NULL, NULL, 0, top);
    int64_t t3 = esp_timer_get_time();
    uint64_t c3 = shr_sha256_compressions;
    printf("SHRINCS top %s %s value %s | bytes %u build us %" PRId64 " compressions %" PRIu64 " | sign us %" PRId64
           " compressions %" PRIu64 "\n", be, v->name, ok(!r && equal_to_reference(sig, len, v)),
           (unsigned)sizeof top, t1 - t0, c1 - c0, t3 - t2, c3 - c2);
}

static void signatures(const char *be)
{
    for (size_t i = 0; i < N_SIGS; i++) {
        const fw_sig_t *v = &FW_SIGS[i];
        size_t len = 0;
        uint64_t ctr = v->ctr;
        uint64_t c0 = shr_sha256_compressions;
        int64_t t0 = esp_timer_get_time();
        int r = shrincs_sign(sig, &len, v->msg, v->msglen, v->ctx, v->ctxlen, v->seckey, v->has_ctr ? &ctr : NULL, NULL);
        int64_t t1 = esp_timer_get_time();
        uint64_t c1 = shr_sha256_compressions;
        int good = !r && shrincs_verify(v->msg, v->msglen, sig, len, v->ctx, v->ctxlen, v->pubkey);
        int64_t t2 = esp_timer_get_time();
        uint64_t c2 = shr_sha256_compressions;
        memcpy(changed, sig, len);
        if (len) changed[len / 2] ^= 0x01;
        int rejected = len && !shrincs_verify(v->msg, v->msglen, changed, len, v->ctx, v->ctxlen, v->pubkey);
        printf("SHRINCS sign %s %s value %s verify %s reject %s | bytes %u us %" PRId64 " compressions %" PRIu64
               " | verify us %" PRId64 " compressions %" PRIu64 "\n",
               be, v->name, ok(!r && equal_to_reference(sig, len, v)), ok(good), ok(rejected), (unsigned)len, t1 - t0,
               c1 - c0, t2 - t1, c2 - c1);
        if (v->has_ctr) with_cache(be, v);
        if (is_stateless(v)) with_top(be, v);
        vTaskDelay(1);
    }
}

static int cmp64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static void spread(const char *be, const char *name, const char *kind, int64_t *us, int64_t *c, int runs, int bad)
{
    qsort(us, (size_t)runs, sizeof us[0], cmp64);
    qsort(c, (size_t)runs, sizeof c[0], cmp64);
    printf("SHRINCS repeat %s %s %s value %s runs %d | us %" PRId64 " %" PRId64 " %" PRId64 " | compressions %" PRId64
           " %" PRId64 " %" PRId64 "\n", be, name, kind, ok(!bad), runs, us[0], us[runs / 2], us[runs - 1], c[0],
           c[runs / 2], c[runs - 1]);
}

/* FW_REPEAT signatures per vector with random messages: signing (path recomputed or stateless), signing with the
 * node cache (stateful only) and verifying; every signature must verify. */
static void repeats(const char *be)
{
    static int64_t us[4][FW_REPEAT], c[4][FW_REPEAT];
    for (size_t i = 0; i < N_SIGS; i++) {
        const fw_sig_t *v = &FW_SIGS[i];
        size_t cl = v->has_ctr ? shrincs_cache_bytes(v->seckey + 64) : 0, len = 0;
        uint8_t *cache = cl ? heap_caps_malloc(cl, MALLOC_CAP_8BIT) : NULL;
        int bad = 0, sl = is_stateless(v);
        if (cache && (shrincs_cache_build(cache, cl, v->seckey) ||
                      !shrincs_cache_check(cache, cl, v->seckey + 64, v->pubkey))) bad = 1;
        if (sl && (shrincs_top_cache_build(top, v->seckey) || !shrincs_top_cache_check(top, v->pubkey))) bad = 1;
        for (int n = 0; n < FW_REPEAT; n++) {
            uint8_t msg[32];
            uint64_t ctr = v->ctr;
            esp_fill_random(msg, sizeof msg);
            uint64_t c0 = shr_sha256_compressions;
            int64_t t0 = esp_timer_get_time();
            int r = shrincs_sign(sig, &len, msg, sizeof msg, v->ctx, v->ctxlen, v->seckey, v->has_ctr ? &ctr : NULL,
                                 NULL);
            int64_t t1 = esp_timer_get_time();
            uint64_t c1 = shr_sha256_compressions;
            bad |= r || shrincs_verify(msg, sizeof msg, sig, len, v->ctx, v->ctxlen, v->pubkey) != 1;
            int64_t t2 = esp_timer_get_time();
            uint64_t c2 = shr_sha256_compressions;
            us[0][n] = t1 - t0; c[0][n] = (int64_t)(c1 - c0);
            us[2][n] = t2 - t1; c[2][n] = (int64_t)(c2 - c1);
            if (cache) {
                ctr = v->ctr;
                c0 = shr_sha256_compressions;
                t0 = esp_timer_get_time();
                r = shrincs_sign_cached(sig, &len, msg, sizeof msg, v->ctx, v->ctxlen, v->seckey, &ctr, NULL, cache,
                                        cl);
                t1 = esp_timer_get_time();
                c1 = shr_sha256_compressions;
                bad |= r || shrincs_verify(msg, sizeof msg, sig, len, v->ctx, v->ctxlen, v->pubkey) != 1;
                us[1][n] = t1 - t0; c[1][n] = (int64_t)(c1 - c0);
            }
            if (sl) {
                ctr = v->ctr;
                c0 = shr_sha256_compressions;
                t0 = esp_timer_get_time();
                r = shrincs_sign_caches(sig, &len, msg, sizeof msg, v->ctx, v->ctxlen, v->seckey,
                                        v->has_ctr ? &ctr : NULL, NULL, NULL, 0, top);
                t1 = esp_timer_get_time();
                c1 = shr_sha256_compressions;
                bad |= r || shrincs_verify(msg, sizeof msg, sig, len, v->ctx, v->ctxlen, v->pubkey) != 1;
                us[3][n] = t1 - t0; c[3][n] = (int64_t)(c1 - c0);
            }
            vTaskDelay(1);
        }
        if (v->has_ctr && !cache) bad = 1;
        spread(be, v->name, "sign", us[0], c[0], FW_REPEAT, bad);
        if (cache) spread(be, v->name, "cached", us[1], c[1], FW_REPEAT, bad);
        if (sl) spread(be, v->name, "topcached", us[3], c[3], FW_REPEAT, bad);
        spread(be, v->name, "verify", us[2], c[2], FW_REPEAT, bad);
        heap_caps_free(cache);
    }
}

static void heap_stateless(void)
{
    const fw_sig_t *v = NULL;
    size_t len = 0;
    for (size_t i = 0; i < N_SIGS && !v; i++)
        if (!FW_SIGS[i].has_ctr) v = &FW_SIGS[i];
    if (!v) { ok(0); return; }
    size_t fi = heap_caps_get_free_size(MALLOC_CAP_INTERNAL), fp = heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
    heap_caps_monitor_local_minimum_free_size_start();
    int r = shrincs_sign(sig, &len, v->msg, v->msglen, v->ctx, v->ctxlen, v->seckey, NULL, NULL);
    size_t pi = fi - heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL);
    size_t pp = fp - heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM);
    heap_caps_monitor_local_minimum_free_size_stop();
    ok(!r);
    printf("SHRINCS heap stateless_sign internal %u psram %u\n", (unsigned)pi, (unsigned)pp);
}

static void fill(void *p, size_t n)
{
    esp_fill_random(p, n);
}

void measure_task(void *arg)
{
    (void)arg;
    unsigned stateful = 0, stateless = 0;
    for (size_t i = 0; i < N_SIGS; i++) {
        stateful += FW_SIGS[i].has_ctr != 0;
        stateless += is_stateless(&FW_SIGS[i]);
    }
    printf("SHRINCS start cpu %d MHz opt %s keys %u signatures %u cached %u repeat %d top %u hash %s\n",
           CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ, OPT, (unsigned)N_KEYS, (unsigned)N_SIGS, stateful, FW_REPEAT, stateless,
           HASH_PATH);
    int mismatches = sha_hw_selftest(fill, SELFTEST_BLOCKS);
    printf("SHRINCS selftest hw %s blocks %d mismatches %d\n", ok(mismatches == 0), SELFTEST_BLOCKS, mismatches);

    keygens("sw");
    signatures("sw");
    repeats("sw");
    heap_stateless();
    sha_hw_start();
#if SHRINCS_FW_DUAL
    sha_hw_dual(1);
#endif
    keygens("hw");
    signatures("hw");
    repeats("hw");
#if SHRINCS_FW_DUAL
    sha_hw_dual(0);
#endif
    sha_hw_stop();

    printf("SHRINCS stack used %u of %u\n", (unsigned)(STACK_BYTES - uxTaskGetStackHighWaterMark(NULL)),
           (unsigned)STACK_BYTES);
    printf("SHRINCS end errors %d\n", errors);
    vTaskDelete(NULL);
}

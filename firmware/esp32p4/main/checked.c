/*
 * Checked-signing program of the shrincs-c test firmware (README.md in this folder, build with
 * -DSHRINCS_FW_MODE=checked): what shrincs_sign_checked (sign twice, compare) costs on the ESP32-P4 against
 * shrincs_sign_caches, whether it returns the same signature, and whether the two computations could run on the
 * P4's two cores at once. Test keys only (vectors.h).
 *
 * Part 1, the library as it is:
 *   hash selftest  shrincs_hash_selftest with the SHA peripheral hook installed and with software: result and time
 *   checked        per run a random message and a random opt_rand; plain and checked signature with the same inputs
 *                  must be byte-identical, and both must verify. Cases, FW_REPEAT runs each: measure-u31-stateless
 *                  without and with the top tree cache, measure-u31-leaf0 stateful with the node cache.
 * Part 2, an experiment in this program only (the library is not changed): two computations of the same signature
 * (shrincs_sign_caches, same inputs) on the two cores, compared afterwards, as a parallel form of the check.
 *   The library's hash hooks are global, so this program installs its own: every access to the SHA peripheral
 *   runs under one spinlock, with one shadow of what the message registers hold (sha_hw.c's hook keeps that state
 *   in plain globals and must not be called from two cores). The library's compression counter is a plain global
 *   too; it is not read in this part.
 *   seq   both computations one after the other on core 0, with the locked hook (the price of the lock alone)
 *   A     both at once, core 0 and core 1, both on the SHA peripheral (they take turns per hash)
 *   B     both at once, core 0 on the SHA peripheral, core 1 with software SHA-256 (two different implementations)
 *   Per run all six results (seq, A, B) must be byte-identical and the first must verify.
 *
 * Output lines, all starting with "SHRINCS ck ":
 *   start     clock, compiler optimisation, runs, hash path
 *   selftest  hardware compression equal to software (sha_hw.c)
 *   hashtest  shrincs_hash_selftest: backend, result, µs per call (mean over HASHTEST_CALLS calls)
 *   time      backend or variant, case, function: µs min / median / max over the runs, and whether every run was
 *             correct
 *   end       number of errors
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#if SHRINCS_FW_CHECKED
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_cpu.h"
#include "esp_heap_caps.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hal/sha_ll.h"
#include "sdkconfig.h"
#include "sha256.h"
#include "sha_hw.h"
#include "shrincs.h"
#include "vectors.h"

#define STACK_BYTES (16 * 1024)       /* as created in main.c */
#define N_SIGS (sizeof(FW_SIGS) / sizeof(FW_SIGS[0]))
#define HASHTEST_CALLS 1000
#ifndef FW_REPEAT
#define FW_REPEAT 5
#endif
#if SHRINCS_FW_GENERIC
#define HASH_PATH "generic"
#else
#define HASH_PATH "one-block"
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
static uint8_t plain[SHRINCS_SIG_BYTES_MAX], checked[SHRINCS_SIG_BYTES_MAX];
static uint8_t top[SHRINCS_TOP_CACHE_BYTES];

static const fw_sig_t *find(const char *name)
{
    for (size_t i = 0; i < N_SIGS; i++)
        if (!strcmp(FW_SIGS[i].name, name)) return &FW_SIGS[i];
    return NULL;
}

static int cmp64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static void report(const char *be, const char *name, const char *fn, int64_t *us, int good)
{
    qsort(us, FW_REPEAT, sizeof us[0], cmp64);
    if (!good) errors++;
    printf("SHRINCS ck time %s %s %s runs %d us %" PRId64 " %" PRId64 " %" PRId64 " %s\n", be, name, fn, FW_REPEAT,
           us[0], us[FW_REPEAT / 2], us[FW_REPEAT - 1], good ? "ok" : "ERROR");
}

/* ---------------------------------------------------------------- part 1 */

static void hashtest(const char *be)
{
    int good = shrincs_hash_selftest() == 1;
    int64_t t0 = esp_timer_get_time();
    for (int i = 0; i < HASHTEST_CALLS; i++) good &= shrincs_hash_selftest() == 1;
    int64_t t = esp_timer_get_time() - t0;
    if (!good) errors++;
    /* µs per call with two decimals, as an integer in hundredths */
    printf("SHRINCS ck hashtest %s %s us_x100 %" PRId64 "\n", be, good ? "ok" : "ERROR", t * 100 / HASHTEST_CALLS);
}

/* One case: plain shrincs_sign_caches against shrincs_sign_checked with the same inputs. */
static void compare(const char *be, const fw_sig_t *v, const char *name, const uint8_t *cache, size_t cl,
                    const uint8_t *topc)
{
    int64_t us_plain[FW_REPEAT], us_checked[FW_REPEAT];
    int good_plain = 1, good_checked = 1;
    for (int n = 0; n < FW_REPEAT; n++) {
        uint8_t msg[32], rnd[16];
        esp_fill_random(msg, sizeof msg);
        esp_fill_random(rnd, sizeof rnd);
        uint64_t ctr = v->ctr;
        size_t len1 = 0, len2 = 0;
        int64_t t0 = esp_timer_get_time();
        int r = shrincs_sign_caches(plain, &len1, msg, sizeof msg, v->ctx, v->ctxlen, v->seckey,
                                    v->has_ctr ? &ctr : NULL, rnd, cache, cl, topc);
        us_plain[n] = esp_timer_get_time() - t0;
        good_plain &= !r && shrincs_verify(msg, sizeof msg, plain, len1, v->ctx, v->ctxlen, v->pubkey) == 1;
        ctr = v->ctr;
        t0 = esp_timer_get_time();
        r = shrincs_sign_checked(checked, &len2, msg, sizeof msg, v->ctx, v->ctxlen, v->seckey,
                                 v->has_ctr ? &ctr : NULL, rnd, cache, cl, topc);
        us_checked[n] = esp_timer_get_time() - t0;
        good_checked &= !r && len2 == len1 && !memcmp(plain, checked, len1)
                     && shrincs_verify(msg, sizeof msg, checked, len2, v->ctx, v->ctxlen, v->pubkey) == 1;
        vTaskDelay(1);
    }
    report(be, name, "sign_caches", us_plain, good_plain);
    report(be, name, "sign_checked", us_checked, good_checked);
}

/* ---------------------------------------------------------------- part 2: hooks safe for two cores */

static volatile int lock_word;
static uint32_t shadow[16];           /* what the message registers hold; valid only under the lock */
static int shadow_known;
static uint32_t mid_host[2][8], mid_dev[2][8];   /* per core: last midstate and its form for the peripheral */
static int mid_known[2];
static volatile int core1_software;   /* variant B: core 1 hashes in software */

static inline void lock(void)
{
    while (__atomic_exchange_n(&lock_word, 1, __ATOMIC_ACQUIRE)) { }
}

static inline void unlock(void)
{
    __atomic_store_n(&lock_word, 0, __ATOMIC_RELEASE);
}

/* Under the lock: state words (already in peripheral order) in, block words that differ from the shadow in, run. */
static inline void run_block_locked(const uint32_t st_dev[8], const uint32_t w[16])
{
    volatile uint32_t *hreg = (volatile uint32_t *)SHA_H_MEM;
    volatile uint32_t *m = (volatile uint32_t *)SHA_M_MEM;
    for (int i = 0; i < 8; i++) hreg[i] = st_dev[i];
    if (!shadow_known) {
        for (int i = 0; i < 16; i++) { m[i] = w[i]; shadow[i] = w[i]; }
        shadow_known = 1;
    } else {
        for (int i = 0; i < 16; i++)
            if (w[i] != shadow[i]) { m[i] = w[i]; shadow[i] = w[i]; }
    }
    sha_ll_continue_block(SHA2_256);
    while (sha_ll_busy()) { }
}

static void mid16_sw(uint8_t out[16], const uint32_t mid[8], const uint8_t blk[64])
{
    uint32_t h[8];
    memcpy(h, mid, sizeof h);
    shr_sha256_compress_sw(h, blk);
    for (int i = 0; i < 4; i++) {
        out[4 * i] = (uint8_t)(h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(h[i] >> 8);
        out[4 * i + 3] = (uint8_t)h[i];
    }
}

static void dc_mid16(uint8_t out[16], const uint32_t mid[8], const uint8_t blk[64])
{
    int core = esp_cpu_get_core_id();
    if (core == 1 && core1_software) {
        mid16_sw(out, mid, blk);
        return;
    }
    if (!mid_known[core] || memcmp(mid, mid_host[core], 32)) {
        memcpy(mid_host[core], mid, 32);
        for (int i = 0; i < 8; i++) mid_dev[core][i] = __builtin_bswap32(mid[i]);
        mid_known[core] = 1;
    }
    volatile uint32_t *hreg = (volatile uint32_t *)SHA_H_MEM;
    lock();
    run_block_locked(mid_dev[core], (const uint32_t *)blk);   /* blk is aligned (sha256.h) */
    uint32_t d[4] = { hreg[0], hreg[1], hreg[2], hreg[3] };
    unlock();
    if (!(d[0] | d[1] | d[2] | d[3])) abort();
    memcpy(out, d, 16);
}

static void dc_compress(uint32_t h[8], const uint8_t blk[64])
{
    if (esp_cpu_get_core_id() == 1 && core1_software) {
        shr_sha256_compress_sw(h, blk);
        return;
    }
    uint32_t st[8], w[16];
    memcpy(w, blk, 64);                  /* any alignment */
    for (int i = 0; i < 8; i++) st[i] = __builtin_bswap32(h[i]);
    volatile uint32_t *hreg = (volatile uint32_t *)SHA_H_MEM;
    lock();
    run_block_locked(st, w);
    for (int i = 0; i < 8; i++) st[i] = hreg[i];
    unlock();
    for (int i = 0; i < 8; i++) h[i] = __builtin_bswap32(st[i]);
}

/* worker tasks, one per core: sign on a start notification, report the end time */
typedef struct {
    const fw_sig_t *v;
    const uint8_t *msg, *rnd, *cache, *topc;
    size_t cl;
    uint8_t *sig;
    size_t len;
    int r;
    int64_t t_end;
    TaskHandle_t self, parent;
} job_t;

static job_t jobs[2];
static uint8_t sig_seq[2][SHRINCS_SIG_BYTES_MAX], sig_par[2][SHRINCS_SIG_BYTES_MAX];

static void sign_job(job_t *j)
{
    uint64_t ctr = j->v->ctr;
    j->r = shrincs_sign_caches(j->sig, &j->len, j->msg, 32, j->v->ctx, j->v->ctxlen, j->v->seckey,
                               j->v->has_ctr ? &ctr : NULL, j->rnd, j->cache, j->cl, j->topc);
    j->t_end = esp_timer_get_time();
}

static void worker(void *arg)
{
    job_t *j = arg;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        sign_job(j);
        xTaskNotifyGive(j->parent);
    }
}

static void set_job(job_t *j, const fw_sig_t *v, const uint8_t *msg, const uint8_t *rnd, const uint8_t *cache,
                    size_t cl, const uint8_t *topc, uint8_t *sig)
{
    j->v = v; j->msg = msg; j->rnd = rnd; j->cache = cache; j->cl = cl; j->topc = topc; j->sig = sig;
    j->len = 0; j->r = -1; j->parent = xTaskGetCurrentTaskHandle();
}

/* both jobs at once; returns the time until the later one finished */
static int64_t run_parallel(void)
{
    int64_t t0 = esp_timer_get_time();
    xTaskNotifyGive(jobs[0].self);
    xTaskNotifyGive(jobs[1].self);
    ulTaskNotifyTake(pdFALSE, portMAX_DELAY);
    ulTaskNotifyTake(pdFALSE, portMAX_DELAY);
    int64_t t1 = jobs[0].t_end > jobs[1].t_end ? jobs[0].t_end : jobs[1].t_end;
    return t1 - t0;
}

/* job 0 twice in a row on core 0 */
static int64_t run_sequential(void)
{
    int64_t t0 = esp_timer_get_time();
    xTaskNotifyGive(jobs[0].self);
    ulTaskNotifyTake(pdFALSE, portMAX_DELAY);
    return esp_timer_get_time() - t0;
}

static void dualcore_case(const fw_sig_t *v, const char *name, const uint8_t *cache, size_t cl, const uint8_t *topc)
{
    int64_t us_seq[FW_REPEAT], us_a[FW_REPEAT], us_b[FW_REPEAT];
    int good_seq = 1, good_a = 1, good_b = 1;
    for (int n = 0; n < FW_REPEAT; n++) {
        uint8_t msg[32], rnd[16];
        esp_fill_random(msg, sizeof msg);
        esp_fill_random(rnd, sizeof rnd);
        shadow_known = 0;
        core1_software = 0;
        /* seq: two computations on core 0 */
        set_job(&jobs[0], v, msg, rnd, cache, cl, topc, sig_seq[0]);
        us_seq[n] = run_sequential();
        int r0 = jobs[0].r; size_t len0 = jobs[0].len;
        set_job(&jobs[0], v, msg, rnd, cache, cl, topc, sig_seq[1]);
        us_seq[n] += run_sequential();
        good_seq &= !r0 && !jobs[0].r && len0 == jobs[0].len && !memcmp(sig_seq[0], sig_seq[1], len0)
                 && shrincs_verify(msg, 32, sig_seq[0], len0, v->ctx, v->ctxlen, v->pubkey) == 1;
        /* A: both cores on the peripheral */
        set_job(&jobs[0], v, msg, rnd, cache, cl, topc, sig_par[0]);
        set_job(&jobs[1], v, msg, rnd, cache, cl, topc, sig_par[1]);
        us_a[n] = run_parallel();
        good_a &= !jobs[0].r && !jobs[1].r && jobs[0].len == len0 && jobs[1].len == len0
               && !memcmp(sig_par[0], sig_seq[0], len0) && !memcmp(sig_par[1], sig_seq[0], len0);
        /* B: core 1 in software */
        core1_software = 1;
        set_job(&jobs[0], v, msg, rnd, cache, cl, topc, sig_par[0]);
        set_job(&jobs[1], v, msg, rnd, cache, cl, topc, sig_par[1]);
        us_b[n] = run_parallel();
        core1_software = 0;
        good_b &= !jobs[0].r && !jobs[1].r && jobs[0].len == len0 && jobs[1].len == len0
               && !memcmp(sig_par[0], sig_seq[0], len0) && !memcmp(sig_par[1], sig_seq[0], len0);
        vTaskDelay(1);
    }
    report("dual", name, "seq_locked", us_seq, good_seq);
    report("dual", name, "A_both_hw", us_a, good_a);
    report("dual", name, "B_core1_sw", us_b, good_b);
}

static void fill(void *p, size_t n)
{
    esp_fill_random(p, n);
}

void checked_task(void *arg)
{
    (void)arg;
    printf("SHRINCS ck start cpu %d MHz opt %s repeat %d hash %s\n", CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ, OPT, FW_REPEAT,
           HASH_PATH);
    int mismatches = sha_hw_selftest(fill, 64);
    printf("SHRINCS ck selftest hw %s mismatches %d\n", mismatches ? "ERROR" : "ok", mismatches);
    errors += mismatches != 0;

    const fw_sig_t *sl = find("measure-u31-stateless"), *sf = find("measure-u31-leaf0");
    size_t cl = sf ? shrincs_cache_bytes(sf->seckey + 64) : 0;
    uint8_t *cache = cl ? heap_caps_malloc(cl, MALLOC_CAP_8BIT) : NULL;
    if (!sl || !sf || !cache) {
        printf("SHRINCS ck setup ERROR\n");
        errors++;
    } else {
        /* part 1 */
        hashtest("sw");
        sha_hw_start();
        hashtest("hw");
        int top_ok = !shrincs_top_cache_build(top, sl->seckey) && shrincs_top_cache_check(top, sl->pubkey);
        int cache_ok = !shrincs_cache_build(cache, cl, sf->seckey) && shrincs_cache_check(cache, cl, sf->seckey + 64,
                                                                                            sf->pubkey);
        if (!top_ok || !cache_ok) errors++;
        compare("hw", sl, "measure-u31-stateless", NULL, 0, NULL);
        compare("hw", sl, "measure-u31-stateless-topcached", NULL, 0, top);
        compare("hw", sf, "measure-u31-leaf0-cached", cache, cl, NULL);
        sha_hw_stop();

        /* part 2: own hooks, the peripheral stays acquired by this task */
        sha_hw_start();
        shr_sha256_set_mid16(dc_mid16);
        shr_sha256_set_compress(dc_compress);
        int dc_ok = shrincs_hash_selftest() == 1;   /* the locked hooks against the known answers */
        printf("SHRINCS ck dualcore hooks hashtest %s\n", dc_ok ? "ok" : "ERROR");
        if (!dc_ok) errors++;
        for (int c = 0; c < 2; c++)
            xTaskCreatePinnedToCore(worker, c ? "sign1" : "sign0", 16 * 1024, &jobs[c], 5, &jobs[c].self, c);
        dualcore_case(sl, "measure-u31-stateless", NULL, 0, NULL);
        dualcore_case(sl, "measure-u31-stateless-topcached", NULL, 0, top);
        dualcore_case(sf, "measure-u31-leaf0-cached", cache, cl, NULL);
        sha_hw_stop();
    }
    heap_caps_free(cache);
    printf("SHRINCS ck stack used %u of %u\n", (unsigned)(STACK_BYTES - uxTaskGetStackHighWaterMark(NULL)),
           (unsigned)STACK_BYTES);
    printf("SHRINCS ck end errors %d\n", errors);
    vTaskDelete(NULL);
}
#endif

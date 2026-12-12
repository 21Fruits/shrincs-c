/*
 * Progress-callback program of the shrincs-c test firmware (README.md in this folder, build with
 * -DSHRINCS_FW_MODE=progress): what shrincs_set_progress costs on the ESP32-P4 with the task watchdog on, whether the
 * output stays the same, how fast an abort returns, and whether the watchdog stays quiet. Test keys only (vectors.h).
 *
 * The task watchdog keeps ESP-IDF's defaults (CONFIG_ESP_TASK_WDT_*: 5 s, the idle tasks of both cores watched, no
 * panic, a log message on a trigger); unlike the other programs, main.c does not switch it off in this mode. This task
 * subscribes itself; the callback calls esp_task_wdt_reset(). Triggers are counted with ESP-IDF's user hook
 * esp_task_wdt_isr_user_handler.
 *
 * Parts, SHA peripheral unless noted, FW_REPEAT runs each, the same message and opt_rand with and without callback:
 *   time      stateless sign (measure-u31-stateless) without / with top tree cache, key generation p4-b10, stateful
 *             sign with node cache (measure-u31-leaf0); each without and with the callback (signatures also with a
 *             callback that yields one tick once a second); calls per operation. A short pause between two timed
 *             computations lets the idle task run, so that no watchdog trigger (and its register dump) falls into one
 *   abort     the callback returns 1 at call 1000 of a stateless signature: return value, output wiped, time from the
 *             request to the return
 *   wdt       software SHA-256 (about 16 s per stateless signature, longer than the 5 s timeout): with the callback
 *             feeding the watchdog; the same and a 1-tick yield once a second (the idle task needs to run too);
 *             without the callback (negative control: must trigger)
 * Output lines start with "SHRINCS pg ". Copyright (c) 2026 21 Fruits. MIT License.
 */
#if SHRINCS_FW_PROGRESS
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_heap_caps.h"
#include "esp_random.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include "sha256.h"
#include "sha_hw.h"
#include "shrincs.h"
#include "vectors.h"

#define STACK_BYTES (16 * 1024)       /* as created in main.c */
#define PAUSE_MS 20                   /* between two timed computations, so that no watchdog trigger falls into one */
#define N_SIGS (sizeof(FW_SIGS) / sizeof(FW_SIGS[0]))
#define N_KEYS (sizeof(FW_KEYS) / sizeof(FW_KEYS[0]))
#ifndef FW_REPEAT
#define FW_REPEAT 5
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
static uint8_t sig_a[SHRINCS_SIG_BYTES_MAX], sig_b[SHRINCS_SIG_BYTES_MAX];
static uint8_t top[SHRINCS_TOP_CACHE_BYTES];

/* ---------------------------------------------------------------- callback and watchdog */

static volatile uint32_t wdt_triggers;

void esp_task_wdt_isr_user_handler(void)   /* ESP-IDF calls this from the watchdog interrupt on a trigger */
{
    wdt_triggers++;
}

typedef struct {
    uint32_t calls;
    uint32_t stop_at;      /* 0: never */
    int yield;             /* 1: a 1-tick delay once a second, so that the idle task can run */
    int64_t last_yield, t_stop;
} prog_t;

static int progress(void *user)
{
    prog_t *p = user;
    p->calls++;
    esp_task_wdt_reset();
    if (p->yield) {
        int64_t t = esp_timer_get_time();
        if (t - p->last_yield >= 1000000) {
            vTaskDelay(1);
            p->last_yield = t;
        }
    }
    if (p->stop_at && p->calls == p->stop_at) {
        p->t_stop = esp_timer_get_time();
        return 1;
    }
    return 0;
}

/* ---------------------------------------------------------------- helpers */

static const fw_sig_t *find_sig(const char *name)
{
    for (size_t i = 0; i < N_SIGS; i++)
        if (!strcmp(FW_SIGS[i].name, name)) return &FW_SIGS[i];
    return NULL;
}

static const fw_key_t *find_key(const char *name)
{
    for (size_t i = 0; i < N_KEYS; i++)
        if (!strcmp(FW_KEYS[i].name, name)) return &FW_KEYS[i];
    return NULL;
}

static int cmp64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static void report(const char *name, const char *variant, int64_t *us, uint32_t calls, int good)
{
    qsort(us, FW_REPEAT, sizeof us[0], cmp64);
    if (!good) errors++;
    printf("SHRINCS pg time %s %s runs %d us %" PRId64 " %" PRId64 " %" PRId64 " calls %" PRIu32 " %s\n", name, variant,
           FW_REPEAT, us[0], us[FW_REPEAT / 2], us[FW_REPEAT - 1], calls, good ? "ok" : "ERROR");
    fflush(stdout);
}

/* a signature without and with the callback, same inputs; both must be equal and verify */
static void sign_case(const char *name, const fw_sig_t *v, const uint8_t *cache, size_t cl, const uint8_t *topc)
{
    int64_t us0[FW_REPEAT], us1[FW_REPEAT], us2[FW_REPEAT];
    int good0 = 1, good1 = 1, good2 = 1;
    prog_t p = {0}, q = {.yield = 1};
    for (int n = 0; n < FW_REPEAT; n++) {
        uint8_t msg[32], rnd[16];
        esp_fill_random(msg, sizeof msg);
        esp_fill_random(rnd, sizeof rnd);
        uint64_t ctr = v->ctr;
        size_t l0 = 0, l1 = 0;
        shrincs_set_progress(NULL, NULL);
        esp_task_wdt_reset();
        int64_t t0 = esp_timer_get_time();
        int r0 = shrincs_sign_caches(sig_a, &l0, msg, sizeof msg, v->ctx, v->ctxlen, v->seckey,
                                     v->has_ctr ? &ctr : NULL, rnd, cache, cl, topc);
        us0[n] = esp_timer_get_time() - t0;
        esp_task_wdt_reset();
        good0 &= !r0 && shrincs_verify(msg, sizeof msg, sig_a, l0, v->ctx, v->ctxlen, v->pubkey) == 1;
        vTaskDelay(pdMS_TO_TICKS(PAUSE_MS));   /* the idle task runs between two computations: no trigger */
        ctr = v->ctr;
        p.calls = 0;
        shrincs_set_progress(progress, &p);
        t0 = esp_timer_get_time();
        int r1 = shrincs_sign_caches(sig_b, &l1, msg, sizeof msg, v->ctx, v->ctxlen, v->seckey,
                                     v->has_ctr ? &ctr : NULL, rnd, cache, cl, topc);
        us1[n] = esp_timer_get_time() - t0;
        shrincs_set_progress(NULL, NULL);
        good1 &= !r1 && l1 == l0 && !memcmp(sig_a, sig_b, l0);
        vTaskDelay(pdMS_TO_TICKS(PAUSE_MS));
        /* the callback also yields one tick once a second, so that the idle task runs during the computation */
        ctr = v->ctr;
        q.calls = 0;
        q.last_yield = esp_timer_get_time();
        shrincs_set_progress(progress, &q);
        t0 = esp_timer_get_time();
        int r2 = shrincs_sign_caches(sig_b, &l1, msg, sizeof msg, v->ctx, v->ctxlen, v->seckey,
                                     v->has_ctr ? &ctr : NULL, rnd, cache, cl, topc);
        us2[n] = esp_timer_get_time() - t0;
        shrincs_set_progress(NULL, NULL);
        good2 &= !r2 && l1 == l0 && !memcmp(sig_a, sig_b, l0);
        vTaskDelay(pdMS_TO_TICKS(PAUSE_MS));
    }
    report(name, "plain", us0, 0, good0);
    report(name, "callback", us1, p.calls, good1);
    report(name, "callback_yield", us2, q.calls, good2);
}

static void keygen_case(const fw_key_t *k)
{
    int64_t us0[FW_REPEAT], us1[FW_REPEAT];
    int good0 = 1, good1 = 1;
    prog_t p = {0};
    uint8_t sk[SHRINCS_SECKEY_BYTES], pk[SHRINCS_PUBKEY_BYTES];
    for (int n = 0; n < FW_REPEAT; n++) {
        shrincs_set_progress(NULL, NULL);
        esp_task_wdt_reset();
        int64_t t0 = esp_timer_get_time();
        int r = shrincs_keygen(sk, pk, k->seed, k->structure);
        us0[n] = esp_timer_get_time() - t0;
        esp_task_wdt_reset();
        good0 &= !r && !memcmp(sk, k->seckey, sizeof sk) && !memcmp(pk, k->pubkey, sizeof pk);
        vTaskDelay(pdMS_TO_TICKS(PAUSE_MS));
        p.calls = 0;
        shrincs_set_progress(progress, &p);
        t0 = esp_timer_get_time();
        r = shrincs_keygen(sk, pk, k->seed, k->structure);
        us1[n] = esp_timer_get_time() - t0;
        shrincs_set_progress(NULL, NULL);
        good1 &= !r && !memcmp(sk, k->seckey, sizeof sk) && !memcmp(pk, k->pubkey, sizeof pk);
        vTaskDelay(pdMS_TO_TICKS(PAUSE_MS));
    }
    char name[48];
    snprintf(name, sizeof name, "keygen-%s", k->name);
    report(name, "plain", us0, 0, good0);
    report(name, "callback", us1, p.calls, good1);
}

/* stop at call stop_at: -6, output zeroed, time from the request to the return */
static void abort_case(const fw_sig_t *v, uint32_t stop_at)
{
    uint8_t msg[32] = {0x21}, rnd[16] = {0x42};
    size_t len = 12345;
    prog_t p = {.stop_at = stop_at};
    memset(sig_b, 0xA5, sizeof sig_b);
    shrincs_set_progress(progress, &p);
    int64_t t0 = esp_timer_get_time();
    int r = shrincs_sign_caches(sig_b, &len, msg, sizeof msg, v->ctx, v->ctxlen, v->seckey, NULL, rnd, NULL, 0, NULL);
    int64_t t1 = esp_timer_get_time();
    shrincs_set_progress(NULL, NULL);
    int zero = 1;
    for (size_t i = 0; i < sizeof sig_b; i++) zero &= sig_b[i] == 0;
    int good = r == SHRINCS_ERR_ABORT && zero && len == 0 && p.calls == stop_at;
    if (!good) errors++;
    printf("SHRINCS pg abort at %" PRIu32 " rc %d siglen %u output_zero %d calls %" PRIu32 " us_to_request %" PRId64
           " us_request_to_return %" PRId64 " %s\n", stop_at, r, (unsigned)len, zero, p.calls, p.t_stop - t0,
           t1 - p.t_stop, good ? "ok" : "ERROR");
    fflush(stdout);
}

/* software SHA-256, one stateless signature longer than the watchdog timeout: count triggers */
static void wdt_case(const fw_sig_t *v, const char *variant, int with_cb, int yield)
{
    uint8_t msg[32] = {0x33}, rnd[16] = {0x44};
    size_t len = 0;
    prog_t p = {.yield = yield, .last_yield = esp_timer_get_time()};
    shrincs_set_progress(with_cb ? progress : NULL, &p);
    esp_task_wdt_reset();
    uint32_t before = wdt_triggers;
    int64_t t0 = esp_timer_get_time();
    int r = shrincs_sign_caches(sig_b, &len, msg, sizeof msg, v->ctx, v->ctxlen, v->seckey, NULL, rnd, NULL, 0, NULL);
    int64_t t = esp_timer_get_time() - t0;
    shrincs_set_progress(NULL, NULL);
    esp_task_wdt_reset();
    vTaskDelay(pdMS_TO_TICKS(50));    /* let the idle tasks run before the next case */
    uint32_t n = wdt_triggers - before;
    int good = !r && shrincs_verify(msg, sizeof msg, sig_b, len, v->ctx, v->ctxlen, v->pubkey) == 1;
    if (!good) errors++;
    printf("SHRINCS pg wdt %s us %" PRId64 " calls %" PRIu32 " triggers %" PRIu32 " signature %s\n", variant, t,
           p.calls, n, good ? "ok" : "ERROR");
    fflush(stdout);
}

static void fill(void *p, size_t n)
{
    esp_fill_random(p, n);
}

void progress_task(void *arg)
{
    (void)arg;
    printf("SHRINCS pg start cpu %d MHz opt %s repeat %d wdt timeout %d s idle0 %d idle1 %d panic %d\n",
           CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ, OPT, FW_REPEAT, CONFIG_ESP_TASK_WDT_TIMEOUT_S,
#ifdef CONFIG_ESP_TASK_WDT_CHECK_IDLE_TASK_CPU0
           1,
#else
           0,
#endif
#ifdef CONFIG_ESP_TASK_WDT_CHECK_IDLE_TASK_CPU1
           1,
#else
           0,
#endif
#ifdef CONFIG_ESP_TASK_WDT_PANIC
           1
#else
           0
#endif
    );
    if (esp_task_wdt_add(NULL) != ESP_OK) {
        printf("SHRINCS pg ERROR watchdog subscribe\n");
        errors++;
    }
    int mismatches = sha_hw_selftest(fill, 64);
    printf("SHRINCS pg selftest hw %s mismatches %d\n", mismatches ? "ERROR" : "ok", mismatches);
    errors += mismatches != 0;

    const fw_sig_t *sl = find_sig("measure-u31-stateless"), *sf = find_sig("measure-u31-leaf0");
    const fw_key_t *kb = find_key("p4-b10");
    size_t cl = sf ? shrincs_cache_bytes(sf->seckey + 64) : 0;
    uint8_t *cache = cl ? heap_caps_malloc(cl, MALLOC_CAP_8BIT) : NULL;
    if (!sl || !sf || !kb || !cache) {
        printf("SHRINCS pg setup ERROR\n");
        errors++;
        goto end;
    }
    sha_hw_start();
    esp_task_wdt_reset();
    if (shrincs_top_cache_build(top, sl->seckey) || !shrincs_top_cache_check(top, sl->pubkey)) errors++;
    esp_task_wdt_reset();
    if (shrincs_cache_build(cache, cl, sf->seckey) || !shrincs_cache_check(cache, cl, sf->seckey + 64, sf->pubkey))
        errors++;
    esp_task_wdt_reset();
    uint32_t trig0 = wdt_triggers;
    sign_case("measure-u31-stateless", sl, NULL, 0, NULL);
    sign_case("measure-u31-stateless-topcached", sl, NULL, 0, top);
    keygen_case(kb);
    sign_case("measure-u31-leaf0-cached", sf, cache, cl, NULL);
    abort_case(sl, 1000);
    printf("SHRINCS pg wdt triggers during the hw part %" PRIu32 "\n", wdt_triggers - trig0);
    sha_hw_stop();

    /* software SHA-256: 16 s per stateless signature, longer than the timeout */
    wdt_case(sl, "sw_callback_reset", 1, 0);
    wdt_case(sl, "sw_callback_reset_yield", 1, 1);
    wdt_case(sl, "sw_no_callback", 0, 0);   /* negative control: must trigger */
end:
    heap_caps_free(cache);
    esp_task_wdt_delete(NULL);
    printf("SHRINCS pg stack used %u of %u\n", (unsigned)(STACK_BYTES - uxTaskGetStackHighWaterMark(NULL)),
           (unsigned)STACK_BYTES);
    printf("SHRINCS pg end errors %d\n", errors);
    fflush(stdout);
    vTaskDelete(NULL);
}
#endif

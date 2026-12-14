/*
 * Speculative signing program of the shrincs-c test firmware (demonstration, 2026-12-13): a stateless, checked
 * signature (shrincs_sign_checked, both caches, both cores) is started when the user opens the transaction on the
 * device, and released only after the user confirms. If the user declines, the progress callback stops it and the
 * output is wiped. Public test vector only; the "user" is simulated by a timer.
 *
 * Rules the state machine enforces (so that a speculative start adds no computation that a user who
 * confirms would not cause anyway):
 *   - a computation starts only on a user action on the device (spec_review), never on a host request alone;
 *   - at most one computation per user action: a second spec_review while one runs is refused;
 *   - only the stateless path (no counter is touched), always checked (two computations compared);
 *   - nothing leaves the signing task before spec_confirm; on spec_decline the computation is aborted and wiped.
 *
 * Output lines, all starting with "SHRINCS sp ":
 *   start     vector, caches built and checked
 *   confirm   for a reading time of T ms before the user confirms: time from confirming to the released signature,
 *             signature equal to the plain one and verified (RUNS runs per T, median)
 *   decline   the user declines after T ms: time from declining to the end of the computation, result
 *             SHRINCS_ERR_ABORT, output wiped
 *   refuse    a second spec_review while one runs is refused; a host request without spec_review is refused
 *   end       number of errors
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#if SHRINCS_FW_SPECULATIVE
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_heap_caps.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "sha256.h"
#include "sha_hw.h"
#include "shrincs.h"
#include "vectors.h"

#define RUNS 3
#define VECTOR "measure-u31-stateless"

static int errors;
static const fw_sig_t *v;
static uint8_t *top, *mid;

static const char *ok(int b)
{
    if (!b) errors++;
    return b ? "ok" : "FAIL";
}

/* ---- the state machine ---- */
typedef enum { SP_IDLE, SP_RUNNING, SP_DONE } sp_state_t;
static volatile sp_state_t state = SP_IDLE;
static volatile int declined, confirmed;
static volatile int64_t t_done, t_confirm, t_decline;
static uint8_t msg[32], sig[SHRINCS_SIG_BYTES_MAX], out[SHRINCS_SIG_BYTES_MAX];
static size_t siglen, outlen;
static int result, lib_wiped;
static SemaphoreHandle_t finished;

static int stop_if_declined(void *user)
{
    (void)user;
    return declined;
}

static void signing_task(void *arg)
{
    (void)arg;
    shrincs_set_progress(stop_if_declined, NULL);
    shrincs_set_mid_cache(mid);
    result = shrincs_sign_checked(sig, &siglen, msg, sizeof msg, NULL, 0, v->seckey, NULL, NULL, NULL, 0, top);
    shrincs_set_mid_cache(NULL);
    shrincs_set_progress(NULL, NULL);
    t_done = esp_timer_get_time();
    lib_wiped = 1;                               /* what the library left in the buffer, before this task wipes */
    for (size_t i = 0; i < SHRINCS_SL_SIG_BYTES; i++) lib_wiped &= sig[i] == 0;
    /* hold the signature until the user decides; nothing leaves this task before that */
    while (!confirmed && !declined) vTaskDelay(1);
    if (confirmed && result == SHRINCS_OK) {
        memcpy(out, sig, siglen);
        outlen = siglen;
    } else {
        outlen = 0;
    }
    memset(sig, 0, sizeof sig);
    state = SP_DONE;
    xSemaphoreGive(finished);
    vTaskDelete(NULL);
}

/* user action on the device: the transaction is shown; starts the computation. 0 if refused. */
static int spec_review(const uint8_t m[32])
{
    if (state == SP_RUNNING) return 0;          /* at most one computation per user action */
    memcpy(msg, m, 32);
    declined = confirmed = 0;
    outlen = 0;
    state = SP_RUNNING;
    if (xTaskCreatePinnedToCore(signing_task, "spec_sign", 16 * 1024, NULL, 5, NULL, 0) != pdPASS) abort();
    return 1;
}

static void spec_confirm(void) { t_confirm = esp_timer_get_time(); confirmed = 1; }
static void spec_decline(void) { t_decline = esp_timer_get_time(); declined = 1; }

/* a host asks for a signature without a user action: always refused here */
static int host_request(void) { return 0; }

static int cmp_i64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

void speculative_task(void *arg)
{
    (void)arg;
    for (size_t i = 0; i < sizeof(FW_SIGS) / sizeof(FW_SIGS[0]); i++)
        if (!strcmp(FW_SIGS[i].name, VECTOR)) v = &FW_SIGS[i];
    top = heap_caps_malloc(SHRINCS_TOP_CACHE_BYTES, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    mid = heap_caps_malloc(SHRINCS_MID_CACHE_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    finished = xSemaphoreCreateBinary();
    if (!v || !top || !mid || !finished) { printf("SHRINCS sp end errors 1\n"); vTaskDelete(NULL); }
    sha_hw_start();
    sha_hw_dual(1);
    int r = shrincs_top_cache_build(top, v->seckey);
    int cok = !r && shrincs_top_cache_check(top, v->pubkey);
    if (cok) cok = !shrincs_mid_cache_build(mid, v->seckey, 0, SHRINCS_MID_TREES) &&
                   shrincs_mid_cache_check(mid, v->seckey, top, 0, SHRINCS_MID_TREES);
    printf("SHRINCS sp start vector %s caches %s\n", VECTOR, ok(cok));

    /* the user confirms after reading for T ms */
    static const int reads[] = {0, 1000, 2000, 3000, 4000};
    for (size_t q = 0; q < sizeof reads / sizeof reads[0]; q++) {
        int64_t lat[RUNS];
        int good = 1;
        for (int i = 0; i < RUNS; i++) {
            static uint8_t ref[SHRINCS_SIG_BYTES_MAX];   /* static: this task also signs (stack about 13 KB) */
            uint8_t m[32];
            size_t rl = 0;
            esp_fill_random(m, sizeof m);
            good &= spec_review(m);
            if (reads[q]) vTaskDelay(pdMS_TO_TICKS(reads[q]));
            spec_confirm();
            xSemaphoreTake(finished, portMAX_DELAY);
            int64_t t_rel = esp_timer_get_time();
            lat[i] = t_rel - t_confirm;
            /* the released signature equals a plain one and verifies */
            shrincs_set_mid_cache(mid);
            int pr = shrincs_sign_caches(ref, &rl, m, sizeof m, NULL, 0, v->seckey, NULL, NULL, NULL, 0, top);
            shrincs_set_mid_cache(NULL);
            good &= result == SHRINCS_OK && !pr && outlen == rl && !memcmp(out, ref, rl) &&
                    shrincs_verify(m, sizeof m, out, outlen, NULL, 0, v->pubkey);
            state = SP_IDLE;
        }
        qsort(lat, RUNS, sizeof lat[0], cmp_i64);
        printf("SHRINCS sp confirm read_ms %d value %s | wait after confirm us %" PRId64 " %" PRId64 " %" PRId64 "\n",
               reads[q], ok(good), lat[0], lat[RUNS / 2], lat[RUNS - 1]);
    }

    /* the user declines after T ms */
    static const int decl[] = {100, 1500, 2900};
    for (size_t q = 0; q < sizeof decl / sizeof decl[0]; q++) {
        uint8_t m[32];
        esp_fill_random(m, sizeof m);
        spec_review(m);
        vTaskDelay(pdMS_TO_TICKS(decl[q]));
        spec_decline();
        xSemaphoreTake(finished, portMAX_DELAY);
        int64_t stop = t_done - t_decline;
        int wiped = lib_wiped;
        printf("SHRINCS sp decline after_ms %d %s | result %d stop us %" PRId64 " released %u wiped %d\n", decl[q],
               ok(result == SHRINCS_ERR_ABORT && outlen == 0 && wiped), result, stop, (unsigned)outlen, wiped);
        state = SP_IDLE;
    }

    /* refusals: a second review while one runs, and a host request without a user action */
    uint8_t m[32];
    esp_fill_random(m, sizeof m);
    int first = spec_review(m), second = spec_review(m), host = host_request();
    spec_decline();
    xSemaphoreTake(finished, portMAX_DELAY);
    state = SP_IDLE;
    printf("SHRINCS sp refuse %s | first %d second %d host %d\n", ok(first && !second && !host), first, second, host);

    sha_hw_dual(0);
    sha_hw_stop();
    printf("SHRINCS sp end errors %d\n", errors);
    vTaskDelete(NULL);
}
#endif

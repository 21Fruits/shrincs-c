/*
 * shrincs-c test firmware for the ESP32-P4 (README.md in this folder). One of six programs, chosen at build time:
 *   measure  (measure.c)  keygen, sign and verify against the reference vectors, timed, with software SHA-256 and
 *                         with the SHA peripheral; prints lines starting with "SHRINCS ".
 *   tearing  (tearing.c)  store-then-sign against a monotonic counter on I2C, for the power-cut test in the
 *                         emulator; prints lines starting with "SHRINCS st ".
 *   checked  (checked.c)  cost of shrincs_sign_checked against the plain signature; lines "SHRINCS ck ".
 *   progress (progress.c) cost of the progress callback with the task watchdog on; lines "SHRINCS pg ".
 *   midcache (midcache.c) stateless signing with the middle cache (experiment); lines "SHRINCS mc ".
 *   speculative (speculative.c) speculative signing while the user confirms (demonstration); lines "SHRINCS sp ".
 * Test keys only. Lab use only; this is not a signing device.
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#include "esp_task_wdt.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

void measure_task(void *arg);
void tearing_task(void *arg);
void checked_task(void *arg);   /* checked.c, only with -DSHRINCS_FW_MODE=checked */
void progress_task(void *arg);  /* progress.c, only with -DSHRINCS_FW_MODE=progress */
void midcache_task(void *arg);  /* midcache.c, only with -DSHRINCS_FW_MODE=midcache */
void speculative_task(void *arg); /* speculative.c, only with -DSHRINCS_FW_MODE=speculative */

void app_main(void)
{
    /* A stateless signature computes for seconds without yielding. The task watchdog is switched off for this test
     * firmware; esp_task_wdt_deinit also unhooks the idle tasks (removing them alone floods the log). The progress
     * program keeps it on: it measures the progress callback that feeds it. */
#if !SHRINCS_FW_PROGRESS
    esp_task_wdt_deinit();
#endif
#if SHRINCS_FW_MEASURE && SHRINCS_FW_DUAL
    /* the peripheral stays on core 0, the worker of sha_hw_dual runs on core 1 */
    xTaskCreatePinnedToCore(measure_task, "measure", 16 * 1024, NULL, 5, NULL, 0);
#elif SHRINCS_FW_MEASURE
    xTaskCreate(measure_task, "measure", 16 * 1024, NULL, 5, NULL);
#elif SHRINCS_FW_SPECULATIVE
    xTaskCreatePinnedToCore(speculative_task, "speculative", 16 * 1024, NULL, 5, NULL, 0);  /* builds the caches */
#elif SHRINCS_FW_MIDCACHE
    xTaskCreatePinnedToCore(midcache_task, "midcache", 16 * 1024, NULL, 5, NULL, 0);
#elif SHRINCS_FW_CHECKED
    xTaskCreate(checked_task, "checked", 16 * 1024, NULL, 5, NULL);
#elif SHRINCS_FW_PROGRESS
    xTaskCreate(progress_task, "progress", 16 * 1024, NULL, 5, NULL);
#else
    xTaskCreate(tearing_task, "tearing", 16 * 1024, NULL, 5, NULL);
#endif
}

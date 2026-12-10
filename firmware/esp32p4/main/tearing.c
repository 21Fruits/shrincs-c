/*
 * Store-then-sign program of the shrincs-c test firmware (README.md in this folder). A stateful SHRINCS signer takes
 * its leaf index from a monotonic counter in a secure element on I2C:
 *   1. prepare the message,  2. increment the counter and wait until the element reports the new value,
 *   3. store that value as high-water mark in flash,  4. sign with the index taken from it,  5. only then output.
 * It runs in Espressif's emulator against the counter model emulator/counter_model.py, which also cuts power (EN) at
 * chosen moments. Test keys only (tearing_keys.h); lab use only.
 *
 * Hardening:
 *  - node cache per key (shrincs_sign_cached): ~300 hashes per signature, so the window between increment and output
 *    is short;
 *  - stateless fallback: if the counter is missing, went backwards, or the keys are used up, the stateful path is
 *    switched off and the signer goes on with stateless signatures (5777 bytes);
 *  - high-water mark in flash (NVS): an element that reports less than the highest value ever seen disables the
 *    stateful path, and so does flash storage that cannot be read. This does not help against someone who can roll
 *    back or wipe both the element and the flash.
 * Negative controls (CMakeLists.txt): SHRINCS_FW_WRONG_ORDER signs and outputs first and increments afterwards;
 * SHRINCS_FW_NO_HWM skips the high-water mark. The power-cut test must find reused indices in both.
 *
 * Counter protocol of the model (not the SE050's APDUs): write one command byte, read 5 bytes status || value
 * (big-endian). Commands 0x01 read, 0x02 increment. Status 0x90 ok, 0x01 busy (programming), 0x02 object missing.
 * Index i = value before the increment; key i / LEAVES, SHRINCS state counter i % LEAVES.
 *
 * Output (all lines start with "SHRINCS st "):
 *   boot <value> <high-water mark>           counter and stored mark after power-on
 *   sig <i> <key> <ctr> <msg hex> <sig hex>  a released stateful signature (a complete line counts as released)
 *   stateless <reason>                       the stateful path is off from here: missing, rollback, exhausted, flash
 *   sigsl <key> <msg hex> <sig hex>          a released stateless signature
 *   error <text> / idle                      the signer stops
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "driver/i2c_master.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "sha_hw.h"
#include "shrincs.h"
#include "tearing_keys.h"

#define SE_ADDR 0x48
#define SE_SDA 7
#define SE_SCL 8
#define ST_OK 0x90
#define ST_BUSY 0x01
#define ST_MISSING 0x02
#define LEAVES 16                     /* UXMSS depth 15: state counters 0..15 */
#define N_KEYS (sizeof(FW_TEARING_SK) / sizeof(FW_TEARING_SK[0]))
#define STATELESS_MAX 2               /* stateless signatures after the fallback, then idle */
static const char CTX[] = "shrincs-c/tearing-test/v0";

static i2c_master_dev_handle_t se;
static nvs_handle_t nvs;
static uint32_t hwm;                  /* highest counter value seen, mirrored in NVS */
static uint8_t sig[SHRINCS_SIG_BYTES_MAX];
static uint8_t cache[2 * 15 * 16];    /* node cache of the current key (UXMSS 15: 480 bytes) */
static uint32_t cache_key = UINT32_MAX;
static int stateless_only;

static void stop(const char *what)
{
    printf("SHRINCS st %s\n", what);
    for (;;) vTaskDelay(portMAX_DELAY);
}

/* one command; for an increment, poll until the element is done programming. Returns the status. */
static int se_command(uint8_t cmd, uint32_t *value)
{
    uint8_t r[5];
    if (i2c_master_transmit(se, &cmd, 1, 100) != ESP_OK) return -1;
    for (int attempt = 0; attempt < 200; attempt++) {
        if (i2c_master_receive(se, r, sizeof r, 100) != ESP_OK) return -1;
        if (r[0] != ST_BUSY) break;
        vTaskDelay(1);
    }
    *value = (uint32_t)r[1] << 24 | (uint32_t)r[2] << 16 | (uint32_t)r[3] << 8 | r[4];
    return r[0];
}

static void switch_off(const char *reason)
{
    if (!stateless_only) printf("SHRINCS st stateless %s\n", reason);
    stateless_only = 1;
}

/* 1 and the value, or 0 if the stateful path had to be switched off */
static int se_value(uint8_t cmd, uint32_t *v)
{
    int st = se_command(cmd, v);
    if (st == ST_MISSING) { switch_off("missing"); return 0; }  /* never re-create it: that would restart at 0 */
    if (st != ST_OK) stop("error counter");
#if !SHRINCS_FW_NO_HWM
    /* after an increment the element must report more than ever before, after a read at least as much */
    if (cmd == 0x02 ? *v <= hwm : *v < hwm) { switch_off("rollback"); return 0; }
#endif
    return 1;
}

static void store_hwm(uint32_t v)
{
    if (v <= hwm) return;
    hwm = v;
    if (nvs_set_u32(nvs, "hwm", v) != ESP_OK || nvs_commit(nvs) != ESP_OK) stop("error flash");
}

static void print_hex(const uint8_t *p, size_t n)
{
    for (size_t j = 0; j < n; j++) printf("%02x", p[j]);
}

/* stateful (ctr != NULL) or stateless signature with key k, verified before it may leave */
static int sign_with(uint32_t k, const uint64_t *ctr, const uint8_t msg[32], size_t *len)
{
    uint8_t pk[SHRINCS_PUBKEY_BYTES];
    const uint8_t *c = NULL;
    shrincs_pubkey_from_seckey(pk, FW_TEARING_SK[k]);
    if (ctr) {
        if (cache_key != k) {               /* public nodes; built once per key and boot, checked before use */
            if (shrincs_cache_build(cache, sizeof cache, FW_TEARING_SK[k]) ||
                !shrincs_cache_check(cache, sizeof cache, FW_TEARING_SK[k] + 64, pk))
                return 0;
            cache_key = k;
        }
        c = cache;
    }
    if (shrincs_sign_cached(sig, len, msg, 32, (const uint8_t *)CTX, sizeof CTX - 1, FW_TEARING_SK[k], ctr, NULL, c,
                            c ? sizeof cache : 0))
        return 0;
    return shrincs_verify(msg, 32, sig, *len, (const uint8_t *)CTX, sizeof CTX - 1, pk) == 1;
}

static void release(uint32_t i, uint32_t k, uint64_t ctr, const uint8_t msg[32], size_t len)
{
    printf("SHRINCS st sig %" PRIu32 " %" PRIu32 " %" PRIu64 " ", i, k, ctr);
    print_hex(msg, 32);
    putchar(' ');
    print_hex(sig, len);
    putchar('\n');
    fflush(stdout);
}

static void stateless_signing(void)
{
    for (int n = 0; n < STATELESS_MAX; n++) {
        uint8_t msg[32];
        size_t len = 0;
        esp_fill_random(msg, sizeof msg);
        if (!sign_with(0, NULL, msg, &len)) stop("error signature");
        printf("SHRINCS st sigsl 0 ");
        print_hex(msg, 32);
        putchar(' ');
        print_hex(sig, len);
        putchar('\n');
        fflush(stdout);
    }
    stop("idle");
}

void tearing_task(void *arg)
{
    (void)arg;
    i2c_master_bus_config_t bc = {.i2c_port = -1, .sda_io_num = SE_SDA, .scl_io_num = SE_SCL,
                                  .clk_source = I2C_CLK_SRC_DEFAULT, .glitch_ignore_cnt = 7,
                                  .flags.enable_internal_pullup = 1};
    i2c_device_config_t dc = {.dev_addr_length = I2C_ADDR_BIT_LEN_7, .device_address = SE_ADDR,
                              .scl_speed_hz = 400000};
    i2c_master_bus_handle_t bus;
    if (i2c_new_master_bus(&bc, &bus) != ESP_OK || i2c_master_bus_add_device(bus, &dc, &se) != ESP_OK)
        stop("error i2c");
    /* The high-water mark must not get lost silently. If the flash storage cannot be read, the stateful path stays
     * off; erasing the storage here would bring the mark back to 0 at the next start. Only a mark that was never
     * written counts as 0 (new device). A wiped flash looks the same: that is the limit named above. */
    esp_err_t e = nvs_flash_init();
    if (e == ESP_OK) e = nvs_open("shrincs", NVS_READWRITE, &nvs);
    if (e == ESP_OK) {
        e = nvs_get_u32(nvs, "hwm", &hwm);
        if (e == ESP_ERR_NVS_NOT_FOUND) { hwm = 0; e = ESP_OK; }
    }
    sha_hw_start();
    if (e != ESP_OK) switch_off("flash");
    uint32_t start = 0;
    int present = !stateless_only && se_value(0x01, &start);
    printf("SHRINCS st boot %" PRIu32 " %" PRIu32 "\n", start, hwm);
    if (present) store_hwm(start);

    for (;;) {
        uint8_t msg[32];
        size_t len = 0;
        uint32_t v = 0, i;
        if (stateless_only) stateless_signing();
        esp_fill_random(msg, sizeof msg);           /* every attempt signs a different message */
#if SHRINCS_FW_WRONG_ORDER
        if (!se_value(0x01, &v)) continue;          /* forbidden order: use the current value ... */
        i = v;
        if (i / LEAVES >= N_KEYS) { switch_off("exhausted"); continue; }
        uint64_t ctr = i % LEAVES;
        if (!sign_with(i / LEAVES, &ctr, msg, &len)) stop("error signature");
        release(i, i / LEAVES, ctr, msg, len);      /* ... release ... */
        if (se_value(0x02, &v)) store_hwm(v);       /* ... and only then increment */
#else
        if (!se_value(0x02, &v)) continue;          /* 2. durably incremented in the element */
        store_hwm(v);                               /* 3. high-water mark in flash */
        i = v - 1;                                  /*    index = value before the increment */
        if (i / LEAVES >= N_KEYS) { switch_off("exhausted"); continue; }
        uint64_t ctr = i % LEAVES;
        if (!sign_with(i / LEAVES, &ctr, msg, &len)) stop("error signature");   /* 4. sign */
        release(i, i / LEAVES, ctr, msg, len);      /* 5. release */
#endif
        vTaskDelay(1);
    }
}

/*
 * SHA-256 on the SHA peripheral of the ESP32-P4, as an alternative backend for src/sha256.c. SHRINCS interleaves many
 * short hashes with a shared midstate, so every call writes the chaining value into the peripheral, hashes one block
 * in block mode and reads the result back. The peripheral stays acquired between sha_hw_start() and sha_hw_stop(), so
 * nothing else may use it in between.
 *
 * Four hooks:
 *  - compress_hw (shr_sha256_set_compress): the general compression function, with direct register access; in the
 *    comparison build (SHRINCS_FW_GENERIC) through the SHA core API of ESP-IDF's mbedtls port (sha/sha_core.h).
 *  - chains_hw (shr_sha256_set_chains): whole WOTS chains, two at a time (see there).
 *  - many_hw (shr_sha256_set_many): independent short hashes (FORS leaves, inner nodes), pipelined the same way.
 *  - mid16_hw (shr_sha256_set_mid16): the short hash from a midstate, SHRINCS's hot path, with direct register access
 *    (hal/sha_ll.h): 8 words of state in, the block words that changed since the last call in, 4 words of digest
 *    out. The message registers keep their content after a block (the self-test checks this on the chip), so a
 *    shadow copy of what they hold lets us skip unchanged words; every other use of the peripheral invalidates it.
 *    Not installed when the firmware is built with SHRINCS_FW_GENERIC (the comparison build, see CMakeLists.txt).
 * All use private headers of ESP-IDF and are tied to v6.1.1. With sha_hw_dual a worker on core 1 runs part of the
 * library's leaf jobs (shrincs_set_parallel); there every hook falls back to software.
 *
 * Byte order: the peripheral's digest words are the digest bytes in memory (ESP-IDF copies them to the output
 * unchanged), so on this little-endian CPU each host word is byte-swapped, and the first 4 digest words are the 16
 * output bytes as they are.
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "esp_cpu.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "hal/sha_ll.h"
#include "sha/sha_core.h"
#include "sha256.h"
#include "sha_hw.h"
#include "shrincs.h"

static void *(*const volatile wipe_fn)(void *, int, size_t) = memset;

/* With the second core on (SHRINCS_FW_DUAL), jobs on core 1 hash in software: every hook below first checks the
 * core, so that only the core that started the peripheral touches it. -1: no software core. */
static volatile int sw_core = -1;

static inline int on_sw_core(void)
{
    return sw_core >= 0 && (int)esp_cpu_get_core_id() == sw_core;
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
    wipe_fn(h, 0, sizeof h);
}

/* What the message registers hold, as far as mid16_hw knows. A block may be secret, so the shadow is wiped on stop. */
static uint32_t txt[16];
static int txt_known;

static void compress_hw(uint32_t h[8], const uint8_t blk[64])
{
    if (on_sw_core()) { shr_sha256_compress_sw(h, blk); return; }
    txt_known = 0;                               /* the message registers are overwritten below */
#if SHRINCS_FW_GENERIC
    uint32_t st[8], b[16];
    memcpy(b, blk, 64);                          /* the peripheral reads 32-bit words: needs alignment */
    for (int i = 0; i < 8; i++) st[i] = __builtin_bswap32(h[i]);
    esp_sha_write_digest_state(SHA2_256, st);
    esp_sha_block(SHA2_256, b, false);
    esp_sha_read_digest_state(SHA2_256, st);     /* waits until the peripheral is idle */
    for (int i = 0; i < 8; i++) h[i] = __builtin_bswap32(st[i]);
    wipe_fn(b, 0, sizeof b);                     /* the block may be secret: best-effort wiping, as in sha256.c */
#else
    /* direct register access as in mid16_hw (2026-12-13); the comparison build keeps the core API */
    volatile uint32_t *hreg = (volatile uint32_t *)SHA_H_MEM;
    volatile uint32_t *m = (volatile uint32_t *)SHA_M_MEM;
    for (int i = 0; i < 8; i++) hreg[i] = __builtin_bswap32(h[i]);
    if (((uintptr_t)blk & 3) == 0) {
        const uint32_t *w = (const uint32_t *)blk;
        for (int i = 0; i < 16; i++) m[i] = w[i];
    } else {
        for (int i = 0; i < 16; i++) { uint32_t x; memcpy(&x, blk + 4 * i, 4); m[i] = x; }
    }
    sha_ll_continue_block(SHA2_256);
    while (sha_ll_busy()) { }
    uint32_t r = 0;
    for (int i = 0; i < 8; i++) { uint32_t x = hreg[i]; r |= x; h[i] = __builtin_bswap32(x); }
    if (!r) abort();                             /* as in mid16_hw: the engine did not run */
#endif
}

/* The last midstate and its form for the peripheral. A midstate depends on pk_seed only, so it is public. */
static uint32_t mid_host[8], mid_dev[8];
static int mid_known;

/* Kept lean on purpose (measured on the chip, docs of the internal repo: about a quarter of the time per hash went to
 * bookkeeping here): branch-free midstate check, register writes through plain volatile stores, the digest read
 * straight into out when out is word-aligned, so no stack copy needs wiping. */
static void mid16_hw(uint8_t out[16], const uint32_t mid[8], const uint8_t blk[64])
{
    if (__builtin_expect(on_sw_core(), 0)) { mid16_sw(out, mid, blk); return; }
    uint32_t diff = (mid[0] ^ mid_host[0]) | (mid[1] ^ mid_host[1]) | (mid[2] ^ mid_host[2]) | (mid[3] ^ mid_host[3])
                  | (mid[4] ^ mid_host[4]) | (mid[5] ^ mid_host[5]) | (mid[6] ^ mid_host[6]) | (mid[7] ^ mid_host[7]);
    if (__builtin_expect(diff != 0 || !mid_known, 0)) {
        memcpy(mid_host, mid, sizeof mid_host);
        for (int i = 0; i < 8; i++) mid_dev[i] = __builtin_bswap32(mid[i]);
        mid_known = 1;
    }
    volatile uint32_t *hreg = (volatile uint32_t *)SHA_H_MEM;
    volatile uint32_t *m = (volatile uint32_t *)SHA_M_MEM;
    for (int i = 0; i < 8; i++) hreg[i] = mid_dev[i];
    const uint32_t *w = (const uint32_t *)blk;   /* blk is aligned for 32-bit access (sha256.h) */
    if (__builtin_expect(!txt_known, 0)) {
        for (int i = 0; i < 16; i++) { m[i] = w[i]; txt[i] = w[i]; }
        txt_known = 1;
    } else {
        for (int i = 0; i < 16; i++) {
            uint32_t x = w[i];
            if (x != txt[i]) { m[i] = x; txt[i] = x; }
        }
    }
    sha_ll_continue_block(SHA2_256);
    while (sha_ll_busy()) { }
    uint32_t d0 = hreg[0], d1 = hreg[1], d2 = hreg[2], d3 = hreg[3];
    if (!(d0 | d1 | d2 | d3)) abort();           /* as ESP-IDF's HAL: an all-zero state means the engine did not run */
    if (((uintptr_t)out & 3) == 0) {
        uint32_t *o = (uint32_t *)out;
        o[0] = d0; o[1] = d1; o[2] = d2; o[3] = d3;
    } else {
        memcpy(out, &d0, 4); memcpy(out + 4, &d1, 4); memcpy(out + 8, &d2, 4); memcpy(out + 12, &d3, 4);
    }
}

/* chains_hw (shr_sha256_set_chains): WOTS chains, two at a time. The peripheral takes the message block when a hash
 * starts (measured on the chip, docs of the internal repo, 2026-12-13), so the next chain's block words are written
 * while the other chain's hash is still running; only the 8 state words must wait until it is done. Per step a chain
 * changes words 5..9 (index j in bytes 20..21, the 16-byte value in bytes 22..37); words that differ between the
 * two chains of a pair (the chain index in words 3..4) are written on each switch. Bytes 18..19 are zero (j < 256). */
typedef struct {
    uint8_t *b;                 /* the caller's block, gets the end value */
    const uint32_t *w;          /* the same block as words */
    uint32_t d[4];              /* chain value as digest words */
    uint32_t w9hi;              /* bytes 38..39 of the block (padding), upper half of word 9 */
    unsigned j, stop;
} chain_t;

static inline void put_value(volatile uint32_t *m, const chain_t *c)
{
    uint32_t d0 = c->d[0], d1 = c->d[1], d2 = c->d[2], d3 = c->d[3];
    m[5] = ((uint32_t)c->j << 8) | (d0 << 16);
    m[6] = (d0 >> 16) | (d1 << 16);
    m[7] = (d1 >> 16) | (d2 << 16);
    m[8] = (d2 >> 16) | (d3 << 16);
    m[9] = (d3 >> 16) | c->w9hi;
}

static inline void put_block(volatile uint32_t *m, const chain_t *c)
{
    for (int i = 0; i < 4; i++) m[i] = c->w[i];
    m[4] = c->w[4] & 0x0000ffffu;
    for (int i = 10; i < 16; i++) m[i] = c->w[i];
    put_value(m, c);
}

static inline void get_value(volatile uint32_t *h, chain_t *c)
{
    uint32_t d0 = h[0], d1 = h[1], d2 = h[2], d3 = h[3];
    if (!(d0 | d1 | d2 | d3)) abort();           /* as in mid16_hw: the engine did not run */
    c->d[0] = d0; c->d[1] = d1; c->d[2] = d2; c->d[3] = d3;
    c->j++;
}

static inline void put_state(volatile uint32_t *h, const uint32_t md[8])
{
    h[0] = md[0]; h[1] = md[1]; h[2] = md[2]; h[3] = md[3]; h[4] = md[4]; h[5] = md[5]; h[6] = md[6]; h[7] = md[7];
}

static void chain_init(chain_t *c, uint8_t *b, unsigned start, unsigned stop)
{
    c->b = b;
    c->w = (const uint32_t *)b;
    memcpy(c->d, b + 22, 16);
    c->w9hi = c->w[9] & 0xffff0000u;
    c->j = start;
    c->stop = stop;
}

static void chain_pair(chain_t *ca, chain_t *cb, const uint32_t md[8])
{
    volatile uint32_t *h = (volatile uint32_t *)SHA_H_MEM;
    volatile uint32_t *m = (volatile uint32_t *)SHA_M_MEM;
    uint8_t diffi[11];
    int nd = 0;
    for (int i = 0; i < 16; i++) {               /* block words other than 5..9 that differ between the chains */
        if (i >= 5 && i <= 9) continue;
        uint32_t mask = i == 4 ? 0x0000ffffu : 0xffffffffu;
        if ((ca->w[i] ^ cb->w[i]) & mask) { diffi[nd] = (uint8_t)i; nd++; }
    }
    chain_t *run = ca, *oth = cb;
    put_block(m, run);
    put_state(h, md);
    sha_ll_continue_block(SHA2_256);
    for (;;) {
        int next = oth->j < oth->stop;
        if (next) {                              /* while run's hash is running */
            for (int k = 0; k < nd; k++) {
                unsigned wi = diffi[k];
                m[wi] = wi == 4 ? (oth->w[4] & 0x0000ffffu) : oth->w[wi];
            }
            put_value(m, oth);
        }
        while (sha_ll_busy()) { }
        get_value(h, run);
        if (next) {
            put_state(h, md);
            sha_ll_continue_block(SHA2_256);
            chain_t *t = run; run = oth; oth = t;
        } else if (run->j < run->stop) {
            put_value(m, run);                   /* the message registers hold run's block apart from words 5..9 */
            put_state(h, md);
            sha_ll_continue_block(SHA2_256);
        } else {
            break;
        }
    }
}

static void chain_single(chain_t *c, const uint32_t md[8])
{
    volatile uint32_t *h = (volatile uint32_t *)SHA_H_MEM;
    volatile uint32_t *m = (volatile uint32_t *)SHA_M_MEM;
    put_block(m, c);
    for (;;) {
        put_state(h, md);
        sha_ll_continue_block(SHA2_256);
        while (sha_ll_busy()) { }
        get_value(h, c);
        if (c->j >= c->stop) break;
        put_value(m, c);
    }
}

static void chains_hw(const uint32_t mid[8], uint8_t *blk, size_t count, const uint8_t *start, const uint8_t *stop)
{
    uint32_t md[8];
    chain_t cs[2];
    if (on_sw_core()) {
        for (size_t c = 0; c < count; c++) {
            uint8_t *b = blk + 64 * c, out[16];
            for (unsigned j = start[c]; j < stop[c]; j++) {
                b[18] = 0; b[19] = 0; b[20] = 0; b[21] = (uint8_t)j;
                mid16_sw(out, mid, b);
                memcpy(b + 22, out, 16);
            }
            wipe_fn(out, 0, sizeof out);
        }
        return;
    }
    for (int i = 0; i < 8; i++) md[i] = __builtin_bswap32(mid[i]);
    txt_known = 0;                               /* the message registers are written below, past the shadow */
    size_t c = 0;
    for (;;) {
        int n = 0;
        while (c < count && n < 2) {
            if (stop[c] > start[c]) { chain_init(&cs[n], blk + 64 * c, start[c], stop[c]); n++; }
            c++;
        }
        if (n == 0) break;
        if (n == 2) chain_pair(&cs[0], &cs[1], md);
        else chain_single(&cs[0], md);
        for (int k = 0; k < n; k++) memcpy(cs[k].b + 22, cs[k].d, 16);
    }
    wipe_fn(cs, 0, sizeof cs);                   /* chain values may be secret */
}

/* Parallel runner for shrincs_set_parallel: a worker task on core 1 takes jobs from a shared counter while at least
 * slow_ratio are left (it hashes in software, several times slower than the peripheral on core 0), so that core 0
 * does not wait long for the worker's last job. The caller must run on core 0. */
static volatile uint32_t slow_ratio = 4;          /* sha_hw_set_slow_ratio; 2..5 measured equal, 2026-12-13 */
static TaskHandle_t worker;
static SemaphoreHandle_t go, done;
static shrincs_job_fn w_job;
static void *w_ctx;
static uint32_t w_count, w_next;

static void worker_task(void *arg)
{
    (void)arg;
    for (;;) {
        xSemaphoreTake(go, portMAX_DELAY);
        for (;;) {
            uint32_t i = __atomic_load_n(&w_next, __ATOMIC_ACQUIRE);
            if (i >= w_count || w_count - i < slow_ratio) break;
            if (__atomic_compare_exchange_n(&w_next, &i, i + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                w_job(w_ctx, i, 0);
        }
        xSemaphoreGive(done);
    }
}

static void runner(shrincs_job_fn job, void *ctx, uint32_t count)
{
    if (count < 2 * slow_ratio) {
        for (uint32_t i = 0; i < count; i++) job(ctx, i, 1);
        return;
    }
    w_job = job;
    w_ctx = ctx;
    w_count = count;
    __atomic_store_n(&w_next, 0, __ATOMIC_RELEASE);
    xSemaphoreGive(go);
    for (;;) {
        uint32_t i = __atomic_fetch_add(&w_next, 1, __ATOMIC_ACQ_REL);
        if (i >= count) break;
        job(ctx, i, 1);
    }
    xSemaphoreTake(done, portMAX_DELAY);
}

void sha_hw_set_slow_ratio(uint32_t r)
{
    slow_ratio = r ? r : 1;
}

void sha_hw_dual(int on)
{
    if (on && !worker) {
        go = xSemaphoreCreateBinary();
        done = xSemaphoreCreateBinary();
        if (!go || !done || xTaskCreatePinnedToCore(worker_task, "shr_worker", 8 * 1024, NULL, 5, &worker, 1) != pdPASS)
            abort();
    }
    sw_core = on ? 1 : -1;
    shrincs_set_parallel(on ? runner : NULL);
}

/* many_hw (shr_sha256_set_many): independent short hashes, pipelined as in chains_hw: the next block's words that
 * differ from the current one are written while the current hash runs. */
static void many_hw(uint8_t *out, const uint32_t mid[8], const uint8_t *blk, size_t count)
{
    if (on_sw_core()) {
        for (size_t i = 0; i < count; i++) mid16_sw(out + 16 * i, mid, blk + 64 * i);
        return;
    }
    if (count == 0) return;
    volatile uint32_t *h = (volatile uint32_t *)SHA_H_MEM;
    volatile uint32_t *m = (volatile uint32_t *)SHA_M_MEM;
    uint32_t md[8];
    for (int i = 0; i < 8; i++) md[i] = __builtin_bswap32(mid[i]);
    txt_known = 0;                               /* the message registers are written below, past the shadow */
    const uint32_t *w = (const uint32_t *)blk;   /* aligned (sha256.h) */
    for (int k = 0; k < 16; k++) m[k] = w[k];
    put_state(h, md);
    sha_ll_continue_block(SHA2_256);
    for (size_t i = 0; i < count; i++) {
        const uint32_t *cur = w + 16 * i, *nx = cur + 16;
        int more = i + 1 < count;
        if (more)                                /* while hash i runs */
            for (int k = 0; k < 16; k++)
                if (nx[k] != cur[k]) m[k] = nx[k];
        while (sha_ll_busy()) { }
        uint32_t d0 = h[0], d1 = h[1], d2 = h[2], d3 = h[3];
        if (!(d0 | d1 | d2 | d3)) abort();       /* as in mid16_hw: the engine did not run */
        if (more) {
            put_state(h, md);
            sha_ll_continue_block(SHA2_256);
        }
        uint8_t *o = out + 16 * i;
        memcpy(o, &d0, 4); memcpy(o + 4, &d1, 4); memcpy(o + 8, &d2, 4); memcpy(o + 12, &d3, 4);
    }
}

void sha_hw_start(void)
{
    esp_sha_acquire_hardware();
    txt_known = 0;                               /* someone else may have used the peripheral */
    esp_sha_set_mode(SHA2_256);
    shr_sha256_set_compress(compress_hw);
#if !SHRINCS_FW_GENERIC
    shr_sha256_set_mid16(mid16_hw);
    shr_sha256_set_chains(chains_hw);
    shr_sha256_set_many(many_hw);
#endif
}

void sha_hw_stop(void)
{
    txt_known = 0;
    wipe_fn(txt, 0, sizeof txt);
    shr_sha256_set_chains(NULL);
    shr_sha256_set_many(NULL);
    shr_sha256_set_mid16(NULL);
    shr_sha256_set_compress(NULL);
    esp_sha_release_hardware();
}

int sha_hw_selftest(void (*fill)(void *, size_t), int blocks)
{
    int mismatches = 0;
    for (int n = 0; n < blocks; n++) {
        uint32_t a[8], b[8], mid[8], blkw[16];
        uint8_t blk[65], sw[16], hw[16];
        fill(a, sizeof a);
        fill(blk, sizeof blk);
        memcpy(b, a, sizeof a);
        shr_sha256_compress_sw(a, blk + (n & 1));    /* odd n: unaligned block */
        sha_hw_start();
        compress_hw(b, blk + (n & 1));
        sha_hw_stop();
        mismatches += memcmp(a, b, sizeof a) != 0;
        /* the short hash: software default against the direct register path, same midstate and block */
        fill(mid, sizeof mid);
        fill(blkw, sizeof blkw);
        shr_sha256_mid16(sw, mid, (const uint8_t *)blkw);
        sha_hw_start();
        mid16_hw(hw, mid, (const uint8_t *)blkw);
        sha_hw_stop();
        mismatches += memcmp(sw, hw, sizeof sw) != 0;
        /* consecutive short hashes whose blocks differ in a few words only: checks that the message registers keep
           what was written before, which the skipping of unchanged words relies on */
        sha_hw_start();
        for (int k = 0; k < 4; k++) {
            blkw[(n + 3 * k) % 16] ^= 0x01010101u * (uint32_t)(k + 1);
            shr_sha256_mid16(sw, mid, (const uint8_t *)blkw);    /* hook installed: this is the hardware path */
            shr_sha256_set_mid16(NULL);
            uint8_t ref[16];
            shr_sha256_mid16(ref, mid, (const uint8_t *)blkw);   /* software */
#if !SHRINCS_FW_GENERIC
            shr_sha256_set_mid16(mid16_hw);
#endif
            mismatches += memcmp(sw, ref, sizeof ref) != 0;
        }
        sha_hw_stop();
        /* WOTS chains: the hook against the software default, 5 random blocks (all words differ between chains),
           random start and stop, one chain without steps */
        static uint8_t ref[5 * 64] __attribute__((aligned(4))), hwb[5 * 64] __attribute__((aligned(4)));
        uint8_t st[5], sp[5];
        fill(ref, sizeof ref);
        fill(st, sizeof st);
        fill(sp, sizeof sp);
        for (int k = 0; k < 5; k++) {
            st[k] %= 16;
            sp[k] = (uint8_t)(k == n % 5 ? st[k] : st[k] + 1 + sp[k] % 16);
        }
        memcpy(hwb, ref, sizeof ref);
        shr_sha256_chains(mid, ref, 5, st, sp);                   /* no hook installed: software */
        sha_hw_start();
        shr_sha256_chains(mid, hwb, 5, st, sp);
        sha_hw_stop();
        for (int k = 0; k < 5; k++) mismatches += memcmp(ref + 64 * k + 22, hwb + 64 * k + 22, 16) != 0;
        /* independent hashes: the hook against the software default, 1 + n % 5 random blocks, two equal words */
        uint8_t outs[5 * 16], outh[5 * 16];
        size_t cnt = 1 + (size_t)n % 5;
        fill(ref, sizeof ref);
        memcpy(ref + 64, ref, 8);
        shr_sha256_many(outs, mid, ref, cnt);
        sha_hw_start();
        shr_sha256_many(outh, mid, ref, cnt);
        sha_hw_stop();
        mismatches += memcmp(outs, outh, 16 * cnt) != 0;
    }
    return mismatches;
}

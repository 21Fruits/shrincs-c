/*
 * SHA-256 on the SHA peripheral of the ESP32-P4, as an alternative backend for src/sha256.c. SHRINCS interleaves many
 * short hashes with a shared midstate, so every call writes the chaining value into the peripheral, hashes one block
 * in block mode and reads the result back. The peripheral stays acquired between sha_hw_start() and sha_hw_stop(), so
 * nothing else may use it in between.
 *
 * Two hooks:
 *  - compress_hw (shr_sha256_set_compress): the general compression function, through the SHA core API of ESP-IDF's
 *    mbedtls port (sha/sha_core.h).
 *  - mid16_hw (shr_sha256_set_mid16): the short hash from a midstate, SHRINCS's hot path, with direct register access
 *    (hal/sha_ll.h): 8 words of state in, the block words that changed since the last call in, 4 words of digest
 *    out. The message registers keep their content after a block (the self-test checks this on the chip), so a
 *    shadow copy of what they hold lets us skip unchanged words; every other use of the peripheral invalidates it.
 *    Not installed when the firmware is built with SHRINCS_FW_GENERIC (the comparison build, see CMakeLists.txt).
 * Both use private headers of ESP-IDF and are tied to v6.1.1.
 *
 * Byte order: the peripheral's digest words are the digest bytes in memory (ESP-IDF copies them to the output
 * unchanged), so on this little-endian CPU each host word is byte-swapped, and the first 4 digest words are the 16
 * output bytes as they are.
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "hal/sha_ll.h"
#include "sha/sha_core.h"
#include "sha256.h"
#include "sha_hw.h"

static void *(*const volatile wipe_fn)(void *, int, size_t) = memset;

/* What the message registers hold, as far as mid16_hw knows. A block may be secret, so the shadow is wiped on stop. */
static uint32_t txt[16];
static int txt_known;

static void compress_hw(uint32_t h[8], const uint8_t blk[64])
{
    txt_known = 0;                               /* esp_sha_block overwrites the message registers */
    uint32_t st[8], b[16];
    memcpy(b, blk, 64);                          /* the peripheral reads 32-bit words: needs alignment */
    for (int i = 0; i < 8; i++) st[i] = __builtin_bswap32(h[i]);
    esp_sha_write_digest_state(SHA2_256, st);
    esp_sha_block(SHA2_256, b, false);
    esp_sha_read_digest_state(SHA2_256, st);     /* waits until the peripheral is idle */
    for (int i = 0; i < 8; i++) h[i] = __builtin_bswap32(st[i]);
    wipe_fn(b, 0, sizeof b);                     /* the block may be secret: best-effort wiping, as in sha256.c */
}

/* The last midstate and its form for the peripheral. A midstate depends on pk_seed only, so it is public. */
static uint32_t mid_host[8], mid_dev[8];
static int mid_known;

/* Kept lean on purpose (measured on the chip, docs of the internal repo: about a quarter of the time per hash went to
 * bookkeeping here): branch-free midstate check, register writes through plain volatile stores, the digest read
 * straight into out when out is word-aligned, so no stack copy needs wiping. */
static void mid16_hw(uint8_t out[16], const uint32_t mid[8], const uint8_t blk[64])
{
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

void sha_hw_start(void)
{
    esp_sha_acquire_hardware();
    txt_known = 0;                               /* someone else may have used the peripheral */
    esp_sha_set_mode(SHA2_256);
    shr_sha256_set_compress(compress_hw);
#if !SHRINCS_FW_GENERIC
    shr_sha256_set_mid16(mid16_hw);
#endif
}

void sha_hw_stop(void)
{
    txt_known = 0;
    wipe_fn(txt, 0, sizeof txt);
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
    }
    return mismatches;
}

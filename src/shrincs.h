/* SHRINCS (stateful FXMSS/WOTS+C + stateless SLH-DSA-style hypertree), own C implementation of the draft
 * specification github.com/SHRINCS/shrincs-bip, commit f6ec72bce4835a4b881a759c464c34c1aeb6d7a8
 * (SHRINCS.md and impl/shrincs.py, CC0-1.0 OR MIT). Research code for the lab, not for production:
 * no state management here (the caller owns the state counter, see README.md), and secrets are
 * wiped only on a best-effort basis. Not thread-safe (see sha256.h).
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#ifndef SHRINCS_C_SHRINCS_H
#define SHRINCS_C_SHRINCS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SHRINCS_SEED_BYTES        48
#define SHRINCS_STRUCTURE_BYTES   2
#define SHRINCS_SECKEY_BYTES      82
#define SHRINCS_PUBKEY_BYTES      48
#define SHRINCS_SL_SIG_BYTES      5777   /* stateless signature */
#define SHRINCS_SF_SIG_BYTES_MIN  548    /* stateful signature, leaf at depth 1 */
#define SHRINCS_SF_SIG_BYTES_MAX  4619   /* stateful signature, leaf at depth 255 */
#define SHRINCS_SIG_BYTES_MAX     SHRINCS_SL_SIG_BYTES
#define SHRINCS_CTX_BYTES_MAX     255

#define SHRINCS_SHAPE_UNBALANCED  0
#define SHRINCS_SHAPE_BALANCED    1
#define SHRINCS_BXMSS_MAX_DEPTH   64

#define SHRINCS_OK                 0
#define SHRINCS_ERR_STRUCTURE     -1   /* unknown shape, depth 0 or balanced depth > 64 */
#define SHRINCS_ERR_GRIND         -2   /* no WOTS+C counter found (practically impossible) */
#define SHRINCS_ERR_ARG           -3   /* ctx longer than 255 bytes */
#define SHRINCS_ERR_CACHE         -4   /* node cache of the wrong size, or not matching the key */

#define SHRINCS_CACHE_MAX_BXMSS_DEPTH 16   /* the node cache of BXMSS 16 is 2 MB */

/* Key generation from a 48-byte seed and a 2-byte FXMSS structure (shape, depth). The caller must reject depths
 * it cannot afford: a balanced tree of depth d costs 2^d WOTS+C key generations. */
int shrincs_keygen(uint8_t seckey[SHRINCS_SECKEY_BYTES], uint8_t pubkey[SHRINCS_PUBKEY_BYTES],
                   const uint8_t seed[SHRINCS_SEED_BYTES], const uint8_t structure[SHRINCS_STRUCTURE_BYTES]);

void shrincs_pubkey_from_seckey(uint8_t pubkey[SHRINCS_PUBKEY_BYTES], const uint8_t seckey[SHRINCS_SECKEY_BYTES]);

/* Signs on the stateful path when state_ctr is non-NULL and selects a usable leaf, otherwise on the stateless path.
 * sig must ALWAYS hold SHRINCS_SIG_BYTES_MAX bytes: a counter past the last leaf is not an error, it gives a
 * stateless signature of that size. *siglen receives the length; after an error it is 0 and sig may hold a part of
 * a signature. opt_rand may be NULL (deterministic stateless signing); the stateful path ignores it. msg and ctx may
 * be NULL when their length is 0 (also in shrincs_verify).
 * CAUTION: signing two different (message, ctx) pairs with the same key and the same *state_ctr breaks the
 * scheme. The caller must durably store the incremented counter BEFORE calling this function. */
int shrincs_sign(uint8_t *sig, size_t *siglen, const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                 size_t ctxlen, const uint8_t seckey[SHRINCS_SECKEY_BYTES], const uint64_t *state_ctr,
                 const uint8_t opt_rand[16]);

/* Node cache: the specification suggests caching FXMSS nodes; this is one concrete form. All public FXMSS nodes are
 * kept, so that stateful signing reads the authentication path instead of recomputing it (same signatures, far
 * fewer hashes). The nodes are public, so the cache may live in untrusted storage (flash, host); check it with
 * shrincs_cache_check before use.
 * shrincs_cache_bytes: size for a structure (unbalanced depth d: 32*d; balanced: 16*(2^(d+1)-2), up to depth
 * SHRINCS_CACHE_MAX_BXMSS_DEPTH), 0 if not supported. */
size_t shrincs_cache_bytes(const uint8_t structure[SHRINCS_STRUCTURE_BYTES]);
int shrincs_cache_build(uint8_t *cache, size_t cachelen, const uint8_t seckey[SHRINCS_SECKEY_BYTES]);
/* 1 if every node in the cache is consistent and the root equals the public key's sf_root, else 0. */
int shrincs_cache_check(const uint8_t *cache, size_t cachelen, const uint8_t structure[SHRINCS_STRUCTURE_BYTES],
                        const uint8_t pubkey[SHRINCS_PUBKEY_BYTES]);
/* As shrincs_sign; cache may be NULL (then cachelen is ignored). A cache that is not NULL must have exactly
 * shrincs_cache_bytes() bytes, otherwise SHRINCS_ERR_CACHE; this includes structures without a cache (size 0).
 * The stateless path does not read the cache.
 * The cache is NOT checked here (only its length): a damaged cache gives an invalid signature and the leaf is spent.
 * Call shrincs_cache_check first, and verify every signature before release. */
int shrincs_sign_cached(uint8_t *sig, size_t *siglen, const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                        size_t ctxlen, const uint8_t seckey[SHRINCS_SECKEY_BYTES], const uint64_t *state_ctr,
                        const uint8_t opt_rand[16], const uint8_t *cache, size_t cachelen);

/* Top tree cache for the stateless path (our addition): the top layer of the hypertree is a single XMSS tree that
 * every stateless signature uses. The cache keeps its 1022 public nodes below the root, so that signing reads that
 * layer's authentication path instead of recomputing it (one of five layers; same signatures). Like the node cache
 * it holds public values only and may live in untrusted storage; check it with shrincs_top_cache_check before use.
 * Only path nodes are taken from it. The values the one-time keys sign are always recomputed, so a wrong cache
 * gives an invalid signature but cannot make a one-time key sign two different values. */
#define SHRINCS_TOP_CACHE_BYTES 16352
int shrincs_top_cache_build(uint8_t cache[SHRINCS_TOP_CACHE_BYTES], const uint8_t seckey[SHRINCS_SECKEY_BYTES]);
/* 1 if every node in the cache is consistent and the root equals the public key's sl_root, else 0. */
int shrincs_top_cache_check(const uint8_t cache[SHRINCS_TOP_CACHE_BYTES], const uint8_t pubkey[SHRINCS_PUBKEY_BYTES]);
/* As shrincs_sign_cached, with the top tree cache for the stateless path; top_cache may be NULL. The stateful path
 * does not read it. It is NOT checked here. */
int shrincs_sign_caches(uint8_t *sig, size_t *siglen, const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                        size_t ctxlen, const uint8_t seckey[SHRINCS_SECKEY_BYTES], const uint64_t *state_ctr,
                        const uint8_t opt_rand[16], const uint8_t *cache, size_t cachelen,
                        const uint8_t top_cache[SHRINCS_TOP_CACHE_BYTES]);

/* Returns 1 for a valid signature, 0 otherwise. */
int shrincs_verify(const uint8_t *msg, size_t msglen, const uint8_t *sig, size_t siglen, const uint8_t *ctx,
                   size_t ctxlen, const uint8_t pubkey[SHRINCS_PUBKEY_BYTES]);

#ifdef __cplusplus
}
#endif

#endif

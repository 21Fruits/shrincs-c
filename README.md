# shrincs-c

An independent C implementation of **SHRINCS**, written from the specification and its executable reference. SHRINCS
is the hash-based signature scheme proposed for a Bitcoin cryptography upgrade ([specification draft](https://github.com/SHRINCS/shrincs-bip), commit `4a01ad5`; discussion:
[Design for a Bitcoin cryptography upgrade](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338)).
It covers key generation, stateful signing (WOTS+C / FXMSS), stateless signing (the SLH-DSA-style hypertree with the
SHRINCS parameter set) and verification. SHA-256 is part of the code; there are no other dependencies. It implements the BIP draft above, not the earlier
construction of the SHRINCS paper (with PORS+FP for the stateless part); signatures of the two are not compatible.

21 Fruits builds hardware and software for the Bitcoin ecosystem. We wrote this to learn what SHRINCS costs on a
hardware signer and to contribute tests and data to its review.

## Status and limits

Please read this before using anything here.

- **Research code, not reviewed.** It has not been audited. Do not use it to protect funds.
- **It follows a draft.** The SHRINCS specification is a draft without a BIP number. A change upstream can change
  every vector here; this repository is pinned to commit `4a01ad5`.
- **What our tests show:** the code computes the same bytes as the authors' reference on every vector we have and on
  every fuzzing input we compared.
- **What they do not show:** that the scheme is secure, or that this code has no defects outside the tested cases.
  We checked the tests by removing single checks from the verifier (mutation tests): the WOTS+C constant-sum check,
  the leaf-index range check and the ctx length check are now covered by dedicated vectors; removing the
  minimum/maximum signature length is still not noticed (it does not change a result; the exact length check covers
  it).
- **The library does not verify its own signatures and does not check the integrity of the secret key.** Since
  `4a01ad5` the specification requires (MUST) that a secret key is not modified between key generation and signing;
  the caller has to provide that. Against computation faults, which the specification also requires on hardware
  where faults are a concern, `shrincs_sign_checked` computes each signature twice (see
  [Fault countermeasure](#fault-countermeasure-checked-signing)) and checks the hash against known answers before
  and after; a fault that repeats identically in both computations and spares the known-answer blocks is not
  detected. A signer should also verify every signature before releasing it (our firmware
  does), but by the specification that alone does not detect a fault during stateless signing.
- **Constant time and side channels are not analysed.** Chain lengths depend on public values only. The SHA-256
  implementation and the memory access patterns have not been evaluated; power analysis and fault injection are out
  of scope here.
- **Secrets are wiped on a best-effort basis.** `make test-residue` runs every operation on a stack of its own and
  searches it afterwards for the key seeds and for the secret WOTS+C chain values of the leaf that signed. Since
  2026-12-09 it finds none with gcc 13 and clang 18 on x86-64 at `-O0`, `-Og` and `-O2`; before that, chain values
  of the leaf stayed behind. The test sees the stack only (not registers), only these compilers, and not the
  secret values of the stateless part other than the two seeds.
- **Not thread-safe.** The SHA-256 code keeps a global compression counter and global pointers to its hooks. Use the
  library from one thread at a time. An optional parallel runner (`shrincs_set_parallel`) lets the library hand
  independent leaves to other cores; the hooks must then be safe there, and the counter may miss a few counts.
- **Stack use depends on the compiler.** The library allocates nothing on the heap. On x86-64 the residue test
  measured at most about 4 KB with gcc 13 and about 10 KB with clang 18 at `-Og` and `-O2` (clang inlines the tree
  recursion). These figures predate the batched hash hooks of 2026-12-13, which keep up to 16 blocks of 64 bytes and
  a 4 KB leaf buffer on the stack. For the ESP32-P4 see the firmware results.
- **No state management.** The library signs with the state counter it is given. Keeping that counter correct is the
  caller's job, and the hardest part of using SHRINCS safely. See the section *State* and the authors'
  [`docs/state.md`](https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/docs/state.md).
- **Where it was tested:** on x86-64 Linux, on the ESP32-P4 in Espressif's emulator, and on a Waveshare ESP32-P4-Pico
  board (2026-12-10). Measurements, with their conditions, are in the section *Cost*.

## Contents

| Path | Content |
|---|---|
| `src/shrincs.c`, `src/shrincs.h` | SHRINCS: keygen, sign, verify, three optional caches of public nodes and an optional parallel runner (below) |
| `src/sha256.c`, `src/sha256.h` | SHA-256 (FIPS 180-4); compression, short hashes, WOTS chains and batches can be handed to a hardware backend |
| `tools/shrincs_cli.c` | line-based driver used by the tests |
| `test/` | tests, vector generator, fuzzing corpus and differential scripts |
| `test/vectors/` | the authors' vectors and extra vectors from their reference ([origin](test/vectors/README.md)) |
| `fuzz/` | libFuzzer targets |
| `docs/signer-guide.md` | a guide for implementers of SHRINCS on a signing device: what to do, why, how we checked it, what is not checked |
| `firmware/esp32p4/` | test firmware for the ESP32-P4, on a board or in Espressif's emulator: measurements and a power-cut test of store-then-sign ([details](firmware/esp32p4/README.md)) |

API (`src/shrincs.h`):

```c
int shrincs_keygen(uint8_t seckey[82], uint8_t pubkey[48], const uint8_t seed[48], const uint8_t structure[2]);
int shrincs_sign(uint8_t *sig, size_t *siglen, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                 const uint8_t seckey[82], const uint64_t *state_ctr /* NULL: stateless */, const uint8_t opt_rand[16]);
int shrincs_verify(const uint8_t *msg, size_t msglen, const uint8_t *sig, size_t siglen, const uint8_t *ctx,
                   size_t ctxlen, const uint8_t pubkey[48]);

/* optional node cache (see below) */
size_t shrincs_cache_bytes(const uint8_t structure[2]);
int shrincs_cache_build(uint8_t *cache, size_t cachelen, const uint8_t seckey[82]);
int shrincs_cache_check(const uint8_t *cache, size_t cachelen, const uint8_t structure[2], const uint8_t pubkey[48]);
int shrincs_sign_cached(/* as shrincs_sign */ ..., const uint8_t *cache, size_t cachelen);

/* optional top tree cache for the stateless path (see below), 16352 bytes */
int shrincs_top_cache_build(uint8_t cache[16352], const uint8_t seckey[82]);
int shrincs_top_cache_check(const uint8_t cache[16352], const uint8_t pubkey[48]);
int shrincs_sign_caches(/* as shrincs_sign_cached */ ..., const uint8_t top_cache[16352]);

/* fault countermeasure: signs twice, returns the signature only if both agree (see below) */
int shrincs_sign_checked(/* as shrincs_sign_caches */ ...);   /* SHRINCS_ERR_FAULT (-5) if they differ */

/* experiment: middle cache, all 512 trees of the second-highest layer, 8 388 608 bytes (see below) */
int shrincs_mid_cache_build(uint8_t *cache, const uint8_t seckey[82], uint32_t first, uint32_t count);
int shrincs_mid_cache_check(const uint8_t *cache, const uint8_t seckey[82], const uint8_t top_cache[16352],
                            uint32_t first, uint32_t count);
void shrincs_set_mid_cache(const uint8_t *cache);   /* used by stateless signing with a top tree cache */

/* optional: progress callback and parallel runner for independent leaves (see below) */
void shrincs_set_progress(shrincs_progress_fn f, void *user);
void shrincs_set_parallel(shrincs_parallel_fn f);
```

Sizes: public key 48 bytes, secret key 82 bytes, stateful signature 548 to 4615 bytes, stateless signature 5777 bytes.
The signature buffer must always hold 5777 bytes: a counter past the last leaf is not an error, the call then
returns a stateless signature.

## How to check it yourself

On Linux with `gcc` and Python 3:

```sh
make test           # against the authors' vectors and the extra vectors
make test-asan      # the same with AddressSanitizer and UBSan
make test-generic   # the same with the one-block hash path switched off (see Cost)
make test-residue   # search the stack for secrets after each call (gcc, and clang if installed)
make fuzz           # libFuzzer targets, 10 minutes each (needs clang and OpenSSL headers)
```

What `make test` checks, with values that do not come from this code:
1. **SHA-256:** the NIST example values and the empty string, and Python's `hashlib` for every length from 0 to 300
   bytes and four longer inputs.
2. **The authors' vectors**, unchanged. Their SHA-256 must equal the fingerprints in the upstream repository. Keygen
   and signatures must match byte for byte.
3. **Extra vectors** from the same upstream reference: every leaf of the unbalanced depth-3 and balanced
   depth-1 trees and four of eight leaves of a balanced depth-3 tree, counters past the last leaf, leaves at depth
   64, 65 and 70 (4-byte index), message lengths at SHA-256 block borders, ctx lengths 0, 1, 3, 14, 17 and 255,
   `opt_rand`.
4. **Rejection:** every valid signature must fail after one changed byte (9 positions), when shortened, extended or
   empty, and with another message, ctx or key. Key generation and signing refuse an unknown shape, a balanced depth above 32 and a
   depth of 0, as the specification requires.
5. **Node cache:** the same signatures with the cache; a cache with one changed byte (5 positions per key) is
   rejected by `shrincs_cache_check`. **Top tree cache:** every stateless signature of the vectors is the same
   bytes with it; with one changed byte (7 positions, two keys) it is rejected by `shrincs_top_cache_check`.
6. **Single checks of the verifier:** four signatures from a modified reference whose WOTS+C index set does not have
   the constant sum (`test/gen_sum_vectors.py`; the reference accepts them only without its sum check), four at the
   first leaf index past the end of the tree, under keys made to fit (`test/gen_index_vectors.py`; the reference
   accepts them only without its range check), and a ctx of 256 bytes built to hash like a valid signature with an
   empty ctx. All must be rejected.
7. **Calling conventions:** an empty message and an empty ctx passed as `NULL` give the same signature as empty
   buffers, and a cache pointer with length 0 is refused, also for structures that have no node cache. Both were
   defects we found in a review of our own code on 2026-12-09 (undefined behaviour, and a read outside the cache
   buffer); the tests did not exercise either before.

**FIPS 205 conformance of the stateless part:** `make test-slhdsa` builds the library with the parameter set
SLH-DSA-SHA2-128s instead of SHRINCS's (`-DSHRINCS_SLH_DSA_128S`, a test build only) and runs NIST's ACVP vectors
for it: key generation, signing (deterministic and with additional randomness) and verification, pure external
interface ([test/vectors](test/vectors/README.md)). Result on 2026-12-11: **38 of 38** (10 key pairs, 14
signatures byte for byte, 14 verification results including 12 invalid signatures), also with AddressSanitizer/UBSan
and with the generic hash path. Not covered: the internal and pre-hash interfaces, and the other parameter sets.
The SHRINCS parameter set itself has no NIST vectors; this checks the code that both share.

`.github/workflows/test.yml` is set up to run `make test`, `make test-asan`, `make test-generic`, `make test-fault`,
`make test-slhdsa` and a short fuzzing run on every push.

Result on 2026-12-11, after moving to upstream commit `4a01ad5`, adding checked signing with the hash self-test and
the provisional negative vectors of the open pull request #144 (`eec73d1`, see [test/vectors](test/vectors/README.md)):
**1055 of 1055 checks passed**, with `-O2`, with AddressSanitizer/UBSan and with the generic hash path;
`make test-fault`: 1141 of 1141 (2382 of 2382 since the grinding fault test of 2026-12-12, below). Since the
progress callback of 2026-12-12 (below): 1091 of 1091, `make test-fault` 2418 of 2418. Since the chains, batches,
parallel runner and middle cache of 2026-12-13 (below): 1117 of 1117 (also with the generic hash path),
`make test-fault` 2444 of 2444, `make test-slhdsa` 38 of 38. With the WOTS+C constant-sum check removed, exactly the eight constant-sum vectors of
#144 are accepted.
(The count fell from 898 because the depth-0 vector was removed; depth 0 is now a rejection test.) The compiler ran with
`-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror`.

**Fuzzing** (`fuzz/`): verification on arbitrary input, sign/verify round trips with eight tree shapes (each signature
also compared with the cached path), SHA-256 against OpenSSL, and the node cache functions on arbitrary structures,
lengths and contents (added on 2026-12-09, after the defect above). Our runs of the first three targets:
- 2026-12-08, 30 minutes per target: 5.6 million verifications, 12 165 round trips and 49 million SHA-256 inputs;
- 2026-12-08/09, overnight, at least 3.5 hours per target in parallel (the run stopped before the planned 8 hours;
  counts are from the last log line): 37 million verifications, 72 581 round trips
  (each also compared with the cached path) and 1.07 billion SHA-256 inputs.

No findings. These are still modest runs; the round-trip target is slow under the sanitizers (about 5 runs per
second), so it reached far fewer inputs than the others.

The node cache target is new and has only short runs so far. Against the code before the fix it found the read
outside the cache buffer within a minute (three runs: 5, 17 and 53 seconds). On the current code, 2026-12-09, two and
a half minutes per target: 104 011 inputs for the cache target, no findings in any of the four. After moving to
`4a01ad5` (2026-12-10), two minutes per target: 572 475 verifications, 594 round trips, 2.9 million SHA-256 inputs
and 81 197 cache inputs, no findings.

**Differential check against the reference:** `test/fuzz_differential.py` replays the fuzzing corpora against the
authors' Python reference. Run their code in an environment of your choice; we used a separate one. Our run: the
same answer on all 88 verification inputs, and all 107 round-trip signatures byte-identical. On the corpora of the
overnight run: the same answer on all 42 verification inputs, and all 117 round-trip signatures byte-identical (one
of them stateless; the reference needs about 10 seconds for each stateless signature). Against the reference at
`4a01ad5` (2026-12-10): the same answer on all 44 verification inputs, and all 125 round-trip signatures
byte-identical.

## Cost

Counted in SHA-256 compressions, which do not depend on the machine:

| Operation | Compressions |
|---|---|
| Keygen | ≈ 292 000 for the root of the stateless tree, plus ≈ 520 per leaf of the stateful tree |
| Stateful sign, UXMSS depth 31, path recomputed | ≈ 16 500 |
| Stateful sign, UXMSS depth 255, path recomputed | ≈ 133 000 |
| Stateful sign, BXMSS depth 10, path recomputed | ≈ 534 000 |
| Stateful sign with the node cache, any of these trees | ≈ 280 to 530 (depends on the grinding counter) |
| Stateless sign | ≈ 1 707 500 |
| Stateless sign with the top tree cache | ≈ 1 418 200 (17 % less); building the cache once: ≈ 292 400 |
| Stateless sign with the top and the middle cache | ≈ 1 126 000 (computed: one tree of 292 352 fewer, 525 more inside signing to fold and MAC-verify the cached tree and reconstructed root) |
| Verify, stateful / stateless | ≈ 255 to 510 / ≈ 1 400 to 1 750 |
| Checked sign (`shrincs_sign_checked`) | twice the sign above, plus two SHA-256 of the signature (≤ 92 each) and two hash self-tests (7 each) |

The counts without cache agree with those in the specification (e.g. 16 510 and 1 707 229 on average). Times on the
ESP32-P4 are in [firmware/esp32p4](firmware/esp32p4/README.md#results).

Almost all of these compressions are short hashes: an address plus 16 or 32 bytes, hashed from the key's midstate.
The code builds that one padded block directly and calls the compression function once, without the streaming
SHA-256 code around it. A platform can replace this step (`shr_sha256_set_mid16`), which the ESP32-P4 firmware uses
for direct access to the SHA peripheral. The number of compressions is the same either way; what changes is the
work around each one: on x86-64 about 5 % less time per signature (gcc 13, `-O2`). Building with
`-DSHRINCS_GENERIC_THASH` switches the path off for comparison; `make test-generic` runs all tests that way.

## Faster on a device: chains, batches, two cores

Since 2026-12-13 the library hands larger pieces of work to a platform, so that a SHA peripheral never waits for the
code around it:

- **Whole WOTS chains** (`shr_sha256_set_chains`): all chains of one one-time key at once, the PRF of each chain as
  its first step. The ESP32-P4 firmware runs two chains in turn and writes the next block into the peripheral while
  it still hashes the current one; we found on the chip that the peripheral takes the message block when a hash
  starts.
- **Batches of independent short hashes** (`shr_sha256_set_many`): FORS leaves (16 per batch) and the inner nodes of
  the subtrees, pipelined the same way.
- **A second core** (`shrincs_set_parallel`): the leaves of a subtree are independent jobs; the firmware's worker on
  core 1 hashes in software while core 0 keeps the peripheral. Only jobs on the calling thread call the progress
  callback.
- **Software SHA-256** unrolled (message schedule in a ring of 16 words): 2 698 instead of 3 545 cycles per
  compression on the ESP32-P4.

Signatures stay byte-identical; without hooks or runner everything runs as before. Stateless signing on the
ESP32-P4 (400 MHz, `-O2`, median of 5 runs; [details](firmware/esp32p4/README.md#results)):

| Stateless signature | until 2026-12-12 | one core | two cores |
|---|---|---|---|
| without caches | 4.11 s | 2.79 s | 2.30 s |
| with the top tree cache | 3.42 s | 2.32 s | 1.92 s |
| with the top tree cache and the middle cache (experiment) | – | – | 1.54 s |

One chain step costs about 620 cycles on the peripheral, of which it computes for about 160; the rest is about 20
register accesses at about 30 cycles each. We see no further gain of more than about 1 % on this chip: what is left
is the number of hashes the scheme needs and those register accesses. We also tried the P4's vector unit (PIE) for
four hashes at once: its 32-bit additions saturate and it has no rotate, so it was not faster than plain C.

## Node cache

The FXMSS nodes are hashes of WOTS+C public keys, so they are public. `shrincs_cache_build` stores every node below
the root:
- 32·d bytes for an unbalanced tree of depth d;
- 16·(2^(d+1) − 2) bytes for a balanced tree, supported up to depth 16.

`shrincs_cache_check` verifies a cache against the public key. `shrincs_sign_cached` then reads the authentication
path instead of recomputing it. The signatures are byte-identical.

- **For:** stateful signing becomes cheap and independent of the tree size. The cache can live in untrusted storage,
  such as flash or the host, because it is public and checked before use. A shorter signing time also shortens the
  window between incrementing the state counter and releasing the signature.
- **Against:** it is memory the signer has to keep or fetch (32 KB for BXMSS depth 10). Building it costs once as
  much as one signature without it. `shrincs_sign_cached` does not check the cache: with a damaged cache it returns
  an invalid signature, and the leaf is spent. So check the cache with `shrincs_cache_check` before use, and verify
  the signature before release. The
  specification itself suggests caching FXMSS nodes; this is one concrete form of it, checked against the public key
  so that it may live in untrusted storage. The idea is the standard one from XMSS implementations, not new.

## Top tree cache (a prototype)

The stateless path signs through five layers of XMSS trees. The top layer is a single tree, the same for every
signature, and recomputing its authentication path is about one sixth of the work. `shrincs_top_cache_build` stores
that tree's 1022 nodes below the root (16 352 bytes); `shrincs_top_cache_check` verifies them against the public
key; `shrincs_sign_caches` then reads the path. The signatures are byte-identical.

- **For:** 17 % fewer compressions per stateless signature (measured: 1 707 517 without, 1 415 745 with the
  cache, for the same message). The nodes are public, so the cache may live in untrusted storage. Only path nodes
  come from the cache; the values that the one-time keys sign are always recomputed, so a wrong cache cannot make a
  one-time key sign two different values. Since 2026-12-13 signing with a cache also compares the resulting root
  with the public key and returns `SHRINCS_ERR_CACHE` (-4) with the output wiped instead of an invalid signature
  (`make test` signs with three caches in which every node is wrong: rejected by the check and by signing).
- **Against:** 16 KB to keep or fetch, and building it costs about as much as the saving of one signature, so it
  pays off from the second stateless signature on (key generation computes the same nodes; handing them out there
  would make the cache free, which is not implemented). The idea is the usual one from SPHINCS+ implementations,
  not new. The firmware's measurement program covers it, on the board as well (3.42 s instead of 4.11 s per
  stateless signature on the ESP32-P4 until 2026-12-12; 1.92 s instead of 2.30 s with
  today's hash path on two cores); the store-then-sign program does not use it.

## Middle cache (an experiment)

Caching the next layer as well needs all 512 trees of the second-highest layer, 8 388 608 bytes (8.0 MiB: 16 352
bytes of tree nodes plus a 32-byte domain-separated HMAC-SHA256 tag per tree). Unlike the top tree cache, this one
feeds a value that a one-time key signs: the root of the cached tree is signed by a key of the top layer. A wrong
cache could therefore make that key sign a wrong value, and together with a correct signature of another message that
is a reused one-time key. Because the top tree cache commits only to the top-layer WOTS-TW public keys and not to the
layer-3 roots, `shrincs_mid_cache_build` computes and folds each tree strictly inside trusted stack RAM (write-only
to the cache buffer) and appends a 32-byte HMAC-SHA256 tag over `(pk_seed, t, root)` keyed from `sk_seed || pk_seed`.
Before anything is signed with the top layer, signing checks the cached tree in `mid_tree_ok` (folding its leaves to
the root and verifying the tag in constant time: 518 compressions inside signing, 519 in standalone
`shrincs_mid_cache_check` including key context init) and re-verifies the tag directly on the reconstructed layer-3
root in trusted stack RAM after `xmss_pk_from_sig` (7 compressions, 525 total, closing TOCTOU between check and
authentication-path reads). On failure it returns `SHRINCS_ERR_CACHE` with `*siglen = 0` and the output wiped.
`shrincs_mid_cache_build` builds trees in any parts, `shrincs_mid_cache_check` checks them, `shrincs_set_mid_cache`
installs the cache for stateless signing with a top tree cache. Existing caches serialized in the earlier 16 352-byte
per-tree layout (8 372 224 bytes total) must be regenerated before use.

- **For:** one layer of five less per stateless signature (measured on the ESP32-P4 with the current format on
  2027-01-01: 1.54 s instead of 1.92 s, about 20 % less, the same as with the earlier format); the tree nodes are public and authenticated without
  keeping a persistent trusted root table in internal SRAM.
- **Against:** 8.0 MiB to keep, one cache per key (196 s to build on the ESP32-P4 with both cores, 0.59 s to
  check; 2027-01-01). Callers must keep stack,
  `seckey`, `top_cache`, and `sig` in trusted internal RAM, and validate cache size/format before calling
  `shrincs_set_mid_cache` (which takes no length parameter).
- **Limit:** the tag shows that a tree is the one that was built, not that it was built correctly. A computation fault
  while building gets a valid tag, and `shrincs_sign_checked` does not notice it, because both computations read the
  same cache. Where faults are a concern, build the cache twice and compare the two before use.
- **Defect until 2026-12-31:** the check of the root compared nothing: signing any root and recovering the key gives
  the same key. A tree changed and refolded with public values passed, and a top-layer one-time key signed a wrong
  root. Reported and fixed in [#1](https://github.com/21Fruits/shrincs-c/pull/1).
- **Tests:** `make test` builds and checks the whole cache for one key, signs its stateless vector byte-identically,
  mutates all 512 trees together across four cases (flipped leaf, flipped inner node, flipped MAC tag byte, and a
  forged leaf refolded with public `pk_seed` — checking combined rejection, `SHRINCS_ERR_CACHE` on the stateless vector,
  output wiping, and recovery once restored), and runs focused regression tests for live signing-time TOCTOU mutation
  (verifying `SHRINCS_ERR_CACHE`, wiped output, and zero top-layer WOTS calls) and build-time external memory tampering.
  `make test-residue` covers `shrincs_mid_cache_build`, `shrincs_mid_cache_check`, and `shrincs_sign_caches` with
  `mid_cache` installed, including residue searches for the derived MAC key. On the board (2027-01-01,
  [details](firmware/esp32p4/README.md#results)): 0 errors with the current format; that run flips a leaf and an
  inner node in every tree, the other cases above run on the PC only.

## Fault countermeasure (checked signing)

A fault during stateless signing, such as a glitched hash or a flipped register, can make a one-time key of the
hypertree sign a wrong value. The specification (since `4a01ad5`) notes that such a signature can still verify and
requires countermeasures on hardware where faults are a concern. `shrincs_sign_checked` computes the whole signature
twice and returns it only if both computations give the same bytes; otherwise it wipes the buffer and returns
`SHRINCS_ERR_FAULT`. It keeps only a SHA-256 of the first result, so no second 5777-byte buffer is needed.

`make test-fault` builds the library with a test-only hook (`SHRINCS_FAULT_TEST`) that flips one bit in the output
of the n-th tweakable hash, at a random point of the first or the second computation. Our run on 2026-12-10, with
`SHRINCS_FAULT_SAMPLES=200,1000`:

| Signature | Injected faults | Caught by the check | Same fault without the check |
|---|---|---|---|
| Stateless (1 684 466 tweakable hashes per signing) | 200 | 200 | of 102 faults: 84 gave a **different signature that still verifies**, 18 an invalid one |
| Stateful, BXMSS depth 3 (3 867 per signing) | 1000 | 1000 | of 498 faults: all 498 gave an invalid signature |

The control shows the risk the specification describes: most single faults during stateless signing yield a valid
signature with different bytes, which verifying before release does not catch.

The table above does not cover the stateful path completely: the hook sits in the tweakable hash, not in the WOTS+C
grinding hash `H_grind`. A second hook (`faultgrind`, counted separately) flips one bit in the output of the n-th
grinding hash. If it hits the hash of the smallest valid counter, the signer skips that counter and takes the next
valid one: a stateful signature for the same leaf with different bytes that still verifies, because verification
does not check that the counter is the smallest (pointed out in
[SHRINCS/shrincs-bip#162](https://github.com/SHRINCS/shrincs-bip/issues/162)). Our run on 2026-12-12 over every
grinding hash of both computations of all 17 stateful signatures in `extra.json` (`SHRINCS_GRIND_SAMPLES=100000`):

| Grinding faults | Caught by the check | Same fault without the check (1 036 in the first computation) |
|---|---|---|
| 2 072 | all 56 with an effect; the other 2 016 gave the correct signature | 17 gave a **different signature that still verifies**, 11 an invalid one, 1 008 had no effect |

Each of the 17 signatures has exactly one grinding hash whose fault gives a different valid signature: the one of its
smallest valid counter. So verifying before release is not enough on the stateful path either; computing twice
catches it. `make test` runs a sample of 60 positions per signature.

- **For:** simple, covers every transient fault in either computation, also on the stateful path, and needs no
  extra memory.
- **Against:** twice the time. Measured on the ESP32-P4 (2026-12-10, `-O2`, SHA peripheral, median of 5 runs with
  random messages; [details](firmware/esp32p4/README.md#checked-signing-on-a-board)): stateless 8.20 s instead of
  4.10 s, with the top tree cache 6.84 s instead of 3.42 s, stateful with the node cache 1.5 ms instead of 0.7 ms.
  With the hash path of 2026-12-13 on two cores (median of 5,
  [details](firmware/esp32p4/README.md#checked-signing-with-the-hash-path-of-2026-12-13)): stateless 4.61 s instead
  of 2.30 s, with the top tree cache 3.84 s instead of 1.92 s, with the top tree and the middle cache 3.08 s instead
  of 1.54 s. The times under 2 s are for the plain signature only.
  Every checked signature was byte-identical to the plain one and verified. A fault that repeats identically in both
  computations, such as a permanent defect of the hash hardware, would pass the comparison. Against that,
  `shrincs_hash_selftest` checks the installed hash, including a platform's hardware hook, against known answers
  from Python's `hashlib` before and after (7 compressions); `make test` installs a permanently wrong short hash and
  checks that both computations agree on it and that the checked call refuses. The known answers cover only a few
  blocks: a defect that hits only some inputs can pass them. Computing the second time with a different SHA-256
  implementation would cover that too but is slow on the same chip (16.0 s for the plain stateless signature with
  software SHA-256, 13.3 s with the top tree cache, so about 20 s for such a check) and is not implemented. The hook flips one bit of one hash output; it does not model faults in control flow
  or in the comparison itself.
- **On the device (2026-12-11):** with the known-answer test before and after, the checked signature still takes
  8.20 s stateless and 6.84 s with the top tree cache; one test takes 28 µs with the SHA peripheral. An experiment in
  the firmware ran the two computations on the P4's two cores at once: sharing the SHA peripheral under a lock it
  took 7.64 s instead of 8.20 s, with the second core on software SHA-256 16.1 s
  ([details](firmware/esp32p4/README.md#two-cores-experiment-in-the-measurement-program)). Computing both at the
  same time also brings them close in time, which a fault hitting both cores at once could exploit; the library
  stays sequential.

## Progress callback

Stateless signing, key generation and building the caches run for seconds on a microcontroller (2.79 s
for a stateless signature on one core of the ESP32-P4). Without a way out of that loop, a device cannot feed its watchdog, update its
display or cancel; our test firmware switches the task watchdog off for that reason. `shrincs_set_progress(f, user)`
installs an optional callback: `f(user)` is called once per one-time public key and per 64 FORS leaves, i.e. every
few hundred compressions. If it returns nonzero, the computation stops early, its output is wiped and the call
returns `SHRINCS_ERR_ABORT` (-6); for a stateful signature the leaf counts as spent.

- **Calls** (`make test`): a stateless signature 3 840 (3 825 before 2026-12-13: the leaves are now computed in
  batches, one more per tree), key generation with BXMSS 3 520, a stateful signature with BXMSS 3 and no node cache
  7. With a parallel runner only jobs on the calling thread call it. On the ESP32-P4 that is roughly one call per millisecond for a stateless signature.
- **Tests:** with a counting callback every output equals the vectors; stopping at the first, a middle and the last
  call returns -6 with a zeroed output and no further calls; one call later nothing stops; checked signing, key
  generation and both cache builds stop as well; the next call after a stop runs normally.
- **On the ESP32-P4** (2026-12-12, `-O2`, SHA peripheral, task watchdog on with ESP-IDF defaults;
  [details](firmware/esp32p4/README.md#progress-callback-with-the-task-watchdog-on)): about 0.1 % more time
  (stateless 4.102 s instead of 4.098 s), one call every 1.0 to 1.3 ms, an abort returns after 7.3 ms. Feeding the
  watchdog in the callback is not enough on its own: a computation that never yields starves the idle task of its
  core, which ESP-IDF also watches. A callback that yields one tick about once a second kept the watchdog quiet in a
  16 s signature with software SHA-256.
- **Limits:** a global setting like the SHA-256 hooks, one computation at a time. One board, default watchdog
  settings; other tasks of a real device change how often the idle task runs. Short computations (verification,
  stateful signing with the node cache) call it rarely or not at all.

## State

SHRINCS's compact path is stateful: a leaf must never sign two different messages. This library does not track
state. A signer has to increment its counter durably **before** signing and release a signature only afterwards
(*store-then-sign*). It has to fall back to the stateless path when its state is uncertain.

`firmware/esp32p4/` contains a store-then-sign signer and a power-cut test for Espressif's emulator. It uses a model of
a monotonic counter, with negative controls that must fail. A test with a real secure element (NXP SE050E) is
planned.

## How this was made

The code, tests and documentation are by 21 Fruits, written with AI assistance. Every result is checked against the
SHRINCS authors' reference and against independent code (Python's standard library, OpenSSL); see *How to check it
yourself*. 21 Fruits stands behind this work.

## License and contact

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 21 Fruits. The vectors in `test/vectors/authors/` come from the
SHRINCS authors (CC0-1.0 OR MIT, as stated in the SHRINCS specification).

Questions, corrections and findings are welcome as GitHub issues in this repository. If you find a problem that
could affect anyone's funds, please do not post details publicly; write to security@21fruits.com instead.

Thanks to the SHRINCS authors for a precise specification and an executable reference; both made it possible to
check an independent implementation byte for byte.

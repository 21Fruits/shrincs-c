# SHRINCS on a signing device: a guide for implementers (v0.3)

**For whom:** makers and developers of signing devices (hardware wallets, HSM-like signers) who want to implement
SHRINCS. **What it is:** a blueprint for how to build and how to check, backed by one implementation, shrincs-c,
measured on an ESP32-P4 and tested in an emulator with a secure element model. **What it is not:** a reviewed
reference, a security statement or a replacement for an audit. Each point says what to do, why, how we checked it
and what we did not check. It follows the SHRINCS draft at commit `4a01ad5` and will be updated with it.

## 1. Embedding the library

| What to do | Why | How we checked it | Not checked |
|---|---|---|---|
| Use fixed buffers, no heap; budget the stack. | Signers rarely have a general allocator; a stateless signature needs several KB of stack. | No allocation in `src/`. On the ESP32-P4 a stateless signature used 13 304 of 16 384 bytes of stack with the batched hash hooks (4 232 before them), 0 bytes of internal heap ([firmware README](../firmware/esp32p4/README.md#results)). | Stack on other compilers and chips. |
| Route SHA-256 to the hardware through the hooks: the compression function, the short hash from a midstate, whole WOTS chains, and batches of independent short hashes. | Almost every SHRINCS hash is one block from the key's midstate; feeding that block directly to the peripheral made a stateless signature 2.2 times faster (9.52 s to 4.37 s, later 4.11 s). Handing over whole chains and batches lets the firmware write the next block while the peripheral still hashes the current one: 2.79 s on one core. | `shr_sha256_set_compress`, `shr_sha256_set_mid16`, `shr_sha256_set_chains`, `shr_sha256_set_many`, `firmware/esp32p4/main/sha_hw.c`, with a self-test against software on the chip; signatures byte-identical on all paths. | Register access is chip-specific. |
| Use a second core for independent leaves. | The leaves of a subtree are independent one-time public keys. | `shrincs_set_parallel`: on the ESP32-P4 core 1 computes leaves with software SHA-256 while core 0 keeps the peripheral: 2.30 s instead of 2.79 s; signatures byte-identical ([firmware README](../firmware/esp32p4/README.md#results)). | Load on a real device (display, USB). |
| Mind shared locks of crypto peripherals. | On the ESP32-P4, SHA and AES share one lock in ESP-IDF; holding the SHA peripheral across a secure element's encrypted session hangs the firmware. | Found in our emulator test with a secure element model; ESP-IDF v6.1.1 source ([firmware README](../firmware/esp32p4/README.md#build)). | Other chips and ESP-IDF versions. |
| One signing call at a time; wipe secrets. | The hash hooks and the compression counter are global; secrets live on the stack. | README "Status and limits"; `make test-residue` searches the stack for secrets after each call (0 findings). | Wiping is best effort; no side-channel analysis. |

## 2. Keeping the state

| What to do | Why | How we checked it | Not checked |
|---|---|---|---|
| Order: increment the counter, store a high-water mark, sign, verify, release. | A power cut after signing but before storing would let the next start reuse the leaf. | Power-cut test in the emulator with a counter model: 300 cuts, 204 signatures on 204 distinct leaves, no reuse; the negative controls (forbidden order, no high-water mark) reused 28 and 27 leaves ([firmware README](../firmware/esp32p4/README.md#power-cut-test-store-then-sign)). | A real secure element (section 3); half-written cells inside it. |
| A missing or rolled-back counter is a hard stop for the stateful path; never recreate it. | Recreating a counter at 0 reuses every leaf. | Runs "counter deleted", "rolled back", "flash": stateful path off, only stateless signatures. | Every storage failure mode of the flash layer. |
| Fall back to stateless signing when the state is unsure. | Stateless signing spends no leaf. | Measured on the ESP32-P4 with both cores: 2.30 s, 1.92 s with the top tree cache, 1.54 s with the middle cache as well (an experiment, 8.4 MB). | Whether this is acceptable for users. |
| Verify every signature before release, and know its limit. | It catches many broken signatures; it does not catch a fault that yields a different valid signature, during stateless signing or in the grinding of a stateful one (section 5). | Fault injection, section 5. | — |
| After an interruption, discard the signature: never recompute one under the previous counter, and sign a retried request with the next counter (or statelessly). | A recomputation that hits a fault can give a second, different signature for the same leaf (section 5). A retried request may be a new transaction. The authors advise against re-issuing: the leaf is wasted, and that is intended. | Our signer does this: it never re-issues and continues with the next counter after a restart (power-cut test in the emulator, section 2, first row). Discussed upstream: SHRINCS/shrincs-bip#162. | — |
| Only if a device must re-issue: return a stored signature, kept with a digest of `ctx` and `message` in the same trusted storage as the counter, and only for an identical request. Not recommended. | The authors name this as the only option and caution wallets against it; it adds storage, failure modes and code paths. | Not implemented, not tested. | Everything. |

## 3. A secure element as the counter (pending the test on a real SE050E)

| What to do | Why | How we checked it | Not checked |
|---|---|---|---|
| Create the counter with an access policy that forbids deletion. | With a default policy that allows deletion, an automatic re-creation at 0 resets the counter. | Documented default policies of SE050 applets 3.x; asked upstream: SHRINCS/shrincs-bip#161. | **SE050E, applet 7.x: pending, on the chip.** |
| Talk to it only over an authenticated channel bound to the device. | Otherwise any host can increment, read or delete. | — | **On the chip: pending.** |
| Measure the real duration of an increment and its behaviour on power loss. | The data sheet gives 2.3 ms typical for a write; atomicity on tearing is not documented. | Planned: load switch and logic analyzer on the I²C lines. | **Pending.** |

## 4. Caches

| What to do | Why | How we checked it | Not checked |
|---|---|---|---|
| Keep all public FXMSS nodes (node cache); check it against the public key before use; it may live on the host. | Stateful signing drops from about 16 500 to 280–530 compressions (UXMSS 31), about 0.7 ms on the ESP32-P4. | Signatures with and without cache byte-identical on all vectors; `shrincs_cache_check` rejects a changed byte ([README](../README.md#node-cache)). | The library does not check the cache while signing. |
| Optionally cache the top tree of the stateless hypertree. | About 17 % fewer compressions per stateless signature (16 KB). | Byte-identical signatures; a wrong cache gives an invalid signature, never a one-time key signing two values ([README](../README.md#top-tree-cache-a-prototype)). | Prototype; no use as a fault check. |
| Budget the memory per tree shape. | 32·d bytes for UXMSS of depth d; 32 KB for BXMSS 10. | `shrincs_cache_bytes` | BXMSS above depth 16. |

## 5. Countermeasures against computation faults

| What to do | Why | How we checked it | Not checked |
|---|---|---|---|
| Compute every signature twice, stateless and stateful, and release it only if both agree. | A single fault can make a one-time key sign a wrong value while the signature still verifies (specification, "Computation Faults", MUST). On the stateful path a fault in the WOTS+C grinding can skip the smallest valid counter and give a different signature that still verifies. | Fault injection (one bit in one hash output): stateless 200 of 200 caught; without the check 84 of 102 faults gave a different signature that still verifies. Stateful tweakable hashes: 1 000 of 1 000 caught, without the check all invalid. Stateful grinding hash: all 56 effective faults of 2 072 caught; without the check 17 of 28 effective faults gave a different signature that still verifies ([README](../README.md#fault-countermeasure-checked-signing)). Stateful costs 1.5 ms instead of 0.7 ms on the ESP32-P4. | Faults in control flow, in the comparison and in the message digest. |
| Run a known-answer test of the hash before and after. | A permanently wrong hash repeats identically in both computations. | `shrincs_hash_selftest` (7 compressions), with a simulated defective hash. | Defects that hit only some inputs. |
| Budget the time. | Twice the work. | ESP32-P4, two cores, hash path of 2026-12-13: 4.61 s instead of 2.30 s, 3.84 s instead of 1.92 s with the top tree cache, 3.08 s instead of 1.54 s with both caches. Before the faster hash hooks: 8.20 s instead of 4.10 s; a second pass in software SHA 16.1 s. | Deliberate repeated fault injection. |
| Optionally hide the time: start the stateless, checked computation when the user opens the transaction on the device, release it only after the user confirms, abort and wipe if the user declines. | The user reads for a few seconds anyway; if the user confirms, the device computes nothing it would not compute without this, only earlier. | Firmware program `speculative`: wait after confirming 3.09 s without reading time, 0.08 s after 3 s, about 0 after 4 s; declining aborted within 6.3 ms, nothing released, output zeroed; a second start and a host request without a user action were refused ([details](../firmware/esp32p4/README.md#speculative-signing-while-the-user-confirms-demonstration)). | If the user declines, one more computation with the secret key than without it. Only a user action on the device may start it, never the host alone. Not for the stateful path (it would use up a leaf). |

## 6. Testing before believing it

- **Reference vectors byte for byte:** the authors' vectors, our own edge cases from their reference, and the
  negative vectors of SHRINCS/shrincs-bip#144 (provisional until merged).
- **Isolate each check:** remove one check from the verifier and make sure a test fails (mutation test). Our
  constant-sum vectors found a gap in the upstream vectors, which #144 then closed.
- **Fuzz with sanitizers** and replay the corpora against the reference (`test/fuzz_differential.py`).
- **Check the shared code against the standard:** the stateless part built with the FIPS 205 parameter set
  SLH-DSA-SHA2-128s passes all 38 of NIST's ACVP vectors for the pure external interface (`make test-slhdsa`).
- **Power-cut tests with negative controls:** a test that cannot fail proves nothing.
- **Compare the cost model:** our compression counts equal the authors' model `254 + depth` plus one midstate
  compression per verification (SHRINCS/shrincs-bip#56).

## 7. Measuring so that results compare

- Count SHA-256 compressions: they do not depend on the machine. Time per compression converts between chips
  (ESP32-P4, one core: 2.56 µs per compression with one hash after the other on the peripheral, about 1.6 µs on
  average over a whole signature since chains and batches run interleaved on it). An earlier version of this guide called 1.66 µs a hardware floor; that held only for one
  hash after the other and was wrong.
- Report median and range over several runs with random messages: grinding varies.
- Name compiler settings, clock, chip revision; compare builds that differ in one thing only.
- Emulator time is not device time.

## 8. Building and letting others check

- Reproducible build: same SHA-256 of the image in two folders (a second machine not yet checked); read the eFuses
  before flashing a lab device.
- The firmware runs in a browser emulator, so anyone can repeat the functional tests without a board.

## 9. Open points

- Side channels and deliberate fault attacks; other secure elements; the real SE050E (section 3); changes of the
  specification (open questions SHRINCS/shrincs-bip#161, #162, #163).

## Combining with elliptic curves (for context)

The proposal on Delving offers hybrid leaves with P-521 and secp256k1. Measured on the ESP32-P4 (before the leaner SHA hook): SHRINCS
stateful 0.93 ms; with secp256k1 (BIP 340) about 9 ms; with P-521 (Schnorr per SHRINCSnet, mbedTLS) about 64 ms, plus 294 ms
to verify before release. Single measurements, one chip, no own P-521 arithmetic.

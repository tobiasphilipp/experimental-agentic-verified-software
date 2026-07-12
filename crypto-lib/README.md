# SPARK.Crypto — formally-verified post-quantum cryptography

A single SPARK/Ada library, **`SPARK.Crypto`**, implementing NIST post-quantum
algorithms **and the classical primitives a PQC-ready SSH suite still needs**
(BSI TR-02102-4) on **fully native, verified-in-SPARK cryptographic
primitives**. Every unit is proved free of run-time errors (AoRTE) by GNATprove
with **zero unproved checks**, and validated against published test vectors.
**No OpenSSL, no C** — the only foreign code in the whole library is the OS
entropy source (Linux `getrandom`) behind `SPARK.Crypto.Random`.

| Namespace | Algorithm | Parameter sets | Test vectors |
|---|---|---|---|
| `SPARK.Crypto.ML_DSA` | ML-DSA (FIPS 204) | 44 / 65 / 87 | 615 NIST ACVP cases |
| `SPARK.Crypto.ML_KEM` | ML-KEM (FIPS 203) | 512 / 768 / 1024 | 180 NIST ACVP cases |
| `SPARK.Crypto.Frodo` | FrodoKEM | 640 / 976 / 1344 × AES/SHAKE | 360 NIST `.rsp` KAT records |
| `SPARK.Crypto.LMS` | LMS / HSS (RFC 8554, SP 800-208) | SHA-256: LM-OTS W1/2/4/8, LMS H5..H25, HSS L1..8 | RFC 8554 App F + cisco/hash-sigs cross-check |
| `SPARK.Crypto.XMSS` | XMSS / XMSS^MT (RFC 8391, SP 800-208) | SHA-256: XMSS 10/16/20, XMSS^MT 20/40/60×d | XMSS/xmss-reference cross-check + round-trips |
| `SPARK.Crypto.X25519` | X25519 ECDH (RFC 7748) | Curve25519 | RFC 7748 §5.2/§6.1 + iterated (1/1000) |
| `SPARK.Crypto.Ed25519` | Ed25519 signatures (RFC 8032) | edwards25519 | RFC 8032 §7.1 vectors (byte-exact) |
| `SPARK.Crypto.AES_GCM` | AES-GCM AEAD (SP 800-38D) | AES-128 / AES-256, 96-bit IV | NIST SP 800-38D / McGrew test cases |
| `SPARK.Crypto.SHA3` | **native** SHA-3 / SHAKE (FIPS 202) | SHAKE128/256, SHA3-224/256/384/512 | FIPS 202 KATs (empty/abc/multi-block/long) |
| `SPARK.Crypto.SHA2` | **native** SHA-2 (FIPS 180-4) | 224/256/384/512/512-224/512-256 | FIPS 180-4 + NIST KATs |
| `SPARK.Crypto.AES` | **native** AES (FIPS 197) | AES-128 / AES-256 ECB | FIPS 197 C.1 / C.3 |
| `SPARK.Crypto.Random` | OS entropy (`getrandom`) | — | the one foreign-code unit |

The Curve25519 prime-field arithmetic shared by X25519 and Ed25519 lives in
`SPARK.Crypto.Curve25519` (TweetNaCl radix-2¹⁶ limbs, proved AoRTE with 64-bit
arithmetic only). Together with the existing ML-KEM these cover the BSI-style
hybrid SSH building blocks: `mlkem768x25519` key exchange, an Ed25519 host key,
and an `aes256-gcm` transport cipher.

**AoRTE: zero unproved checks**, no `pragma Assume` and no
proof-justification annotations.

**Every cryptographic primitive is implemented natively in SPARK and proved
free of run-time errors** — the whole library hashes, encrypts and signs through
verified-in-SPARK code:
- `SPARK.Crypto.SHA3` — Keccak-f[1600] sponge (FIPS 202): SHAKE128/256, SHA3-224/256/384/512.
- `SPARK.Crypto.SHA2` — SHA-256 and SHA-512 compression cores (FIPS 180-4):
  SHA-224/256/384/512/512-224/512-256.
- `SPARK.Crypto.AES` — AES-128/256 ECB encryption (FIPS 197), for FrodoKEM's
  matrix-A and the FrodoKEM NIST KAT DRBG.
- `SPARK.Crypto.Random` — fills from the OS CSPRNG (`getrandom`, `/dev/urandom`
  fallback); **the only `SPARK_Mode => Off` unit with foreign code**, and there
  is no userspace DRBG.

`SPARK.Crypto.Backend` is a thin pure-Ada façade that dispatches each primitive
to the native units above, so every algorithm keeps its existing contracts.

## Package hierarchy

```
SPARK                         (pure namespace)
SPARK.Crypto                  (pure namespace)
SPARK.Crypto.SHA3             native FIPS 202 Keccak: SHAKE128/256, SHA3-224/256/384/512
SPARK.Crypto.SHA2             native FIPS 180-4: SHA-224/256/384/512/512-224/512-256
SPARK.Crypto.AES             native FIPS 197: AES-128/256 ECB encryption
SPARK.Crypto.Random           OS entropy (getrandom); the one unit with foreign code
SPARK.Crypto.Self_Test        power-on self-test (POST): embedded KATs + consistency
SPARK.Crypto.Witness          proof artifact: preconditions are establishable
SPARK.Crypto.Backend          pure-Ada façade: dispatches SHA-2/SHA-3/AES/Random
                              and the by-name Digest to the native units
SPARK.Crypto.ML_DSA           generic .Scheme (44/65/87) + .Internal, .Crypto
SPARK.Crypto.ML_KEM           runtime parameter-set dispatch + .Crypto
SPARK.Crypto.Frodo            generic .Scheme (six variants) + .Backend adapter,
                              .NIST_KAT_RNG (test-only CTR_DRBG on native AES-256)
SPARK.Crypto.LMS              stateful hash-based sigs (RFC 8554): LM-OTS + LMS
                              Merkle tree + HSS multi-tree, SHA-256, over SHA2
SPARK.Crypto.XMSS             stateful hash-based sigs (RFC 8391): WOTS+ + L-tree
                              + XMSS Merkle tree + XMSS^MT hypertree, SHA-256
```

Each algorithm's `…​.Crypto` / `…​.OpenSSL_SHAKE` adapter forwards to
`SPARK.Crypto.Backend`, which delegates to the native primitive units. The only
foreign-function boundary in the library is the `getrandom` call in
`SPARK.Crypto.Random`.

## Layout

```
spark_crypto.gpr   library project -> libspark_crypto (Ada only, no C)
tests.gpr          AUnit test runner
tools.gpr          ACVP / KAT / demo harnesses
Makefile           build / test / selftest / kat / proof-check / proof-warnings / verify
src/               all library units (spark-crypto-*.ad[sb]) + namespaces
tests/             test_runner + per-algorithm AUnit suites + Symmetric_Test_Support + KAT/
tools/             ml_dsa_acvp, ml_kem_acvp, ml_kem_demo, frodo_selftest, crypto_selftest, crypto_bench, pqc_bench, lms_kat, xmss_kat, frodo_kat
bench/             openssl_bench.c (benchmark-only, links libcrypto) + generated report.md / pqc_report.md
scripts/           mldsa_acvp_kat.py, mlkem_acvp_kat.py, crypto_bench_report.py, pqc_bench_report.py
```

## Design notes

- **No per-parameter-set duplication.** ML-DSA and FrodoKEM are each one generic
  scheme instantiated per parameter set; ML-KEM uses runtime dispatch. Value-only
  differences are parameters; dimension differences are generic formals (static
  array bounds per instance, which also helps the prover).
- **One library, one namespace.** All units live under `SPARK.Crypto.*` and build
  into a single `libspark_crypto`. The three algorithms are independent; only the
  shared binding is common.
- **Proof-friendly idioms:** canonical `mod` reductions in tight coefficient
  subtypes, `Pow2` lookup tables instead of variable `2**`, loop invariants /
  variants everywhere, opaque ghost predicates so vector-loop invariants preserve
  by congruence, bounded rejection-sampling loops with guarded fixed buffers.
- **Testing is AUnit + vectors.** A single `test_runner` aggregates the suites
  (unit/roundtrip, tamper / implicit-rejection, embedded KATs). The symmetric
  primitives add block-boundary positive vectors (the padding-path edge cases),
  **negative/mutation tests** (a corrupted expected value is rejected; one-bit
  input/key changes alter the output), and a **power-on self-test**
  (`SPARK.Crypto.Self_Test.Run_All`, run via `make selftest`) that checks an
  embedded KAT per primitive plus determinism and Backend-dispatch equivalence.
  The exhaustive byte-exact sweeps run via the Python ACVP harnesses (ML-DSA,
  ML-KEM) and the generic `.rsp` harness (FrodoKEM) under `make kat`.
- **Hash-based signatures are cross-validated against trusted C references.**
  `make xcheck` builds `cisco/hash-sigs` (LMS/HSS) and `XMSS/xmss-reference` and
  runs bidirectional checks: reference-generated signatures must verify under
  `SPARK.Crypto.{LMS,XMSS}` (tampers rejected), and SPARK-generated signatures
  must verify under the reference. The harvested reference `(pubkey, message,
  signature)` triples are committed (`tests/vectors/{lms,xmss}_ref_vectors.txt`)
  and checked byte-exact under `make kat` — independent confirmation that the
  LMS/HSS and XMSS/XMSS^MT implementations are correct, not merely self-consistent.
- **Preconditions are proven establishable, not vacuous.** `SPARK.Crypto.Witness`
  calls every routine with concrete buffers under `SPARK_Mode => On`, so
  GNATprove must discharge each precondition at the call site — a clean
  `make proof-check` is the demonstration the preconditions can be satisfied.
  `make proof-warnings` (`--proof-warnings=on`) additionally shows no precondition
  is internally contradictory and no code is unreachable/dead — there are **no
  precondition, dead-code or vacuity warnings**; the only residual notes are
  benign "initialization has no effect" in the FrodoKEM generic (defensive
  `:= (others => 0)` the flow phase needs but the proof phase finds redundant).
  The witness body carries a commented-out wrong-length call that, if enabled,
  GNATprove rejects — proving the precondition genuinely gates the routine.
- **Performance is measured, not claimed.** `make bench` runs `tools/crypto_bench`
  (native primitives, `Ada.Real_Time`) and a matched OpenSSL C harness
  (`bench/openssl_bench.c`, libcrypto) on identical methodology — warm-up,
  auto-scaled iteration counts, 5 repeats reporting the minimum time, a
  dead-code-elimination guard — and writes `bench/report.md` comparing MB/s per
  algorithm. The report is honest about the gap: OpenSSL uses AES-NI/SHA-NI
  assembly while the SPARK code is portable scalar Ada (`-O2`, no intrinsics), so
  it leads on AES and SHA-2; the Keccak (SHA-3/SHAKE) gap is the smallest and most
  representative of software-vs-software. This is the *only* place OpenSSL/C
  appears, and only as a benchmark baseline — the library itself stays Ada-only.
  `make bench-pqc` separately reports SPARK-only throughput (ops/s, µs/op) for
  ML-DSA, ML-KEM and FrodoKEM keygen/sign/verify/encaps/decaps (no OpenSSL
  column — 3.1.4 implements none of them) into `bench/pqc_report.md`; signing
  varies the message per iteration so the rejection-sampling loop is averaged
  over the input distribution.

## Building, testing, proving

Requires GNAT/SPARK Pro (tested with 26.1) with AUnit. No external crypto
libraries — the library is self-contained Ada (the only OS dependency is the
`getrandom` syscall). From the repository root with the toolchain on `PATH`:

```sh
make build         # libspark_crypto + tests + tools
make test          # the AUnit suite (115 cases; gates on failure)
make selftest      # power-on self-test of every primitive (exits non-zero on failure)
make bench         # benchmark symmetric primitives vs OpenSSL -> bench/report.md
make bench-pqc     # benchmark ML-DSA/ML-KEM/FrodoKEM (SPARK-only) -> bench/pqc_report.md
make xcheck        # cross-validate LMS/XMSS vs cisco/hash-sigs + XMSS/xmss-reference (needs git+gcc+libcrypto)
make kat           # byte-exact: ML-DSA (615) + ML-KEM (180) ACVP + FrodoKEM (.rsp) + LMS/HSS (RFC 8554 App F + hash-sigs) + XMSS (xmss-reference) + X25519 (RFC 7748) + Ed25519 (RFC 8032) + AES-GCM (SP 800-38D)
make proof-check   # GNATprove AoRTE over the whole library (zero unproved)
make proof-warnings# vacuity / dead-code / inconsistent-precondition check (none found)
make verify        # test + proof-check
make clean
```

Usage — each parameter set is a ready package, e.g.:

```ada
with SPARK.Crypto.ML_KEM;
--  ... SPARK.Crypto.ML_KEM.KeyGen / Encaps / Decaps ...

with SPARK.Crypto.Frodo.Frodo_976_SHAKE;
--  ... .Keygen / .Encaps / .Decaps ...
```

The FrodoKEM `.rsp` KAT files are large and kept out of git (gitignored); they
are read from `tests/KAT/` when present, and `make kat` skips them with a notice
if absent.

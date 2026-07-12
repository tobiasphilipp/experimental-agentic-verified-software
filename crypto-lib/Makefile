# SPARK.Crypto — single formally-verified post-quantum crypto library
# (ML-DSA / ML-KEM / FrodoKEM on native, verified-in-SPARK primitives;
#  no OpenSSL, no C — only the getrandom syscall is foreign).
#
#   make build        build libspark_crypto + tests + tools
#   make test         run the AUnit suite (gates on failure)
#   make selftest     run the SPARK.Crypto power-on self-test (POST)
#   make bench        benchmark vs OpenSSL -> bench/report.md (needs gcc + libcrypto)
#   make bench-pqc    benchmark ML-DSA/ML-KEM/FrodoKEM -> bench/pqc_report.md
#   make xcheck       cross-validate LMS/XMSS vs C reference impls (needs git+gcc+libcrypto)
#   make kat          byte-exact conformance (ACVP + FrodoKEM .rsp)
#   make proof-check  GNATprove AoRTE over the whole library
#   make muen-check   verify the library compiles with No_Secondary_Stack (Muen)
#   make proof-warnings  GNATprove vacuity / dead-code / inconsistent-precond check
#   make verify       test + proof-check
#   make clean        remove build + proof artifacts
#   make help         show this list

GPRBUILD  ?= gprbuild
GPRCLEAN  ?= gprclean
GNATPROVE ?= gnatprove
PYTHON    ?= python3
V         := tests/vectors
KAT       := tests/KAT

.PHONY: all build test selftest bench bench-pqc xcheck kat fuzz proof-check proof-warnings verify clean help timecop ct-perf dudect axioms-check pack-probe muen-check

BENCH_CC ?= gcc

all: build

build:
	$(GPRBUILD) -P tests.gpr
	$(GPRBUILD) -P tools.gpr

test: build
	./bin/test_runner

selftest: build
	./bin/crypto_selftest

#  Constant-time verification (TIMECOP / Valgrind).  Builds the release-flagged
#  harness (-gnatp, no -gnata) so the binary is the algorithm without contract
#  checks, then poisons each primitive's secret inputs and confirms Memcheck
#  reports no secret-dependent branch or memory access.
timecop:
	$(GPRBUILD) -P ct_timecop.gpr
	@fail=0; for p in aes256 aesctr aesbs aesgcm sha256 sha512 sha3 sha3_512 shake hmac x25519 ed25519 mlkem mlkem512 mlkem1024 frodo; do \
	  if valgrind --error-exitcode=1 -q ./bin/ct_timecop $$p >/dev/null 2>/tmp/ct-$$p.log; \
	    then echo "  ok   - $$p constant-time"; \
	    else echo "  FAIL - $$p (see /tmp/ct-$$p.log)"; fail=1; fi; \
	done; exit $$fail
#  The lms / xmss / (ML-DSA) primitives are intentionally NOT in the green sweep:
#  their signing time depends on the Winternitz digits / rejection count, which
#  are part of the published signature (no secret beyond the signature leaks).
#  The runners exist (./bin/ct_timecop lms|xmss) for manual inspection.

#  dudect statistical-timing test (Welch t-test, fixed-vs-random secret) — the
#  empirical complement to TIMECOP, catching data-dependent timing (incl.
#  variable-time instructions) Memcheck cannot see.  Needs the vendored dudect
#  header under interop/ (git clone https://github.com/oreparaz/dudect.git there).
dudect:
	@[ -d interop/dudect ] || git clone --depth 1 https://github.com/oreparaz/dudect.git interop/dudect
	$(GPRBUILD) -P dudect.gpr
	@for p in aes aesctr aesbs hmac sha512 x25519 ed25519; do ./bin/ct_dudect $$p 12; done

#  Cost of the constant-time changes: release-flagged benchmark (bench.gpr,
#  -gnatp/no-checks) of the constant-time sources vs the pre-CT baseline.
ct-perf:
	sh scripts/ct_perf_compare.sh

#  Benchmark the native symmetric primitives against OpenSSL on matched
#  methodology.  Compiles a benchmark-only C harness with libcrypto (this is the
#  ONLY use of OpenSSL/C anywhere; the verified library stays Ada-only).
bench: build
	$(BENCH_CC) -O3 -o bin/openssl_bench bench/openssl_bench.c -lcrypto
	$(PYTHON) scripts/crypto_bench_report.py \
	  --spark ./bin/crypto_bench --openssl ./bin/openssl_bench --out bench/report.md

#  SPARK-only throughput of the post-quantum algorithms (no OpenSSL baseline:
#  3.1.4 implements none of them).
bench-pqc: build
	$(PYTHON) scripts/pqc_bench_report.py --harness ./bin/pqc_bench --out bench/pqc_report.md

#  Cross-validate LMS/HSS and XMSS/XMSS^MT against the cisco/hash-sigs and
#  XMSS/xmss-reference C implementations (clones + builds them under interop/).
xcheck: build
	sh scripts/interop_xcheck.sh

kat: build
	$(PYTHON) scripts/mldsa_acvp_kat.py --harness ./bin/ml_dsa_acvp --vectors $(V)
	$(PYTHON) scripts/mlkem_acvp_kat.py --harness ./bin/ml_kem_acvp \
	  --keygen-prompt $(V)/ml-kem-keygen-prompt.json \
	  --keygen-expected $(V)/ml-kem-keygen-expected.json \
	  --encapdecap-prompt $(V)/ml-kem-encapdecap-prompt.json \
	  --encapdecap-expected $(V)/ml-kem-encapdecap-expected.json
	@if ls $(KAT)/*.rsp >/dev/null 2>&1; then ./bin/frodo_kat 10; \
	 else echo "note: FrodoKEM .rsp KAT files absent in $(KAT); skipping"; fi
	./bin/lms_kat $(V)/lms_rfc8554_appf.txt $(V)/lms_ref_vectors.txt
	./bin/xmss_kat $(V)/xmss_ref_vectors.txt
	./bin/x25519_kat $(V)/x25519_kat.txt
	./bin/ed25519_kat $(V)/ed25519_kat.txt
	./bin/aes_gcm_kat $(V)/aes_gcm_kat.txt
	./bin/hmac_kat $(V)/hmac_sha256_kat.txt
	./bin/aes_ctr_kat $(V)/aes_ctr_kat.txt
	./bin/aes_bs_kat $(V)/aes_ctr_kat.txt

#  Differential property test: bitsliced AES-CTR vs the proven table AES-CTR.
fuzz: build
	./bin/aes_bs_fuzz

#  Numerically validate the stated axiom(s) of the Curve25519 field model.  Per
#  the proof-axiom policy, any fact left to a pragma Assume (here Lemma_Euclid,
#  the floor-form Euclidean-division identity) must be cited and checked over
#  edge + random cases; this gates with a non-zero exit on any violation.
axioms-check: build
	./bin/curve_model_axioms_check
	./bin/curve_model_axioms_check 12345 300000 64

#  Empirical backstop for the Pack proof's key invariant: after the carry
#  sequence every limb stays in [0, 2**16) (so the freeze is a clean unsigned
#  subtraction).  Hammers Pack with random + targeted near-0/near-p inputs.
pack-probe: build
	./bin/pack_probe 1 2000000
	./bin/pack_probe 7 2000000

#  Muen / restricted-runtime gate.  Muen provides NO secondary stack, so the
#  library must compile without one: this builds spark_crypto.gpr in the runtime
#  profile (ghost contracts stripped, like a real deployment) under
#  pragma Restrictions (No_Secondary_Stack), making any unconstrained function
#  result a hard compile error.  Objects go to obj/muen so the normal build is
#  left untouched.  A clean (zero-error) exit means the library is
#  secondary-stack-free and will compile on the Muen runtime.
muen-check:
	$(GPRBUILD) -k -c -j0 --subdirs=muen -P spark_crypto.gpr \
	  -XSPARK_CRYPTO_ASSERT=runtime \
	  -cargs -gnatec=$(CURDIR)/config/no_sec_stack.adc

proof-check:
	$(GNATPROVE) -P spark_crypto.gpr -XSPARK_CRYPTO_ASSERT=proof --level=2 \
	  --report=fail --no-inlining --no-loop-unrolling -j0

#  Detects unsatisfiable/vacuous preconditions, dead code and statically
#  true/false assertions.  SPARK.Crypto.Witness's clean proof under proof-check
#  shows the crypto preconditions are establishable; this target shows none of
#  them is internally contradictory (no precondition / unreachable / dead-code
#  warnings anywhere).  The only residual notes are benign "initialization has
#  no effect" in the FrodoKEM generic — defensive `:= (others => 0)` that the
#  flow phase of proof-check requires but the stronger proof phase finds
#  redundant; they are kept so proof-check stays clean.
proof-warnings:
	$(GNATPROVE) -P spark_crypto.gpr -XSPARK_CRYPTO_ASSERT=proof --level=2 \
	  --no-inlining --no-loop-unrolling -j0 --proof-warnings=on

verify: test proof-check

clean:
	-$(GPRCLEAN) -P tests.gpr >/dev/null 2>&1
	-$(GPRCLEAN) -P tools.gpr >/dev/null 2>&1
	-$(GPRCLEAN) -P spark_crypto.gpr >/dev/null 2>&1
	$(GNATPROVE) -P spark_crypto.gpr --clean >/dev/null 2>&1 || true
	$(RM) -r obj lib bin

help:
	@sed -n 's/^#\( *make .*\)/\1/p' $(MAKEFILE_LIST)

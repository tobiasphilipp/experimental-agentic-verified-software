# SPARK.Network.TLS — build, test, and proof entry points.
#
#   make build        compile the SPARK core (lib) + IO shell (bin/tls_run)
#   make test         build and run the AUnit suite
#   make kat          run the RFC 5869 / 7748 / 8448 known-answer-test runners
#   make interop      run the OpenSSL interoperability tests
#   make proof-check  GNATprove the SPARK core to zero unproved checks
#   make verify       build + test + proof-check
#   make clean

GPRBUILD   ?= gprbuild
GPRCLEAN   ?= gprclean
GNATPROVE  ?= gnatprove
LIB        := spark_network_tls.gpr
TOOLS      := tools.gpr
TESTS      := tests/tls_tests.gpr

# AUnit ships as a system GPR; put it on the path for the test build.
AUNIT_GPR_DIR ?= /opt/gnat/share/gpr
export GPR_PROJECT_PATH := $(AUNIT_GPR_DIR)$(if $(GPR_PROJECT_PATH),:$(GPR_PROJECT_PATH))

# crypto-lib / pqc-composite-ca are built and proven by their owners.  Build
# them here only so our link succeeds; tolerate transient failure by retrying.
DEPS := ../pqc-composite-ca/crypto_fast.gpr ../pqc-composite-ca/pqc_composite_ca.gpr

# SPARK units to analyse.  The IO shell (tools/tls_run.adb) is SPARK_Mode=>Off
# and is deliberately excluded.  Listing our own units with -u keeps GNATprove
# from walking the externally-proven crypto-lib / pqc-composite-ca dependencies,
# so our proof stays green even while those libraries' bodies are mid-edit.
PROVE_UNITS := \
  spark-network-tls-types.ads \
  spark-network-tls-wire.adb \
  spark-network-tls-hkdf.adb \
  spark-network-tls-transcript.adb \
  spark-network-tls-schedule.adb \
  spark-network-tls-records.adb \
  spark-network-tls-handshake.adb \
  spark-network-tls-groups.adb \
  spark-network-tls-auth.adb \
  spark-network-tls-ghost.ads \
  spark-network-tls-session.adb \
  spark-network-https.adb \
  spark-network-https-client.adb \
  spark-network-https-server.adb \
  spark-network-matrix.adb

.PHONY: all wait-deps build test kat interop proof-check proof-warnings verify clean

all: build

# Build the reused libraries, retrying a few times in case crypto-lib is
# transiently mid-edit (we must not modify it; we only wait on it).
wait-deps:
	@for dep in $(DEPS); do \
	  ok=0; \
	  for try in 1 2 3 4 5; do \
	    if $(GPRBUILD) -P $$dep -p -q; then ok=1; break; fi; \
	    echo "  dep $$dep not ready (attempt $$try); waiting..."; sleep 10; \
	  done; \
	  if [ $$ok -ne 1 ]; then echo "ERROR: dependency $$dep did not build"; exit 1; fi; \
	done

build: wait-deps
	$(GPRBUILD) -P $(LIB) -p
	$(GPRBUILD) -P $(TOOLS) -p

test:
	$(GPRBUILD) -P $(TESTS) -p
	./tests/bin/test_runner

kat: test
	@echo "KAT vectors are exercised by the AUnit suite (see tests/src/*_kat_*)."

interop: build
	sh tests/interop/run_interop.sh
	sh tests/interop/run_https.sh
	sh tests/interop/crypto/run_crypto.sh
	sh tests/interop/crypto/gen_tls.sh

proof-check:
	$(GNATPROVE) -P $(LIB) --level=2 --report=fail \
	  --no-inlining --no-loop-unrolling -j0 -u $(PROVE_UNITS)

proof-warnings:
	$(GNATPROVE) -P $(LIB) --level=2 --report=fail --proof-warnings=on \
	  --no-inlining --no-loop-unrolling -j0 -u $(PROVE_UNITS)

#  Secondary-stack-free gate (mirrors crypto-lib / pqc-composite-ca muen-check).
#  The library already builds in the runtime assertion profile (ghost contracts
#  stripped, via crypto-lib/config/runtime_assert.adc in the .gpr), so this just
#  adds pragma Restrictions (No_Secondary_Stack): any unconstrained function
#  result reachable from executable code becomes a hard compile error.  Objects
#  go to obj/muen so the normal build is untouched.  The IO shells (tools/*.adb)
#  are a separate project and are not covered (they do sockets / file IO).
muen-check:
	$(GPRBUILD) -k -c -j0 --subdirs=muen -P $(LIB) -XPQC_ASSERT=muen \
	  -cargs -gnatec=$(CURDIR)/../crypto-lib/config/no_sec_stack.adc

verify: build test proof-check

clean:
	-$(GPRCLEAN) -P $(LIB) -r
	-$(GPRCLEAN) -P $(TOOLS)
	-$(GPRCLEAN) -P $(TESTS)
	-rm -rf obj lib bin tests/obj tests/bin

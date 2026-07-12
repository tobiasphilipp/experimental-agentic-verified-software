# Composite-PQC (ML-DSA-65 + Ed25519) X.509 chain verifier.
# Verified-in-SPARK DER/X.509 parser + composite combiner + chain verification,
# reusing the AoRTE-proven SPARK.Crypto primitives in ../crypto-lib.
#
#   make build        build libpqc_composite_ca + AUnit tests
#   make tools        build the cert/chain fixture generator (links crypto-lib sign)
#   make test         run the AUnit suite (gates on failure)
#   make kat          byte-exact composite KAT vs draft v19 official vectors
#   make interop      live OpenSSL cross-checks (Ed25519 half + DER/X.509 parse)
#   make proof-check  GNATprove AoRTE over src/ — MUST report 0 unproved checks
#   make verify       test + kat + interop + proof-check
#   make clean        remove build + proof artifacts

GPRBUILD  ?= gprbuild
GPRCLEAN  ?= gprclean
GNATPROVE ?= gnatprove
PYTHON    ?= python3
V         := tests/vectors

.PHONY: all build tools fixtures test interop proof-check verify clean help

all: build

build:
	$(GPRBUILD) -P tests.gpr

tools:
	$(GPRBUILD) -P tools.gpr

#  Generate the real composite-signed root/intermediate/leaf DER fixtures.
fixtures: tools
	./bin/gen_chain

#  The AUnit suite includes byte-exact conformance against the official
#  draft-ietf-lamps-pq-composite-sigs-19 vectors plus the generated chain.
test: build fixtures
	./bin/test_runner

interop: fixtures
	sh scripts/openssl_interop.sh

#  Prove only this project's units.  --no-subprojects confines analysis to the
#  root project; the withed SPARK.Crypto primitives are proven in their own repo
#  and used here purely via their contracts.
proof-check:
	$(GNATPROVE) -P pqc_composite_ca.gpr --level=2 --report=fail \
	  --no-subprojects --no-inlining --no-loop-unrolling -j0

#  Restricted-runtime gate (mirrors crypto-lib's muen-check).  Compiles the
#  library in the runtime assertion profile (ghost contracts stripped) under
#  pragma Restrictions (No_Secondary_Stack): any unconstrained function result
#  reachable from executable code becomes a hard compile error.  Objects go to
#  obj/muen so the normal build is untouched.  A zero-error exit means the
#  library is secondary-stack-free and will compile on a Muen-style runtime.
muen-check:
	$(GPRBUILD) -k -c -j0 --subdirs=muen -P pqc_composite_ca.gpr \
	  -XPQC_ASSERT=muen \
	  -cargs -gnatec=$(CURDIR)/../crypto-lib/config/no_sec_stack.adc

verify: test interop proof-check

clean:
	-$(GPRCLEAN) -P tests.gpr >/dev/null 2>&1
	-$(GPRCLEAN) -P tools.gpr >/dev/null 2>&1
	-$(GPRCLEAN) -P pqc_composite_ca.gpr >/dev/null 2>&1
	$(GNATPROVE) -P pqc_composite_ca.gpr --clean >/dev/null 2>&1 || true
	$(RM) -r obj lib bin

help:
	@sed -n 's/^#\( *make .*\)/\1/p' $(MAKEFILE_LIST)

# IKEv2 in Ada/SPARK — build, test, and proof entry points.
#
#   make build    compile the SPARK core + IO shell (bin/ikev2_run)
#   make test     build and run the AUnit suite
#   make prove    GNATprove the SPARK core to zero unproved checks
#   make interop  run the strongSwan interoperability test
#   make gateway  userspace ESP data-plane demo (two netns, root needed)
#   make verify   build + test + prove
#   make clean

GPRBUILD   ?= gprbuild
GPRCLEAN   ?= gprclean
GNATPROVE  ?= gnatprove
PROJECT    := ikev2.gpr

# AUnit ships as a system GPR; put it on the path for the test build.
AUNIT_GPR_DIR ?= /opt/gnat/share/gpr
export GPR_PROJECT_PATH := $(AUNIT_GPR_DIR)$(if $(GPR_PROJECT_PATH),:$(GPR_PROJECT_PATH))

# SPARK units to analyse (the IO shell ikev2_run.adb is SPARK_Mode=>Off and is
# deliberately excluded).  Listing them with -u keeps GNATprove from walking
# the externally-proven crypto-lib / pqc-composite-ca dependencies.
PROVE_UNITS := \
  ikev2-types.ads \
  ikev2-wire.adb \
  ikev2-message.adb \
  ikev2-payloads.adb \
  ikev2-crypto.adb \
  ikev2-cert.adb \
  ikev2-esp.adb \
  ikev2-state_machine.adb

.PHONY: all build test prove interop gateway verify clean muen-check

# Muen / restricted-runtime gate (mirrors crypto-lib + pqc-composite-ca): compile
# the SPARK core under pragma Restrictions (No_Secondary_Stack), with the cert
# library in its muen profile (PQC_ASSERT=muen) and the IO shell excluded
# (IKE_BUILD=muen).  Objects go to obj/muen.  Zero violations => the IKEv2
# endpoint (core + crypto + cert parser) is secondary-stack-free for Muen.
muen-check:
	$(GPRBUILD) -k -c -j0 --subdirs=muen -P $(PROJECT) \
	  -XIKE_BUILD=muen -XPQC_ASSERT=muen \
	  -cargs -gnatec=$(CURDIR)/../crypto-lib/config/no_sec_stack.adc

all: build

build:
	$(GPRBUILD) -P $(PROJECT) -p

test:
	$(GPRBUILD) -P tests/ikev2_tests.gpr -p
	./tests/bin/test_runner

prove:
	$(GNATPROVE) -P $(PROJECT) --level=2 --report=fail \
	  --no-inlining --no-loop-unrolling -j0 -u $(PROVE_UNITS)

# Self-interop over real UDP, plus strongSwan's pki accepting our certs.
# The live charon handshake needs root (see tests/interop/README.md).
SSWAN ?= ../sswan
interop: build
	sh tests/interop/run_self.sh
	@echo "=== strongSwan pki verifies our certificates ==="
	-STRONGSWAN_CONF=$(SSWAN)/etc/strongswan.conf $(SSWAN)/bin/pki \
	  --verify --cacert tests/certs/ca.pem --in tests/certs/init.pem

# Userspace ESP data-plane demo: two gateways in network namespaces carry real
# IP traffic over the SPARK ESP path.  Needs root (netns + TUN).
gateway: build
	sh tests/interop/run_gateway.sh $(PQ)

verify: build test prove

clean:
	-$(GPRCLEAN) -P $(PROJECT) -r
	-$(GPRCLEAN) -P tests/ikev2_tests.gpr
	-rm -rf obj bin tests/obj tests/bin

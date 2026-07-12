# SPARK.JSON — build, test, and proof entry points.
#
#   make build        compile the library
#   make test         build and run the AUnit suite
#   make proof-check  GNATprove the library to zero unproved checks
#   make verify       build + test + proof-check
#   make clean

GPRBUILD  ?= gprbuild
GPRCLEAN  ?= gprclean
GNATPROVE ?= gnatprove
LIB       := json.gpr
TESTS     := tests/json_tests.gpr

AUNIT_GPR_DIR ?= /opt/gnat/share/gpr
export GPR_PROJECT_PATH := $(AUNIT_GPR_DIR)$(if $(GPR_PROJECT_PATH),:$(GPR_PROJECT_PATH))

.PHONY: all build test proof-check verify clean

all: build

build:
	$(GPRBUILD) -P $(LIB) -p

test:
	$(GPRBUILD) -P $(TESTS) -p
	./tests/bin/test_runner

proof-check:
	$(GNATPROVE) -P $(LIB) --level=2 --report=fail \
	  --no-inlining --no-loop-unrolling -j0

verify: build test proof-check

clean:
	-$(GPRCLEAN) -P $(LIB) -r
	-$(GPRCLEAN) -P $(TESTS)
	-rm -rf obj lib tests/obj tests/bin

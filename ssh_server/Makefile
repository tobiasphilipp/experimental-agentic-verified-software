# Makefile for the AdaSSH server
#
# Common targets:
#   make            - build the SSH server (default)
#   make all        - build the server and the test cases
#   make server     - build the SSH server          -> bin/ssh_server
#   make tests      - build the AUnit test cases     -> bin/test_runner
#   make test       - build and run the unit tests
#   make interop    - build the server and run the OpenSSH interop test
#   make prove      - run the SPARK proofs (gnatprove)
#   make clean      - remove build artifacts
#
# Toolchain is invoked directly (gprbuild / gnatprove on PATH); no Alire wrapper.

GPRBUILD  ?= gprbuild
GPRCLEAN  ?= gprclean
GNATPROVE ?= gnatprove
JOBS      ?= 4

SERVER_GPR := ssh_server.gpr
TESTS_GPR  := tests.gpr

SERVER_BIN := bin/ssh_server
TESTS_BIN  := bin/test_runner
INTEROP    := tests/interop_test.sh

.DEFAULT_GOAL := server
.PHONY: all build server tests build-tests test interop prove clean help

all: server build-tests

## Build the SSH server (bin/ssh_server)
build server:
	$(GPRBUILD) -p -j$(JOBS) -P $(SERVER_GPR)

## Build the AUnit test cases (bin/test_runner)
tests build-tests:
	$(GPRBUILD) -p -j$(JOBS) -P $(TESTS_GPR)

## Build and run the unit test suite
test: build-tests
	./$(TESTS_BIN)

## Build the server and run the OpenSSH interop test (one-shot exec path)
interop: server
	$(INTEROP)

## Build the server and run the interactive PTY shell test
interactive: server
	tests/interactive_test.sh

## Build the server and run the PQC hybrid-KEX interop test (needs OpenSSH >= 9.9)
pqc: server
	tests/pqc_interop_test.sh

## Run the SPARK proofs (0 unproved expected)
prove:
	$(GNATPROVE) -P $(SERVER_GPR) -j$(JOBS) --level=2 --report=all

## Remove build artifacts
clean:
	-$(GPRCLEAN) -q -P $(TESTS_GPR)
	-$(GPRCLEAN) -q -P $(SERVER_GPR)

## Show this help
help:
	@echo "Targets:"
	@grep -B1 -E '^[a-z][a-zA-Z _-]*:' $(MAKEFILE_LIST) \
	  | grep -A1 '^##' \
	  | awk '/^##/{d=substr($$0,4)} /:/{split($$0,a,":"); printf "  %-14s %s\n", a[1], d}'

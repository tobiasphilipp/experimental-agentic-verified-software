# Project Makefile (use on every Ada/Alire project)

Always add a top-level `Makefile` so build / run / test / proof all have one
discoverable entry point. Targets call Alire and GNATprove; tests run through the
wired `alr test` action. Recipe lines must start with a **TAB**.

## Makefile template

```makefile
# <crate> — Ada/SPARK project tasks.
#
# Targets:
#   make build     build the application binary (bin/<exe>)
#   make run       build and run the application
#   make alr-test  run the AUnit suite through Alire's `alr test` action
#   make prove     run GNATprove (SPARK formal verification)
#   make verify    build + test + prove (the full gate)
#   make clean     remove all build and proof artifacts
#   make help      show this list

ALR        ?= alr
GNATPROVE  ?= $(ALR) -n exec -- gnatprove
PROJECT    := <crate>.gpr
BIN        := bin/<exe>

.PHONY: all build run alr-test prove verify clean help

all: build

build:
	$(ALR) -n build
	@echo "built $(BIN)"

run: build
	./$(BIN)

# Runs the AUnit suite through Alire (logs to alire/alr_test_local.log).
alr-test:
	$(ALR) -n test

# --report=fail        : only surface checks that did NOT prove (hide info noise)
# --no-inlining        : prove against contracts only — deterministic/reproducible
# --no-loop-unrolling  : prove against loop invariants only (not unrolled bodies)
# -j0                  : use all cores
prove:
	$(GNATPROVE) -P $(PROJECT) --level=2 --report=fail \
		--no-inlining --no-loop-unrolling -j0

verify: build alr-test prove

clean:
	-$(ALR) -n clean
	-$(GNATPROVE) -P $(PROJECT) --clean
	$(RM) -r tests/obj tests/bin
	$(RM) -r alire/alr_test_local.log gnatprove
	$(RM) -r <crate>-*.txt <crate>-*.xml

help:
	@sed -n 's/^#\?\( *make .*\)/\1/p' $(MAKEFILE_LIST) | sed -n '1,7p'
```

Notes:
- Prefer `alr test` over a direct `make test` target when the user only wants the
  Alire-driven path. Keep test logic in `tests/run_tests.sh` (below) so the action
  and any direct invocation share one source of truth.
- `make verify` is the full gate: build → tests → proof.

## tests/run_tests.sh helper

The test `.gpr` uses the **system** AUnit (`with "aunit";`), which Alire does not put
on `GPR_PROJECT_PATH`. Prepend the system gpr dir, then build+run directly with
`gprbuild` (the test project needs no Alire crates). `alire.toml` wires this as the
test action: `[[actions]] type = "test"  command = ["sh", "tests/run_tests.sh"]`.

```sh
#!/bin/sh
set -eu
AUNIT_GPR_DIR="${AUNIT_GPR_DIR:-/opt/gnat/share/gpr}"   # find / -name aunit.gpr
export GPR_PROJECT_PATH="${AUNIT_GPR_DIR}${GPR_PROJECT_PATH:+:${GPR_PROJECT_PATH}}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
gprbuild -P "${ROOT}/tests/<crate>_tests.gpr"
exec "${ROOT}/tests/bin/test_runner"
```

# Restricted Run-Times (ZFP, Ravenscar, cert)

AUnit 3 supports restricted execution profiles used in safety-critical systems to guarantee
deterministic behavior: **Ravenscar**, **Ravenscar-SFP**, and **Zero Footprint (ZFP)**.
These profiles prohibit dynamic memory allocation (the heap), tasking (beyond Ravenscar's
restricted model), and standard exception propagation. If the project's `.gpr` selects one
of these runtimes (e.g. `for Runtime ("Ada") use "zfp";` or a `--RTS=zfp` switch), every
test-design decision below applies.

## Constraints and how AUnit adapts

1. **Emulated dynamic memory** — AUnit provides an internal memory-emulation layer so it can
   manage test structures without the standard allocator on heap-restricted profiles.
2. **Static test allocation** — declare suites, cases, and reporters as package-level
   `aliased` variables, allocated during elaboration. Do **not** use `new` / access-type
   allocation in the harness. (See the static suite pattern in `aunit_patterns.md` §4 — it is
   already heap-free and works on both full and restricted runtimes.)
3. **Exception emulation via setjmp/longjmp** — on ZFP the runtime can't propagate Ada
   exceptions, so a failed `Assert` would otherwise crash the runner. AUnit emulates
   propagation with the GCC builtins `setjmp`/`longjmp`: on assertion failure it performs a
   non-local jump back to the runner's orchestration loop, records the failure, and
   continues. Your test code is unchanged — keep writing ordinary `Assert` calls.
4. **Source-location reporting** — AUnit captures the file name and line of a failed
   assertion to aid debugging on remote embedded targets; preserve this by keeping an XML
   reporter so `<Location>` is emitted.

## Practical rules for the agent

- Use the static (no-heap) suite layout from `aunit_patterns.md` §4 unconditionally on
  restricted runtimes; never introduce dynamic allocation in tests or harness.
- Prefer a text or XML reporter that the target can emit over stdout/serial; confirm the
  reporter is compatible with the runtime.
- Keep test routines free of features the profile forbids (no unbounded containers, no
  `Ada.Text_IO` if the ZFP runtime lacks it, no tasking outside Ravenscar's model).
- Final verification for certification must run on the **actual target hardware or a
  cycle-accurate simulator**, not just the host — host runs are for fast feedback only.

## Referencing and (re)building AUnit for a runtime

Reference AUnit from the harness project with one line:

```ada
with "aunit";
```

AUnit ships preinstalled for all runtimes in a normal GNAT distribution, so usually nothing
else is required. Rebuild from source only for a custom target/runtime combination. gprbuild
and gprinstall **≥ 2.2.0** are required. Examples:

```bash
# Extract
gunzip -dc aunit-<version>-src.tgz | tar xf -

# Full Ada run-time
cd aunit-<version>-src && make

# ZFP run-time targeting powerpc-elf
make TARGET=powerpc-elf RTS=zfp

# Reconfigurable runtime zfp-leon3 targeting leon3-elf
make TARGET=leon3-elf RTS=zfp RTS_CONF="--RTS=zfp-leon3"

# Install (into the gprbuild location for that configuration)
make install INSTALL=<install-root>
```

Build-option variables: `INSTALL` (base install dir; defaults to gprbuild's base dir on
`PATH`), `TARGET` (gnat tools prefix, e.g. `powerpc-wrs-vxworks`; native if unset), `RTS`
(runtime used to build AUnit and the value of the `RUNTIME` scenario variable), `RTS_CONF`
(gprbuild runtime config flag; defaults to `--RTS=$(RTS)`). Install AUnit into the standard
gprbuild location for the configuration (e.g. `<gnat-root>/leon3-elf/zfp-leon3`); if the
runtime lives in a custom path, use that same full path as `<install-root>`.

Installed files: `aunit.gpr` → `<aunit-root>/lib/gnat`; sources → `<aunit-root>/include/aunit`;
library → `<aunit-root>/lib/aunit`; examples → `<aunit-root>/share/examples/aunit`.

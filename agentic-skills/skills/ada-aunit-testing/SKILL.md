---
name: ada-aunit-testing
description: >-
  Autonomously write, build, run, and maintain unit tests for Ada code with the AUnit
  framework using a test-driven (Red-Green-Refactor) workflow, and maximize the quality of
  the execution feedback an AI coding agent gets back. Use this skill whenever the user is
  working with Ada source (.ads/.adb files, .gpr project files) and wants to create or fix
  unit tests, add an AUnit test harness, do TDD on Ada code, verify Ada 2012 contracts
  (Pre/Post), target restricted run-times (ZFP, Ravenscar, cert), make an AI agent generate
  reliable tests, or reduce flaky/over-fitted tests. Trigger this even when the user only
  says things like "test this Ada package", "add tests for my Ada code", "set up AUnit",
  "my Ada tests won't compile", "write the tests first", or "I want my agent to get better
  feedback from tests" — they almost always need this skill, even if they don't name AUnit.
---

# Ada Unit Testing with AUnit (TDD + Agent Feedback)

This skill turns you into an autonomous agent that builds, runs, and maintains AUnit test
suites for Ada projects using a **test-first** discipline. The whole point is to convert the
correctness question from something a language model *guesses* into something a deterministic
runtime *decides* — and to make the pass/fail signal that comes back as clean and trustworthy
as possible. Tests are not an afterthought here; they are the active constraint that steers
every edit.

AUnit is AdaCore's port of the JUnit/CppUnit paradigm to Ada. It supplies tagged types for
test cases, fixtures, suites, runners, and reporters, and works on both full run-times and
restricted profiles (ZFP, Ravenscar) used in embedded systems.

## When to read which reference

Keep this file as your working checklist. Pull in a reference only when the situation
demands it:

- `references/aunit_patterns.md` — Copy-ready Ada: simple test cases, fixtures with
  Set_Up/Tear_Down, static (no-heap) suite composition, the runner/driver, generics,
  reporters, and Liskov/OOP testing. **Read before writing any test code by hand.**
- `references/tdd_workflow.md` — The Red-Green-Refactor cycles, the FIRST-U quality bar,
  Detroit vs London style, test doubles (dummy/fake/stub/spy/mock), and the anti-patterns
  that make suites fragile. **Read when designing the tests and deciding what to assert.**
- `references/agent_feedback.md` — How to maximize the value of test feedback for an AI
  agent: decoupled sub-agents, tool sandboxing, regression-backtracking, self-consistency
  voting on generated oracles, public/private test split, stopping the moment tests pass.
  **Read when the user wants an *agent* to author/repair code and learn from the tests.**
- `references/coverage_and_robustness.md` — Coverage thinking (statement / decision /
  condition), handling unexecuted code, and numeric/floating-point robustness. **Read when
  the user cares about how thoroughly the suite exercises the code, or about math safety.**
- `references/restricted_runtimes.md` — ZFP / Ravenscar / cert constraints: static
  allocation, setjmp/longjmp exception emulation, what you must NOT use, and rebuilding
  AUnit for a custom target. **Read the moment a restricted runtime appears in the `.gpr`.**

## The TDD loop (this is the core of the skill)

Work test-first. The cycle is **Red → Green → Refactor**, run at the smallest practical
granularity (ideally one behavior at a time):

1. **List the behaviors first.** Before any code, write down the test cases that describe the
   required functionality — happy paths, boundaries, error/contract violations. Sequence them
   so each one drives a real design decision. Expand the list as edge cases surface.
2. **Red** — write one failing test for the next behavior and *run it so you see it fail*.
   A test you never watched fail might be an evergreen test that can never catch a regression.
   Compilation failure counts as "red".
3. **Green** — write the minimum production code needed to make that one test pass. Nothing
   more. Run the suite; confirm it's green.
4. **Refactor** — with the suite green as a safety net, clean up structure (names,
   duplication, abstractions) without changing behavior. You do *not* need a new test to
   refactor; the green suite is the permission. Re-run to confirm still green.
5. Repeat for the next behavior.

If you're fixing a reported bug, write a **reproducing test first** (it should fail because of
the bug), then fix the code until it passes — this prevents shipping the "fix" as a silent
regression. See `references/tdd_workflow.md` for the multi-timescale cycles and FIRST-U.

## The agentic workflow

### Phase 1 — Discover the project

1. Locate `.gpr` project files. Parse them for source directories, dependencies (`with`
   clauses), and the target run-time. Look for `for Runtime ("Ada") use "zfp"` /
   `"ravenscar-sfp"` / `"cert"` or a `--RTS=` switch — this decides everything downstream.
2. Identify the units under test (`.ads` specs). For each public subprogram extract: name,
   parameters with their modes (`in` / `out` / `in out`), return type, and any contract
   aspects (`Pre`, `Post`, `Type_Invariant`, `Subtype_Predicate`).
3. If the runtime is restricted, read `references/restricted_runtimes.md` now and constrain
   every later decision (static allocation, no heap, no standard exception propagation).

### Phase 2 — Design the test cases (from the spec, not the code)

Derive tests from what the unit *should do* (its public contract), never from reading the
implementation — that's how you keep tests from ossifying around internals. Apply at minimum:

- **Boundary-value analysis**: for each parameter use min, max, nominal, and the points just
  inside/outside boundaries. For `Integer`, that means `Integer'First`, `Integer'Last`, `0`,
  `1`, `-1`, and values straddling any `Pre` limit.
- **Equivalence partitioning**: one representative per class of uniform behavior, covering
  both valid and invalid partitions.
- **Contract-driven inputs**: inputs that satisfy each `Pre` *and* inputs that violate it,
  asserting the violating ones raise `Ada.Assertions.Assertion_Error` (needs `-gnata`).
- **"Away from the gold"**: tackle the hard boundary/edge cases first, not the easy happy
  path — it makes the implementation robust from the start.

Assert on **public, observable behavior** (return values, final state, visible side effects),
not private fields or helper internals. One logical assertion per test keeps failures
diagnosable. Name tests behaviorally, e.g. `Test_Add_Overflows_At_Integer_Last`, so the suite
reads as documentation. (Details and rationale: `references/tdd_workflow.md`.)

### Phase 3 — Write and wire the AUnit harness

Hand-write the harness (read `references/aunit_patterns.md`): a test case type overriding
`Name` and `Register_Tests`, the test routines, a statically-composed suite, and a driver that
instantiates the runner with a reporter. Use the static (no-heap) layout by default so the
same code works on full and restricted runtimes.

Reference AUnit from the harness `.gpr` with one line:

```ada
with "aunit";
```

AUnit normally ships preinstalled for every runtime in the GNAT distribution, so this is all
that's needed. (Only rebuild AUnit from source for a custom target/runtime combination — see
`references/restricted_runtimes.md`. gprbuild/gprinstall ≥ 2.2.0 is required.)

**Inside an Alire project, `with "aunit";` does NOT auto-resolve (verified).** Under
`alr build` / `alr exec`, Alire sets its own `GPR_PROJECT_PATH` that omits the system
AUnit dir, so the build fails with `imported project file "aunit" not found`. Locate
the system `aunit.gpr` (`find / -name aunit.gpr`, typically `/opt/gnat/share/gpr`) and
**prepend** its directory to `GPR_PROJECT_PATH`, then build the test `.gpr` directly
with `gprbuild` (it needs no Alire crates):

```sh
export GPR_PROJECT_PATH="/opt/gnat/share/gpr${GPR_PROJECT_PATH:+:$GPR_PROJECT_PATH}"
gprbuild -P tests/<crate>_tests.gpr && ./tests/bin/test_runner
```

Keep this in a `tests/run_tests.sh` and wire it as the Alire test action so
`alr test` works (output goes to `alire/alr_test_local.log`, not stdout):

```toml
# alire.toml
[[actions]]
type = "test"
command = ["sh", "tests/run_tests.sh"]
```

To keep the application main out of the test build, exclude it in the test `.gpr`:
`for Excluded_Source_Files use ("<main>.adb");` while still listing `../src` as a source dir.

### Phase 4 — Build and run

Always compile with assertions enabled so `Pre`/`Post` contracts are actually checked at run
time:

```bash
gprbuild -P <harness>.gpr -cargs -gnata
./<harness>/bin/<test_runner>
```

Choose the reporter for the consumer of the output: `Text` for humans, `JUnit` (JUnit XML) or
`XML` (detailed AUnit schema) when you or an agent need to parse results programmatically. The
XML carries `<Location>` (file + line) and `<Exception>` (type + message) for each failure —
exactly what the fix loop needs. See `references/aunit_patterns.md` for wiring a reporter.

### Phase 5 — The self-correction loop

Parse the result and act. **Do not stop until the suite builds and passes (or a real bug in
the code under test is identified and reported to the user).**

- **Compilation failed** → parse the GNAT diagnostics. Fix missing `with` clauses, type
  mismatches, wrong assertion signatures, bad routine `'Access` registration. Rebuild.
- **Tests failed** → read the failure location and exception. Decide: genuine defect in the
  unit under test, or a wrong *expected* value in the test? Fix the right side. If it's a real
  bug, surface it to the user with the failing inputs — never weaken the assertion to go green.
- **Accept an edit only if it strictly improves the signal**: more tests passing and none that
  previously passed now failing. If an edit breaks a previously green test, treat it as a
  regression and revert to the last good state rather than patching over it.

For agent-driven generation/repair (multiple candidate tests, consensus voting, sub-agent
decoupling, sandboxing), read `references/agent_feedback.md`.

### Phase 6 — Coverage and robustness (optional, when thoroughness matters)

Passing tests don't prove the suite exercised the code. If the user cares about thoroughness,
reason about statement / decision / condition coverage, add targeted tests to close gaps, and
classify any unexecuted code as unreachable (remove), dead (remove), or deactivated (keep,
document, and exercise via fault injection / stubbing). For numeric code, test division by
zero, signed zeros, and overflow explicitly. See `references/coverage_and_robustness.md`.

## Assertion quick reference

```ada
with AUnit.Assertions; use AUnit.Assertions;

Assert (Actual = Expected, "descriptive failure message");
```

A failed `Assert` raises `Ada.Assertions.Assertion_Error`; AUnit catches it and routes it to
the active reporter. On ZFP targets where exceptions can't propagate, AUnit emulates this with
setjmp/longjmp — your test code doesn't change (see `references/restricted_runtimes.md`).

## Guardrails

- **Test-first, and watch it fail.** A test that was never seen red may be an evergreen test
  that can never catch a regression.
- **Never weaken or delete an assertion just to make a red suite go green.** A failing test
  that reflects a real defect is a finding to report, not a nuisance to suppress.
- **Assert on public behavior, not internals.** Tests coupled to private fields or helper
  methods break on harmless refactors and find no real bugs.
- **Don't over-mock.** Use real objects (value objects, pure helpers) where you can; reserve
  doubles for slow/non-deterministic boundaries. Over-mocking creates a "fantasy world" where
  tests pass but the program fails for real. (See `references/tdd_workflow.md`.)
- **Don't assume a full runtime.** Check the `.gpr` first; restricted-runtime constraints
  change how suites are allocated and how exceptions behave.
- **Always build with `-gnata`** when contracts (`Pre`/`Post`) are part of what you're verifying.

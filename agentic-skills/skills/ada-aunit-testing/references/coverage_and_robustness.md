# Coverage and Numerical Robustness

Read this when the user cares how *thoroughly* the suite exercises the code, or about
numeric/floating-point safety. The aim is more and better feedback, not box-ticking against
any particular standard.

## 1. Coverage as a gap-finder, not a goal

Passing tests don't prove the code was thoroughly exercised, and a coverage percentage doesn't
prove correctness. Coverage is useful for the opposite reason: **gaps reveal untested logic,
missing requirements, or dead code.** Use it to find what your test list missed, then write
targeted tests — don't write tests merely to move the number.

Common metrics, from weakest to strongest:

- **Statement coverage** — every executable statement runs at least once. Baseline.
- **Branch/decision coverage** — every decision evaluates both true and false at least once.
  Catches untested branches that statement coverage hides.
- **Condition / independent-condition coverage** — for a compound decision (e.g.
  `A and then B`), each individual condition is shown to independently affect the outcome:
  hold the others constant, toggle one, and confirm the overall decision flips. This needs a
  matched pair of test vectors per condition and is the strongest of the three.

When you find an uncovered branch, add a test that drives the input into it — and check whether
the gap actually signals a missing requirement rather than just a missing test.

## 2. Handling code that never executes

If analysis shows a block never runs, classify it before doing anything:

- **Unreachable code** — no valid control-flow path reaches it (often a logic error or
  obsolete leftover). **Remove it.**
- **Dead code** — executable but can't run in any real configuration and traces to no
  requirement (a development mistake). **Remove it.**
- **Deactivated code** — intentionally not executed in some configurations but *traceable to
  a requirement* and needed: defensive `when others =>` / `else` branches for fault states,
  calibration/debug routines disabled in production, unused-but-validated library functions.
  **Do not delete.** Document why it's inactive, and exercise it deliberately during testing
  via fault injection, debugger manipulation, or stubbing, to prove it handles the exceptional
  state safely.

Defensive branches are a frequent coverage gap precisely because normal inputs never reach
them — write tests that force the fault condition so the safety code is actually verified.

## 3. Numerical robustness

Floating-point uses finite bits, so rounding, underflow, and overflow accumulate. Watch for
the IEEE-754 special values:

- **±Infinity** — produced on overflow (e.g. dividing a non-zero value by zero in floating
  point).
- **NaN** — produced by undefined operations (0.0/0.0, ∞−∞, √ of a negative) and it
  *propagates*: once a NaN appears, subsequent operations stay NaN, so a single bad op can
  silently corrupt a whole computation.

In embedded/control code a propagated NaN or an unhandled divide can mean a stuck actuator or
wrong output, so test for it explicitly:

1. **Explicit divisor checks** — verify the unit rejects or guards a zero (or near-zero
   denormal) divisor before dividing; add tests that pass exactly those values.
2. **Safe math wrappers** — if the code wraps math operations with bounds/saturation/fallback
   logic, test those wrappers with extreme values, signed zeros, denormals, and NaN inputs.
3. **Trap rather than propagate** — where the platform allows, enable floating-point hardware
   traps during testing so an invalid op faults immediately at the offending statement instead
   of producing a silently-propagating NaN; the test harness then catches it precisely.
4. **Integer overflow** — in Ada, integer overflow raises `Constraint_Error`; test the
   boundaries (`Integer'First`, `Integer'Last`) and assert the expected exception or the
   contract (`Pre`) that prevents it. Build with `-gnata` so contracts are live.

## 4. Ada-specific tips

- **Compile with `-gnata`** so `Pre`/`Post`/invariants/predicates are checked at run time —
  this turns contracts into additional, free assertions during the suite.
- **Verify preconditions negatively** — deliberately pass out-of-range inputs and assert that
  `Ada.Assertions.Assertion_Error` (or `Constraint_Error`) is raised.
- **Low coupling = easy coverage** — modular, self-contained packages are far easier to drive
  into every branch than tightly-coupled ones, which force heavy stubbing.

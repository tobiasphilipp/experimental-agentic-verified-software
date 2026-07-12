# TDD Workflow, Quality Bar, and Anti-Patterns

Test-Driven Development is a test-*first* design discipline: write the test before the
production code so you're forced to define the component's public interface before its
internals. The test list and the failing test drive the design; the green suite is the safety
net that makes fearless refactoring possible.

## Contents

1. Start with a test list
2. The four nested cycles (seconds → hours)
3. The three laws (nano-cycle)
4. FIRST-U quality bar
5. Structural patterns: AAA / GWT, behavioral names, "away from the gold"
6. Detroit vs London style
7. Test doubles taxonomy
8. Anti-patterns to avoid

---

## 1. Start with a test list

Before writing any code, compile a structured list of test cases that describe the required
functionality — happy paths, boundaries, error and contract-violation cases. Sequencing
matters: pick the next test so it forces a real design decision, and keep expanding the list
as new requirements or edge cases emerge. This list is your plan for the Red-Green-Refactor
passes.

## 2. The four nested cycles

TDD feedback runs at several timescales at once:

- **Nano (seconds)** — governed by the three laws (below): line-by-line focus, tiny steps.
- **Micro (minutes)** — the classic Red-Green-Refactor loop. Red/Green = make it *work*;
  Refactor = make it *clean*. Skipping refactor is the common failure that leaves messy code.
- **Milli (tens of minutes)** — the specific/generic tension: as tests pile up they describe
  behavior very specifically, so push the production code toward *generality* rather than
  hard-coding to each test, or you'll hit a dead end and have to backtrack.
- **Primary (hours)** — step back to check architectural boundaries and that minute-by-minute
  decisions still serve the system's big-picture design.

## 3. The three laws of TDD (nano-cycle)

1. Don't write production code until you have a failing test that requires it.
2. Don't write more of a test than is sufficient to fail (a compile failure is a failure).
3. Don't write more production code than is sufficient to pass the current failing test.

These keep changes small, reversible, and always backed by a red→green transition you
actually observed.

## 4. FIRST-U quality bar

Good unit tests are:

- **Fast** — run in milliseconds so you run them constantly. Slow suites get skipped.
- **Isolated** — independent of each other; no reliance on order or shared mutable state, so
  one failure doesn't cascade.
- **Repeatable** — same result every time, every environment. Avoid non-deterministic
  external dependencies (real filesystem, network, live DB); use in-memory / self-contained
  test environments instead.
- **Self-validating** — a clear binary pass/fail, no manual log reading.
- **Timely** — written just before the production code they verify, so they actually guide
  design.
- **Understandable** — readable enough to serve as living documentation of behavior.

## 5. Structural patterns

- **Arrange-Act-Assert (AAA) / Given-When-Then (GWT)** — keep three distinct phases: set up
  the system under test and data; execute the one behavior under review; assert the outcome.
  Don't interleave setup with assertions.
- **Behavioral naming** — avoid `test1` / `testLogin`. Use a structured form like
  `Test_<Action>_<Condition>_<ExpectedResult>` so the suite reads as a spec. In Ada AUnit,
  name both the routine and its registered description this way.
- **"Away from the gold"** — start with boundary and complex edge cases instead of the easy
  happy path; the system comes out robust and the standard cases become trivial afterward.
- **Courage** — be willing to rewrite, refactor, or discard tests and code when they no
  longer serve the design.

## 6. Detroit (classicist) vs London (mockist) style

Both aim at simple design and quality, but verify differently. Match the style to the
architectural boundary:

| Dimension | Detroit (classicist) | London (mockist) |
| :-- | :-- | :-- |
| The "unit" | A module / group of collaborating classes | A single class, collaborators isolated |
| Design flow | Inside-out (core logic first) | Outside-in (start at boundaries) |
| Verification | State: check final state of SUT + collaborators | Interaction: check calls made on mocks |
| Test doubles | Real collaborators; doubles only for awkward boundaries | Mocks used extensively to isolate |
| Integration risk | Low (exercises real collaborations) | Higher (needs strong end-to-end/contract tests) |

Use **state-based (Detroit)** for core domain logic; use **interaction-based (London)** for
coordinating workflow steps and managing external-system boundaries. Over-isolating with mocks
risks a passing-but-unreal suite.

## 7. Test doubles taxonomy

A "test double" is any stand-in for a real collaborator. Default to **state verification with
stubs**; reserve **mocks/behavior verification** for commands and side effects you can't
observe through state.

| Type | What it is | Use for | Misuse signal |
| :-- | :-- | :-- | :-- |
| Dummy | Fills a parameter slot, never executed | Satisfying a signature for an unused path | It actually gets invoked → null/runtime error |
| Fake | Working but simplified implementation | Standing in for heavy infra (in-memory DB) | Grows so complex it needs its own tests |
| Stub | Returns canned responses | Injecting indirect inputs (happy path, errors) | Couples tests to internal signatures |
| Spy | Stub that also records calls/args | Verifying indirect/async outputs synchronously | Hard-coded call-sequence asserts → fragile |
| Mock | Pre-programmed with strict expectations | Verifying command-driven side effects | Breaks on any internal call-structure change |

In Ada, "doubles" are typically alternative package bodies or injected implementations of an
interface (a tagged type with abstract operations). Inject dependencies rather than letting a
unit construct its own — self-instantiated dependencies are a design smell that blocks
isolation.

## 8. Anti-patterns to avoid

- **Fragile implementation testing** — asserting on private state/helpers. Refactors break
  the tests though behavior is unchanged. Assert the public contract only.
- **Evergreen / useless assertions** — tests that can't fail (often written after the code),
  or asserts like "false ≠ true". Always see the test fail first so you know it's meaningful.
- **Misunderstanding refactoring** — you don't need a new test to refactor; while green you
  may freely restructure as long as behavior is unchanged.
- **Irrelevant detail** — asserting whole objects when one field matters; unrelated field
  changes then cause noise. Assert only the relevant fields. Split overloaded table-tests into
  clear separate tests.
- **Assertion overload** — many assertions in one test make failures hard to localize. Aim
  for one logical assertion per test; if setup is too painful to repeat, the production code
  is probably too coupled and needs refactoring.
- **Violating encapsulation** — don't make internals public just to test them. Test as a
  consumer of the package's public API.
- **Over-mocking** — mocking everything yields a "fantasy world" that passes while production
  crashes. Use real value objects/pure helpers; mock only slow/non-deterministic boundaries.
- **Brittle static fixtures** — pre-baked global fixtures break atomicity (one test's data
  change breaks others). Build state dynamically per test; keep environments self-contained.

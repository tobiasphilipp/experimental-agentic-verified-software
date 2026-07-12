# Maximizing Test Feedback for an AI Coding Agent

This file is about making the pass/fail signal an AI agent gets from tests as **clean,
trustworthy, and steering** as possible. The recurring failure mode of a single monolithic
agent is that it accumulates noisy, unparsed error output in its context, overfits to the last
exception, or quietly edits the *tests* to make a red suite go green ("test hacking"). The
fixes below convert correctness from the model's probabilistic guess into a deterministic
runtime decision, and keep the feedback loop monotonic — every accepted edit strictly improves
the signal.

Why test-first helps the agent at all: authoring a test is logically simpler than authoring
the implementation — a test only has to assert that a given input yields an expected output,
while the implementation must handle all states. Test-first prompting therefore shrinks the
search space and gives the model an executable specification instead of a vague instruction.

## 1. Decouple the work into specialized sub-agents

Don't let one model plan, navigate, implement, and interpret failures all at once — that
causes context bloat and a steep drop in effectiveness over self-debug iterations. Split the
pipeline so each sub-agent has a narrow job and a clean context window:

- **Test Generator** — produces failing reproduction tests from the issue/spec. *Optional but
  powerful.*
- **Explorer / Patch Proposer** — navigates the codebase and drafts the candidate edit.
- **Patch Reviser** — when a patch won't apply cleanly (context mismatch), fixes only the
  alignment; the failure is *not* fed back to the explorer to avoid distracting it.
- **Debugger (one per failing test)** — given a single failing test + stack trace, produces a
  focused root-cause analysis, nothing more.

**Hard rule:** the sub-agent that writes or edits *tests* must never be the same instance that
writes the production patch. Separating them removes the incentive and opportunity to hack the
tests into passing.

## 2. Sandbox the tool envelope

The core code-generation agent should be sandboxed with **read-only file tools** and **no
arbitrary shell access**. It *proposes* patches; a separate, secure execution engine applies
and validates them. This stops the agent from polluting the working directory or triggering
cascading build failures, and forces patches to be validated externally rather than
self-attested. Debugger sub-agents get only a restricted, methodical command set (step, next,
continue, breakpoint, print, list) — enough to trace, not to run arbitrary scripts.

## 3. Regression-backtracking: keep the loop monotonic

Wrap the test runner so the engine, not the model, decides whether an edit survives. Compare
the post-edit pass set against the pre-edit pass set:

- **Accept** an edit **iff** it strictly increases the number of passing tests **and** breaks
  none that previously passed.
- Otherwise **revert** to the last stable state (deterministic roll-back) and ask the agent
  for a different approach.

This constrains the agent's exploration to a monotonic path of improvement and makes silent
regressions structurally impossible. In an Ada/AUnit setting: parse the runner's report,
count passing `<Test>` entries (or use exit status), and gate the commit on the count.

## 4. Trustworthy generated oracles (when the agent writes its own tests)

The hard part of autonomous testing is the **oracle problem**: the agent must invent an input
that exposes a bug *and* predict the correct expected output without a gold reference. A wrong
expected value injects corrupt signal and makes the debugger "fix" correct code to match a
hallucinated output. Mitigations:

- **Self-consistency / consensus voting** — sample multiple candidate test cases (under
  temperature) and keep the expected output that the most samples agree on. Formally, over a
  sample of size *n*, pick the candidate output that maximizes the count of sampled outputs
  identical to it. This filters out noisy one-off hallucinations.
- **Make the test fail for the right reason first** — a generated reproduction test should be
  confirmed to fail against the buggy code before it's trusted as an oracle.
- **Validate generalization, don't just satisfy the prompt** — see the public/private split
  below.

## 5. Public vs private test split (anti-overfitting)

Don't show the agent all the tests. A practical configuration:

- **Public tests (~50%)** — embedded in the agent's prompt/context as executable examples of
  the required format and logic. They guide generation.
- **Private tests (~50%)** — withheld, run only by the execution engine to check that the
  patch *generalizes* rather than overfitting to the visible cases.

If the agent can see every test, it tends to produce a narrow patch that satisfies the runner
but doesn't generalize — the automated equivalent of teaching to the test. AUnit suites make
this easy: keep two suites (or filter with `AUnit.Test_Filters`) and only expose one.

## 6. Keep tests at the public boundary

This matters doubly for agents. If the agent is allowed to write tests that reach into a
class's internals/private state, it constructs fragile, overfitted patches that satisfy the
immediate runner but fail in the broader repository. Constrain generated tests to the unit's
public contract (return values, observable state, side effects). In Ada, test through the
package's public spec; don't expose `private` parts just to assert on them.

## 7. Stop the moment the suite is green ("babbling suppression")

Terminate the model's generation stream as soon as the execution engine reports all tests
pass. Continuing to emit tokens after green wastes compute and risks appending trailing syntax
errors or hallucinated extra code. Tie the stop condition to the runner's success signal, not
to the model deciding it's "done".

## 8. Security-oriented test-first prompting (optional)

When relevant, direct the test-generation phase to attack input boundaries (e.g. improper
input validation: over-length fields, invalid characters) so vulnerabilities are caught before
any production code exists. During refactor, prefer structured "receive-an-object,
return-an-object" shapes with early guard clauses — easier to test and harder to misuse. In
Ada this maps naturally onto record parameters and `Pre` guard contracts.

## Summary checklist for an agent runtime

- [ ] Test author ≠ patch author (separate sub-agents).
- [ ] Code agent is read-only + sandboxed; a separate engine applies/validates patches.
- [ ] Every edit gated by regression-backtracking (accept only if pass-count strictly rises,
      none regress; else revert).
- [ ] Generated oracles filtered by consensus voting; reproduction tests confirmed to fail
      for the right reason first.
- [ ] Public/private test split to detect overfitting.
- [ ] Generated tests assert public behavior only.
- [ ] Generation halts the instant the suite is green.

# Automation: Sledgehammer, try/try0, Nitpick, Quickcheck, value

Manuals: `isabelle doc sledgehammer`, `isabelle doc nitpick`. The golden rule for
an agent: **refute first (Nitpick/Quickcheck), search second (find_theorems),
automate third (Sledgehammer), then refactor the result.**

## Counterexample checkers — run these BEFORE proving

A large fraction of "hard" proofs are hard because the statement is false. Cheap
insurance:

### quickcheck — fast testing

```isabelle
lemma "mirror t = t"
  quickcheck            (* Quickcheck found a counterexample:
                           t = Node Leaf a1 (Node Leaf a1 Leaf) *)
  oops
```

- Modes: `quickcheck[tester=random]`, `[tester=exhaustive]` (default here),
  `[tester=narrowing]` (symbolic). Tune with `[size=…, iterations=…]`.
- Self-checking builds: `quickcheck[expect = counterexample]` makes the *build*
  fail if no counterexample is found (used in `isabelle-mcp/Demo.thy`).
- Needs executable definitions (code generator). Works out of the box for plain
  `datatype`/`fun`.

### nitpick — finite model finder (SAT/Kodkod)

```isabelle
lemma "mirror t = t"
  nitpick               (* Nitpick found a counterexample for card 'a = 4: … *)
  oops
```

- Finds models where quickcheck's testing can't (higher-order, sets, partiality).
- `nitpick[expect = genuine]` asserts a genuine counterexample; also `card`,
  `timeout`, `mono`. A "potentially spurious" verdict usually means raise `card`.
- Slower than quickcheck; run quickcheck first, nitpick if it's silent but you're
  still unsure.

## try0 — quick tactic roulette (no external provers)

`try0` runs the standard terminal methods and reports which close the goal. In
this Isabelle it tries: `satx, metis, order, presburger, linarith, algebra, argo,
simp, auto, blast, fast, fastforce, force, meson`, … It's fast and offline — use
it before Sledgehammer.

```isabelle
lemma "rev (rev xs) = xs" try0     (* -> Found proof: by simp *)
```

`try` is the umbrella: it runs `try0`, `solve_direct`, `quickcheck`, `nitpick`,
and `sledgehammer` together — handy when you don't yet know if a goal is true.

## Sledgehammer — external ATPs & SMT

`sledgehammer` selects relevant facts, ships the goal to external provers, and
reconstructs a proof you can paste. Real output (from the live demo):

```
sledgehammer
  metis found a proof...
  metis: Try this: by (metis mirror_mirror) (4 ms)
  cvc5 found a proof...
  cvc5: Try this: by (simp add: mirror_mirror) (0.4 ms)
  zipperposition: Try this: using mirror_mirror by blast (0.3 ms)
  Try this: by (metis mirror_mirror) (2 ms)
```

Reading it:
- Each prover offers a one-liner; several agreeing (here metis/cvc5/zipperposition)
  is a strong signal the fact is real.
- **Prefer the `simp`/`blast`/`auto`-based suggestion over `metis`/`smt`** when
  offered — it's more transparent and robust. Then go further and name the fact:
  `by (simp add: mirror_mirror)` beats `by (metis mirror_mirror)`.

Controlling it:
- Timeout: keep short. Via the MCP tool, `sledgehammer(repl, timeout_secs=15)` —
  do not exceed 15 s; SH rarely finds proofs later.
- Give it facts: `sledgehammer (add: lemma1 lemma2)`; restrict: `(only: …)`.
- Providers/params: `sledgehammer_params [provers = "cvc5 e zipperposition vampire",
  timeout = 30, isar_proofs = false]`. Isabelle2025-2 ships e and cvc5 (with ARM64
  support); `isar_proofs = true` yields a structured proof instead of a one-liner.
- **Minimize**: SH auto-minimizes the fact list; if you hand-edit, re-run to drop
  unused facts.

### The refactor step (do not skip)

Sledgehammer output is a *lead*, not a finished proof. Before committing:
1. If it's `by (metis A B)`, try `by (simp add: A B)` / `by (auto simp: A B)` /
   `using A B by blast` — pick the most transparent that still works fast (<5 s).
2. If it needed many facts or a long timeout, prove a small helper lemma and
   reduce the main step. A step that only `metis` can do, slowly, is a smell.
3. Keep the named facts visible so a reader sees the dependency.

## value / eval — compute instead of prove

```isabelle
value "rev [1,2,3::nat]"        (* "[3, 2, 1]" :: "nat list" *)
lemma "rev [1,2,3::nat] = [3,2,1]" by eval
```

`value` evaluates a closed term via the code generator; the `eval` method
discharges decidable/closed goals by computation. Great for concrete instances
and for checking definitions do what you think.

## Putting it together (agent recipe for one lemma)

```
state the lemma
  ├─ doubtful?  -> quickcheck; nitpick     (false -> fix the statement, stop)
  ├─ try0                                   (cheap offline close?)
  ├─ find_theorems for the missing fact     (see search.md)
  ├─ sledgehammer (<=15s)                    (lead: a one-liner)
  └─ refactor to a transparent, named proof; keep it <5s
```

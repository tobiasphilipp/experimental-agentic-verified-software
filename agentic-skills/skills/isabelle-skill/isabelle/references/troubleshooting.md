# Troubleshooting: error → cause → fix

Isabelle's messages are precise; read the exact command and the reported goal.
Common cases:

## Proof-search failures

| Message / symptom | Likely cause | Fix |
|---|---|---|
| `Failed to finish proof` / goal left open | method didn't close the goal | inspect the residual goal; `find_theorems` for the missing fact; add it via `simp add:` or a helper lemma |
| `simp`/`auto` **loops** or never returns | a rewrite rule oriented the wrong way, or a non-terminating simp set | interrupt; `simp (no_asm)`, remove the offending rule, or `simp only: <safe rules>` |
| Method succeeds but is **slow** (>5 s) | over-powered step (`metis`/big `auto`) | split into named lemmas; prefer `simp add:`/`blast` with explicit facts |
| Sledgehammer finds nothing | wrong/insufficient facts, or the goal is false | check with `nitpick`/`quickcheck`; feed facts `sledgehammer (add: …)`; prove a lemma first |
| Induction won't go through | induction hypothesis too weak | generalize with `induction x arbitrary: y`; pick the right rule (`rule: f.induct`) |

## "It's false"

| Symptom | Fix |
|---|---|
| Every method fails on a "obvious" goal | run `quickcheck` then `nitpick`; if a counterexample appears, the statement is wrong — fix it (missing precondition, wrong quantifier, off-by-one) |
| Counterexample only at high `card` | `nitpick[card 'a = 1-8]`; genuine large counterexamples still mean false |

## Definitions

| Message | Cause | Fix |
|---|---|---|
| `fun` fails: could not prove termination | recursion not obviously decreasing | use `function (sequential)` + `termination by (relation "measure …") auto` |
| `primrec` rejected | not structural on a constructor arg | switch to `fun`/`function` |
| `Nonexhaustive` / missing pattern warning | patterns don't cover all constructors | add the missing equations (or accept underspecification deliberately) |
| A `definition` won't simplify | definitions aren't unfolded by default | `simp add: foo_def` or `unfolding foo_def` |

## Syntax / types

| Message | Cause | Fix |
|---|---|---|
| `Type unification failed` / `Clash of types` | a term is more/less polymorphic than intended | add type constraints `(x::nat)`; check numerals default to the intended type |
| `Inner syntax error` | malformed term/notation | balance quotes/brackets; check mixfix precedence; a stray Unicode symbol |
| `Undefined fact:` / `Unknown theorem` | wrong name or not imported | `find_theorems name: …`; import the theory/session that defines it |
| `Illegal application` in a pattern | operator arity/precedence | parenthesize; check the constant's type with `find_consts`/`term` |

## I/R MCP specifics

| Message / symptom | Cause | Fix |
|---|---|---|
| Every tool returns "Not connected" | didn't authenticate | call `connect(token=…)` first (token from startup line `IR_Repl.token:` or `IR_AUTH_TOKEN`) |
| `Outer syntax error: command expected … theory` | sent a `theory`/`imports`/`begin` line via `step` | set imports with `init`, not `step` |
| `Outer syntax error: … sketch …` | `sketch` is not built-in here | write the Isar skeleton by hand or use `sledgehammer [isar_proofs]` |
| Parse error on a `\<…>` symbol | sent symbol encoding to `step` | use ASCII inner syntax in `step` text (`=>`, `&`, `-->`, `!`, `?`, `"…"`) |
| A `step` failed — should I `back`? | **no** | a failed step leaves state unchanged; just fix and re-`step` |
| `init` says REPL exists | name reused | pick a new name, or `remove(repl)` first |
| Recorded-segment tools error ("no heap DB") | heap built without `record_theories=true` | rebuild the session with `-o record_theories=true -b` (see sessions_build.md) |
| MCP tools absent in Claude Code | server not registered/started | `scripts/start_ir_mcp.sh start`, ensure `.mcp.json` present, start a fresh session or `/mcp` reconnect |

## Build

| Message | Cause | Fix |
|---|---|---|
| build fails citing `sorry` | unfinished proof under `quick_and_dirty=false` | finish the proof, or `oops` |
| `Bad session … / cannot find` | ROOT/session name or dependency missing | check `session … = PARENT +`, `sessions`, and that AFP components are registered |
| Timeout during build | a proof exceeds limits under batch | speed up the step (split lemmas); or raise `-o timeout_scale` locally (last resort) |

When stuck: reduce to the smallest failing lemma, `state` the exact goal, search
for the missing fact, and confirm the statement is even true before spending more
effort.

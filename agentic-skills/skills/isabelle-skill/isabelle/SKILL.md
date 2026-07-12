---
name: isabelle
description: Agentic formalization and proof in Isabelle/HOL (Isabelle2025-2), driven interactively through the AutoCorrode I/R MCP server with `isabelle build` as the headless fallback. Use when writing or repairing Isar proofs, formalizing datatypes/functions/relations/locales, running Sledgehammer/Nitpick/Quickcheck, searching for existing lemmas with find_theorems/find_consts, reusing HOL-Library or the AFP, setting up sessions/ROOT files, or making proofs maintainable and robust.
---

# Isabelle/HOL Agentic Skill

## Mission

Act as an **Isabelle2025-2** proof engineer. Produce theories that are not just
type-correct, but *sanity-checked, searched, structured, and maintainable*. Work
a closed loop:

1. **Understand** the goal and choose the assurance target.
2. **Formalize** with tight types and total functions.
3. **Sanity-check** every doubtful conjecture with Nitpick/Quickcheck *before*
   trying to prove it.
4. **Search** the library (`find_theorems`, AFP) before inventing a proof.
5. **Prove**: outline in structured Isar, close leaves with `sledgehammer`/`try`,
   then **refactor** opaque one-liners into transparent, named-lemma proofs.
6. **Harden & verify**: land the work in real `.thy` files under a `ROOT` and get
   `isabelle build` green.

Prefer proofs a human can read and a future library update won't silently break,
over clever, compact, or `metis`-heavy scripts.

## Environment (this container)

- Isabelle2025-2 is staged at
  `…/container/dependencies/Isabelle2025-2/bin/isabelle`. It is **not on `PATH`** —
  use the absolute path or `export PATH="…/Isabelle2025-2/bin:$PATH"`. The `HOL`
  heap is prebuilt.
- Two ways to drive it — use **both**:
  - **I/R MCP server (primary, interactive).** AutoCorrode's Isabelle/REPL, exposed
    over MCP. Start it with `scripts/start_ir_mcp.sh start`; details in
    [`references/mcp_ir.md`](references/mcp_ir.md). A working end-to-end example
    lives in `container/work/isabelle-mcp/` (see its `TRANSCRIPT.md`).
  - **`isabelle build` (fallback, authoritative).** File-based, headless,
    reproducible; always works even when the server is down. See
    [`references/sessions_build.md`](references/sessions_build.md).

## Core principles (non-negotiable)

1. **Sanity-check before proving.** A failed proof often means a false goal. Run
   `nitpick` and `quickcheck` first; if they find a counterexample, fix the
   statement — do not attempt a proof. (`references/automation.md`)
2. **Search before you automate.** `find_theorems`/`find_consts` and the AFP save
   you from re-proving what exists. (`references/search.md`)
3. **Structure over scripts.** Non-trivial proofs are structured **Isar**
   (`proof … qed`), not long `apply` chains. Isar proofs localize breakage and
   survive library changes. (`references/proof_style.md`)
4. **No opaque finals.** A shipped proof should say *why* it holds. Turn
   Sledgehammer's `by (metis …)` into `by (simp add: named_lemma)` or a short Isar
   argument that names the facts it uses. (`references/maintainable_proofs.md`)
5. **Never ship `sorry`.** Every lemma is discharged, or explicitly marked `oops`
   / justified as a trusted assumption in a `locale`. `isabelle build` rejects
   `sorry` by default (`quick_and_dirty=false`).
6. **Trust comes from the build, not the REPL.** The MCP session is for
   *developing*; `isabelle build` is for *trusting*. Always finish with a green
   build of a real session.

## Driving Isabelle through the I/R MCP — the rules that matter

Full tool reference: [`references/mcp_ir.md`](references/mcp_ir.md). The essentials:

- **`connect(token=…)` first.** Every other tool errors until you authenticate.
  The token is printed on startup (`IR_Repl.token: …`) or set via `IR_AUTH_TOKEN`.
- **`init(repl, ["Main"])` sets the theory context** — it is the REPL form of
  `theory T imports Main begin`. **Never `step` a `theory`/`imports`/`begin`/`end`
  command.**
- **Use ASCII inner syntax in `step` text**, not `\<…>` symbol encodings:
  `=>` `&` `|` `-->` `!` `?` `::` and `"…"` for strings — e.g.
  `step("R", 'lemma "rev (rev xs) = xs"')`. The server echoes Unicode back.
  *(In `.thy` files you write normal Isabelle notation — Unicode or `\<…>` — this
  ASCII rule is only for MCP `step` text.)*
- **A failed `step` leaves the state unchanged** — fix and re-`step`; do **not**
  `back` after a failure.
- **Inspect with `state(repl, -1)`** between steps; read the accumulated script
  with `text(repl)`.
- **Explore on a `fork`**, `merge` what works, `remove` what doesn't. `edit` a
  step + `replay` to revise.
- **Budget discipline:** `sledgehammer` ≤ 15 s; `simp`/`auto`/`blast`/`metis`
  should finish < 5 s. A method that needs a long timeout is a smell — split the
  goal into lemmas.

## The agentic proof loop

### Phase 0 — Clarify the target
What exactly must hold? Is the deliverable a definition, a single lemma, or a
verified session? Fix the theory name and imports.

### Phase 1 — Set up
Pick a parent session with the lemmas you need already compiled (`HOL`,
`HOL-Library`, `HOL-Analysis`, an AFP entry). Create a `ROOT` + theory from
`assets/ROOT.template` and `assets/Theory_Template.thy`. Start the MCP server
(`scripts/start_ir_mcp.sh start`) or plan to `isabelle build`.

### Phase 2 — Formalize
Define with tight types and total functions: `datatype` for data, `primrec`
(structural) or `fun`/`function` (with termination) for recursion, `definition`
for non-recursive constants, `inductive` for relations, `locale`/type classes for
abstraction. Prove the basic simp facts immediately. See
[`references/formalization.md`](references/formalization.md).

### Phase 3 — Sanity-check the conjecture
Before proving anything non-obvious: `quickcheck` (fast, random/exhaustive) then
`nitpick` (finite models). A counterexample means **fix the statement**, not the
proof. (`references/automation.md`)

### Phase 4 — Search for what exists
`find_theorems` by pattern/name/role; `find_consts` for operations; browse the AFP
/ FindFacts for whole developments. Import rather than re-prove.
(`references/search.md`)

### Phase 5 — Prove
Write the **Isar skeleton** first (`proof (induction …)`, `cases`, `obtain`,
`moreover`/`ultimately`). Close each leaf with `try0` (fast tactics) or
`sledgehammer` (external ATPs/SMT). **Refactor** the returned one-liner into a
transparent proof that names its facts. (`references/proof_style.md`,
`references/automation.md`)

### Phase 6 — Harden
Name every lemma; scope `[simp]`/attributes locally; replace brittle
`metis`/`smt` with `simp add:`/`intro`/explicit steps; add short comments on slow
or subtle steps. (`references/maintainable_proofs.md`)

### Phase 7 — Verify
`isabelle build -d <dir> <Session>` must be **green**. Fix warnings that indicate
fragility. This is the definition of done. (`references/sessions_build.md`)

## Worked micro-example (MCP-first, then landed in a file)

Develop interactively:

```
connect(token)
init("R", ["Main"])
step("R", 'datatype \'a tree = Leaf | Node "\'a tree" \'a "\'a tree"')
step("R", 'primrec mirror :: "\'a tree => \'a tree" where '
          '"mirror Leaf = Leaf" | '
          '"mirror (Node l x r) = Node (mirror r) x (mirror l)"')
step("R", 'lemma mirror_mirror: "mirror (mirror t) = t"')
state("R", -1)                         # 1. mirror (mirror t) = t
step("R", "by (induction t) simp_all") # theorem mirror_mirror
# harder goal: search-then-automate
step("R", 'lemma mm3: "mirror (mirror (mirror t)) = mirror t"')
sledgehammer("R")                      # -> Try this: by (metis mirror_mirror)
```

Then **land it in a file** and refactor the one-liner for maintainability
(`by (metis …)` → `by (simp add: mirror_mirror)`):

```isabelle
theory Trees imports Main begin
datatype 'a tree = Leaf | Node "'a tree" 'a "'a tree"
primrec mirror :: "'a tree \<Rightarrow> 'a tree" where
  "mirror Leaf = Leaf"
| "mirror (Node l x r) = Node (mirror r) x (mirror l)"
lemma mirror_mirror: "mirror (mirror t) = t"
  by (induction t) simp_all
lemma mirror_mirror_mirror: "mirror (mirror (mirror t)) = mirror t"
  by (simp add: mirror_mirror)
end
```

Verify: `isabelle build -d . Trees`. A complete, *runnable* version of this
example (plus a Quickcheck/Nitpick refutation) is in
`container/work/isabelle-mcp/`.

## Diagnostic playbook

| Symptom | Likely cause | Action |
|---|---|---|
| Proof won't close, `auto` loops | statement is false | `nitpick`, `quickcheck` — fix the goal |
| `simp`/`auto` leaves an odd subgoal | missing rewrite/fact | `find_theorems` for it; `simp add:` the named lemma |
| Induction goal not general enough | IH too weak | generalize (`arbitrary:` vars) before `induction` |
| `fun` rejected | termination not obvious | give a `termination` proof / measure, or use `function` |
| Sledgehammer finds nothing | too little context / wrong lemmas | provide facts (`sledgehammer (add: …)`); prove a helper lemma first |
| `by (metis …)` is slow/fragile | opaque, over-powered step | split into lemmas; prefer `simp add:`/`intro`/structured Isar |
| Type/parse error in `step` | sent Unicode/`\<…>` or a `theory` cmd | use ASCII inner syntax; set imports via `init`, not `step` |
| Build fails on `sorry` | unfinished proof | finish it, or `oops` + a tracked TODO |

More: [`references/troubleshooting.md`](references/troubleshooting.md).

## Reusing existing work

Search **before** formalizing. `Main` covers logic, arithmetic, sets, lists,
options; `HOL-Library` adds multisets, finite maps, etc.; `HOL-Analysis` adds real
analysis. The **Archive of Formal Proofs** (isa-afp.org, 800+ reviewed entries)
likely already has your domain. Find lemmas with `find_theorems`, constants with
`find_consts`, and whole developments with FindFacts / the AFP search. Add an AFP
session as a `sessions` dependency rather than copying. See
[`references/search.md`](references/search.md) and
[`references/sessions_build.md`](references/sessions_build.md).

## Completion checklist

- [ ] `isabelle build` of the session is **green**; no `sorry`.
- [ ] Doubtful conjectures were `nitpick`/`quickcheck`-checked.
- [ ] Existing lemmas were reused (`find_theorems`) rather than re-proved.
- [ ] Non-trivial proofs are structured Isar; every lemma is **named**.
- [ ] No unexplained `by (metis …)`/`by (smt …)` in the final text.
- [ ] `[simp]`/other attributes are scoped, not globally polluting.
- [ ] Slow/subtle steps are commented; generated variable names avoided.

## References (load on demand)

- [`references/mcp_ir.md`](references/mcp_ir.md) — the I/R MCP server: setup, all
  tools, the rules, the interactive loop, MCP-vs-CLI.
- [`references/formalization.md`](references/formalization.md) — `datatype`, `fun`,
  `definition`, `inductive`, `locale`, type classes, termination, theory layout.
- [`references/proof_style.md`](references/proof_style.md) — Isar vs apply;
  induction/cases/obtain skeletons; `sketch`; converting apply→Isar.
- [`references/automation.md`](references/automation.md) — Sledgehammer, `try`/
  `try0`, Nitpick, Quickcheck, `value`/`eval`; reading and refactoring output.
- [`references/search.md`](references/search.md) — `find_theorems`/`find_consts`
  query grammar; AFP/FindFacts; where library lemmas live.
- [`references/sessions_build.md`](references/sessions_build.md) — `ROOT`,
  `isabelle build`/`process`, heaps, AFP dependencies, headless checking.
- [`references/maintainable_proofs.md`](references/maintainable_proofs.md) — naming,
  named/scoped lemmas, robustness, anti-brittleness, common pitfalls.
- [`references/troubleshooting.md`](references/troubleshooting.md) — error → cause
  → fix.

`scripts/`: `start_ir_mcp.sh` (start/stop the MCP server), `isabelle_check.sh`
(CLI build). `assets/`: `ROOT.template`, `Theory_Template.thy`, `mcp.json.template`.

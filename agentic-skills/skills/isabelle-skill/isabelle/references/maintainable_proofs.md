# Maintainable, robust proofs

Distilled from Gerwin Klein's Isabelle style guide
(proofcraft.org/blog/isabelle-style.html + part 2) and standard practice. The goal:
proofs a colleague can read and a library update won't silently break.

## The musts

1. **No `sorry` in committed work.** Discharge every goal, or `oops` (abandon) with
   a tracked TODO, or encode the assumption in a `locale`. `isabelle build` rejects
   `sorry` by default.
2. **Name every lemma.** Anonymous lemmas can't be referenced, moved, or removed
   later. Names document intent and enable `find_theorems name:`.
3. **Don't attach global `[simp]` at the point of proof for load-bearing facts.**
   A globally-added simp rule you can't easily find or remove pollutes every later
   proof. Declare simp sets deliberately (see scoping below).
4. **Avoid `back`.** It selects "the next" unifier and makes proofs depend on
   internal ordering. Instantiate explicitly (`rule foo[of x]`, `[where x=…]`).
5. **Avoid generated variable names** (`xa`, `x1`, `ba`) in proof text — they
   change across versions. Introduce names with Isar (`fix`, `obtain`, `case (Cons
   a xs)`) or `rename_tac`.

## Prefer transparent methods over opaque power tools

- A shipped step should say *why* it holds. Replace `by (metis A B)` /
  `by (smt …)` with `by (simp add: A B)`, `by (auto simp: A intro: B)`,
  `using A B by blast`, or a short Isar argument — whichever is transparent and
  fast (< 5 s).
- `metis`/`smt` are fine as *discovery* (via Sledgehammer) but fragile as finals:
  they carry no indication of which fact matters and can break on reformulation.
- If only a slow/over-powered call closes a goal, **factor out a helper lemma** so
  each step is small and named.

## Scope attributes locally

Keep automation rules from leaking:

```isabelle
context
  notes my_rule [simp]           (* simp only inside this block *)
begin
  lemma … by simp
end

named_theorems my_rules          (* a curated, named rule set *)
declare foo [my_rules] bar [my_rules]
lemma … by (auto simp: my_rules)

bundle my_setup = my_rule [simp] other [intro]   (* toggle with `including my_setup` *)
```

Prefer adding facts *at the call site* (`simp add: foo`) over a permanent global
`declare foo [simp]`, unless the rule is genuinely a canonical rewrite.

## Structure and readability

- Non-trivial proofs are **structured Isar** with one `case`/`next` per branch and
  explicit `have`/`show` (see `proof_style.md`).
- Keep lemmas **small and composable**; a page-long proof usually hides several
  reusable lemmas.
- **Comment slow or subtle steps** (`(* ~30s: cvc5 *)`), so a future reader knows a
  long build time is expected, not a regression.
- Use `section`/`subsection`/`text \<open>…\<close>` to narrate the development.
- State lemmas in the form your automation likes (e.g. as rewrite rules
  `f x = …`, or as intro rules), so `simp`/`blast` can use them directly.

## Robustness to change

- Depend on **named library lemmas**, not on incidental simp behavior; if `by simp`
  works "by luck", make the dependency explicit with `simp add:`.
- Re-run the **build** after updating Isabelle or the AFP; fix brittle steps
  (usually a `metis` that lost its fact, or a generated name that shifted).
- Run `unused_thms` to prune dead lemmas.

## Anti-patterns checklist

- [ ] `sorry` / unexplained `oops` left in the file
- [ ] anonymous lemmas, or `[simp]` added to a hard-to-remove global set
- [ ] `by (metis …)`/`by (smt …)` as a *final* proof with no named facts
- [ ] `apply`-scripts for non-trivial goals; `back`; generated names in text
- [ ] one giant terminal `auto`/`fastforce` hiding all structure
- [ ] a step needing a long timeout instead of being split into lemmas

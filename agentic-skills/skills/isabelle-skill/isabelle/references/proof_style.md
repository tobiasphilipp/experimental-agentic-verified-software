# Proof style: structured Isar over apply-scripts

Reference: `isabelle doc isar-ref`, and *Concrete Semantics* chs. 4–5. For style,
Gerwin Klein's guide (proofcraft.org/blog/isabelle-style.html, and part 2).

## Why Isar

An `apply` script is a sequence of tactic states; when a library change alters
the goals, the whole tail can break with no local signal. A **structured Isar
proof** states the facts and intermediate claims explicitly, so breakage is
localized and the proof reads as an argument. Use Isar for anything non-trivial;
reserve one-line `by …` for leaves.

```isabelle
(* apply-style: fragile, opaque *)
lemma "P" apply (induct x) apply auto done

(* Isar: explicit, robust *)
lemma "P x"
proof (induction x)
  case Nil       then show ?case by simp
next
  case (Cons a xs) then show ?case by simp
qed
```

## Core Isar vocabulary

- `proof (method)` … `qed` — open/close a block; the optional method applies an
  initial rule (e.g. `proof (induction xs)`, `proof (cases "x = 0")`, `proof -`
  for no initial step).
- `fix x` — introduce an arbitrary (∀).
- `assume a: "P"` — introduce a hypothesis (for → introduction / `cases`).
- `have h: "Q" <proof>` — prove an intermediate fact named `h`.
- `show "G" <proof>` — prove the (current) goal.
- `obtain x where "P x" <proof>` — eliminate an ∃/witness.
- `then` / `hence` / `thus` / `with facts` / `using facts` — feed facts into the
  next step.
- `moreover … moreover … ultimately show …` — accumulate facts then combine.
- `also … also … finally` — transitivity chains (for `=`, `≤`, …).
- `let ?t = "…"` and `?thesis`, `?case` — abbreviations bound by the structure.

### assumes/shows and `?thesis`

```isabelle
lemma mono_stays:
  assumes "sorted xs" and "x \<le> hd xs"
  shows   "sorted (x # xs)"
proof -
  from assms show ?thesis by (cases xs) auto
qed
```

## Induction — the workhorse

- Choose the induction rule: structural (`induction xs`), the function's own rule
  (`induction n rule: f.induct`), or rule induction (`induction rule: even.induct`).
- **Generalize before inducting.** If the goal mentions an accumulator or a
  variable that changes in the IH, add `arbitrary:`:

```isabelle
lemma "itrev xs ys = rev xs @ ys"
proof (induction xs arbitrary: ys)   (* without `arbitrary: ys` the IH is too weak *)
  case Nil       then show ?case by simp
next
  case (Cons a xs) then show ?case by simp
qed
```

- Name cases come from constructors (`case Nil`, `case (Cons a xs)`); inside a
  case, the induction hypotheses are available as `Cons.IH`/`Cons.hyps` and the
  premises as `Cons.prems`.

## Case analysis

```isabelle
proof (cases xs)
  case Nil          then show ?thesis by simp
next
  case (Cons a as)  then show ?thesis by simp
qed
```

`consider`/`obtain` handle richer disjunctions; `case_tac`/`cases "cond"` split on
a boolean condition.

## Getting a skeleton to fill in

There is **no built-in `sketch` command** in this Isabelle2025-2 (attempting it
gives an outer-syntax error). To obtain a structured skeleton:

- Write the `proof (induction …)`/`proof (cases …)` frame yourself and put `sorry`
  in each leaf, then replace each `sorry` with a real proof (remove all `sorry`
  before building — the build rejects them).
- Ask **Sledgehammer for Isar output**: `sledgehammer [isar_proofs]` returns a
  structured proof (more verbose, but transparent and editable) instead of a bare
  one-liner.
- The AFP entry **`Sketch_and_Explore`** adds `sketch`/`explore` commands if you
  import it; it is not available without that import.

## Mixing styles

Don't drift from `apply` into `proof` mid-argument. If you must use tactic steps
inside Isar, wrap them: `apply_end`, or use `subgoal … done` blocks, or a single
terminal `by (…)`. Keep the *initial* method simple; a giant
`by (auto simp: … intro!: … dest: …)` as the first step hides all structure.

## From apply-script to Isar (refactor recipe)

1. Run the apply-script to see the goals at each stage.
2. Turn the first `apply (induct …)`/`apply (cases …)` into `proof (induction …)`
   / `proof (cases …)` with one `case`/`next` per branch.
3. For each branch, capture what the tactics proved as `have`s and finish with
   `show ?case by <method>` — usually the same terminal method (`simp`, `auto`,
   `blast`, or a Sledgehammer one-liner) that the script used.
4. Name any reused intermediate facts; delete `back`/generated-name dependencies.

Aim: every `show` says which facts it uses (`using …`, `by (simp add: …)`), so a
reader — and a future you after a library bump — can see why it holds.

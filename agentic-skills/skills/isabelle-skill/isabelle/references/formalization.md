# Formalization: defining things in Isabelle/HOL

Open the manuals with `isabelle doc prog-prove` (Programming and Proving),
`isabelle doc isar-ref` (the reference), `isabelle doc datatypes`, `isabelle doc
functions`, `isabelle doc locales`, `isabelle doc classes`. The tutorial book
*Concrete Semantics* (concrete-semantics.org) is the best worked introduction.

## Theory skeleton

```isabelle
theory My_Theory
  imports Main "HOL-Library.Multiset"   (* import what you reuse *)
begin
  (* definitions, then lemmas *)
end
```

- File name must match the theory name exactly: `My_Theory.thy` ↔ `theory
  My_Theory`. Names are `Camel_Underscore_Case`.
- Order content in dependency order: types → functions → basic simp lemmas →
  main results.
- In `.thy` files use normal Isabelle notation (Unicode `⇒`/`∀` or `\<Rightarrow>`
  cartouches). When sending text to the I/R MCP `step` tool, use **ASCII** inner
  syntax (`=>`, `!`, `?`, `&`, `-->`) — see `mcp_ir.md`.

## Choosing a definition mechanism

| Want | Use | Notes |
|---|---|---|
| A data type | `datatype` | free constructors; auto induction/`.simps`/case; supports (co)recursion via BNFs |
| Non-recursive constant | `definition` | one defining equation `name_def`; not unfolded by default |
| Pure notation, no new constant | `abbreviation` | expands at parse time; no `_def` |
| Structural recursion | `primrec` | recurse on a constructor argument; termination automatic |
| General recursion | `fun` / `function` | `fun` proves termination automatically; `function` lets you do it by hand + supports partiality/domains |
| A relation / predicate defined by rules | `inductive` / `inductive_set` | least fixed point; gives intro rules + an induction/cases principle |
| A record of named fields | `record` | fields, update syntax `r⦇f := v⦈`, extensibility |
| Abstraction over parameters+assumptions | `locale` | reuse via `interpretation`/`sublocale` |
| Overloaded operations per type | class + `instantiation` | `class`, then `instantiation … begin … instance ..`; constrain with `'a::class` |
| A new type carved from a set | `typedef` | yields `Abs_`/`Rep_` morphisms; often via `HOL-Library` `lifting`/`setup_lifting` |

## Examples

### datatype + primrec

```isabelle
datatype 'a tree = Leaf | Node "'a tree" 'a "'a tree"

primrec mirror :: "'a tree \<Rightarrow> 'a tree" where
  "mirror Leaf = Leaf"
| "mirror (Node l x r) = Node (mirror r) x (mirror l)"
```

`datatype` generates a lot behind the scenes (constructors, `case`, `size`, the
`tree.induct` rule, `.simps`, and — because `Main` loads the code generator —
`equal`/`random`/`term_of` setup). The verbose output when you `step` a
`datatype` through the MCP is normal.

### definition vs abbreviation

```isabelle
definition sq :: "nat \<Rightarrow> nat" where "sq n = n * n"   (* fact: sq_def *)
abbreviation nonneg :: "int \<Rightarrow> bool" where "nonneg x \<equiv> x \<ge> 0"
```

A `definition` is *not* unfolded automatically — prove key facts about it, or
`unfolding sq_def` / `simp add: sq_def` when needed.

### fun and termination

```isabelle
fun ack :: "nat \<Rightarrow> nat \<Rightarrow> nat" where
  "ack 0 n = n + 1"
| "ack (Suc m) 0 = ack m 1"
| "ack (Suc m) (Suc n) = ack m (ack (Suc m) n)"
```

`fun` discharges termination automatically (lexicographic/size measures). When it
can't, use `function (sequential) …` and then:

```isabelle
termination by (relation "measure (\<lambda>(m,n). …)") auto
```

`fun` also generates a `.induct` rule tailored to the recursion — use it:
`by (induction x rule: f.induct)`.

### inductive

```isabelle
inductive even :: "nat \<Rightarrow> bool" where
  zero: "even 0"
| step: "even n \<Longrightarrow> even (Suc (Suc n))"
```

Gives `even.intros`, `even.cases`, `even.induct`. Prove membership with the intro
rules; do case analysis with `even.cases`; reason by rule induction with
`even.induct`.

### locale + interpretation

```isabelle
locale semigroup =
  fixes f :: "'a \<Rightarrow> 'a \<Rightarrow> 'a" (infixl "\<odot>" 70)
  assumes assoc: "(x \<odot> y) \<odot> z = x \<odot> (y \<odot> z)"

interpretation nat_add: semigroup "(+) :: nat \<Rightarrow> _" by unfold_locales simp
```

Locales are the right tool for algebraic hierarchies and for parameterizing a
development over assumptions you later discharge. Prefer them over
`axiomatization`, which risks inconsistency.

### type class + instantiation

```isabelle
class myord = fixes le :: "'a \<Rightarrow> 'a \<Rightarrow> bool"
  assumes refl: "le x x"
instantiation nat :: myord begin
  definition "le (m::nat) n \<longleftrightarrow> m \<le> n"
  instance by intro_classes (simp add: le_nat_def)
end
```

## Good practice

- Prefer **tight types** (`subtype`/bounded numerals, `enum`, dedicated
  datatypes) over broad `int`/`nat` where the domain is really finite.
- Prove the **basic simp lemmas** about a new function right after defining it —
  they pay off in every later proof.
- Keep constructors `CamelCase`, type names `lower_case`, theories
  `Camel_Underscore`.
- Avoid `axiomatization`; encode assumptions in a `locale` and discharge them via
  `interpretation`.
- Search first (`find_consts`, AFP): the operation you need often exists.

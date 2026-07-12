# Searching for definitions and theorems

Reusing an existing lemma is almost always faster and more robust than proving
one. Search *before* you formalize or call Sledgehammer.

## find_theorems

Interactive: `find_theorems <criteria>`. Via the MCP:
`find_theorems(repl, query, max_results=40)`.

Criteria (combine several; results must match **all**):

| Criterion | Meaning | Example |
|---|---|---|
| `"pattern"` | a term pattern, `_` = hole (quoted!) | `find_theorems "_ @ (_ @ _)"` |
| `name: str` | substring of the theorem name (unquoted) | `find_theorems name: rev` |
| `intro` / `elim` / `dest` | usable as an intro/elim/dest rule for the current goal | `find_theorems intro` |
| `solves` | outright solves the current goal | `find_theorems solves` |
| `simp: "term"` | is a simp rule that rewrites `term` | `find_theorems simp: "rev (rev _)"` |
| `-<crit>` | negate (exclude) | `find_theorems "_ + _" -name: comm` |
| `(N)` | limit to N results | `find_theorems (20) "_ * _"` |

Notes:
- **Quote term patterns**, do **not** quote names. The MCP wrapper auto-quotes a
  bare pattern, but be explicit.
- `intro`/`elim`/`dest`/`solves` are relative to the goal currently open in the
  REPL/proof — use them mid-proof to find the rule that fits.
- Typical flow when a `simp`/`auto` gets stuck on subgoal `G`: `find_theorems
  "<shape of G>"` or `find_theorems simp: "<lhs>"`, then `simp add:` the hit.

Examples:

```isabelle
find_theorems "rev (rev _)"                 (* -> rev_rev_ident *)
find_theorems "_ @ _" name: length          (* length_append *)
find_theorems intro elim                     (* rules applicable to current goal *)
find_theorems (10) name: sorted "insort"
```

## find_consts

Search for **constants/operations** by type or name:

```isabelle
find_consts "nat \<Rightarrow> nat \<Rightarrow> nat"     (* all binary nat ops *)
find_consts name: sorted
find_consts strict: "_ list \<Rightarrow> _ list"   (* exact type, not just a subtype *)
```

Use it to discover the library's name for an operation before defining your own.

## Inspecting what you have

- `thm foo bar` — print named theorems (e.g. `thm rev_rev_ident conjI`).
- `print_theorems` — after a definition/`datatype`/`fun`, lists everything it
  generated (`.simps`, `.induct`, `.cases`, …).
- `prop`, `term`, `typ` — check a proposition/term/type elaborates as expected.
- `print_statement`, `print_locale`, `print_classes` — structure of a
  locale/class.
- `unused_thms` — report theorems in the theory that no later proof uses (prune
  or reconsider them).
- `sledgehammer` doubles as search: it tells you *which* library facts close a
  goal, which points you at the relevant lemmas.

## Library layout (what lives where)

- **`Main`** (the default import): HOL logic, `nat`/`int`, `set`, `fun`, `list`,
  `option`, orders, lattices, basic algebra.
- **`HOL-Library.*`**: `Multiset`, `FSet` (finite sets), `Finite_Map`, `Word`,
  `Char`/`String`, `While_Combinator`, `Code_Target_Numeral`, and much more —
  import the specific theory you need.
- **`HOL-Analysis.*`**, **`HOL-Probability`**, **`HOL-Algebra`**,
  **`HOL-Computational_Algebra`**, **`HOL-Number_Theory`**: heavier mathematics.
- List loaded theories via the MCP `theories()` tool; `load_theory("HOL-Library.
  Multiset")` pulls one in (then `init(..., ["HOL-Library.Multiset"])`).

## The Archive of Formal Proofs (AFP)

[isa-afp.org](https://isa-afp.org) hosts 800+ peer-reviewed, continuously-tested
entries — data structures, algorithms, crypto, semantics, mathematics. Before
formalizing a domain, check whether it's already there.

- **Search**: the AFP site search, and the **FindFacts** engine (linked from
  isabelle.in.tum.de) which indexes constants/lemmas across the distribution +
  AFP.
- **Depend on an entry** (don't copy it): register the AFP once, then add the
  entry's session under `sessions` in your `ROOT` and import its theories
  (`AFP_Entry.Some_Theory`). See `sessions_build.md` for the registration steps.

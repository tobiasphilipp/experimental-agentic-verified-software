# Sessions, ROOT files, and headless building

Reference: `isabelle doc system`. The CLI path is the **authoritative** check —
reproducible, headless, and independent of the MCP server. Finish every task with
a green build.

In this container `isabelle` is not on `PATH`; use the absolute staged binary
`…/dependencies/Isabelle2025-2/bin/isabelle`, or `export PATH`. The skill wrapper
`scripts/isabelle_check.sh` does this for you.

## Why sessions

A *session* groups theories and compiles them into a **heap image** (a saved
prover state). Building on top of a parent's heap (e.g. `HOL`) means its theories
are already loaded — checking is fast and incremental. Agents benefit: one green
`isabelle build` validates everything, and rebuilds only touch what changed.

## ROOT file

`ROOT` lives in a directory and declares sessions (see `assets/ROOT.template`):

```
session "My_Session" = "HOL" +
  description \<open>one line\<close>
  sessions
    "HOL-Library"          (* sibling sessions you import theories from *)
    "Some_AFP_Entry"
  theories
    Defs
    Main_Results           (* your .thy files, in dependency order *)
  document_files
    "root.tex"             (* optional: for `isabelle build -o document=pdf` *)
```

- `= "HOL" +` picks the **parent** (prebuilt heap). Use a heavier parent
  (`HOL-Analysis`) when you need its lemmas precompiled.
- `sessions` lists other sessions whose theories you `import` (they are built
  first). `theories` lists the theories *in this session*.
- The theory imports inside `.thy` files use qualified names for imported
  sessions: `imports Main "HOL-Library.Multiset" Some_AFP_Entry.Their_Theory`.

## Building

```bash
isabelle build -d . My_Session          # build one session (ROOT in .)
isabelle build -D .                      # build all sessions found under .
isabelle build -d . -v My_Session        # verbose (per-theory progress + timing)
isabelle build -d . -c My_Session        # clean-build this session
isabelle build -b -d . My_Session        # also (re)build/store the heap image
isabelle build -o record_theories=true -b -d . My_Session   # heap with recorded
                                         # segments (needed for I/R init at a line;
                                         # ~5x larger heap)
isabelle build -j4 …                      # parallel jobs
```

A clean build prints `Finished My_Session (…)` and exits `0`. A failure prints
`*** …` with the offending theory/line and exits non-zero. `sorry` is rejected by
default (`quick_and_dirty=false`).

Open interactively (if a display is available): `isabelle jedit -d . -l HOL
My_Session/Main_Results.thy` (`-l` picks the parent logic/heap).

## Ad-hoc checking without a ROOT

For a throwaway check, still prefer a tiny `ROOT` + `isabelle build`. `isabelle
process -T My_Theory` can process a single theory against a logic image, but a
session build is the reproducible norm and what CI expects.

## Adding the AFP as a dependency

The AFP is not installed here by default. To reuse an AFP entry:

1. Get the AFP release matching your Isabelle version from
   [isa-afp.org/download](https://isa-afp.org/download/) (release tarball, or the
   AFP repository linked there). Unpack it somewhere stable.
2. Register its `thys` directory as a component so its sessions are discoverable:
   ```bash
   isabelle components -u /path/to/afp/thys
   ```
   (or add the path to `$ISABELLE_HOME_USER/ROOTS`).
3. In your `ROOT`, add the entry's session under `sessions`, and import its
   theories: `imports Entry_Name.Their_Theory`.
4. Build — the AFP session is compiled (once, cached) as a dependency.

## Headless / server use (relevant to agents)

- `isabelle build` is the batch workhorse; run it from scripts/CI.
- The Isabelle **Server** (`isabelle server`, `isabelle client`) offers a
  long-running build/─use protocol; the AutoCorrode **I/R MCP** used by this skill
  is a higher-level, agent-friendly alternative for *interactive* development
  (see `mcp_ir.md`). Use I/R to develop, `isabelle build` to trust.
- Heaps live under `$ISABELLE_HOME_USER/heaps/<ml-platform>/`. Check `isabelle
  getenv ISABELLE_HEAPS`.

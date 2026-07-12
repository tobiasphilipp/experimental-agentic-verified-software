# The AutoCorrode I/R MCP server (Isabelle/REPL)

`ir` (Isabelle/REPL, "I/R") is an experimental AWS Labs tool from
[AutoCorrode](https://github.com/awslabs/AutoCorrode/tree/main/ir). It exposes
Isabelle/ML as a REPL and wraps that REPL as an **MCP server**, so an agent can
develop proofs interactively — `init` a session, `step` Isar commands, inspect
`state`, run `sledgehammer`, `find_theorems`, `fork`/`merge` proof branches —
without Isabelle/jEdit or Isabelle/Scala in the loop. License: MIT. It is
research-grade; treat it as the *primary interactive* driver but keep the CLI
(`isabelle build`) as the always-works fallback (see `sessions_build.md`).

## Mental model

I/R manages a set of named **REPLs**. A REPL is essentially an ordered list of
Isar texts (`step`s) over a base state. You push (`step`) and pop
(`truncate`/`back`) Isar text to explore a proof; you can `fork` a sub-REPL to
try an alternative and `merge` it back, or `edit` an earlier step and `replay`.
A `step` that *fails leaves the REPL state unchanged* — do **not** `back` after a
failed step.

Think of `init` as writing the theory header: `init "R" ["Main"]` is the REPL
equivalent of `theory R imports Main begin`. Everything after is a `step`.

## Processes and ports

`repl.py` starts three localhost-only TCP listeners (all bind `127.0.0.1`):

| Component      | Default port | Role                                             |
|----------------|--------------|--------------------------------------------------|
| ML_Repl        | 9146         | token-auth channel into the Poly/ML process      |
| I/R REPL daemon| **9147**     | token-auth TCP REPL (`--port`)                   |
| MCP server     | **9148**     | streamable-HTTP MCP endpoint `http://127.0.0.1:9148/mcp` (`--mcp`) |

The MCP wrapper (`mcp_server.py`) is a thin FastMCP process that opens a fresh
authenticated TCP connection to the daemon (9147) per tool call and dispatches
`Ir.*` ML commands, reading until a `<<DONE>>` sentinel. Output is transformed
from Isabelle symbol/YXML encoding to UTF-8 before returning.

## Starting it

```bash
IR_AUTH_TOKEN=<your-token> \
python3 /path/to/AutoCorrode/ir/repl.py \
  --isabelle /path/to/Isabelle/bin/isabelle \
  --session HOL --port 9147 --mcp
```

`scripts/start_ir_mcp.sh` in this skill does exactly this (clone if needed →
venv → `pip install -r ir/requirements.txt` (`mcp`, `prompt_toolkit`) → launch),
pinning the token and ports. Requirements: Isabelle (2025-2 recommended — needed
for *Recorded Segments*), Python 3, and the two pip packages. Startup loads the
session heap and compiles the ML modules; expect ~20–60 s before you see:

```
● ML_Repl ready on 127.0.0.1:9146
IR_Repl.token: <token>
● REPL ready. Waiting for connections on 127.0.0.1:9147
[MCP] INFO:     Uvicorn running on http://127.0.0.1:9148 (Press CTRL+C to quit)
● MCP server started
```

Use `--session <S> --dir <path>` to root the REPL in your own session instead of
plain `HOL`. Daemon lifecycle: `--daemon` (background, console on a Unix
socket), `--attach`, `--kill-daemon`.

### Authentication (important)

The MCP HTTP port has **no HTTP-level auth**. Instead the agent's **first tool
call must be `connect(token=...)`**; every other tool errors until you do. The
token is either set in advance via the `IR_AUTH_TOKEN` env var (preferred for
automation — then you know it up front) or printed on startup as
`IR_Repl.token: <token>`. If the token is passed to the agent via the
environment, `connect` can read `IR_AUTH_TOKEN` itself.

## MCP client configuration (Claude Code)

`.mcp.json` (HTTP transport; set a high timeout for `sledgehammer`):

```json
{
  "mcpServers": {
    "i-r": {
      "type": "http",
      "url": "http://127.0.0.1:9148/mcp",
      "timeout": 300000
    }
  }
}
```

Tools then appear as `mcp__i-r__connect`, `mcp__i-r__init`, `mcp__i-r__step`, …
A newly added server is picked up on a fresh Claude Code session (or `/mcp`
reconnect). To drive it headlessly in one shot, use an MCP client script — see
`isabelle-mcp/run_demo.py`, which connects with the `mcp` Python SDK
(`streamablehttp_client` + `ClientSession`).

## Tool reference

Call `connect` first. `repl` is the REPL name you chose in `init`. State indices:
`0` = base, `1` = after the first step, `-1` = latest (negatives count from the
end).

**Session / discovery**
- `connect(token, port=0)` — authenticate; call before anything else.
- `disconnect()` — drop the connection.
- `session_info()` / `server_info()` — session name, directory, ports, uptime.
- `theories()` — list theories available in the heap.
- `load_theory(theory_name, verbose=False)` — load a theory + deps into the
  session so `init` can import it, e.g. `load_theory("HOL-Library.Multiset")`.
  (Unavailable in PIDE/jEdit mode.)

**REPL lifecycle**
- `init(repl, theories)` — create a REPL importing theories, e.g.
  `init("R", ["Main"])`, `init("R", ["HOL-Library.Multiset","HOL-Library.FSet"])`,
  `init("R", ["MySession.MyThy:42"])` (a recorded source location),
  `init("R", ["pin@A"])` (from a pinned REPL). **Do not** `step` a `theory`
  command — imports are set here.
- `fork(repl, new_repl, state_idx)` — branch a sub-REPL at a state index.
- `merge(repl)` — fold a sub-REPL back into its parent.
- `remove(repl)` — delete a REPL and its sub-REPLs.
- `repls()` — list REPLs.

**Advancing / inspecting a proof**
- `step(repl, isar_text)` — apply one Isar command (`lemma …`, `by …`,
  `definition …`, `fun …`, `apply …`, `proof`, `qed`, `quickcheck`, `nitpick`…).
  A failed step does not change state.
- `state(repl, state_idx)` — print the `Toplevel.state` (the goals) at an index.
- `show(repl)` — origin, steps, and staleness of a REPL.
- `text(repl)` — the concatenated Isar text of all steps (your proof script).
- `edit(repl, idx, isar_text)` — replace step `idx`; later steps replay if
  auto-replay is on.
- `replay(repl)` — re-execute stale steps.
- `truncate(repl, idx)` — discard steps after `idx` (negatives count from end).
- `back(repl)` — revert the last *successful* step (= `truncate(-1)`).
- `timeout(repl, secs)` — per-step timeout (default 10 s).

**Automation / search**
- `sledgehammer(repl, timeout_secs=15)` — run Sledgehammer on the current goal;
  returns suggested one-liners (`Try this: by …`). Keep `timeout_secs` ≤ 15.
- `find_theorems(repl, query, max_results=40)` — search lemmas. Query grammar:
  `name:foo` (name, unquoted), `intro`/`elim`/`dest`/`solves` (goal-directed),
  `simp:"term"`, or a bare `"pattern"`. **Quote terms/patterns** (`"_ + _"`),
  do **not** quote names. Prefix a criterion with `-` to negate. The wrapper
  auto-quotes a bare pattern for you.

**Modular / advanced**
- `repl_pin(repl)` / `repl_unpin(repl)` / `rebase(repl)` — snapshot a REPL's
  theory state (`repl_pin`) for reuse as a base via `"pin@NAME"` in `init`;
  `rebase` moves a REPL onto updated pins (then `replay`).
- Recorded-segments (needs a heap built with `record_theories=true`):
  `source(theory, start, stop)`, `source_map(theory)`, `init_at_line(id, file, line)`,
  `source_files(check)`, `timings(top_n, theory)`.
- `set_verbosity(level)`, `set_auto_replay(enabled)`, `help()`.
- `raw_ml(ml_code)` — escape hatch: run an arbitrary Poly/ML expression.

## Non-obvious rules the server enforces (follow them)

- **Use ASCII inner syntax, not `\<...>` symbol encodings** in every `isar_text`:
  `=>` not `⇒`, `"..."` not `‹...›`/`\<open>…\<close>`, `&`/`|`/`-->`/`!`/`?`
  for the logical connectives and quantifiers, `::` for type constraints.
  (Isabelle accepts these ASCII forms; the REPL prints Unicode back.)
- **`connect` before any other tool.**
- **Never `step` a `theory`/`imports`/`begin`/`end` command** — use `init`.
- **A failed `step` leaves state unchanged** — fix and re-`step`; do not `back`.
- **Budget discipline:** `sledgehammer` ≤ 15 s; ordinary methods (`simp`, `auto`,
  `blast`, `metis`, `force`) should finish in < 5 s. If a method needs a long
  timeout to succeed, that is a smell — break the goal into smaller lemmas.

## Typical agent loop

```
connect(token)                         # once
theories()                             # what's available
init("R", ["Main"])                    # or your session/theory
step("R", "fun f :: ...")              # definitions
step("R", 'lemma L: "..."')            # state the goal
state("R", -1)                         # look at the goal(s)
# search first, then automate:
find_theorems("R", '"f (f _)"')
sledgehammer("R")                      # -> "Try this: by (metis ...)"
step("R", "by (induction n) auto")     # a transparent proof (refactor SH output)
text("R")                              # read back the accumulated script
```

Explore risky ideas on a `fork`; refute doubtful conjectures with `step("X",
"quickcheck")` / `"nitpick"` before investing in a proof (see `automation.md`).

## When to use the MCP vs the CLI

- **MCP (`ir`)** — interactive development, proof search, trying tactics, reading
  intermediate goal states, branch-and-merge exploration. Fast feedback per step.
- **CLI (`isabelle build`)** — authoritative final check of a whole session,
  reproducible/headless verification, CI, and any time the server is not running.
  Always land your work in real `.thy` files under a `ROOT` and build them; the
  MCP is for *developing* the proof, the build is for *trusting* it.

## Caveats

- Experimental; expect rough edges and open issues upstream.
- Localhost-only; the threat model does not defend against other processes of the
  same OS user.
- `record_theories=true` heaps are ~5× larger (Isabelle2025-2 NEWS) — only build
  them when you need to fork at intermediate theory points.

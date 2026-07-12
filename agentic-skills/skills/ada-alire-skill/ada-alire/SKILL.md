---
name: ada-alire
description: Creating, building, and managing Ada programs using the Alire (alr) package manager. Use this skill when the user wants to start a new Ada project, add dependencies, or manage an existing Ada codebase with Alire.
---

# Ada Alire

## Overview

This skill assists in the development of Ada applications and libraries using the Alire package manager. It provides workflows for project initialization, dependency management, and build/test automation.

## Quick Start

1. **Initialize a Project**:
   - Initially, disable the toolchain assistant so a system GNAT is used:
     `alr settings --global --set toolchain.assistant false`
     (Note: `alr config` is **deprecated** and prints a warning — use `alr settings`.)
   - Binary: `alr -n init --bin my_app`
   - Library: `alr -n init --lib my_lib`
2. **Build and Run**:
   - `alr run`
3. **Add Dependency**:
   - `alr with name_of_crate`

## Workflows

### Project Initialization

When starting a new project, use `alr init`. 
- For a standalone application, use `--bin`.
- For a reusable component, use `--lib`.
After initialization, check the `alire.toml` file to ensure the metadata is correct.

Run Commands with the Non-Interactive FlagFor all subsequent Alire commands, pass the -n or --non-interactive flag. This guarantees that if Alire hits any other ambiguous situations, it will automatically accept the default answer rather than hanging your script waiting for user input.  
`alr -n build`
`alr -n exec -- gnatprove -P your_project.gpr`

### Dependency Management

Alire uses "crates" as dependencies.
- **Search**: `alr search <query>` to find crates.
- **Add**: `alr with <crate>` adds a dependency to `alire.toml` and updates the environment.
- **Remove**: Manually edit `alire.toml` and run `alr update`.

Handling the System AUnit

Because AUnit is an Ada library and not an executable toolchain, it is handled directly by gprbuild rather than Alire's toolchain manager.

To ensure you use the system-provided AUnit instead of having Alire download its own crate version:

    Do not run `alr with aunit`.

    Instead, add `with "aunit";` directly to your test `.gpr` file.

**Gotcha (verified in practice):** `with "aunit";` does **not** auto-resolve under
`alr build` / `alr exec`. Alire sets its own `GPR_PROJECT_PATH`, which does **not**
include the system AUnit project dir, so the build fails with
`imported project file "aunit" not found`. Fix by locating the system `aunit.gpr`
(`find / -name aunit.gpr` — typically `/opt/gnat/share/gpr`) and **prepending** that
directory to `GPR_PROJECT_PATH` before invoking `gprbuild`:

```sh
export GPR_PROJECT_PATH="/opt/gnat/share/gpr${GPR_PROJECT_PATH:+:$GPR_PROJECT_PATH}"
gprbuild -P tests/my_tests.gpr
```

Put this in a small shared `tests/run_tests.sh` so both the `Makefile` and the
`alr test` action (see below) use one source of truth. The test `.gpr` does not need
Alire crates, so building it directly with `gprbuild` (not `alr`) is simplest.

### Build and Test

- **Build**: `alr build` compiles the project.
- **Test**: `alr test` (no args) runs the **test actions** of the local crate.
- **Clean**: `alr clean` to start fresh.

### Wiring `alr test` (verified)

`alr test` with no arguments runs `[[actions]]` of `type = "test"` from `alire.toml`
— **not** a `[tests]` table (that does not exist; older notes are wrong). Wire it like:

```toml
# alire.toml
[[actions]]
type = "test"
command = ["sh", "tests/run_tests.sh"]
```

- The action output is captured to `alire/alr_test_local.log` (and a report in the
  cwd), **not** printed live — read that log to see pass/fail.
- Have the script exit non-zero on failure so `alr test` becomes a real gate (the
  AUnit text runner already sets a non-zero exit status when assertions fail).

### Binary name with a hyphen

Alire **crate names cannot contain hyphens** (they must be valid Ada identifiers, e.g.
`great_foo`). To still produce a hyphenated executable like `great-foo`, keep the
underscore crate name and rename only the built binary via a `Builder` package in the
project `.gpr`:

```ada
package Builder is
   for Executable ("great_foo.adb") use "great-foo";
end Builder;
```

### Always add a project Makefile

For every Ada/Alire project, create a top-level `Makefile` exposing the common tasks
(`build`, `run`, `alr-test`, `prove`, `verify`, `clean`, `help`) so there is one
discoverable entry point. See [references/project_makefile.md](references/project_makefile.md)
for a ready-to-copy template and the rationale.

## Guidelines

- **Ada Style**: Refer to [references/ada_style.md](references/ada_style.md) for coding conventions.
- **Alire Commands**: Refer to [references/alr_commands.md](references/alr_commands.md) for a full list of commands.

## Resources

### scripts/
- `check_alr.sh`: Verifies the Alire environment and toolchains. Use this if you encounter "command not found" errors or toolchain issues.

### references/
- `ada_style.md`: Guidelines for writing idiomatic Ada code.
- `alr_commands.md`: Quick reference for `alr` CLI.
- `project_makefile.md`: Ready-to-copy `Makefile` template (build/run/alr-test/prove/
  clean) plus the `tests/run_tests.sh` helper and `alr test` wiring. **Use on every project.**

### assets/
(No assets defined for this basic version)

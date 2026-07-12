# gnatprove Command Reference

`gnatprove` is the formal verification tool for SPARK. It performs flow analysis and proof of properties.

## Basic Usage

- `gnatprove -P project.gpr`: Run analysis on the entire project.
- `gnatprove -P project.gpr -u file.adb`: Analyze a specific file.

## Proof Levels (--level)

- **Level 0**: Flow analysis only (checks initialized variables, global dependencies).
- **Level 1**: Basic proof (absence of run-time errors like overflow, division by zero).
- **Level 2** (Default): Extended proof (verifies simple contracts).
- **Level 3**: Deep proof (verifies complex contracts, loop invariants).
- **Level 4**: Exhaustive proof (highest effort, longest time).

## Common Switches

- `--report=all`: Report all results (including successes).
- `--report=fail`: Report only failures (default).
- `--steps=N`: Max number of prover steps per property.
- `--timeout=N`: Max time in seconds per property.
- `--mode=[check|flow|prove|all]`: Limit the analysis phase.
  - `check`: Syntax and semantic checks.
  - `flow`: Data flow analysis.
  - `prove`: Formal proof of properties.

## Analyzing Results

`gnatprove` generates a report file and adds messages to the compiler output.
- **Proved**: The property is guaranteed to hold.
- **Unproved**: The prover couldn't find a proof (might be a bug or missing invariant).
- **False**: The prover found a counter-example (definite bug).

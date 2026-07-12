# Alire (alr) Command Reference

## Project Lifecycle

- `alr init --bin <name>`: Initialize a new binary project.
- `alr init --lib <name>`: Initialize a new library project.
- `alr build`: Build the current project and its dependencies.
- `alr run`: Build and execute the main binary.
- `alr test`: Run tests (if configured in `alire.toml`).
- `alr clean`: Remove build artifacts.

## Dependency Management

- `alr with <crate>`: Add a dependency to the project.
- `alr with --dev <crate>`: Add a development-only dependency.
- `alr update`: Update dependencies to their latest compatible versions.
- `alr list --system`: List available system packages.
- `alr search <query>`: Search the Alire index for crates.

## Environment & Toolchains

- `alr toolchain`: Manage compiler and toolchain versions.
- `alr toolchain --select`: Interactively select toolchains.
- `alr exec -- <command>`: Run a command within the Alire environment (with paths set).
- `alr printenv`: Print the environment variables set by Alire.

## Project Information

- `alr show`: Show information about the current project.
- `alr version`: Display the version of `alr`.

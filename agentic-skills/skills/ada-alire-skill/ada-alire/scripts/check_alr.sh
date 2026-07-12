#!/bin/bash

# Check if alr is installed
if ! command -v alr &> /dev/null; then
    echo "Error: 'alr' (Alire) is not installed or not in PATH."
    echo "Visit https://alire.ada.dev/ for installation instructions."
    exit 1
fi

echo "Alire (alr) version: $(alr version | head -n 1)"

# Check toolchains
echo "Current Toolchains:"
alr toolchain --select --non-interactive 2>/dev/null || alr toolchain

# Check if we are in a crate
if [ -f "alire.toml" ]; then
    echo "Current Crate: $(grep "^name =" alire.toml | cut -d' ' -f3 | tr -d '\"')"
else
    echo "Not currently in an Alire crate directory."
fi

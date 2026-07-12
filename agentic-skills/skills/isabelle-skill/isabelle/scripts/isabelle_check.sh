#!/usr/bin/env bash
# CLI fallback: check Isabelle theories/sessions headlessly with `isabelle build`.
# This is the authoritative, reproducible verification path — it always works,
# even when the I/R MCP server is not running.
#
# Usage:
#   isabelle_check.sh [DIR] [SESSION]
#     DIR      directory containing a ROOT file (default: .)
#     SESSION  session name to build (default: build all sessions found in DIR)
#
# Env:
#   ISABELLE  isabelle binary (default: staged Isabelle2025-2)
#   BUILD_OPTS extra flags passed to `isabelle build` (e.g. "-o record_theories=true")
set -euo pipefail

DEFAULT_ISABELLE="/home/tobias/agent-secunet-example/container/dependencies/Isabelle2025-2/bin/isabelle"
ISABELLE="${ISABELLE:-$DEFAULT_ISABELLE}"
DIR="${1:-.}"
SESSION="${2:-}"
BUILD_OPTS="${BUILD_OPTS:-}"

[ -x "$ISABELLE" ] || { echo "ERROR: isabelle not found at $ISABELLE (set ISABELLE)" >&2; exit 1; }
[ -f "$DIR/ROOT" ] || echo "note: no ROOT in $DIR; relying on -D discovery" >&2

if [ -n "$SESSION" ]; then
  echo "== isabelle build -d $DIR $SESSION =="
  exec "$ISABELLE" build $BUILD_OPTS -d "$DIR" -v "$SESSION"
else
  echo "== isabelle build -D $DIR (all sessions in dir) =="
  exec "$ISABELLE" build $BUILD_OPTS -D "$DIR" -v
fi

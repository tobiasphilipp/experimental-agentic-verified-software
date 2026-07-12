#!/bin/bash
#
# interactive_test.sh — drive the OpenSSH client through a full *interactive*
# PTY shell session against bin/ssh_server (pty-req + shell + bidirectional
# relay), and confirm a command run inside the terminal produces its output.
#
# Unlike interop_test.sh (which exercises the one-shot `exec` path), this needs
# a real controlling terminal for the client, so it drives ssh through a Python
# pty (tests/pty_drive.py).  Exit 0 = the interactive shell relayed correctly.

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR" || exit 2

SRV_LOG="$(mktemp /tmp/adassh_pty.XXXXXX.log)"
OUT="$(mktemp /tmp/adassh_pty.XXXXXX.out)"

pkill -9 -f bin/ssh_server 2>/dev/null
sleep 0.5
setsid ./bin/ssh_server >"$SRV_LOG" 2>&1 &
SRV=$!
sleep 1

timeout 20 python3 "$SCRIPT_DIR/pty_drive.py" >"$OUT" 2>/dev/null
kill -9 "$SRV" 2>/dev/null
pkill -9 -f bin/ssh_server 2>/dev/null

echo "--- interactive shell output ---"
tr -cd '[:print:]\n' < "$OUT" | tail -10

if grep -q PTY_MARKER_OK "$OUT"; then
   echo "PASS: interactive PTY shell ran a command and returned its output"
   rm -f "$SRV_LOG" "$OUT"
   exit 0
else
   echo "FAIL: marker not found (server log: $SRV_LOG, output: $OUT)"
   exit 1
fi

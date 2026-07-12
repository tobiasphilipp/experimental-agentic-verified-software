#!/usr/bin/env bash
#
# interop_test.sh — Interoperability test driving the locally installed OpenSSH
# client against the AdaSSH server (bin/ssh_server).
#
# It starts the server, connects with `ssh` using the project test key, and
# checks how far the SSH transport/auth handshake gets. Each protocol milestone
# is reported PASS/FAIL so the test doubles as a regression marker while the
# server is brought to full publickey login.
#
# Exit status:
#   0  full success: publickey authentication AND remote command executed
#   1  partial/failed interop (a milestone was not reached, or the server died)
#   2  harness/setup error (missing tools, build failure, port busy, ...)
#
# Usage:
#   tests/interop_test.sh            # use existing bin/ssh_server
#   tests/interop_test.sh --build    # gprbuild first
#   PORT=2222 tests/interop_test.sh  # (informational; server port is fixed at 2222)

set -u

# ---------------------------------------------------------------------------
# Locations
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SERVER_BIN="$ROOT_DIR/bin/ssh_server"
KEY="$ROOT_DIR/keys/test_key"
PORT="${PORT:-2222}"          # NOTE: server hard-codes 2222 in src/ssh_server.adb
HOST="127.0.0.1"

WORK="$(mktemp -d /tmp/adassh_interop.XXXXXX)"
SRV_LOG="$WORK/server.log"
SSH_LOG="$WORK/ssh_verbose.log"
SSH_OUT="$WORK/ssh_stdout.log"
MARKER="INTEROP_OK_$$"
SRV_PID=""

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; BLD=$'\e[1m'; RST=$'\e[0m'
[ -t 1 ] || { RED=""; GRN=""; YEL=""; BLD=""; RST=""; }

pass() { printf "  ${GRN}PASS${RST}  %s\n" "$1"; }
fail() { printf "  ${RED}FAIL${RST}  %s\n" "$1"; }
info() { printf "  ${YEL}····${RST}  %s\n" "$1"; }
die()  { printf "${RED}harness error:${RST} %s\n" "$1" >&2; cleanup; exit 2; }

cleanup() {
   [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null
   wait "$SRV_PID" 2>/dev/null
   # leave $WORK around only if KEEP=1, for post-mortem
   [ "${KEEP:-0}" = "1" ] || rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------
command -v ssh >/dev/null    || die "openssh client 'ssh' not found on PATH"
[ -f "$KEY" ]                || die "test key not found: $KEY"

if [ "${1:-}" = "--build" ] || [ ! -x "$SERVER_BIN" ]; then
   command -v gprbuild >/dev/null || die "gprbuild not found and server binary missing"
   info "building server (gprbuild)..."
   ( cd "$ROOT_DIR" && gprbuild -q -P ssh_server.gpr ) || die "gprbuild failed"
fi
[ -x "$SERVER_BIN" ] || die "server binary not built: $SERVER_BIN"

# ssh refuses world-readable private keys
chmod 600 "$KEY" 2>/dev/null

# free any stale server holding the port
pkill -x ssh_server 2>/dev/null
sleep 0.3

printf "${BLD}AdaSSH ↔ OpenSSH interop test${RST}\n"
printf "  client : %s\n" "$(ssh -V 2>&1)"
printf "  server : %s\n" "$SERVER_BIN"
printf "  target : %s@%s:%s\n\n" "root" "$HOST" "$PORT"

# ---------------------------------------------------------------------------
# Start server (it handles exactly one connection, then exits)
# ---------------------------------------------------------------------------
"$SERVER_BIN" > "$SRV_LOG" 2>&1 &
SRV_PID=$!

# wait for the listen banner (max ~5s)
for _ in $(seq 1 50); do
   grep -q "listening on port" "$SRV_LOG" 2>/dev/null && break
   kill -0 "$SRV_PID" 2>/dev/null || die "server exited during startup:\n$(cat "$SRV_LOG")"
   sleep 0.1
done
grep -q "listening on port" "$SRV_LOG" || die "server did not start listening:\n$(cat "$SRV_LOG")"

# ---------------------------------------------------------------------------
# Drive the OpenSSH client
# ---------------------------------------------------------------------------
timeout 20 ssh -vv -i "$KEY" -p "$PORT" \
   -o StrictHostKeyChecking=no \
   -o UserKnownHostsFile=/dev/null \
   -o GlobalKnownHostsFile=/dev/null \
   -o IdentitiesOnly=yes \
   -o PubkeyAuthentication=yes \
   -o PreferredAuthentications=publickey \
   -o NumberOfPasswordPrompts=0 \
   -o ConnectTimeout=10 \
   "root@$HOST" "echo $MARKER" \
   > "$SSH_OUT" 2> "$SSH_LOG"
SSH_RC=$?

# give the server a moment to flush its log / crash trace
sleep 0.3

# ---------------------------------------------------------------------------
# Evaluate milestones
# ---------------------------------------------------------------------------
printf "\n${BLD}Handshake milestones${RST}\n"

reached=0
check() { # <label> <grep-pattern> <file>
   if grep -qE "$2" "$3" 2>/dev/null; then pass "$1"; reached=$((reached+1)); return 0
   else fail "$1"; return 1; fi
}

check "TCP connection established"            "Connection established"                 "$SSH_LOG" || true
check "Protocol version exchange (AdaSSH)"    "remote software version AdaSSH"          "$SSH_LOG" || true
check "KEXINIT algorithm negotiation"         "kex: algorithm: curve25519-sha256"       "$SSH_LOG" || true
check "ECDH key exchange reply"               "SSH2_MSG_KEX_ECDH_REPLY received"         "$SSH_LOG" || true
check "Server host key (ssh-ed25519) offered" "Server host key: ssh-ed25519"            "$SSH_LOG" || true
check "NEWKEYS — encryption activated"        "SSH2_MSG_NEWKEYS received"               "$SSH_LOG" || true
AUTH_OK=0; check "Publickey authentication accepted" "Authenticated to|Authentication succeeded" "$SSH_LOG" && AUTH_OK=1
EXEC_OK=0; grep -q "$MARKER" "$SSH_OUT" 2>/dev/null && { pass "Remote command executed"; EXEC_OK=1; } || fail "Remote command executed"

# ---------------------------------------------------------------------------
# Server-side health
# ---------------------------------------------------------------------------
printf "\n${BLD}Server status${RST}\n"
if grep -qE "raised |_ERROR|Exception|Error:" "$SRV_LOG"; then
   fail "server reported an error / unhandled exception"
   grep -nE "raised |_ERROR|Error:|\.adb:[0-9]+" "$SRV_LOG" | sed 's/^/        /' | head -8
else
   pass "server ran without an unhandled exception"
fi

# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------
printf "\n${BLD}Result${RST}\n"
if [ "$AUTH_OK" = 1 ] && [ "$EXEC_OK" = 1 ]; then
   printf "  ${GRN}SUCCESS${RST}: full publickey login and command execution.\n"
   exit 0
fi

printf "  ${RED}INCOMPLETE${RST}: interop did not reach full login (%d/8 milestones).\n" "$reached"
printf "         ssh client exit=%s; logs kept under: %s\n" "$SSH_RC" "$WORK"
KEEP=1   # preserve logs for inspection on failure
exit 1

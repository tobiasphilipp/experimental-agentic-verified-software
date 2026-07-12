#!/bin/bash
# Live Matrix client over the formally-verified SPARK.Network.TLS stack.
#
#   ./run_matrix.sh <user-or-email> <command> [args...]
#
# commands:
#   list                       list your joined rooms (id + display name)
#   read <room> [limit]        print recent messages of <room> (newest first)
#   send <room> "<message>"    post to <room> (asks you to type YES first)
#
# <room> is a display name (matched via m.room.name) or a raw room id (!...).
#
# It resolves matrix-client.matrix.org's current IPv4 (Cloudflare rotates it),
# pins Google's WE1 intermediate as the TLS trust anchor, and prompts for your
# password WITHOUT echoing it (never stored, never argv).
#
# Examples:
#   ./run_matrix.sh tphilipp list
#   ./run_matrix.sh tphilipp read test 20
#   ./run_matrix.sh tphilipp read '!abc:matrix.org'
#   ./run_matrix.sh tphilipp send test "hello from SPARK"
set -euo pipefail
cd "$(dirname "$0")"

HOST=matrix-client.matrix.org
ANCHOR=tests/interop/crypto/matrix_we1.der
PORT=443

USER_ID="${1:-}"
shift || true
if [ -z "$USER_ID" ] || [ "$#" -lt 1 ]; then
  echo "usage: $0 <user-or-email> <command> [args...]" >&2
  echo "  commands: list | read <room> [limit] | send <room> \"<msg>\"" >&2
  exit 2
fi

if [ ! -x bin/matrix_run ]; then
  echo "bin/matrix_run not found - build it with:  gprbuild -P tools.gpr -p" >&2
  exit 1
fi
if [ ! -f "$ANCHOR" ]; then
  echo "trust anchor $ANCHOR missing" >&2
  exit 1
fi

# Current IPv4 of the homeserver (our socket layer is IPv4).
IP=$(getent ahostsv4 "$HOST" | awk '{print $1; exit}')
if [ -z "$IP" ]; then
  echo "could not resolve $HOST" >&2
  exit 1
fi
echo "homeserver $HOST -> $IP:$PORT  (anchor: $ANCHOR)"

# Read the password without echoing; pass it on matrix_run's stdin only.
read -r -s -p "Matrix password for $USER_ID: " PW
echo
printf '%s\n' "$PW" | ./bin/matrix_run "$IP" "$PORT" "$ANCHOR" "$HOST" "$USER_ID" "$@"
PW=   # scrub

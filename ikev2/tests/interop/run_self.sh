#!/bin/sh
#  Self-interop: our responder vs our initiator over real UDP loopback.
#  Exercises the ikev2_run IO shell end to end (not just the in-memory test).
#  Pass "pq" as the first argument to negotiate the ML-KEM-768 additional key
#  exchange (RFC 9370) via IKE_INTERMEDIATE.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/bin/ikev2_run"
C="$ROOT/tests/certs"
PORT_R=15500
PORT_I=15501
PQ="${1:-}"     #  "pq" to enable the post-quantum additional key exchange

[ -x "$BIN" ] || { echo "build first: make build"; exit 1; }

#  Responder listens; initiator connects to it.
"$BIN" responder "$PORT_R" - - "$C/seed_resp.bin" "$C/resp.crt" "$C/ca.crt" \
   responder.ikev2.test $PQ >/tmp/ikev2_resp.log 2>&1 &
RPID=$!
sleep 1
"$BIN" initiator "$PORT_I" 127.0.0.1 "$PORT_R" "$C/seed_init.bin" "$C/init.crt" \
   "$C/ca.crt" initiator.ikev2.test $PQ >/tmp/ikev2_init.log 2>&1 || true
sleep 1
kill "$RPID" 2>/dev/null || true
wait "$RPID" 2>/dev/null || true

echo "=== initiator log ==="; cat /tmp/ikev2_init.log
echo "=== responder log ==="; cat /tmp/ikev2_resp.log

if grep -q "IKE SA ESTABLISHED" /tmp/ikev2_init.log \
   && grep -q "IKE SA ESTABLISHED" /tmp/ikev2_resp.log; then
   echo "SELF-INTEROP: PASS"
   exit 0
else
   echo "SELF-INTEROP: FAIL"
   exit 1
fi

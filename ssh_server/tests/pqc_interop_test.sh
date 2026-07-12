#!/bin/bash
#
# pqc_interop_test.sh — drive an OpenSSH client through the post-quantum hybrid
# key exchange mlkem768x25519-sha256 (ML-KEM-768 + X25519) against bin/ssh_server
# and confirm a full publickey login + remote command.
#
# Needs an OpenSSH client that supports mlkem768x25519-sha256 (>= 9.9).  Set
# SSH_PQC to its path; defaults to a locally-built openssh-9.9p1.

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR" || exit 2

SSH_PQC="${SSH_PQC:-/usr/local/app/work/openssh-build/openssh-9.9p1/ssh}"
KEX=mlkem768x25519-sha256

if [ ! -x "$SSH_PQC" ]; then
   echo "SKIP: no PQC-capable ssh at $SSH_PQC (set SSH_PQC; needs OpenSSH >= 9.9)"
   exit 0
fi
if ! "$SSH_PQC" -Q kex 2>/dev/null | grep -qx "$KEX"; then
   echo "SKIP: $SSH_PQC does not support $KEX"
   exit 0
fi

SRV_LOG="$(mktemp /tmp/adassh_pqc.XXXXXX.log)"
OUT="$(mktemp /tmp/adassh_pqc.XXXXXX.out)"
ERR="$(mktemp /tmp/adassh_pqc.XXXXXX.err)"

pkill -9 -f bin/ssh_server 2>/dev/null
sleep 0.5
setsid ./bin/ssh_server >"$SRV_LOG" 2>&1 &
SRV=$!
sleep 1

timeout 20 "$SSH_PQC" -vv -p 2222 -i keys/test_key \
   -o KexAlgorithms="$KEX" \
   -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
   -o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes \
   user@127.0.0.1 "echo PQC_OK; uname -s" >"$OUT" 2>"$ERR"

kill -9 "$SRV" 2>/dev/null
pkill -9 -f bin/ssh_server 2>/dev/null

NEG=$(grep -oE 'kex: algorithm: [^ ]+' "$ERR" | head -1)
echo "client : $("$SSH_PQC" -V 2>&1)"
echo "kex    : $NEG"
echo "output : $(tr -cd '[:print:]\n' <"$OUT" | tr '\n' ' ')"

if grep -q "kex: algorithm: $KEX" "$ERR" && grep -q PQC_OK "$OUT"; then
   echo "PASS: mlkem768x25519-sha256 hybrid KEX + login + command"
   rm -f "$SRV_LOG" "$OUT" "$ERR"
   exit 0
else
   echo "FAIL (server log: $SRV_LOG, client err: $ERR)"
   exit 1
fi

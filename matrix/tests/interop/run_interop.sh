#!/bin/sh
#  OpenSSL interoperability for SPARK.Network.TLS over real TCP.
#    1. our client  <->  openssl s_server   (x25519, TLS_AES_128_GCM_SHA256)
#    2. our server  <->  openssl s_client
#  The X25519MLKEM768 hybrid is NOT exercised here: the installed OpenSSL
#  (3.1.x) predates that group, so it is covered by the in-process AUnit test
#  instead.  Session tickets are disabled (-num_tickets 0) so the post-handshake
#  flow is a single echo record.
set -u
cd "$(dirname "$0")/../.."
ROOT=$(pwd)
C=$ROOT/tests/certs
RUN=$ROOT/bin/tls_run
PORT1=44330
PORT2=44331
rc=0

[ -f "$C/server.der" ] || sh "$C/make-certs.sh" >/dev/null

echo "== 1. our client  <->  openssl s_server =="
openssl s_server -accept $PORT1 -tls1_3 \
   -ciphersuites TLS_AES_128_GCM_SHA256 -groups x25519 \
   -cert "$C/server.crt" -key "$C/server.key" \
   -num_tickets 0 -rev -naccept 1 -quiet >/dev/null 2>&1 &
SS=$!
sleep 1
OUT=$(timeout 10 "$RUN" client 127.0.0.1 $PORT1 "$C/ca.der" 2>&1 || true)
echo "$OUT" | sed 's/^/   /'
echo "$OUT" | grep -q "handshake complete" \
   && echo "   PASS: client completed handshake with openssl s_server" \
   || { echo "   FAIL: client handshake"; rc=1; }
kill $SS 2>/dev/null

echo "== 2. our server  <->  openssl s_client =="
timeout 12 "$RUN" server $PORT2 "$C/server.der" "$C/server.seed" "$C/ca.der" \
   >/tmp/tls_srv.out 2>&1 &
SV=$!
sleep 1
( echo "ping"; sleep 1 ) | timeout 10 openssl s_client -connect 127.0.0.1:$PORT2 -tls1_3 \
   -ciphersuites TLS_AES_128_GCM_SHA256 -groups x25519 \
   -CAfile "$C/ca.crt" -verify_return_error -quiet >/tmp/tls_cli.out 2>&1 || true
wait $SV 2>/dev/null
sed 's/^/   /' /tmp/tls_srv.out
grep -q "handshake complete" /tmp/tls_srv.out \
   && echo "   PASS: server completed handshake with openssl s_client" \
   || { echo "   FAIL: server handshake"; rc=1; }

exit $rc

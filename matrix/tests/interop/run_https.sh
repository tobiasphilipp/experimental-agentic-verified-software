#!/bin/sh
#  HTTPS interoperability for SPARK.Network.HTTPS over the SPARK.Network.TLS
#  transport (TLS 1.3, TLS_AES_128_GCM_SHA256, x25519, Ed25519 certs):
#    1. our HTTPS client  ->  openssl s_server -www   (expects "status 200")
#    2. real client (curl / openssl s_client)  ->  our HTTPS server
set -u
cd "$(dirname "$0")/../.."
ROOT=$(pwd); C=$ROOT/tests/certs; RUN=$ROOT/bin/https_run
P1=44370; P2=44371; rc=0
[ -f "$C/server.der" ] || sh "$C/make-certs.sh" >/dev/null

echo "== 1. our HTTPS client -> openssl s_server -www =="
openssl s_server -accept $P1 -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 \
   -groups x25519 -cert "$C/server.crt" -key "$C/server.key" \
   -num_tickets 0 -www -naccept 1 -quiet >/dev/null 2>&1 &
SS=$!
sleep 1
OUT=$(timeout 12 "$RUN" client 127.0.0.1 $P1 "$C/ca.der" / 2>&1 || true)
echo "$OUT" | sed 's/^/   /'
echo "$OUT" | grep -q "status 200" \
   && echo "   PASS" || { echo "   FAIL"; rc=1; }
kill $SS 2>/dev/null

echo "== 2. client -> our HTTPS server =="
timeout 12 "$RUN" server $P2 "$C/server.der" "$C/server.seed" "$C/ca.der" \
   >/tmp/https_srv.out 2>&1 &
SV=$!
sleep 1
if command -v curl >/dev/null 2>&1; then
   BODY=$(curl -s --cacert "$C/ca.crt" --resolve localhost:$P2:127.0.0.1 \
          --tlsv1.3 -w '|%{http_code}' https://localhost:$P2/hello 2>/dev/null || true)
   echo "   curl: $BODY"
   echo "$BODY" | grep -q '|200' \
      && echo "   PASS" || { echo "   FAIL"; rc=1; }
else
   ( printf 'GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'; \
     sleep 1 ) | timeout 10 openssl s_client -connect 127.0.0.1:$P2 -tls1_3 \
        -groups x25519 -CAfile "$C/ca.crt" -quiet 2>/dev/null | head -1 | sed 's/^/   /'
fi
wait $SV 2>/dev/null
sed 's/^/   /' /tmp/https_srv.out
grep -q "handshake complete" /tmp/https_srv.out \
   && echo "   PASS: server served a request" || { echo "   FAIL"; rc=1; }
exit $rc

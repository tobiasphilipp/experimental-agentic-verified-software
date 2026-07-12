#!/bin/sh
#  Live interop test of the CRL/OCSP HTTP server against curl/wget.
#  Builds nothing; expects ./bin/certtool and ./bin/httpd to exist.
set -e
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"
BIN=./bin
TMP=$(mktemp -d)
PORT=${PORT:-18723}
R=$(printf '11%.0s' $(seq 1 32))
fail() { echo "INTEROP FAIL: $1"; kill "$HPID" 2>/dev/null || true; exit 1; }

#  Build a revoked-leaf CRL and a matching OCSP response from a tiny DB.
L=$(printf '22%.0s' $(seq 1 32))
"$BIN/certtool" issue --issuer-seed "$R" --issuer-cn "Root CA" --subject-seed "$R" \
   --subject-cn "Root CA" --ca --key-cert-sign --serial 01 --out "$TMP/ca.der" >/dev/null
"$BIN/certtool" issue --issuer-seed "$R" --issuer-cn "Root CA" --subject-seed "$L" \
   --subject-cn "leaf" --digital-signature --serial 1001 --out "$TMP/leaf.der" >/dev/null
"$BIN/certtool" db-add "$TMP/db" "$TMP/ca.der" >/dev/null
"$BIN/certtool" db-add "$TMP/db" "$TMP/leaf.der" >/dev/null
"$BIN/certtool" db-revoke "$TMP/db" 1001 300101000000Z 1 >/dev/null
"$BIN/certtool" db-gen-crl "$TMP/db" --issuer-seed "$R" --issuer-cn "Root CA" --out "$TMP/x.crl" >/dev/null
"$BIN/certtool" gen-ocsp-req --serial 1001 --nonce cafef00dbaadf00d --out "$TMP/req_rev.der" >/dev/null
"$BIN/certtool" gen-ocsp-req --serial 01   --out "$TMP/req_good.der" >/dev/null
NOW=$(date -u +%Y%m%d%H%M%SZ)   # the responder uses the real clock

#  Dynamic OCSP: the server answers each POST from the database + responder key.
"$BIN/httpd" "$PORT" --crl "$TMP/x.crl" --db "$TMP/db" \
   --responder-seed "$R" --responder-cn "Root CA" >/dev/null &
HPID=$!
sleep 0.6

GET() { curl -s "http://127.0.0.1:$PORT$1"; }
CODE() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

#  1) CRL is served byte-for-byte.
GET /crl > "$TMP/got.crl"
cmp -s "$TMP/x.crl" "$TMP/got.crl" || fail "served CRL differs from source"

#  2) Correct content type.
curl -s -D - -o /dev/null "http://127.0.0.1:$PORT/crl" | tr -d '\r' \
  | grep -qi "Content-Type: application/pkix-crl" || fail "wrong CRL content-type"

#  3) /health.
[ "$(GET /health)" = "ok" ] || fail "/health not ok"

#  4) Path traversal is defeated by exact-match routing.
[ "$(CODE "http://127.0.0.1:$PORT/../../etc/passwd")" = "404" ] || fail "traversal not 404"
[ "$(CODE "http://127.0.0.1:$PORT/crl/../../etc/passwd")" = "404" ] || fail "traversal2 not 404"

#  5) Unsupported method -> 405.
[ "$(CODE -X DELETE "http://127.0.0.1:$PORT/crl")" = "405" ] || fail "DELETE not 405"

#  6) Dynamic OCSP over POST, verified end-to-end: revoked serial -> REVOKED,
#     with a fresh producedAt (real clock) and the nonce echoed back.
curl -s --data-binary "@$TMP/req_rev.der" "http://127.0.0.1:$PORT/ocsp" -o "$TMP/got_rev.ocsp"
"$BIN/certtool" ocsp "$TMP/got_rev.ocsp" "$TMP/ca.der" 1001 "$NOW" \
  | grep -q "REVOKED" || fail "dynamic OCSP for revoked serial not REVOKED"
od -An -tx1 "$TMP/got_rev.ocsp" | tr -d ' \n' | grep -q "cafef00dbaadf00d" \
  || fail "OCSP nonce was not echoed in the response"
#  ... and an active serial -> VALID (good).
curl -s --data-binary "@$TMP/req_good.der" "http://127.0.0.1:$PORT/ocsp" -o "$TMP/got_good.ocsp"
"$BIN/certtool" ocsp "$TMP/got_good.ocsp" "$TMP/ca.der" 01 "$NOW" \
  | grep -q "VALID" || fail "dynamic OCSP for active serial not VALID"

#  7) Concurrency: several simultaneous requests all succeed.
#  (wait only on the curl PIDs, not the long-running server.)
pids=""
for i in 1 2 3 4 5 6 7 8 9 10; do
  curl -s --max-time 10 --data-binary "@$TMP/req_rev.der" "http://127.0.0.1:$PORT/ocsp" -o "$TMP/c$i" &
  pids="$pids $!"
done
wait $pids
cok=0
for i in 1 2 3 4 5 6 7 8 9 10; do
  "$BIN/certtool" ocsp "$TMP/c$i" "$TMP/ca.der" 1001 "$NOW" 2>/dev/null | grep -q REVOKED && cok=$((cok+1))
done
[ "$cok" = "10" ] || fail "only $cok/10 concurrent OCSP responses valid"

kill "$HPID" 2>/dev/null || true
rm -rf "$TMP"
echo "HTTP INTEROP OK"

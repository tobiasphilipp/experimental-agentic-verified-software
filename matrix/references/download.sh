#!/bin/sh
#  Fetch the standards / RFCs behind SPARK.Network.TLS into references/.
#  Idempotent: skips files already present and non-empty.  Prints one line per
#  document (ok / FAIL with HTTP status).  Re-run any time to repair the set.
#
#  The code cites these by section, e.g. "RFC 8446 §4.1.2", so a reviewer can
#  open the matching file here and check line-by-line correspondence.
set -u
cd "$(dirname "$0")" || exit 1

get() {  #  get <url> <out>
   url=$1; out=$2
   mkdir -p "$(dirname "$out")"
   if [ -s "$out" ]; then echo "  skip  $out (present)"; return 0; fi
   code=$(curl -fsSL --retry 2 -o "$out" -w '%{http_code}' "$url" 2>/dev/null)
   if [ $? -eq 0 ] && [ -s "$out" ]; then
      echo "  ok    $out  ($(wc -c <"$out") B)"
   else
      echo "  FAIL  $out  (HTTP $code) <- $url"; rm -f "$out"
   fi
}

R=https://www.rfc-editor.org/rfc
N=https://nvlpubs.nist.gov/nistpubs
I=https://www.ietf.org/archive/id

echo "== TLS 1.3 =="
get $R/rfc8446.txt tls/rfc8446-tls13.txt                  # the protocol
get $R/rfc8448.txt tls/rfc8448-tls13-example-traces.txt   # KAT handshake traces
get $R/rfc6066.txt tls/rfc6066-tls-extensions.txt         # SNI (server_name)
get $R/rfc7919.txt tls/rfc7919-ffdhe.txt                  # named-groups registry context

echo "== Key derivation / curves / signatures =="
get $R/rfc5869.txt crypto/rfc5869-hkdf.txt
get $R/rfc7748.txt crypto/rfc7748-x25519.txt
get $R/rfc8032.txt crypto/rfc8032-ed25519.txt
get $R/rfc8422.txt crypto/rfc8422-ecc-tls.txt             # ed25519 signature scheme code point

echo "== Post-quantum / hybrid key exchange =="
get $N/FIPS/NIST.FIPS.203.pdf pqc/fips203-ml-kem.pdf
get $I/draft-ietf-tls-hybrid-design-11.txt pqc/draft-ietf-tls-hybrid-design.txt
get $I/draft-kwiatkowski-tls-ecdhe-mlkem-03.txt pqc/draft-x25519mlkem768.txt  # group 0x11EC

echo "== X.509 =="
get $R/rfc5280.txt x509/rfc5280-pkix.txt

echo "done."

#!/bin/sh
#  Fetch the standards / RFCs behind SPARK IKEv2 into references/.
#  Idempotent: skips files already present and non-empty.  Prints one line per
#  document (ok / FAIL with HTTP status).  Re-run any time to repair the set.
#
#  The code cites these by section, e.g. "RFC 7296 §2.6", so a reviewer can
#  open the matching file here and check line-by-line correspondence.
set -u
cd "$(dirname "$0")" || exit 1

get() {  #  get <url> <out>
   url=$1; out=$2
   if [ -s "$out" ]; then echo "  skip  $out (present)"; return 0; fi
   code=$(curl -fsSL --retry 2 -o "$out" -w '%{http_code}' "$url" 2>/dev/null)
   if [ $? -eq 0 ] && [ -s "$out" ]; then
      echo "  ok    $out  ($(wc -c <"$out") B)"
   else
      echo "  FAIL  $out  (HTTP $code) <- $url"; rm -f "$out"
   fi
}

R=https://www.rfc-editor.org/rfc
get $R/rfc7296.txt rfc7296.txt   # IKEv2 (core)
get $R/rfc7427.txt rfc7427.txt   # Signature Authentication in IKEv2
get $R/rfc8247.txt rfc8247.txt   # Algorithm Implementation Requirements for IKEv2
get $R/rfc8420.txt rfc8420.txt   # Using EdDSA (Ed25519) in IKEv2
get $R/rfc8031.txt rfc8031.txt   # Curve25519/Curve448 for IKEv2 key agreement
get $R/rfc5282.txt rfc5282.txt   # AEAD algorithms with the IKEv2 Encrypted Payload
get $R/rfc4868.txt rfc4868.txt   # HMAC-SHA-256/384/512 with IPsec
get $R/rfc4303.txt rfc4303.txt   # IP Encapsulating Security Payload (ESP)
get $R/rfc4106.txt rfc4106.txt   # AES-GCM in IPsec ESP
get $R/rfc7815.txt rfc7815.txt   # Minimal IKEv2 initiator implementation
get $R/rfc9242.txt rfc9242.txt   # Intermediate Exchange in IKEv2
get $R/rfc9370.txt rfc9370.txt   # Multiple Key Exchanges in IKEv2 (PQ hybrid)
echo "done."

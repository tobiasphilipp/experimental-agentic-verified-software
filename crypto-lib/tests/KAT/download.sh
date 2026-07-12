#!/bin/sh
#  Fetch the FrodoKEM Known-Answer-Test (.rsp) vectors into this directory.
#  They are large (~72 MB total) so they are NOT vendored; `make kat` skips the
#  Frodo cross-check when they are absent, and re-runs it once they are present.
#
#  Source: the FrodoKEM reference implementation (microsoft/PQCrypto-LWEKE),
#  FrodoKEM/KAT/.  Files are verified byte-for-byte against the SHA-256 below.
#  Idempotent: present + correct files are skipped.  Re-run any time.
set -u
cd "$(dirname "$0")" || exit 1

RAW=https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/master/FrodoKEM/KAT

#  sha256  filename   (the versions this library was validated against)
SUMS='
ed46a5054b2dca53d60df524ffe3a7f8dfbee58c12ea6465a8ef7d59f8c2fbf4  PQCkemKAT_19888.rsp
712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d  PQCkemKAT_19888_shake.rsp
d1bc19050269a99bfa84038ad466688428ebc98417ba35b48a06f3c05aefc9bd  PQCkemKAT_31296.rsp
e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0  PQCkemKAT_31296_shake.rsp
1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34  PQCkemKAT_43088.rsp
05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd  PQCkemKAT_43088_shake.rsp
'

fail=0
echo "$SUMS" | while read -r sha name; do
   [ -n "$name" ] || continue
   if [ -s "$name" ] && printf '%s  %s\n' "$sha" "$name" | sha256sum -c - >/dev/null 2>&1; then
      echo "  skip  $name (present, verified)"; continue
   fi
   code=$(curl -fsSL --retry 2 -o "$name" -w '%{http_code}' "$RAW/$name" 2>/dev/null)
   if [ "$code" = 200 ] && printf '%s  %s\n' "$sha" "$name" | sha256sum -c - >/dev/null 2>&1; then
      echo "  ok    $name  ($(wc -c <"$name") B, sha256 verified)"
   else
      echo "  FAIL  $name  (HTTP $code or checksum mismatch)"; rm -f "$name"; fail=1
   fi
done
[ "$fail" = 0 ] && echo "done." || { echo "some downloads failed"; exit 1; }

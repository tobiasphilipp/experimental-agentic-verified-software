#!/bin/sh
#  Fetch the standards / RFCs / papers behind this library into references/.
#  Idempotent: skips files already present and non-empty.  Prints one line per
#  document (OK / FAIL with HTTP status).  Re-run any time to repair the set.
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
E=https://eprint.iacr.org

echo "== SSH =="
get $R/rfc4251.txt ssh/rfc4251-ssh-architecture.txt
get $R/rfc4252.txt ssh/rfc4252-ssh-authentication.txt
get $R/rfc4253.txt ssh/rfc4253-ssh-transport.txt
get $R/rfc4254.txt ssh/rfc4254-ssh-connection.txt
get $R/rfc5656.txt ssh/rfc5656-ssh-ecc.txt
get $R/rfc8308.txt ssh/rfc8308-ssh-ext-info.txt
get $R/rfc8709.txt ssh/rfc8709-ssh-ed25519.txt
get $R/rfc8731.txt ssh/rfc8731-ssh-curve25519-sha256.txt
get $R/rfc9142.txt ssh/rfc9142-ssh-key-exchange-recommendations.txt
get https://www.ietf.org/archive/id/draft-kampanakis-curdle-ssh-pq-ke-05.txt \
    ssh/draft-kampanakis-curdle-ssh-pq-ke-05.txt

echo "== Symmetric / hash =="
get $N/FIPS/NIST.FIPS.197-upd1.pdf symmetric-hash/fips197-aes.pdf
get $N/Legacy/SP/nistspecialpublication800-38a.pdf symmetric-hash/nist-sp800-38a-block-cipher-modes.pdf
get $N/Legacy/SP/nistspecialpublication800-38d.pdf symmetric-hash/nist-sp800-38d-gcm.pdf
get $N/FIPS/NIST.FIPS.198-1.pdf symmetric-hash/fips198-1-hmac.pdf
get $R/rfc4231.txt symmetric-hash/rfc4231-hmac-sha2-test-vectors.txt
get $N/FIPS/NIST.FIPS.180-4.pdf symmetric-hash/fips180-4-sha2.pdf
get $N/FIPS/NIST.FIPS.202.pdf symmetric-hash/fips202-sha3.pdf

echo "== Elliptic curve =="
get $R/rfc7748.txt ecc/rfc7748-x25519.txt
get $R/rfc8032.txt ecc/rfc8032-eddsa-ed25519.txt

echo "== Post-quantum =="
get $N/FIPS/NIST.FIPS.203.pdf pqc/fips203-ml-kem.pdf
get $N/FIPS/NIST.FIPS.204.pdf pqc/fips204-ml-dsa.pdf
get $N/FIPS/NIST.FIPS.205.pdf pqc/fips205-slh-dsa.pdf
get $R/rfc8554.txt pqc/rfc8554-lms-hss.txt
get $R/rfc8391.txt pqc/rfc8391-xmss.txt
get $N/SpecialPublications/NIST.SP.800-208.pdf pqc/nist-sp800-208-stateful-hash-sigs.pdf
get https://frodokem.org/files/FrodoKEM-specification-20210604.pdf pqc/frodokem-specification.pdf

echo "== Constant-time / bitslicing =="
get $E/2009/191.pdf constant-time/eprint-2009-191-boyar-peralta-logic-minimization.pdf
get $E/2011/332.pdf constant-time/eprint-2011-332-aes-sbox-depth16.pdf
get $E/2009/129.pdf constant-time/eprint-2009-129-kasper-schwabe-bitsliced-aes-gcm.pdf
get $E/2020/1123.pdf constant-time/eprint-2020-1123-fixslicing-aes.pdf

echo "done."

#!/bin/sh
# Live OpenSSL interop for the composite chain produced by tools/gen_chain.
#
#   1. Ed25519 half: OpenSSL (3.1.4, no PQC needed) verifies the Ed25519
#      component signature over the exact M' our combiner builds, against the
#      issuer's Ed25519 public key.  This is cross-implementation agreement on
#      the classical half (the ML-DSA half is pinned to NIST/draft vectors in
#      the AUnit suite).
#   2. DER/X.509 structure: OpenSSL parses our composite certificates with
#      `asn1parse` and `x509 -text`, proving the DER we emit is well-formed
#      X.509 that OpenSSL can read (it reports the composite algorithm OID as
#      unknown — expected, since 3.1.4 has no PQC).
#
# Exit non-zero on any failure.

set -e
V=tests/vectors
OSSL=${OPENSSL:-openssl}

echo "== OpenSSL $($OSSL version) =="

fail() { echo "INTEROP FAIL: $1"; exit 1; }

# ---- 1. Ed25519 component cross-check -------------------------------------
# issuer_ed_pub.der is a SubjectPublicKeyInfo; leaf_ed_sig.bin is the raw 64-byte
# Ed25519 signature over leaf_mprime.bin made by the intermediate's Ed25519 key.
$OSSL pkey -pubin -inform DER -in "$V/issuer_ed_pub.der" -pubout -out "$V/issuer_ed_pub.pem" 2>/dev/null \
  || fail "could not load Ed25519 SPKI"

if $OSSL pkeyutl -verify -pubin -inkey "$V/issuer_ed_pub.pem" \
      -rawin -in "$V/leaf_mprime.bin" -sigfile "$V/leaf_ed_sig.bin" >/dev/null 2>&1; then
  echo "ok   - OpenSSL verified the Ed25519 component over our M'"
else
  fail "OpenSSL rejected the Ed25519 component signature"
fi

# Negative: a tampered M' must be rejected by OpenSSL too.
cp "$V/leaf_mprime.bin" "$V/leaf_mprime_bad.bin"
# flip the last byte
printf '\xff' | dd of="$V/leaf_mprime_bad.bin" bs=1 seek=$(( $(wc -c < "$V/leaf_mprime.bin") - 1 )) count=1 conv=notrunc 2>/dev/null
if $OSSL pkeyutl -verify -pubin -inkey "$V/issuer_ed_pub.pem" \
      -rawin -in "$V/leaf_mprime_bad.bin" -sigfile "$V/leaf_ed_sig.bin" >/dev/null 2>&1; then
  fail "OpenSSL accepted a tampered M' (should reject)"
else
  echo "ok   - OpenSSL rejected a tampered M' (Ed25519)"
fi

# ---- 2. DER / X.509 structural compatibility ------------------------------
for c in root intermediate leaf; do
  $OSSL asn1parse -inform DER -in "$V/$c.der" >/dev/null 2>&1 \
    || fail "$c.der is not valid DER per OpenSSL asn1parse"
  # x509 -text reads issuer/subject/validity even though the composite sig
  # algorithm OID is unknown to 3.1.4.
  $OSSL x509 -inform DER -in "$V/$c.der" -noout -subject -issuer -dates >/dev/null 2>&1 \
    || fail "$c.der not readable as X.509 by OpenSSL"
  echo "ok   - OpenSSL parsed $c.der as X.509:"
  $OSSL x509 -inform DER -in "$V/$c.der" -noout -subject -issuer 2>/dev/null | sed 's/^/         /'
done

echo "INTEROP OK"

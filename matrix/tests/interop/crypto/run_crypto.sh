#!/bin/sh
# Regenerate the OpenSSL crypto interop vectors consumed by the AUnit KAT
# (tests/src/rsa_tests.adb, tests/src/ecdsa_tests.adb).  OpenSSL produces the
# keys and signatures; our SPARK verifiers must accept them and reject tampered
# variants.  Run from the repo root:  sh tests/interop/crypto/run_crypto.sh
set -e
cd "$(dirname "$0")"

MSG="hello SPARK RSA verify"
printf '%s' "$MSG" > msg.txt

echo "== RSA-2048 =="
openssl genrsa -out rsa2048.key 2048 2>/dev/null
# PKCS#1 v1.5 and PSS (salt = digest length, the TLS 1.3 profile) signatures
openssl dgst -sha256 -sign rsa2048.key -out msg.sig msg.txt
openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-1 \
        -sign rsa2048.key -out msg.pss msg.txt
# public key as raw big-endian modulus (n.bin) and exponent (e.bin = 65537)
openssl rsa -in rsa2048.key -noout -modulus 2>/dev/null | sed 's/Modulus=//' \
  | python3 -c "import sys,binascii;open('n.bin','wb').write(binascii.unhexlify(sys.stdin.read().strip()))"
printf '\001\000\001' > e.bin
openssl rsa -in rsa2048.key -pubout -out rsa2048.pub 2>/dev/null
openssl dgst -sha256 -verify rsa2048.pub -signature msg.sig msg.txt

echo "== ECDSA P-256 =="
MSG2="hello SPARK ECDSA verify"
printf '%s' "$MSG2" > msg2.txt
openssl ecparam -name prime256v1 -genkey -noout -out ec256.key 2>/dev/null
# DER-encoded ECDSA signature (SEQUENCE { r INTEGER, s INTEGER })
openssl dgst -sha256 -sign ec256.key -out msg2.sig msg2.txt
# uncompressed public point: 04 || X(32) || Y(32)
openssl ec -in ec256.key -pubout -conv_form uncompressed -outform DER 2>/dev/null \
  | tail -c 65 > ec_pub.bin
openssl ec -in ec256.key -pubout -out ec256.pub 2>/dev/null
openssl dgst -sha256 -verify ec256.pub -signature msg2.sig msg2.txt

echo "vectors regenerated OK"

#!/bin/sh
# Generate classical RSA and ECDSA-P256 CA+leaf certificate chains (DER) for the
# classical_chain_tests AUnit suite.  Run from the repo root.
set -e
cd "$(dirname "$0")/.."
V=tests/vectors
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n' > "$T/leaf.ext"

echo "== RSA-2048 chain =="
openssl req -x509 -newkey rsa:2048 -keyout "$T/rsa_ca.key" -out "$T/rsa_ca.crt" \
  -days 3650 -nodes -subj "/CN=SPARK RSA Test CA" -sha256 \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey rsa:2048 -keyout "$T/rsa_leaf.key" -out "$T/rsa_leaf.csr" \
  -nodes -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in "$T/rsa_leaf.csr" -CA "$T/rsa_ca.crt" -CAkey "$T/rsa_ca.key" \
  -CAcreateserial -out "$T/rsa_leaf.crt" -days 3650 -sha256 \
  -extfile "$T/leaf.ext" 2>/dev/null
openssl x509 -in "$T/rsa_ca.crt"   -outform DER -out "$V/rsa_ca.der"
openssl x509 -in "$T/rsa_leaf.crt" -outform DER -out "$V/rsa_leaf.der"

echo "== ECDSA P-256 chain =="
openssl ecparam -name prime256v1 -genkey -noout -out "$T/ec_ca.key" 2>/dev/null
openssl req -x509 -new -key "$T/ec_ca.key" -out "$T/ec_ca.crt" -days 3650 \
  -subj "/CN=SPARK EC Test CA" -sha256 \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$T/ec_leaf.key" 2>/dev/null
openssl req -new -key "$T/ec_leaf.key" -out "$T/ec_leaf.csr" \
  -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in "$T/ec_leaf.csr" -CA "$T/ec_ca.crt" -CAkey "$T/ec_ca.key" \
  -CAcreateserial -out "$T/ec_leaf.crt" -days 3650 -sha256 \
  -extfile "$T/leaf.ext" 2>/dev/null
openssl x509 -in "$T/ec_ca.crt"   -outform DER -out "$V/ec_ca.der"
openssl x509 -in "$T/ec_leaf.crt" -outform DER -out "$V/ec_leaf.der"

echo "classical chains written to $V"

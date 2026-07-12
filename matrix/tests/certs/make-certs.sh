#!/bin/sh
#  Generate the Ed25519 test PKI used by the AUnit auth tests and the OpenSSL
#  interop harness: a self-signed CA and CA-signed leaf certificates for the
#  server and the client (mutual TLS).  DER copies are what the SPARK core loads.
#  Idempotent-ish: re-running regenerates everything.
set -eu
cd "$(dirname "$0")"

gen() {  # gen <name> <CN> [extra x509 args...]
   name=$1; cn=$2; shift 2
   openssl genpkey -algorithm ed25519 -out "$name.key" 2>/dev/null
   openssl req -new -key "$name.key" -out "$name.csr" -subj "/CN=$cn" 2>/dev/null
}

echo "== CA =="
openssl genpkey -algorithm ed25519 -out ca.key 2>/dev/null
openssl req -x509 -new -key ca.key -out ca.crt -days 3650 \
   -subj "/CN=SPARK TLS Test CA" \
   -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null

sign() {  # sign <name>
   name=$1
   openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key \
      -out "$name.crt" -days 3650 -CAcreateserial 2>/dev/null
}

echo "== server / client leaves =="
gen server localhost
gen client "tls-client"
sign server
sign client

echo "== DER copies (what the SPARK core loads) =="
for c in ca server client; do
   openssl x509 -in "$c.crt" -outform DER -out "$c.der"
   echo "  $c.der: $(wc -c <"$c.der") B"
done

echo "== raw 32-octet Ed25519 seeds (last 32 octets of the PKCS#8 DER) =="
for k in server client; do
   openssl pkey -in "$k.key" -outform DER | tail -c 32 > "$k.seed"
   echo "  $k.seed: $(wc -c <"$k.seed") B"
done

echo "done."

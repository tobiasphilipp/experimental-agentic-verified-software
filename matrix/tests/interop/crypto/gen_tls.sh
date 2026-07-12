#!/bin/sh
# Generate TLS-auth fixtures for the auth_classical_tests AUnit suite:
#  * RSA and ECDSA-P256 CA+leaf certificate chains (DER), and
#  * a CertificateVerify "server" content (130 octets, §4.4.3) signed by each
#    leaf key with the TLS 1.3 scheme (rsa_pss_rsae_sha256 / ecdsa_secp256r1_sha256).
# Run from the repo root.
set -e
cd "$(dirname "$0")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n' > "$T/leaf.ext"

mkchain() { # $1=rsa|ec
  if [ "$1" = rsa ]; then
    openssl req -x509 -newkey rsa:2048 -keyout "$T/$1_ca.key" -out "$T/$1_ca.crt" \
      -days 3650 -nodes -subj "/CN=SPARK $1 CA" -sha256 \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign" 2>/dev/null
    openssl req -newkey rsa:2048 -keyout "$1_leaf.key" -out "$T/$1_leaf.csr" \
      -nodes -subj "/CN=localhost" 2>/dev/null
  else
    openssl ecparam -name prime256v1 -genkey -noout -out "$T/$1_ca.key" 2>/dev/null
    openssl req -x509 -new -key "$T/$1_ca.key" -out "$T/$1_ca.crt" -days 3650 \
      -subj "/CN=SPARK $1 CA" -sha256 \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign" 2>/dev/null
    openssl ecparam -name prime256v1 -genkey -noout -out "$1_leaf.key" 2>/dev/null
    openssl req -new -key "$1_leaf.key" -out "$T/$1_leaf.csr" \
      -subj "/CN=localhost" 2>/dev/null
  fi
  openssl x509 -req -in "$T/$1_leaf.csr" -CA "$T/$1_ca.crt" -CAkey "$T/$1_ca.key" \
    -CAcreateserial -out "$T/$1_leaf.crt" -days 3650 -sha256 \
    -extfile "$T/leaf.ext" 2>/dev/null
  openssl x509 -in "$T/$1_ca.crt"   -outform DER -out "$1_ca.der"
  openssl x509 -in "$T/$1_leaf.crt" -outform DER -out "$1_leaf.der"
}

echo "== RSA + ECDSA chains =="
mkchain rsa
mkchain ec

echo "== CertificateVerify content (server) + leaf signatures =="
python3 -c "open('cv_server.bin','wb').write(b'\x20'*64 + b'TLS 1.3, server CertificateVerify' + b'\x00' + b'\xab'*32)"
openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-1 \
        -sign rsa_leaf.key -out cv_rsa.sig cv_server.bin
openssl dgst -sha256 -sign ec_leaf.key -out cv_ec.sig cv_server.bin

echo "== RSA 3-level chain (root -> intermediate -> leaf) =="
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' > "$T/int.ext"
openssl req -x509 -newkey rsa:2048 -keyout "$T/root.key" -out "$T/root.crt" \
  -days 3650 -nodes -subj "/CN=SPARK Root" -sha256 \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -newkey rsa:2048 -keyout "$T/int.key" -out "$T/int.csr" \
  -nodes -subj "/CN=SPARK Intermediate" 2>/dev/null
openssl x509 -req -in "$T/int.csr" -CA "$T/root.crt" -CAkey "$T/root.key" \
  -CAcreateserial -out "$T/int.crt" -days 3650 -sha256 -extfile "$T/int.ext" 2>/dev/null
openssl req -newkey rsa:2048 -keyout "$T/cl.key" -out "$T/cl.csr" \
  -nodes -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in "$T/cl.csr" -CA "$T/int.crt" -CAkey "$T/int.key" \
  -CAcreateserial -out "$T/cl.crt" -days 3650 -sha256 -extfile "$T/leaf.ext" 2>/dev/null
openssl x509 -in "$T/root.crt" -outform DER -out chain_root.der
openssl x509 -in "$T/int.crt"  -outform DER -out chain_int.der
openssl x509 -in "$T/cl.crt"   -outform DER -out chain_leaf.der

rm -f rsa_leaf.key ec_leaf.key
echo "TLS-auth fixtures written"

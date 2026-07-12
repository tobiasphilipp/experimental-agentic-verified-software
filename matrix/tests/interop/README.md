# OpenSSL interoperability

`run_interop.sh` exercises the `SPARK.Network.TLS` IO shell (`bin/tls_run`)
against OpenSSL over real TCP, for TLS 1.3 with `TLS_AES_128_GCM_SHA256`,
group `x25519`, and Ed25519 certificates (the test PKI in `../certs`).

Two directions are covered:

1. **our client ↔ `openssl s_server`** — our client sends a ClientHello,
   completes the handshake, and sends application data. Verified output:
   `Ciphersuite: TLS_AES_128_GCM_SHA256`, `Supported groups: x25519`,
   `Signature Algorithms: Ed25519`, `CONNECTION ESTABLISHED`.

2. **our server ↔ `openssl s_client`** — OpenSSL validates our certificate
   chain to the test CA (`depth=1 CN = SPARK TLS Test CA verify return:1`,
   `depth=0 CN = localhost verify return:1`) and our server echoes one
   application-data record.

## The X25519MLKEM768 hybrid is NOT interop-tested here

The installed OpenSSL is 3.1.x, which predates the `X25519MLKEM768` named group
(0x11EC, added in OpenSSL 3.5). The hybrid post-quantum key exchange is therefore
covered by the **in-process** AUnit test (`sm_tests` → "hybrid X25519MLKEM768
handshake"), where our client and our server negotiate it end-to-end. Against
OpenSSL we negotiate `x25519`. When an OpenSSL ≥ 3.5 is available, add
`-groups X25519MLKEM768` to the commands in `run_interop.sh` to exercise it on
the wire.

## Mutual TLS

Add `require-auth` to the `tls_run server` arguments and pass a client cert+seed
to `tls_run client` (or `openssl s_client -cert client.crt -key client.key`) to
exercise client authentication; the in-process `sm_tests` "mutual-auth" case
already covers the full mutual path including client CertificateVerify.

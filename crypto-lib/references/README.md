# References

Primary-source standards, RFCs and papers behind this library (and the SSH
server that consumes it). Run [`download.sh`](download.sh) to (re)fetch the set;
it is idempotent and prints OK/FAIL per document. Total ~14 MB.

Each entry notes the source file(s) it governs.

## SSH protocol (`ssh/`)
| Document | What it specifies | Backs |
|---|---|---|
| RFC 4251 | SSH protocol architecture | overall server design |
| RFC 4252 | Authentication protocol (publickey) | `ssh-transport-connection*`, userauth |
| RFC 4253 | Transport layer (KEXINIT, binary packet, MAC) | `ssh-transport-*`, packet I/O |
| RFC 4254 | Connection protocol (channels, pty-req, shell) | channel handling, PTY shell |
| RFC 5656 | ECC for SSH (point/curve conventions) | curve25519 KEX framing |
| RFC 8308 | `ext-info` extension negotiation | KEX extension handling |
| RFC 8709 | `ssh-ed25519` host/user keys & signatures | host-key sign/verify |
| RFC 8731 | `curve25519-sha256` key exchange | classical KEX |
| RFC 9142 | Key-exchange method recommendations for SSH | algorithm selection |
| draft-kampanakis-curdle-ssh-pq-ke-05 | PQ/T hybrid KEX (`mlkem768x25519-sha256`) | the PQC hybrid KEX goal |

## Symmetric & hash (`symmetric-hash/`)
| Document | Specifies | Backs |
|---|---|---|
| FIPS 197 | AES block cipher | `spark-crypto-aes`, `spark-crypto-aes_bs` |
| NIST SP 800-38A | Block-cipher modes incl. CTR | `spark-crypto-aes_ctr`, `aes_bs` |
| NIST SP 800-38D | GCM (GHASH, AEAD) | `spark-crypto-aes_gcm` |
| FIPS 198-1 | HMAC | `spark-crypto-hmac` |
| RFC 4231 | HMAC-SHA-2 test vectors | `hmac_kat` vectors |
| FIPS 180-4 | SHA-2 family | `spark-crypto-sha2` |
| FIPS 202 | SHA-3 / SHAKE | `spark-crypto-sha3` |

## Elliptic curve (`ecc/`)
| Document | Specifies | Backs |
|---|---|---|
| RFC 7748 | X25519 / Curve25519 | `spark-crypto-x25519`, `curve25519` |
| RFC 8032 | EdDSA / Ed25519 | `spark-crypto-ed25519` |

## Post-quantum & hash-based (`pqc/`)
| Document | Specifies | Backs |
|---|---|---|
| FIPS 203 | ML-KEM (Kyber) | `spark-crypto-ml_kem` |
| FIPS 204 | ML-DSA (Dilithium) | `spark-crypto-ml_dsa` |
| FIPS 205 | SLH-DSA (SPHINCS+) | reference (not yet implemented) |
| RFC 8554 | LMS / HSS | `spark-crypto-lms` |
| RFC 8391 | XMSS / XMSS^MT | `spark-crypto-xmss` |
| NIST SP 800-208 | Stateful hash-based signatures | LMS/XMSS parameter approval |
| FrodoKEM specification | FrodoKEM | `spark-crypto-frodo` |

## Constant-time / bitslicing (`constant-time/`)
| Document | Specifies | Backs |
|---|---|---|
| eprint 2009/191 (Boyar–Peralta) | logic-minimization S-box circuits | bitsliced S-box equivalence proof |
| eprint 2011/332 | depth-16 AES S-box circuit | bitsliced S-box |
| eprint 2009/129 (Käsper–Schwabe) | bitsliced AES-CTR/GCM | `spark-crypto-aes_bs` (ct64 layout) |
| eprint 2020/1123 (Fixslicing) | faster bitsliced AES | future AES_BS optimization |

See also `../CONSTANT_TIME.md` for how these constant-time techniques are applied
and verified here.

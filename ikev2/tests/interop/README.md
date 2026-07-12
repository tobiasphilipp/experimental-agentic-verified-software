# Interoperability tests

Three levels of interop are exercised, in increasing fidelity:

## 1. In-memory handshake (always runs — `make test`)
`tests/src/sm_tests.adb` drives an initiator and a responder `Session` against
each other with no IO, and asserts both reach `Established` with **identical**
key schedules (`SK_d`, `SK_ei`, `SK_er`, `SK_pi`, `SK_pr`). A negative test
corrupts the IKE_AUTH ciphertext and confirms the responder rejects it.

## 2. Self-interop over real UDP (`sh tests/interop/run_self.sh`)
Runs the `bin/ikev2_run` IO shell as a responder and an initiator on loopback
UDP, completing the full IKE_SA_INIT + IKE_AUTH exchange. Both print
`IKE SA ESTABLISHED`. This validates the real socket path and on-the-wire
byte format, not just the in-process state machine.

Pass `pq` (`sh tests/interop/run_self.sh pq`) to negotiate the hybrid
X25519 + ML-KEM-768 key exchange — adds an IKE_INTERMEDIATE round (RFC 9370 /
RFC 9242) before IKE_AUTH. Both still reach `IKE SA ESTABLISHED`.

## 3. strongSwan
strongSwan 6.0.2 is downloaded and compiled from source (`../sswan`).

* **Certificate / identity interop (runs here):**
  ```
  sswan/bin/pki --verify --cacert tests/certs/ca.pem --in tests/certs/init.pem
  ```
  strongSwan reports *"certificate trusted, lifetimes valid"* for the exact
  Ed25519 X.509 certificates, CA chain, and `subjectAltName`s our
  implementation uses, and prints `pubkey: ED25519 256 bits`. So the X.509 /
  Ed25519 / SAN layer our handshake relies on is accepted by strongSwan.

* **Live daemon handshake (`run_strongswan.sh`):**
  charon requires a kernel-ipsec backend (NETLINK_XFRM), i.e. `CAP_NET_ADMIN`.
  The development container runs unprivileged and blocks user namespaces
  (`unshare -rn` → *Operation not permitted*), so charon aborts there with
  *"unmet dependency: CUSTOM:kernel-ipsec"*.

  Because the work directory is bind-mapped onto the host, run the script **on
  the host as root** instead:

  ```
  sudo sh tests/interop/run_strongswan.sh
  ```

  It is self-locating (derives every path from its own location, so it works
  wherever the work dir is mounted) and self-contained (generates its runtime
  `strongswan.conf`, `swanctl.conf`, and installs the responder credentials).
  It drives our initiator → strongSwan responder on the standard UDP port 500
  (root) with the matching proposal `aes256gcm16-prfsha256-x25519` and Ed25519
  pubkey auth, then greps charon's log for an established IKE_SA.  *(Status: the
  full handshake completes — strongSwan reaches `ESTABLISHED`; verified on the
  host after fixing the RFC 8420 Identity-hash and CERTREQ requirements.)*

  Pass `pq` (`sudo sh tests/interop/run_strongswan.sh pq`) for the hybrid
  X25519 + ML-KEM-768 exchange (proposal
  `aes256gcm16-prfsha256-x25519-ke1_mlkem768`).  strongSwan then needs ML-KEM
  support (build with `--enable-ml`, or an OpenSSL ≥ 3.5 via `--enable-openssl`),
  and its ML-KEM key-exchange-method transform ID must match ours (36 for
  ML-KEM-768 — confirm against IANA / your strongSwan).

  strongSwan's library RPATH and plugin directory are baked in at build time
  (`--prefix=/usr/local/app/work/sswan`).  If the host mounts the work dir at a
  *different* absolute path, charon can't find `libstrongswan.so.0` / its
  plugins.  The script handles this by creating a temporary symlink from the
  build path to the real mount location (auto-removed on exit), so no rebuild is
  needed; override the assumed build prefix with `BUILD_PREFIX=...` if you
  rebuilt strongSwan elsewhere.  (`bin/ikev2_run` only needs libc — the GNAT
  runtime is statically linked — so it runs as-is on any glibc host.)

The cipher suite, AUTH method (RFC 7427 Digital Signature with the RFC 8420
Ed25519 identifier), and `SIGNATURE_HASH_ALGORITHMS` notify are all chosen to
match strongSwan's defaults for this configuration.

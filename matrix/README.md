# SPARK.Network.TLS — a formally-verified TLS 1.3 library

A TLS 1.3 (RFC 8446) client and server written in SPARK/Ada, built with TDD and
OpenSSL interoperability tests.  The protocol, key schedule, record layer and
state machine are **proved to zero verification conditions** by GNATprove; the
only code outside the SPARK fragment is one socket/IO shell.

## Scope

* Cipher suite: `TLS_AES_128_GCM_SHA256` (RFC 8446 §B.4).
* Key exchange: `x25519` and the post-quantum hybrid `X25519MLKEM768`
  (draft-kwiatkowski-tls-ecdhe-mlkem).
* Authentication: mutual, Ed25519 certificates (RFC 8422), chain-validated to a
  configured trust anchor.
* Client and server roles; full 1-RTT handshake, application data, KeyUpdate,
  close_notify.

### Security decisions (see the discussion these were derived from)

* **No 0-RTT / early data** (RFC 8446 §2.3) — structurally eliminates 0-RTT
  replay; the `early_data` extension is never sent or accepted.
* **No PSK / session resumption** (§2.2) — only certificate-authenticated
  (EC)DHE; `NewSessionTicket` is ignored.
* **Downgrade protection** (§4.1.3) — the client rejects the TLS-1.2/1.1
  server-random sentinels and requires `supported_versions` to select 1.3.
* **Record anti-replay** (§5.3) — strict monotonic 64-bit sequence numbers with
  no silent wrap (the connection fails closed at the limit).
* **Harvest-now-decrypt-later** — addressed by the `X25519MLKEM768` hybrid.
* **No silent failures** — every fallible operation reports an explicit
  `Success`/`Err`; a fatal condition drives the session to an error state with a
  TLS alert to emit.

## The SPARK fragment boundary

| Layer | Unit | SPARK_Mode |
|-------|------|-----------|
| Octets, code points, errors | `SPARK.Network.TLS.Types` | On |
| Bounds-checked wire cursor | `…​.Wire` | On |
| HKDF (RFC 5869) | `…​.HKDF` | On |
| Transcript hash (§4.4.1) | `…​.Transcript` | On |
| Key schedule (§7) | `…​.Schedule` | On |
| Record layer (§5) | `…​.Records` | On |
| Handshake codec (§4) | `…​.Handshake` | On |
| Key-exchange groups (§4.2.8) | `…​.Groups` | On |
| Authentication (§4.4) | `…​.Auth` | On |
| RFC 8446 Appendix A model | `…​.Ghost` | On (ghost) |
| State machine + session API | `…​.Session` | On |
| HTTP/1.1 client codec | `SPARK.Network.HTTPS.Client` | On |
| HTTP/1.1 server codec | `SPARK.Network.HTTPS.Server` | On |
| **Socket / file IO shells** | `tools/tls_run.adb`, `tools/https_run.adb` | **Off** |

The state machine carries a `Ghost.Protocol_State` (the RFC 8446 Appendix A
node) as its real control state; `Ghost.Legal_Step` is the transcribed edge
relation, written for line-by-line comparison with the RFC.  The cryptographic
primitives are the externally-verified `SPARK.Crypto.*` (crypto-lib) and the
X.509 parser `SPARK.Certificates.*` (pqc-composite-ca), reused unmodified.

## Building, testing, proving

```
make build        # the library + the tls_run IO shell
make test         # AUnit suite (wire, HKDF, schedule, record, handshake,
                  #   groups, auth, and the in-process handshake)
make proof-check  # GNATprove the SPARK core to zero unproved checks
make interop      # OpenSSL interoperability (see tests/interop/README.md)
make verify       # build + test + proof-check
```

Known-answer tests pin the implementation to the standards: RFC 5869 App. A
(HKDF), RFC 8448 §3 (the full TLS 1.3 key-schedule ladder and traffic keys),
RFC 7748 (x25519).  `references/` holds the cited RFCs/standards; the code cites
them by section (e.g. `RFC 8446 §4.4.3`).

## HTTPS

`SPARK.Network.HTTPS.Client` / `.Server` are a small HTTP/1.1 codec (IO-free,
also proved to zero VCs) carried as application data over a TLS `Session`.  The
`tools/https_run.adb` demo drives them over real sockets:

```
https_run client <host> <port> <ca.der> [<path>]   # GET, prints status + body
https_run server <port> <cert.der> <seed> <ca.der> # serves a small page
```

Interop (`tests/interop/run_https.sh`): our client fetches `200` from
`openssl s_server -www`, and `curl --cacert ca.crt https://localhost/...`
fetches the page from our server.

## Limitations

* HelloRetryRequest is parsed/built and unit-tested, but the state machine does
  not negotiate a retry (the client offers a single group, so a conformant peer
  never needs to send one).
* The hybrid `X25519MLKEM768` is interop-tested only in-process: the installed
  OpenSSL (3.1.x) predates the group.  See `tests/interop/README.md`.

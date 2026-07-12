# pqc-composite-ca

A formally-verified **SPARK/Ada** verifier for X.509 certificate chains signed with
the IETF LAMPS **composite post-quantum signature** `id-MLDSA65-Ed25519-SHA512`
(ML-DSA-65 **and** Ed25519), per
[`draft-ietf-lamps-pq-composite-sigs-19`](../certificates/references/IETF-Drafts/draft-ietf-lamps-pq-composite-sigs-19.txt).

Developed test-first (AUnit), **proved to zero open verification conditions**
(GNATprove, AoRTE), and demonstrated **interoperable with OpenSSL**.

## What it does

**Path discovery** — `SPARK.Certificates.Path` manages a trust store (`Cert_Store` of
anchors) and a pool of candidate intermediates and, given just a leaf,
`Verify_To_Anchor` performs a bounded backtracking search to assemble a
leaf → intermediates → trusted-anchor chain by issuer/subject DN and validate it
with `Verify_Chain` (RFC 4158-style). Surfaced as `certtool path`.

**Verify** — given an ordered chain *leaf ← … ← root* of any length
(`SPARK.Certificates.Chain.Verify_Chain` over a `Chain_Array`; `Verify_Chain3` and
`Verify_Link` are convenience entry points), each link's signature is checked under
the algorithm named in the certificate (`SPARK.Certificates.Algorithms` dispatch):
**composite ML-DSA-65 + Ed25519** *or* **pure ML-DSA-44/65/87** (FIPS 204), with the
issuer's key algorithm required to match. For every link the verifier checks: DER/X.509 structure, the composite signature (both components must verify over
`M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA512(TBS)`), subject/issuer naming, the validity
window, and the X.509v3 **extensions** — `basicConstraints` (cA + `pathLenConstraint`),
`keyUsage` (issuers need `keyCertSign`; a non-CA asserting `keyCertSign` is rejected,
RFC 5280 §4.2.1.9), **`extendedKeyUsage` nesting** (a CA's EKU constrains its
subordinates' key purposes; `anyExtendedKeyUsage` waives it, RFC 5280 §4.2.1.12),
**`nameConstraints`** (dNSName, rfc822Name, iPAddress and directoryName
permitted/excluded subtrees enforced against subordinate SANs and subject DNs,
RFC 5280 §6.1.4), and rejection of any unrecognized **critical** extension
(RFC 5280 §4.2/§6). `subjectAltName`, `authority/subjectKeyIdentifier`,
`certificatePolicies`, `cRLDistributionPoints` and `authorityInfoAccess` are parsed and
captured (SAN/EKU/key-IDs are decoded by `certtool view`).

**Revoke** — `SPARK.Certificates.CRL` parses an X.509 CRL (RFC 5280 §5), verifies its
signature under the issuing CA's key (same multi-algorithm dispatch), checks the
issuer linkage and the `thisUpdate`/`nextUpdate` validity window, and looks up a
certificate's serialNumber in the `revokedCertificates` list — `CRL.Check` returns
`Revoked`, `Valid`, `Bad_Signature`, `Broken_Chain`, `Not_Yet_Valid` or `Expired`.
`SPARK.Certificates.OCSP` does the same offline for an **OCSP** response (RFC 6960):
parse `OCSPResponse` → `BasicOCSPResponse`, verify the responder signature, then
report the matching SingleResponse's status — `Valid` (good), `Revoked`, or
`Cert_Status_Unknown` — within the response's validity window.

**Policy** — `SPARK.Certificates.Policy` checks `certificatePolicies` (RFC 5280 §4.2.1.4):
`Has_Policy`/`Cert_Satisfies`/`Chain_Satisfies` test that a required policy OID is
asserted along the chain, with `anyPolicy` as a wildcard.  `SPARK.Certificates.Policy_Tree`
implements the **full RFC 5280 §6.1.3–6.1.6 valid_policy_tree algorithm** — policy
mapping, the explicit-policy / policy-mapping / any-policy inhibit counters, and the
final user-initial-policy-set intersection — over a bounded tree; `Validate` returns
`Valid`, `Policy_Violation` or `Bad_Encoding` (qualifier sets are not tracked).

**Write / sign / issue** — the library also *produces* composite PKI, all proven:
- `SPARK.Certificates.Writer` — a bounded, saturating DER encoder.
- `SPARK.Certificates.Keys.Gen` — deterministic composite keypair from a seed;
  `Keys.Gen_Random` / `Keys.Random_Serial` draw from the OS CSPRNG
  (`SPARK.Crypto.Random`) for real, non-deterministic production keys and serials.
- `SPARK.Certificates.Composite_Sig.Sign` — composite signing (ML-DSA-65 + Ed25519).
- `SPARK.Certificates.Issue` — assemble + sign **composite** certificates with the chosen
  extensions (`Self_Sign`, `Issue`, `Issue_With_Subject`, `Issue_With_Names`; shared
  `Build_TBS`/`Wrap_Cert`). `Build_Name` builds multi-RDN DNs (CN/O/OU/C/L/ST), and
  `Issue_With_Names` can emit **`cRLDistributionPoints`** + **AIA-OCSP** URIs so issued
  certs point relying parties at the revocation endpoints.
- `SPARK.Certificates.MLDSA_Issue` — keygen + issuance of **pure ML-DSA-44/65/87** certs
  (`certtool issue --alg ml-dsa-65`).
- `SPARK.Certificates.CSR` — PKCS#10 (RFC 2986): `Create` a request (with proof of
  possession), `Parse_And_Verify` it, and `Issue_From_CSR` (the full CA step).

**Issued-certificate database** — `SPARK.Certificates.Cert_DB` is a file-backed register of
issued certificates with the **logic isolated from IO**: the proven core (`DB` model,
`Insert`/`Find`/`Revoke`/`Is_Revoked`, `From_Cert` extraction, and a fixed-width line
codec) does no IO at all, while a thin `SPARK.Certificates.Cert_DB.Store` shell
(`SPARK_Mode => Off`) is the only part that touches the filesystem — an `index` file
plus `certs/<serial>.der`. Driven by `certtool db-add` / `db-revoke` / `db-list`, and `certtool db-gen-crl` emits a
single composite-signed CRL covering all revoked entries — closing the loop from
"revoke in the register" to "publish a CRL" (host the bytes on any static HTTP server).

**Distribution server** — `SPARK.Certificates.HTTP` is a small HTTP/1.1 **request parser +
response builder, formally proven** (AoRTE **plus functional postconditions**), so the
usual simple-server bugs are excluded by construction: bounded buffers (no overflow),
**proven exact-match routing** (`Path_Is`'s postcondition *is* element-wise string equality,
and the parser's `Path` field is proven byte-equal to the request target → a traversal
target matches no fixed route, by machine-checked proof not just convention), **no request
data reflected into responses** (no header injection / response splitting),
`Transfer-Encoding: chunked` rejected (no smuggling), saturating `Content-Length` parse, and
`Connection: close`.  The socket loop is a thin `SPARK_Mode => Off` shell
(`SPARK.Certificates.HTTP.Server`, run via `bin/httpd`) with a receive timeout (slow-read
defence). It serves `GET /crl`, `GET|POST /ocsp`, `GET /health`, **OCSP-over-GET**
(`GET /ocsp/<url-b64 request>`, RFC 6960 A.1, via the proven `SPARK.Certificates.Base64`), and the
**EST enrollment endpoints** (RFC 7030): `GET /.well-known/est/cacerts` returns the CA cert as
a proven certs-only PKCS#7 (`SPARK.Certificates.CMS`), and `POST /.well-known/est/simpleenroll`
verifies a base64 PKCS#10 proof-of-possession and issues a leaf, returned the same way.  With
`--db` + `--responder-seed`, `/ocsp` is a **dynamic responder**: each request is parsed for its
serial **and nonce** (the proven `OCSP.Request_Serial` / `OCSP.Request_Nonce`), looked up in the
issued-cert database, and answered with a freshly composite-signed response
(`OCSP.Build_Response`) — good or revoked, with a current `producedAt` and the **nonce
echoed** (RFC 8954).  The server runs a **static, library-level pool of worker tasks**
(concurrent connections, capped; **Jorvik-profile compliant** — no task allocator, no task
hierarchy, released through one protected startup barrier) that share the reloaded
revocation DB through a **`SPARK_Mode => On`, GNATprove-proved protected cache**
(`SPARK.Certificates.HTTP.Cache`) — race-free and AoRTE **by proof**, the one piece of mutable
shared state.  Generated CRLs carry a monotonic **`crlNumber`** (persisted in
`<dir>/crlnumber`) and each revoked entry carries a **`CRLReason`** code (RFC 5280 §5.3.1, shown
by `openssl crl -text`).  See `scripts/http_interop.sh` for the curl interop test (CRL + dynamic
OCSP + nonce + concurrency).

**Timestamping & audit.** `SPARK.Certificates.TSA` is a proven RFC 3161 timestamp authority: it parses
an (untrusted) `TimeStampReq` and builds a `TimeStampResp` whose token is a CMS SignedData
(`SPARK.Certificates.CMS.Sign_Encap`) composite-signed over a `TSTInfo` — `openssl ts -reply -text`
reads it (`certtool tsa-req` / `tsa-reply`).  `SPARK.Certificates.Audit` is a proven tamper-evident
audit log: a SHA-512 hash chain (`H(n) = SHA-512(H(n-1) || record)`) so any edit, insertion or
deletion breaks every later hash and `certtool audit-verify` pinpoints the first broken line.

Every entry point is total and never raises; failure is a status/flag, not an exception.

## Layout

| Unit | Role |
|------|------|
| `src/composite_ca.ads` | shared types + status enums |
| `src/composite_ca-der.adb` | bounded, total DER/TLV reader (X.690) — **functional** post + proven `Read`∘`TLV_Short` round-trip |
| `src/composite_ca-writer.adb` | proven saturating DER encoder with a functional byte-model (`Bytes`) |
| `src/composite_ca-codec_proofs.ads` | proven **encoder/decoder round-trip** theorem (`Wrap_Read_Roundtrip`) |
| `src/composite_ca-oid.ads` | composite + basicConstraints OIDs |
| `src/composite_ca-x509.adb` | structural RFC 5280 certificate parser (byte-spans) |
| `src/composite_ca-composite_sig.adb` | composite combiner: `Verify` + `Sign` (reuses proven ML-DSA-65 / Ed25519 / SHA-512) |
| `src/composite_ca-chain.adb` | per-link + full-chain verification with extension enforcement |
| `src/composite_ca-eku.ads` | extendedKeyUsage nesting (`Permits`: issuer EKU constrains child EKU) |
| `src/composite_ca-crl.adb` | CRL parse + signature/validity verify + serial revocation lookup (RFC 5280 §5) |
| `src/composite_ca-ocsp.adb` | OCSP response parse + responder-signature verify + per-serial status (RFC 6960) |
| `src/composite_ca-policy.adb` | certificatePolicies membership + chain policy satisfaction (RFC 5280 §4.2.1.4) |
| `src/composite_ca-policy_tree.adb` | full valid_policy_tree algorithm: mapping + inhibit counters (RFC 5280 §6.1.3–6) |
| `src/composite_ca-path.adb` | trust-anchor store + backtracking certification-path discovery (RFC 4158) |
| `src/composite_ca-cert_db.adb` | issued-cert database **core** (model, codec, extraction) — proven, IO-free |
| `src/composite_ca-cert_db-store.adb` | the database's **IO shell** (file/dir persistence) — `SPARK_Mode => Off` |
| `src/composite_ca-http.adb` | proven HTTP/1.1 request parser + response builder (the attack surface) — **functional** method/path soundness + exact-match `Path_Is` |
| `src/composite_ca-base64.adb` | proven base64 (RFC 4648) decode/encode for OCSP-over-GET + EST transfer encoding |
| `src/composite_ca-cms.adb` | proven CMS / PKCS#7 SignedData: certs-only (EST) + composite-signed `Sign_Encap` (TSA) |
| `src/composite_ca-tsa.adb` | proven RFC 3161 timestamp authority: parse TimeStampReq + build composite-signed TimeStampResp |
| `src/composite_ca-audit.adb` | proven tamper-evident audit-log core: SHA-512 hash chain + hex codec |
| `src/composite_ca-audit-store.adb` | audit-log **IO shell** (append + chain re-verify) — `SPARK_Mode => Off` |
| `src/composite_ca-http-cache.adb` | **`SPARK_Mode => On`, proved** protected revocation-DB cache shared by the worker pool — race-free + AoRTE (Jorvik profile) |
| `src/composite_ca-http-server.adb` | CRL/OCSP/EST server **socket shell** — `SPARK_Mode => Off`; static Jorvik-compliant worker pool over the proved cache |
| `tools/httpd.adb` | runs the CRL/OCSP/EST distribution server |
| `src/composite_ca-writer.adb` | proven bounded DER encoder |
| `src/composite_ca-keys.adb` | deterministic composite keypair generation |
| `src/composite_ca-issue.adb` | certificate assembly + issuance |
| `src/composite_ca-csr.adb` | PKCS#10 create / parse / verify / issue-from |
| `tools/gen_chain.adb` | fixture generator (thin client of `Keys`+`Issue`) |
| `tools/certtool.adb` | utility: `issue`/`view`/`verify`/`gen-crl`/`crl`/`ocsp`/`policy`/`tsa-req`/`tsa-reply`/`audit-add`/`audit-verify` |
| `tools/demo.adb` | end-to-end demo: issue+verify composite & pure chains, CRL, OCSP, policy tree |
| `support/cert_view`, `support/cert_mutate` | dump (decoding SAN/EKU/keyIDs) + corrupt certs (not proven) |
| `tests/` | AUnit suites (DER, X509, composite, chain, writer, sign, issue, extensions, CSR, CRL, OCSP, policy, policy-tree, fuzz) |

Reuses the AoRTE-proven `SPARK.Crypto` primitives in `../crypto-lib` (ML-DSA-65,
Ed25519, SHA-2). `crypto_fast.gpr` rebuilds those sources without `-gnata` so the test
binaries run in milliseconds (the contracts are discharged by proof, not at runtime).

## Build / test / prove

```sh
make build        # libpqc_composite_ca + AUnit tests
make test         # AUnit suite (incl. official draft vectors + generated chain)
make interop      # live OpenSSL: Ed25519 half + X.509 structural parse
make proof-check  # GNATprove AoRTE over src/ — 0 unproved checks
make verify       # test + interop + proof-check
```

## Functional correctness of parsing

Beyond the AoRTE proof (the parser never crashes and every returned span lies inside the
buffer), parsing is verified to extract the **right values**, in two layers:

- **Proven (DER codec)** — `SPARK.Certificates.DER.Read` carries a *functional* postcondition: the
  decoded tag is always `Buf(Off)`, and **all three length forms** (short, one-octet `0x81`,
  two-octet `0x82` long form) are decoded to the exact length and content offset.  The **Writer
  has a functional byte-model** (`Bytes`): `Raw`/`Wrap`/`To_Bytes` **and the typed constructors**
  (`Int_V`/`OID_V`/`Oct`/`Seq`/`Set_TLV`/`Explicit`, via the `Is_Wrap` model) carry proven
  `tag‖len‖content` postconditions, and `SPARK.Certificates.Codec_Proofs.Wrap_Read_Roundtrip` is a
  machine-checked theorem that **writing then parsing is the identity** — i.e. the proven encoder
  and the proven decoder are inverses (`TLV_Short` / `TLV_Long2` cover both length forms).
- **Proven (X.509 spans)** — `X509.Parse`'s postcondition guarantees `TBS_Is_Sequence` **and
  `Span_Is_Sequence` for the issuer and subject**: each span is *exactly* one well-formed
  `SEQUENCE` element — `Read` at its `First` succeeds, tags `SEQUENCE`, and ends precisely at
  `First + Length`.  So the byte string the chain verifier hashes (TBS) and the Name DERs it
  links issuer→subject on are provably those exact elements, no more and no less.
- **Proven (codecs are inverses)** — `SPARK.Certificates.Base64.Group_Roundtrip` proves Decode is a
  left inverse of Encode (the 6-bit↔8-bit repack arithmetic plus the alphabet inverse), and
  `SPARK.Certificates.Audit.Hex_Roundtrip` proves `Of_Hex (To_Hex (H)) = H` — a stored hash reads
  back bit-for-bit.  The revocation database is **sound**: `Cert_DB.Find`/`Is_Revoked` never name
  the wrong certificate, and `Insert` appends the record verbatim.
- **Proven (HTTP)** — `SPARK.Certificates.HTTP.Parse` carries functional postconditions for **method
  soundness** (`Method = M_GET`/`M_POST` only if the request line really begins with `"GET "`
  / `"POST "`) and **path soundness** (on success `Path` is byte-equal to the request target),
  and `Path_Is`'s postcondition *is* element-wise equality — so the **exact-match,
  anti-traversal routing is a theorem**, not a convention.
- **Tested** — `tests/x509_func_tests.adb` issues a certificate with distinctive known field
  values through the proven Writer and asserts that `X509.Parse` recovers **every field
  byte-for-byte** (serial, validity, issuer/subject DNs, SPKI alg + full public key,
  signatureAlgorithm, decoded extensions) and that the `TBS` span equals the exact signed
  bytes.  (Full *formal* proof of the whole X.509 field extraction is a much larger effort;
  the DER primitive and the TBS span are proven, the remaining cert fields are exhaustively
  round-trip-tested.)

## Conformance & interop

- **ML-DSA / composite half**: byte-exact against the official
  `draft-ietf-lamps-pq-composite-sigs-19` Appendix E vectors for
  `id-MLDSA65-Ed25519-SHA512` (both empty- and with-context signatures), loaded in
  the AUnit suite.
- **Ed25519 half**: cross-checked **live against OpenSSL 3.1.4**, which verifies the
  Ed25519 component over the exact `M'` this code builds (and rejects a tampered one).
- **X.509 structure**: OpenSSL parses the generated composite certificates with
  `asn1parse` / `x509 -text` (it reports the composite OID as unknown — expected, as
  3.1.4 has no PQC).

The installed OpenSSL (3.1.4) has no ML-DSA, so the post-quantum half is pinned to the
NIST/IETF reference vectors rather than to OpenSSL; see `SPEC.md` for the pinned
byte-exact construction.

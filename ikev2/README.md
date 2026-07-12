# IKEv2 in Ada/SPARK

A simple but complete **IKEv2** (RFC 7296) handshake — `IKE_SA_INIT` + `IKE_AUTH`
with **Ed25519** signature authentication — implemented in Ada/SPARK and driven
to **zero open verification conditions** (GNATprove, AoRTE + functional
contracts).  Built test-first with AUnit; interoperable artifacts validated
against strongSwan.

## Design

Almost all logic lives in a pure-SPARK fragment behind a fail-fast
`Success : out Boolean` / `Error_Kind` discipline (no exceptions, ever).  A
single IO unit, `ikev2_run.adb` (`SPARK_Mode => Off`), does UDP sockets and
file loading and calls the SPARK state machine, which takes an inbound datagram
and produces an outbound one.

| Unit | Role |
|------|------|
| `IKEv2.Types`        | octet buffers, code points, `Error_Kind` |
| `IKEv2.Wire`         | bounds-checked big-endian read/write cursor |
| `IKEv2.Message`      | IKE header, payload-chain walk, message + chain builders |
| `IKEv2.Payloads`     | per-payload encoders + extractors, SA proposal/transform select |
| `IKEv2.Crypto`       | PRF/prf+, key schedule + RFC 9370 re-key, AES-GCM AEAD, X25519, **ML-KEM-768**, Ed25519 (over `crypto-lib`) |
| `IKEv2.Cert`         | Ed25519 AUTH (RFC 7427/8420), X.509 reuse of `pqc-composite-ca` parser |
| `IKEv2.State_Machine`| the full initiator + responder handshake incl. the post-quantum IKE_INTERMEDIATE exchange, CHILD-SA keying, traffic-selector narrowing, INFORMATIONAL (DPD + Delete), and CREATE_CHILD_SA rekey — pure, no IO |
| `IKEv2.ESP`          | userspace ESP-GCM data plane (RFC 4303 / RFC 4106) — encap/decap |
| `ikev2_run`          | the only IO unit (UDP + files + TUN data plane) |

Reused **without modification**: `../crypto-lib` (X25519, AES-GCM, HMAC-SHA256,
Ed25519, `Random_Bytes`) and `../pqc-composite-ca` (DER/X.509 structural parser).

## Negotiated suite (RFC 8247 / 5282 / 8031)

`ENCR_AES_GCM_16` (AES-256-GCM) · `PRF_HMAC_SHA2_256` · DH group 31 (Curve25519)
· AUTH = Ed25519 Digital Signature.  strongSwan equivalent:
`aes256gcm16-prfsha256-x25519`, `esp aes256gcm16`, `auth = pubkey`.

### Post-quantum option (RFC 9370 + RFC 9242)

With `Config.Use_PQ` (or the `pq` argument to `ikev2_run`), the initiator also
offers an **ADDKE1 = ML-KEM-768** transform and `INTERMEDIATE_EXCHANGE_SUPPORTED`.
If the peer agrees, a single encrypted **IKE_INTERMEDIATE** exchange carries the
ML-KEM key exchange (initiator sends the encapsulation key, responder returns the
ciphertext); the IKE keys are re-derived with the KEM secret
(`SKEYSEED(n) = prf(SK_d, SK | Ni | Nr)`) and the intermediate messages are folded
into the AUTH signature via IntAuth (RFC 9242 §3.3).  This yields a hybrid
X25519 + ML-KEM-768 IKE SA.  strongSwan proposal equivalent:
`aes256gcm16-prfsha256-x25519-ke1_mlkem768`.

### Gateway: policy, data plane, lifecycle

The handshake negotiates a CHILD SA, not just an IKE SA:

* **Traffic-selector policy (RFC 7296 §2.9).** `Config.TS_Local` / `TS_Remote`
  carry each node's protected IPv4 subnets. The responder narrows the
  initiator's proposed `TSi`/`TSr` to the intersection with its policy (and
  rejects a non-overlapping proposal); the initiator adopts the narrowed
  result. Both sides end with identical `Neg_TSi` / `Neg_TSr`.
* **CHILD-SA keying (RFC 7296 §2.17).** On `IKE_AUTH` completion both peers
  derive `KEYMAT = prf+(SK_d, Ni | Nr)`, exchange their inbound ESP SPIs, and
  expose the result via `Child_SA (S)` (oriented `Send_*` / `Recv_*` keys+SPIs).
* **Userspace ESP data plane (RFC 4303 / RFC 4106).** `IKEv2.ESP` does ESP-GCM
  encap/decap over byte buffers (sequence number, 4-octet-aligned padding,
  AES-256-GCM with salt‖IV nonce and SPI‖Seq associated data) — all proven
  AoRTE. The IO shell attaches a Linux **TUN** device and pumps
  TUN → ESP → UDP and back; ESP is UDP-encapsulated (RFC 3948-style) so two of
  these gateways tunnel real IP traffic with no kernel XFRM. `make gateway`
  runs a two-namespace ping-across-the-tunnel demo (needs root).
* **Lifecycle: INFORMATIONAL exchange (RFC 7296 §1.4).** `Build_DPD` sends an
  empty dead-peer-detection probe; `Build_Delete` sends a DELETE; the peer-side
  `Handle_Informational` answers DPD, recognises DELETE and tears the SA down.
  The data-plane loop sends periodic DPD on idle and acts on a received DELETE.
* **Rekey: CREATE_CHILD_SA (RFC 7296 §2.8 / §2.17).** `Build_Rekey_Child` /
  `Handle_Rekey_Child` / `Recv_Rekey_Child_Resp` replace the CHILD SA with fresh
  nonces and SPIs (KEYMAT re-derived from the unchanged `SK_d`); the data-plane
  loop rekeys periodically and swaps in the new keys live.
* **SA table + retransmission (RFC 7296 §2.1).** The initiator retransmits its
  last request on timeout; the responder multiplexes concurrent handshakes in a
  bounded table keyed by the initiator SPI.

To run `ikev2_run` as a gateway, append `tsl=<cidr>`, `tsr=<cidr>` and
`tun=<dev>` to the argument list (and `pq` for the post-quantum exchange).

## Build / test / prove

```
make build     # bin/ikev2_run
make test      # AUnit suite (27 cases)
make prove     # GNATprove -> 0 unproved checks
make interop   # self-interop over UDP + strongSwan pki cert check
make gateway   # userspace ESP data-plane demo (two netns, needs root)
make verify    # build + test + prove
```

Requires GNAT Pro / SPARK 26.1 and the sibling `crypto-lib` / `pqc-composite-ca`.

## Verification status

`gnatprove --level=2` over the SPARK core (Types, Wire, Message, Payloads,
Crypto, Cert, State_Machine, ESP):

```
Success: all checks proved (4664 checks)    0 unproved   0 justified
```

Run-time checks (AoRTE: no overflow, no out-of-bounds, no failed range/length),
functional postconditions, initialization, non-aliasing, and termination are
all discharged. No `pragma Assume`, no justified checks.

## Interop (see `tests/interop/README.md`)

1. **In-memory** initiator↔responder: both reach `Established` with identical
   key schedules; tampered IKE_AUTH is rejected.
2. **Self over UDP** (`make interop`): `bin/ikev2_run` initiator and responder
   complete the handshake on loopback — both log `IKE SA ESTABLISHED`.
3. **strongSwan 6.0.2** (built from source in `../sswan`): its `pki` tool
   reports *"certificate trusted, lifetimes valid"* for the Ed25519 X.509 certs
   our handshake uses.  The live charon handshake
   (`tests/interop/run_strongswan.sh`, classic **and** `pq` post-quantum) needs
   root (kernel XFRM) and so cannot run in this unprivileged sandbox; the script
   is provided for a normal host.
4. **Gateway data plane** (`make gateway`, `tests/interop/run_gateway.sh`): two
   gateways in separate network namespaces complete the handshake, install the
   CHILD SA, and forward a `ping` across the userspace ESP tunnel (TUN ↔ ESP ↔
   UDP).  Needs root for netns + TUN.

## References

RFCs in `references/`, cited inline by section in the source: 7296 (IKEv2),
7427 (signature auth), 8420 (Ed25519 in IKE), 8031 (Curve25519 group 31), 5282
(AES-GCM Encrypted payload), 4868 (HMAC-SHA-256 PRF), 8247 (algorithm
requirements), 7815 (minimal IKEv2), 9370 (multiple/post-quantum key exchanges),
9242 (IKE_INTERMEDIATE), 4303 (ESP), 4106 (AES-GCM in ESP).

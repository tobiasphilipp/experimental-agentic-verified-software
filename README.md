# Experimental agentic verified software

Security software in Ada/SPARK written by AI coding agents and checked by the
SPARK prover. The agents work in a loop driven by the verifier: an agent writes
code and contracts, GNATprove checks them, and the agent keeps going until the
proof obligations are discharged and the tests pass.

This repository holds the artifacts behind the paper

> Tobias Philipp. **The Prover Is the Judge: Verified Security Software from AI
> Coding Agents in Ada/SPARK.** 37th IEEE International Symposium on Software
> Reliability Engineering (ISSRE 2026), Industry Track.
> [arXiv:2607.14340](https://arxiv.org/abs/2607.14340)

The paper received an
[Industry Track Distinguished Paper Award](https://cyprusconferences.org/issre2026/awards/)
at ISSRE 2026.

The paper reports what the prover caught and what it missed: which defects
only known-answer tests, interoperability tests or a human review of the
specifications found, and how an agent behaves when its checks are weak.

## Status: experimental

This is research code. It is not audited, not maintained and not meant for
production use. "Proved" means what GNATprove reports for each project, mostly
absence of run-time errors (AoRTE) and functional contracts for selected parts.
It does not mean the code is free of protocol or side-channel flaws. Each
project's README states what exactly was proved and how.

All keys and certificates in this repository (`ssh_server/keys/`,
`ikev2/tests/certs/`, …) are throwaway test material. Never use them for
anything real.

## Contents

| Directory | What it is |
|---|---|
| [`crypto-lib/`](crypto-lib/README.md) | `SPARK.Crypto`: ML-KEM, ML-DSA, FrodoKEM, LMS/HSS, XMSS, X25519, Ed25519, AES-GCM, SHA-2, SHA-3, all native SPARK, checked against NIST and RFC test vectors |
| [`pqc-composite-ca/`](pqc-composite-ca/README.md) | X.509 chain verifier for composite ML-DSA-65 + Ed25519 signatures (IETF LAMPS draft), with CRLs and path discovery |
| [`matrix/`](matrix/README.md) | `SPARK.Network.TLS`: TLS 1.3 client and server (X25519 and X25519MLKEM768), HTTPS, and a small Matrix client on top |
| [`ikev2/`](ikev2/README.md) | IKEv2 handshake (RFC 7296) with Ed25519 authentication, optional post-quantum key exchange and an ESP data plane; interop with strongSwan |
| `ssh_server/` | SSH server (transport, key exchange, channels, PTY) on top of `crypto-lib`; interop tests with OpenSSH |
| [`json/`](json/README.md) | `SPARK.JSON`: bounded, non-recursive JSON parser and writer |
| [`hashmap/`](hashmap/README.md) | open-addressing hash map, specified against a functional map model |
| [`agentic-skills/`](agentic-skills/) | the agent skills used during development (Ada/Alire, AUnit, SPARK, Isabelle) |

`ikev2`, `ssh_server` and `matrix` build on the other projects (`crypto-lib`,
`pqc-composite-ca`, `json`) through relative paths, so keep the directory layout
as it is.

## Building and proving

The projects use GNAT, GPRbuild and GNATprove, through Alire or directly from
the `PATH`. Most have a `Makefile` with targets such as `make`, `make test` and
`make prove`. The README of each project gives the exact commands. The
`references/download.sh` scripts fetch the RFCs, standards and papers a project
was built from. These documents are not part of the repository.

## Citation

```bibtex
@misc{philipp2026prover,
  author        = {Tobias Philipp},
  title         = {The Prover Is the Judge: Verified Security Software from
                   {AI} Coding Agents in {Ada/SPARK}},
  year          = {2026},
  eprint        = {2607.14340},
  archivePrefix = {arXiv},
  primaryClass  = {cs.SE},
  note          = {ISSRE 2026, Industry Track, Distinguished Paper Award}
}
```

## License

[PolyForm Noncommercial 1.0.0](LICENSE.md): any noncommercial use is allowed.
For commercial use, please get in touch.

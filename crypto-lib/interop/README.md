# interop/ — external reference implementations (fetched on demand)

The LMS/XMSS cross-validation (`make xcheck`) and the dudect timing test
(`make dudect`) check `SPARK.Crypto` against third-party C reference code. That
code is **not vendored** in this tree — it is downloaded on first use so the
publication stays free of third-party sources.

## What lives here (project-owned, kept in-tree)

| File | Purpose |
|------|---------|
| `lms_ref.c`  | thin CLI wrapper over cisco/hash-sigs (`gen`/`verify`), built by `make xcheck` |
| `xmss_ref.c` | thin CLI wrapper over XMSS/xmss-reference, built by `make xcheck` |

## What is downloaded (auto-cloned into this directory)

| Directory | Upstream | Pinned/known-good commit | Fetched by |
|-----------|----------|--------------------------|------------|
| `hash-sigs/`      | https://github.com/cisco/hash-sigs.git      | `0335491815c908cad85d6035d43785693a4e91f9` | `make xcheck` |
| `xmss-reference/` | https://github.com/XMSS/xmss-reference.git  | `171ccbd26f098542a67eb5d2b128281c80bd71a6` | `make xcheck` |
| `dudect/`         | https://github.com/oreparaz/dudect.git      | `dc269651fb2567e46755cfb2a13d3875592968b5` | `make dudect` |

Both `make xcheck` and `make dudect` clone the directory only if it is absent
(`[ -d … ] || git clone --depth 1 …`), then build it, so re-running is cheap.
Requirements: `git`, `gcc`, `make`, and `libcrypto` (OpenSSL) for the reference
builds. Nothing here is linked into the verified `libspark_crypto`.

## Manual fetch (equivalent to what the make targets do)

```sh
cd interop
git clone --depth 1 https://github.com/cisco/hash-sigs.git      hash-sigs
git clone --depth 1 https://github.com/XMSS/xmss-reference.git   xmss-reference
git clone --depth 1 https://github.com/oreparaz/dudect.git       dudect
```

The commits above are the versions this work was validated against; to reproduce
exactly, `git -C <dir> checkout <commit>` after cloning.

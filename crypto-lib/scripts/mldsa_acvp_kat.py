#!/usr/bin/env python3
"""Drive the ML-DSA hex harness against vendored NIST ACVP vectors."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

ZERO_RND = "00" * 32


def load(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def expected_map(doc):
    m = {}
    for g in doc["testGroups"]:
        for t in g["tests"]:
            m[(g["tgId"], t["tcId"])] = t
    return m


def run(harness, args):
    p = subprocess.run([str(harness), *args], universal_newlines=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode != 0:
        raise RuntimeError(f"harness failed {args[:2]}\n{p.stderr}")
    out = {}
    for line in p.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v.lower()
    return out


def cmp(label, got, exp):
    if got.lower() != exp.lower():
        raise AssertionError(f"{label}\n got={got[:80]} len={len(got)}\n"
                             f" exp={exp.lower()[:80]} len={len(exp)}")


def run_keygen(harness, vec_dir):
    prompt = load(vec_dir / "ml-dsa-keygen-prompt.json")
    exp = expected_map(load(vec_dir / "ml-dsa-keygen-expected.json"))
    n = 0
    for g in prompt["testGroups"]:
        ps = g["parameterSet"]
        for t in g["tests"]:
            e = exp[(g["tgId"], t["tcId"])]
            o = run(harness, ["keygen", ps, t["seed"]])
            cmp(f"keyGen {ps} tc{t['tcId']} pk", o["pk"], e["pk"])
            cmp(f"keyGen {ps} tc{t['tcId']} sk", o["sk"], e["sk"])
            n += 1
    print(f"ok - ML-DSA keyGen ({n} cases)")
    return n


def run_siggen(harness, vec_dir, limit=None):
    prompt = load(vec_dir / "ml-dsa-siggen-prompt.json")
    exp = expected_map(load(vec_dir / "ml-dsa-siggen-expected.json"))
    n = 0
    by_mode = {}
    for g in prompt["testGroups"]:
        ps = g["parameterSet"]
        iface = g["signatureInterface"]
        ext_mu = g.get("externalMu", False)
        prehash = g.get("preHash")
        for t in g["tests"]:
            e = exp[(g["tgId"], t["tcId"])]
            rnd = t.get("rnd", ZERO_RND)
            ctx = t.get("context", "")
            if iface == "internal" and ext_mu:
                mode = "internal-mu"
                o = run(harness, ["sign_mu", ps, t["sk"], t["mu"], rnd])
            elif iface == "internal":
                mode = "internal"
                o = run(harness, ["sign_internal", ps, t["sk"], t["message"], rnd])
            elif prehash == "preHash":
                mode = "prehash"
                o = run(harness, ["sign_prehash", ps, t["sk"], t["message"],
                                  ctx, t["hashAlg"], rnd])
            else:
                mode = "external"
                o = run(harness, ["sign_ext", ps, t["sk"], t["message"], ctx, rnd])
            cmp(f"sigGen {ps}/{mode} tc{t['tcId']}", o["sig"], e["signature"])
            by_mode[mode] = by_mode.get(mode, 0) + 1
            n += 1
    print(f"ok - ML-DSA sigGen ({n} cases: {by_mode})")
    return n


def run_sigver(harness, vec_dir):
    prompt = load(vec_dir / "ml-dsa-sigver-prompt.json")
    exp = expected_map(load(vec_dir / "ml-dsa-sigver-expected.json"))
    n = 0
    by_mode = {}
    for g in prompt["testGroups"]:
        ps = g["parameterSet"]
        iface = g["signatureInterface"]
        ext_mu = g.get("externalMu", False)
        prehash = g.get("preHash")
        for t in g["tests"]:
            e = exp[(g["tgId"], t["tcId"])]
            ctx = t.get("context", "")
            if iface == "internal" and ext_mu:
                mode = "internal-mu"
                o = run(harness, ["verify_mu", ps, t["pk"], t["mu"], t["signature"]])
            elif iface == "internal":
                mode = "internal"
                o = run(harness, ["verify_internal", ps, t["pk"], t["message"],
                                  t["signature"]])
            elif prehash == "preHash":
                mode = "prehash"
                o = run(harness, ["verify_prehash", ps, t["pk"], t["message"],
                                  t["signature"], ctx, t["hashAlg"]])
            else:
                mode = "external"
                o = run(harness, ["verify_ext", ps, t["pk"], t["message"],
                                  t["signature"], ctx])
            want = "true" if e["testPassed"] else "false"
            cmp(f"sigVer {ps}/{mode} tc{t['tcId']}", o["result"], want)
            by_mode[mode] = by_mode.get(mode, 0) + 1
            n += 1
    print(f"ok - ML-DSA sigVer ({n} cases: {by_mode})")
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--harness", type=Path, default=Path("bin/ml_dsa_acvp"))
    ap.add_argument("--vectors", type=Path, default=Path("tests/vectors"))
    ap.add_argument("--only", choices=["keygen", "siggen", "sigver"])
    a = ap.parse_args()
    total = 0
    if a.only in (None, "keygen"):
        total += run_keygen(a.harness, a.vectors)
    if a.only in (None, "siggen"):
        total += run_siggen(a.harness, a.vectors)
    if a.only in (None, "sigver"):
        total += run_sigver(a.harness, a.vectors)
    print(f"ok - ML-DSA ACVP conformance ({total} cases checked)")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"not ok - {exc}", file=sys.stderr)
        sys.exit(1)

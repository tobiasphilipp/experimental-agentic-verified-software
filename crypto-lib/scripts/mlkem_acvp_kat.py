#!/usr/bin/env python3
import argparse
import json
import subprocess
import sys
from pathlib import Path


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def by_group_and_test(expected):
    result = {}
    for group in expected["testGroups"]:
        tg = group["tgId"]
        for test in group["tests"]:
            result[(tg, test["tcId"])] = test
    return result


def run_harness(harness, args):
    proc = subprocess.run(
        [str(harness), *args],
        check=False,
        universal_newlines=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"harness failed for {' '.join(args)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    out = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            out[key] = value.lower()
    return out


def compare(label, got, expected):
    if got.lower() != expected.lower():
        raise AssertionError(
            f"{label} mismatch\n"
            f"  got      {got[:96]}... len={len(got)}\n"
            f"  expected {expected[:96].lower()}... len={len(expected)}"
        )


def iter_groups(prompt):
    for group in prompt["testGroups"]:
        parameter_set = group["parameterSet"]
        function = group.get("function")
        for test in group["tests"]:
            yield group["tgId"], parameter_set, function, test


def run_keygen(args):
    prompt = load_json(args.keygen_prompt)
    expected = by_group_and_test(load_json(args.keygen_expected))
    count = 0
    for tg, parameter_set, _function, test in iter_groups(prompt):
        exp = expected[(tg, test["tcId"])]
        out = run_harness(args.harness, ["keygen", parameter_set, test["d"], test["z"]])
        compare(f"keyGen tg={tg} tc={test['tcId']} ek", out["ek"], exp["ek"])
        compare(f"keyGen tg={tg} tc={test['tcId']} dk", out["dk"], exp["dk"])
        count += 1
    print(f"ok - ACVP ML-KEM keyGen KATs ({count} cases)")
    return count


def run_encapdecap(args):
    prompt = load_json(args.encapdecap_prompt)
    expected = by_group_and_test(load_json(args.encapdecap_expected))
    count = 0
    skipped = 0
    for tg, parameter_set, function, test in iter_groups(prompt):
        exp = expected[(tg, test["tcId"])]
        if function == "encapsulation":
            out = run_harness(args.harness, ["encaps", parameter_set, test["ek"], test["m"]])
            compare(f"encapsulation tg={tg} tc={test['tcId']} c", out["c"], exp["c"])
            compare(f"encapsulation tg={tg} tc={test['tcId']} k", out["k"], exp["k"])
            count += 1
        elif function == "decapsulation":
            out = run_harness(args.harness, ["decaps", parameter_set, test["dk"], test["c"]])
            compare(f"decapsulation tg={tg} tc={test['tcId']} k", out["k"], exp["k"])
            count += 1
        else:
            skipped += 1
    print(f"ok - ACVP ML-KEM encap/decap KATs ({count} cases, {skipped} key-check cases skipped)")
    return count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--harness", type=Path, default=Path("bin/ml_kem_acvp"))
    parser.add_argument("--keygen-prompt", type=Path, required=True)
    parser.add_argument("--keygen-expected", type=Path, required=True)
    parser.add_argument("--encapdecap-prompt", type=Path, required=True)
    parser.add_argument("--encapdecap-expected", type=Path, required=True)
    args = parser.parse_args()

    total = run_keygen(args)
    total += run_encapdecap(args)
    print(f"ok - ACVP ML-KEM byte-for-byte conformance ({total} checked cases)")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"not ok - ACVP ML-KEM KAT conformance: {exc}", file=sys.stderr)
        sys.exit(1)

#!/bin/bash
#
# ct_perf_compare.sh — measure the cost of the constant-time changes.
# Builds the release-flagged benchmark (bench.gpr: -gnatp, no -gnata) for the
# current (constant-time) sources and for the pre-CT baseline (CT edits to src/
# temporarily stashed), and prints throughput side by side.
set -e
cd "$(dirname "$0")/.."

build_and_run () {
   local out="$1"
   gprclean -q -P bench.gpr >/dev/null 2>&1 || true
   gprbuild -q -p -P bench.gpr
   ./bin/crypto_bench  > "$out" 2>/dev/null
   ./bin/pqc_bench     >> "$out" 2>/dev/null || true
}

echo "== building + running CONSTANT-TIME version =="
build_and_run /tmp/perf_ct.txt

echo "== stashing CT src edits, running BASELINE (variable-time) version =="
STASHED=0
if ! git diff --quiet -- src/; then
   git stash push -q -- src/
   STASHED=1
fi
build_and_run /tmp/perf_base.txt
if [ "$STASHED" = 1 ]; then git stash pop -q; fi

echo "== restoring CT build =="
build_and_run /dev/null

python3 - <<'PY'
import re
def load(p):
    d={}
    for ln in open(p):
        m=re.match(r'(\S+)=([0-9.]+)', ln.strip())
        if m: d[m.group(1)]=float(m.group(2))
    return d
base=load('/tmp/perf_base.txt'); ct=load('/tmp/perf_ct.txt')
keys=sorted(set(base)&set(ct))
print(f"{'metric':40s} {'baseline':>14s} {'const-time':>14s} {'ratio':>8s}")
for k in keys:
    b,c=base[k],ct[k]
    if b<=0 or c<=0: continue
    # crypto_bench reports throughput (higher=faster); ratio = slowdown factor
    r=b/c if c>0 else 0
    print(f"{k:40s} {b:14.3f} {c:14.3f} {r:7.1f}x")
PY

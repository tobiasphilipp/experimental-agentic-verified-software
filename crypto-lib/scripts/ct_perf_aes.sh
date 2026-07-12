#!/bin/bash
# Focused constant-time cost: crypto_bench (SHA-2/3 + AES) for the CT sources
# vs the pre-CT baseline, release-flagged (bench.gpr: -gnatp, no -gnata).
set -u
cd "$(dirname "$0")/.."
pkill -9 -f pqc_bench 2>/dev/null || true; pkill -9 -f crypto_bench 2>/dev/null || true

rebuild () { gprclean -q -P bench.gpr >/dev/null 2>&1 || true; gprbuild -q -p -P bench.gpr; }

echo "[1/3] constant-time crypto_bench"
rebuild
./bin/crypto_bench > /tmp/pct.txt 2>/dev/null

echo "[2/3] baseline (pre-CT) crypto_bench"
STASHED=0
if ! git diff --quiet -- src/; then git stash push -q -- src/ && STASHED=1; fi
# Guarantee the stash is restored no matter what.
trap '[ "$STASHED" = 1 ] && git stash pop -q || true' EXIT
rebuild
./bin/crypto_bench > /tmp/pbase.txt 2>/dev/null
if [ "$STASHED" = 1 ]; then git stash pop -q; STASHED=0; fi
trap - EXIT

echo "[3/3] restoring constant-time build"
rebuild >/dev/null 2>&1

python3 - <<'PY'
import re
def load(p):
    d={}
    for ln in open(p):
        m=re.search(r'alg=(\S+)\s+size=(\d+).*?mbps=([0-9.]+)', ln)
        if m: d[(m.group(1), int(m.group(2)))]=float(m.group(3))
    return d
base=load('/tmp/pbase.txt'); ct=load('/tmp/pct.txt')
print(f"\n{'algorithm':12s} {'size':>9s} {'baseline MB/s':>14s} {'const-time MB/s':>16s} {'slowdown':>10s}")
for k in sorted(set(base)&set(ct)):
    b,c=base[k],ct[k]
    if c<=0: continue
    print(f"{k[0]:12s} {k[1]:9d} {b:14.2f} {c:16.2f} {b/c:9.1f}x")
PY

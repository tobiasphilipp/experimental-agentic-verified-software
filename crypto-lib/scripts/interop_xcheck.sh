#!/bin/sh
# Bidirectional cross-validation of SPARK.Crypto.{LMS,XMSS} against the C
# reference implementations (cisco/hash-sigs, XMSS/xmss-reference).
#   reference -> SPARK : reference-generated signature must verify under SPARK
#                        (and a tampered copy must be rejected)
#   SPARK -> reference : SPARK-generated signature must verify under the reference
# Clones + builds the references (into interop/) on first run.  Requires gcc,
# git, make and libcrypto.  Run from the repo root: `make xcheck`.
set -e
cd "$(dirname "$0")/.."
IO=interop
mkdir -p "$IO"

clone() { [ -d "$IO/$2" ] || git clone --depth 1 "$1" "$IO/$2"; }
clone https://github.com/cisco/hash-sigs.git       hash-sigs
clone https://github.com/XMSS/xmss-reference.git   xmss-reference

# Build the reference libraries + harnesses.
make -C "$IO/hash-sigs" >/dev/null
gcc -O2 -no-pie -I "$IO/hash-sigs" -o "$IO/lms_ref" "$IO/lms_ref.c" \
    "$IO/hash-sigs/hss_lib.a" -lcrypto
XSRC="params hash fips202 hash_address randombytes wots xmss xmss_core xmss_commons utils"
gcc -O2 -no-pie -I "$IO/xmss-reference" -o "$IO/xmss_ref" "$IO/xmss_ref.c" \
    $(for f in $XSRC; do echo "$IO/xmss-reference/$f.c"; done) -lcrypto

# SPARK tools must be built (make build) before running this.
fail=0
field() { echo "$1" | sed -n "${2}p"; }

lms_case() { # $* = args to lms_ref gen  (label is $1=label, rest gen-args)
  label=$1; shift
  V=$(./$IO/lms_ref gen "$@"); P=$(field "$V" 1); M=$(field "$V" 2); S=$(field "$V" 3)
  ./bin/lms_xcheck verify "$P" "$M" "$S" >/dev/null 2>&1 \
     && echo "ok - LMS $label : ref->SPARK verify" \
     || { echo "not ok - LMS $label : ref->SPARK verify"; fail=1; }
  B=$(echo "$S" | sed 's/..$/00/')
  ./bin/lms_xcheck verify "$P" "$M" "$B" >/dev/null 2>&1 \
     && { echo "not ok - LMS $label : tamper accepted"; fail=1; } \
     || echo "ok - LMS $label : ref->SPARK tamper rejected"
}
lms_back() { # $1 label, then lms_xcheck gen args (L lmH w)
  label=$1; shift
  W=$(./bin/lms_xcheck gen "$@"); P=$(field "$W" 1); M=$(field "$W" 2); S=$(field "$W" 3)
  ./$IO/lms_ref verify "$P" "$M" "$S" >/dev/null 2>&1 \
     && echo "ok - LMS $label : SPARK->ref verify" \
     || { echo "not ok - LMS $label : SPARK->ref verify"; fail=1; }
}
xmss_case() { # $1 label, $2 scheme(xmss|mt), $3 oid
  V=$(./$IO/xmss_ref gen "$2" "$3"); P=$(field "$V" 1); M=$(field "$V" 2); S=$(field "$V" 3)
  ./bin/xmss_xcheck verify "$2" "$P" "$M" "$S" >/dev/null 2>&1 \
     && echo "ok - XMSS $1 : ref->SPARK verify" \
     || { echo "not ok - XMSS $1 : ref->SPARK verify"; fail=1; }
  B=$(echo "$S" | sed 's/..$/00/')
  ./bin/xmss_xcheck verify "$2" "$P" "$M" "$B" >/dev/null 2>&1 \
     && { echo "not ok - XMSS $1 : tamper accepted"; fail=1; } \
     || echo "ok - XMSS $1 : ref->SPARK tamper rejected"
  W=$(./bin/xmss_xcheck gen "$2" "$3"); P=$(field "$W" 1); M=$(field "$W" 2); S=$(field "$W" 3)
  ./$IO/xmss_ref verify "$2" "$P" "$M" "$S" >/dev/null 2>&1 \
     && echo "ok - XMSS $1 : SPARK->ref verify" \
     || { echo "not ok - XMSS $1 : SPARK->ref verify"; fail=1; }
}

lms_case "HSS-L1-H5-W4"   1 5 4
lms_case "HSS-L2-H5-W4W8" 2 5 4 5 8
lms_back "HSS-L1-H5-W8"   1 5 8
lms_back "HSS-L2-H5-W4"   2 5 4
xmss_case "XMSS-SHA2_10_256"     xmss 1
xmss_case "XMSSMT-SHA2_20/2_256" mt   1
xmss_case "XMSSMT-SHA2_20/4_256" mt   2

[ "$fail" = 0 ] && echo "ok - all interop cross-checks passed" \
  || { echo "not ok - interop cross-check failures"; exit 1; }

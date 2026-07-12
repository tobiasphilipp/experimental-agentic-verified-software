#!/bin/sh
export PATH=/opt/gnat/bin:$PATH
gnatprove -P spark_crypto.gpr --level=2 --report=fail --no-inlining \
  --no-loop-unrolling -j0 -XSPARK_CRYPTO_ASSERT=proof \
  -u spark-crypto-lms.adb --limit-subp=spark-crypto-lms.adb:$1 > /tmp/sub.log 2>&1
echo "EXIT: $?"
grep -iE "medium|high:|not proved|cannot prove" /tmp/sub.log | head -20
grep -iE "$2 at" obj/gnatprove/gnatprove.out

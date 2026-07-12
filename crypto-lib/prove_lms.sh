#!/bin/sh
export PATH=/opt/gnat/bin:$PATH
gnatprove -P spark_crypto.gpr --level=2 --report=fail --no-inlining \
  --no-loop-unrolling -j0 -XSPARK_CRYPTO_ASSERT=proof \
  -u spark-crypto-lms.adb > /tmp/l4_chain.log 2>&1
echo "EXIT: $?"
grep -iE "medium|high:|not proved|cannot prove|not referenced|error:" /tmp/l4_chain.log | head -20
echo "=== LMS not-proved in summary (empty = clean) ==="
grep -iE "lms\..*not proved" obj/gnatprove/gnatprove.out

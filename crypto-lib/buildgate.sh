#!/bin/sh
export PATH=/opt/gnat/bin:$PATH
make build > /tmp/bg_build.log 2>&1 && echo "BUILD OK" || { echo "BUILD FAIL"; tail -15 /tmp/bg_build.log; exit 1; }
i=0
while [ $i -lt 30 ]; do
  L=$(cut -d' ' -f1 /proc/loadavg)
  if awk "BEGIN{exit !($L < 2.0)}"; then echo "load $L OK"; break; fi
  sleep 30; i=$((i+1))
done
echo "loadavg: $(cat /proc/loadavg)"
make proof-check > /tmp/gate.log 2>&1
echo "GATE-EXIT: $?"
tail -2 /tmp/gate.log
grep -inE "and not proved" obj/gnatprove/gnatprove.out
echo "(empty above = clean)"

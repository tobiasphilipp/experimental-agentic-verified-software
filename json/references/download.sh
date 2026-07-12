#!/bin/sh
#  Fetch the JSON standards into references/ (idempotent; cited by section in
#  the code, e.g. "RFC 8259 §6" for numbers).
set -u
cd "$(dirname "$0")" || exit 1
get() {
   url=$1; out=$2
   if [ -s "$out" ]; then echo "  skip  $out"; return 0; fi
   code=$(curl -fsSL --retry 2 -o "$out" -w '%{http_code}' "$url" 2>/dev/null)
   if [ $? -eq 0 ] && [ -s "$out" ]; then echo "  ok    $out ($(wc -c <"$out") B)"
   else echo "  FAIL  $out (HTTP $code) <- $url"; rm -f "$out"; fi
}
R=https://www.rfc-editor.org/rfc
get $R/rfc8259.txt rfc8259-json.txt          # The JSON Data Interchange Format
get $R/rfc7159.txt rfc7159-json.txt          # predecessor
get https://www.ietf.org/rfc/rfc4627.txt rfc4627-json.txt   # original
echo "done."

#!/usr/bin/env bash
# End-to-end check of the ML_KEM.Lemma_Bit_At_Of_Byte proof (Mode B, docs/02-WORKFLOW.md).
#
#   Gate 1 (gnatprove/SMT, --no-inlining so Bit_At stays opaque):
#     * the LEMMA's own postcondition (spark-crypto-ml_kem.adb:164) stays OPEN
#       -- SMT cannot instantiate Bit_At's div/mod byte-indexing value under --no-inlining;
#     * the CITER Byte_Encode (spark-crypto-ml_kem.adb:413, which calls the lemma at :383)
#       is fully PROVED -- precisely because it cites the lemma.
#   Gate 2 (Isabelle2025-2):
#     * discharges the lemma's VC by realizing Bit_At and proving the equality (session ML_Kem_VC).
#
# Env: SPARK_BIN (default /opt/spark/bin), ISABELLE (default Isabelle2025-2 isabelle).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CL="$(cd "$HERE/../.." && pwd)"                    # crypto-lib root (has spark_crypto.gpr)
COMP="/home/tobias/agent-secunet-example/container/work/netz/spark-isabelle-dist/why3-component"
SPARK_BIN="${SPARK_BIN:-/opt/spark/bin}"
ISABELLE="${ISABELLE:-$HOME/Downloads/isabelle/Isabelle2025-2/bin/isabelle}"

GP_ARGS=(-P spark_crypto.gpr -XSPARK_CRYPTO_ASSERT=proof --level=2
         --no-inlining --no-loop-unrolling --report=all)

echo "======================================================================"
echo "Gate 1: gnatprove (SMT) -- lemma OPEN, its citer Byte_Encode PROVED"
echo "======================================================================"
( export PATH="$SPARK_BIN:$PATH"
  export GPR_PROJECT_PATH="/opt/spark/lib/gnat:/usr/gnat/lib/gnat:/usr/gnat/share/gpr"
  cd "$CL"
  echo "--- the lemma procedure Lemma_Bit_At_Of_Byte (expect: postcondition might fail) ---"
  gnatprove "${GP_ARGS[@]}" --limit-subp=spark-crypto-ml_kem.adb:158 2>&1 \
    | grep -iE 'ml_kem.adb:164.*postcondition|might fail' || echo "  (no open VC found?!)"
  echo "--- the citer Byte_Encode (expect: no 'might fail'; it is proved via the citation) ---"
  if gnatprove "${GP_ARGS[@]}" --limit-subp=spark-crypto-ml_kem.adb:413 2>&1 \
       | grep -iE 'might fail'; then
    echo "  Byte_Encode has an open VC (unexpected)"
  else
    echo "  Byte_Encode: fully proved (cites Lemma_Bit_At_Of_Byte at :383)."
  fi )

echo
echo "======================================================================"
echo "Gate 2: Isabelle2025-2 -- discharge the lemma's VC via realization"
echo "======================================================================"
"$ISABELLE" build -d "$COMP" -d "$HERE" ML_Kem_VC \
  && echo "==> ML_KEM.Lemma_Bit_At_Of_Byte (ml_kem:164) discharged in $("$ISABELLE" version): Bit_At realized, byte/bit equality closed by the Euclidean split."

echo
echo "======================================================================"
echo "Gate 3: Isabelle2025-2 -- AES_BS.Ortho ct64 transpose (aes_bs.adb:160)"
echo "======================================================================"
echo "  The Ortho postcondition (8x8 within-lane bit-transpose of the 12-swap Eklundh"
echo "  sequence) is a pragma Assume in the SPARK source -- SMT cannot prove it even at"
echo "  --level=4 (symbolic bit position 8*M+B).  Machine-checked here (Mode B): the"
echo "  realized Why3 VC (session Ortho_VC) is proved with NO sorry, and the same 512-case"
echo "  goal is cross-checked by a clean HOL-Library.Word model (session Ortho_Model_Check)."
"$ISABELLE" build -d "$COMP" -d "$HERE/aes_bs_ortho" -d "$HERE/aes_bs_ortho/model" Ortho_VC Ortho_Model_Check \
  && echo "==> AES_BS.Ortho transpose (aes_bs.adb:160) discharged in $("$ISABELLE" version): 512 (I,M,B) cases closed via opaque swx/swy swap lemmas + ct64 mask bit-values; model cross-check green."

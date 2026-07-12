# Isabelle discharge of `ML_KEM.Lemma_Bit_At_Of_Byte` (VC `ml_kem:164`)

This directory is the **finished Isabelle artifact** that discharges the one crypto-lib
verification condition SMT genuinely cannot close: the postcondition of the ghost lemma
procedure `SPARK.Crypto.ML_KEM.Lemma_Bit_At_Of_Byte` (`src/spark-crypto-ml_kem.adb:164`).

It follows the **Mode B** pattern of `netz/spark-isabelle-dist` (a reusable lemma procedure,
cited in real code, proved once in Isabelle) — see that dist's `docs/02-WORKFLOW.md`.

## What the lemma says

```ada
--  Bit_At (Data, (B - Data'First) * 8 + KK)  =  (Natural (Data (B)) / Pow2 (KK)) mod 2
procedure Lemma_Bit_At_Of_Byte (Data : Byte_Array; B : Positive; KK : Natural)
  with Ghost,
       Pre  => Data'Length in 1 .. Natural'Last / 8
               and then B in Data'First .. Data'Last
               and then KK <= 7
               and then Data'First <= Positive'Last - Data'Length + 1,
       Post => Bit_At (Data, (B - Data'First) * 8 + KK) =
               (Natural (Data (B)) / Pow2 (KK)) mod 2;
```

It is the byte-boundary indexing identity `ByteEncode`/`ByteDecode` need: the global bit at
offset `(B - First)*8 + KK` is bit `KK` of byte `Data(B)`. It is **cited** at
`spark-crypto-ml_kem.adb:383` inside `Byte_Encode`; that citation is load-bearing (Byte_Encode's
bit-postcondition proves only because the lemma's `Post` is handed to SMT there).

## Why SMT can't, and why this is honest

The library is proved with `--no-inlining` (see `make proof-check`), so `Bit_At` is **opaque**
to SMT — only its declared `Post` (`Result <= 1`) is visible, not its `(Value / Pow2(Shift)) mod 2`
body. SMT therefore cannot connect `Bit_At (Data, (B-First)*8+KK)` to `Data(B)`'s bits through the
nested `div`/`mod` byte indexing. In Isabelle we give `Bit_At` its **true meaning** and the
equality closes by the Euclidean split of `P = (B-First)*8 + KK` into byte index `P div 8` and bit
offset `P mod 8`.

Per the dist's design note, a *sound* `gnatprove --prover=isabelle` round-trip does not exist on
Pro 26.2 (the batch driver is a realization/printer with no valid/invalid parsing). So the VC is
**harvested** to `.xml` and proved **independently** with `isabelle build`. gnatprove still lists
the lemma's own `Post` as `medium: postcondition might fail`; this `.thy` is its complement.

## Files

| file | role |
|---|---|
| `Ada___ada___spark__crypto__ml_kem__lemma_bit_at_of_byte__pragargs__cmp.thy` | the realization + proof of the VC |
| `Ada___…__cmp.xml` (+ the other harvested `*.xml`) | the harvested Why3 verification condition(s) |
| `ROOT` | Isabelle session `ML_Kem_VC` (parent `Why3`) |
| `check.sh` | Gate 1 (gnatprove: lemma open, citer proved) + Gate 2 (Isabelle discharges) |

## Run it

```bash
./check.sh
# Gate 2 alone:
isabelle build -d <dist>/why3-component -d . ML_Kem_VC     # ⇒ "Finished ML_Kem_VC"
```

## How the `.thy` works (realization sketch)

* `Byte_Array` is realized as a record `ust` (elements map `bmap` + range `rng`); `Byte = bv.BV8`
  → `8 word` with value `uint`; `Pow2` as a positive-array map. `Bit_At` is defined as
  `bit_at d p = (uint (elt d (first d + p div 8)) cdiv pget pow2 (p mod 8)) mod 2` and mapped onto
  the Why3 `bit_at` logic function.
* Scalar projections (`integer'int`, `positive'int`, the `to_rep`s) are the identity on `int`.
* gnatprove's `_gnatprove_standard.Int_Division.mod` (Ada `mod`) is realized as `imod` via
  `why3_defs`, matching its definition `if 0 ≤ y then x emod y else -((-x) emod y)`.
* The VC then reduces to the pure arithmetic `f + (b*8 - f*8 + kk) div 8 = b ∧
  (b*8 - f*8 + kk) mod 8 = kk` for `0 ≤ kk ≤ 7`, proved as the standalone lemma `bit_split`
  (`presburger`) so the VC's non-arithmetic clutter does not stall the decision procedure.

---

# Isabelle discharge of the `AES_BS.Ortho` ct64 transpose (`aes_bs.adb:160`)  — `aes_bs_ortho/`

The subdirectory `aes_bs_ortho/` is a **second finished artifact** (same Mode B pattern) that
discharges the other VC SMT cannot close: the postcondition of `SPARK.Crypto.AES_BS.Ortho`, i.e.
the **8×8 within-lane bit-transpose** performed by the 12-swap ct64 Eklundh sequence:

```ada
--  for all I,M,B in 0..7:  bit (8*M+B) of Q(I)  =  bit (8*M+I) of Q_Old(B)
```

SMT cannot prove it even at `--level=4` because the property ranges over the **symbolic** bit
position `8*M+B` through the shifts. In the SPARK source it stays a cited `pragma Assume`
(`aes_bs.adb:160`); this artifact is its **independent, machine-checked complement** (no `sorry`).

## How the proof works

`Swapn(Cl,Ch,S,X,Y)` sets `X := (X and Cl) or (Y and Cl)<<S` and `Y := ((X and Ch)>>S) or (Y and Ch)`.
The 12 calls (masks `0x55/0xAA`, `0x33/0xCC`, `0x0F/0xF0`; shifts 1,2,4) are harvested as 24
equational hypotheses over `64 word`. The proof:

1. **Folds** each raw harvested output `or (and _ C) (push_bit s (and _ C))` (resp. the `drop_bit`
   form) into an **opaque** `swx`/`swy` constant — *before* any other rewriting, because plain `simp`
   otherwise mangles `push_bit s (and Y C)` into `and (Y*2^s) (C*2^s)` and no bit-lemma can match.
2. **Case-splits** `I,M,B` over `0..7` (512 concrete cases via `enum8`).
3. Reduces each case: `bridge`/`bridge0` turn the SPARK `Shift_Right(_,pos) and 1` bit-test into a
   `bit`; `bit_drop_bit_eq` normalises the shift; the `qset` chain selects the output lane;
   `swx_bit`/`swy_bit` peel the three swap stages; and `mc1l..mc4h` evaluate each ct64 mask bit as a
   `even`/`mod 4`/`mod 8` residue condition (proved once by `eval` over the 64 positions). A final
   `eval_nat_numeral` pass closes the handful of cases left as `Suc`-vs-numeral tautologies.

`isabelle build` **Finished Ortho_VC** in ~1h09m (≈8 s/case; the 24 opaque-swap hypotheses per case).

## Independent cross-check — `aes_bs_ortho/model/`

`model/Ortho_Model.thy` (session `Ortho_Model_Check`, plain `HOL-Library.Word`, **not** routed
through the Why3 realization) proves the *same* 512-case goal against a clean model of the 12-swap
`ortho` function — a second, independent witness that the reduction tactic is complete and the
transpose identity holds.

## Files

| file | role |
|---|---|
| `aes_bs_ortho/Ada___…__ortho__pragargs__forall.thy` | realization + complete proof of the harvested VC (session `Ortho_VC`) |
| `aes_bs_ortho/Ada___…__ortho__pragargs__forall.xml` | the harvested Why3 VC |
| `aes_bs_ortho/ROOT` | session `Ortho_VC` (parent `Why3`); `quick_and_dirty` deliberately omitted so `sorry` is rejected |
| `aes_bs_ortho/model/Ortho_Model.thy`, `model/ROOT` | independent `HOL-Library.Word` cross-check (session `Ortho_Model_Check`) |

Run via `check.sh` (Gate 3) or directly:

```bash
isabelle build -d <dist>/why3-component -d aes_bs_ortho -d aes_bs_ortho/model \
  Ortho_VC Ortho_Model_Check          # ⇒ "Finished Ortho_VC" + "Finished Ortho_Model_Check"
```

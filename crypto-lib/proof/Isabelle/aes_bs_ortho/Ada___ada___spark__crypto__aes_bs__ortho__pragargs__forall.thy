theory Ada___ada___spark__crypto__aes_bs__ortho__pragargs__forall
imports Why3.Why3_BV Why3.Why3_Bool Why3.Why3_Map Why3.Why3_Real
begin
\<comment> \<open>Why3_BV (NOT the base Why3.Why3) is imported so bv.BV64's ops (bw_and, bw_or, lsr_bv,
   lsl_bv, of_int, nth_bv) are REALIZED as HOL word operations rather than left as opaque
   axioms -- essential for the bit-level discharge.  Why3_BV supplies bv.BV64.t = 64 word,
   t'int = uint, and word64; Why3_Bool/Why3_Map cover the VC's bool + array (map) theories.
   (Why3.Why3 is avoided because it re-opens bv/Pow2int, which would clash with Why3_BV.)\<close>

text \<open>
  Realization of AES_BS.Ortho's postcondition: the 12-swap ct64 Eklundh sequence performs
  the 8x8 bit-transpose within each byte-lane, i.e. output plane I, byte M, bit B = input
  plane B, byte M, bit I.  SMT cannot discharge this even at --level=4 (symbolic shift 8*M+B);
  here it is proved over 64 word by making the shift amounts concrete.

  U64 = bv.BV64 -> 64 word (bv ops pre-realized in Why3_BV).  Q8 is an array (0..7) of U64;
  Why3 represents it via the element map (int -> 64 word) with get/set = fun app / fun_upd.
\<close>

type_synonym qmap = "int \<Rightarrow> word64"             \<comment> \<open>Array__Int__..u64.map (word64 from Why3_BV)\<close>

definition qget :: "qmap \<Rightarrow> int \<Rightarrow> word64" where
  "qget m i = m i"
definition qset :: "qmap \<Rightarrow> int \<Rightarrow> word64 \<Rightarrow> qmap" where
  "qset m i v = m(i := v)"

\<comment> \<open>The ct64 orthogonalisation masks (concrete word64 literals), so their bits evaluate.\<close>
definition c1l_v :: word64 where "c1l_v =  6148914691236517205"  \<comment> \<open>0x5555555555555555\<close>
definition c1h_v :: word64 where "c1h_v = 12297829382473034410"  \<comment> \<open>0xAAAAAAAAAAAAAAAA\<close>
definition c2l_v :: word64 where "c2l_v =  3689348814741910323"  \<comment> \<open>0x3333333333333333\<close>
definition c2h_v :: word64 where "c2h_v = 14757395258967641292"  \<comment> \<open>0xCCCCCCCCCCCCCCCC\<close>
definition c4l_v :: word64 where "c4l_v =  1085102592571150095"  \<comment> \<open>0x0F0F0F0F0F0F0F0F\<close>
definition c4h_v :: word64 where "c4h_v = 17361641481138401520"  \<comment> \<open>0xF0F0F0F0F0F0F0F0\<close>

why3_types
  "Ada___ada___spark__crypto__aes_bs__u64.u64"                   = word64
  "Ada___ada___spark__crypto__aes_bs__u64.rep_type"              = word64
  "Ada___ada___spark__crypto__aes_bs__u64___rep.rep_type"        = word64
  "Array__Int__Ada___ada___spark__crypto__aes_bs__u64.component_type" = word64
  "Array__Int__Ada___ada___spark__crypto__aes_bs__u64.map"       = qmap

why3_consts
  "Ada___ada___spark__crypto__aes_bs__u64___rep.to_rep"          = id
  "Ada___ada___spark__crypto__aes_bs__u64___rep.of_rep"          = id
  "Array__Int__Ada___ada___spark__crypto__aes_bs__u64.get"       = qget
  "Array__Int__Ada___ada___spark__crypto__aes_bs__u64.set"       = qset
  "Ada___ada___spark__crypto__aes_bs__ortho__c1l.c1l"            = c1l_v
  "Ada___ada___spark__crypto__aes_bs__ortho__c1h.c1h"            = c1h_v
  "Ada___ada___spark__crypto__aes_bs__ortho__c2l.c2l"            = c2l_v
  "Ada___ada___spark__crypto__aes_bs__ortho__c2h.c2h"            = c2h_v
  "Ada___ada___spark__crypto__aes_bs__ortho__c4l.c4l"            = c4l_v
  "Ada___ada___spark__crypto__aes_bs__ortho__c4h.c4h"            = c4h_v

\<comment> \<open>Clean bounded-int enumeration, proved away from the VC's word-valued clutter that
   otherwise stalls presburger's preprocessing.\<close>
lemma enum8:
  "0 \<le> (x::int) \<Longrightarrow> x \<le> 7 \<Longrightarrow>
   x = 0 \<or> x = 1 \<or> x = 2 \<or> x = 3 \<or> x = 4 \<or> x = 5 \<or> x = 6 \<or> x = 7"
  by presburger

lemma pb64[simp]: "possible_bit TYPE(64 word) k = (k < 64)"
  by (simp add: possible_bit_def)

\<comment> \<open>The two Swapn outputs as OPAQUE constants (matching the SPARK `Swapn` body: the low output
   `X := (X and Cl) or Shift_Left(Y and Cl, S)`, the high output `Y := Shift_Right(X and Ch, S) or
   (Y and Ch)`).  Keeping them opaque is essential: plain `simp` otherwise mangles the raw
   `push_bit s (and Y C)` into `and (Y*2^s) (C*2^s)` (push_bit distributes over and), which breaks
   every bit-lemma match and makes the 24-deep o-chain blow up.  We fold the harvested o-hypotheses
   into `swx`/`swy` FIRST (`simp only: swx_def[symmetric] swy_def[symmetric]`), then reduce.\<close>
definition swx :: "nat \<Rightarrow> 64 word \<Rightarrow> 64 word \<Rightarrow> 64 word \<Rightarrow> 64 word" where
  "swx s C X Y = or (and X C) (push_bit s (and Y C))"
definition swy :: "nat \<Rightarrow> 64 word \<Rightarrow> 64 word \<Rightarrow> 64 word \<Rightarrow> 64 word" where
  "swy s C X Y = or (drop_bit s (and X C)) (and Y C)"

\<comment> \<open>Bit-value of each output, fully decomposing the `and` so the mask-bit lemmas below fire and
   the reduction stays at the BIT level (small boolean terms).\<close>
lemma swx_bit:
  "bit (swx s C X Y) k =
   ((bit X k \<and> bit C k) \<or> (s \<le> k \<and> k < 64 \<and> bit Y (k-s) \<and> bit C (k-s)))"
  by (auto simp: swx_def bit_simps)
lemma swy_bit:
  "bit (swy s C X Y) k =
   ((bit X (s+k) \<and> bit C (s+k)) \<or> (bit Y k \<and> bit C k))"
  by (auto simp: swy_def bit_simps)

\<comment> \<open>Bridge: the SPARK "Shift_Right(X,n) and 1" bit-test equals the boolean bit, so the goal's
   `and (drop_bit n X) 1` reduces to `bit X n` and the swap lemmas above can fire.\<close>
lemma bridge: "(and (drop_bit n (X::64 word)) 1) = (if bit X n then 1 else 0)"
  by (simp add: and_one_eq bit_iff_odd_drop_bit odd_iff_mod_2_eq_one even_iff_mod_2_eq_zero)
\<comment> \<open>Position-0 case: when the shift `8*M+B` (or `8*M+I`) is 0, `simp` rewrites `drop_bit 0 X` to
   `X` before `bridge` can match, leaving a bare `and X 1`; `bridge0` handles that.\<close>
lemma bridge0: "(and (X::64 word) 1) = (if bit X 0 then 1 else 0)"
  using bridge[of 0 X] by simp

\<comment> \<open>Bit-value of each ct64 mask, as a byte-periodic parity/residue condition.  Proved by
   `eval` over the 64 concrete positions (fast) + one derivation covering k>=64 (impossible_bit).
   These let `bit c?l_v k` reduce to arithmetic on k instead of a 64-deep numeral recursion.\<close>
lemma mc1l_all: "list_all (\<lambda>k. bit c1l_v k = even k) [0..<64]" by eval
lemma mc1l: "bit c1l_v k = (k < 64 \<and> even k)"
  using mc1l_all by (cases "k < 64") (auto simp: list_all_iff impossible_bit)
lemma mc1h_all: "list_all (\<lambda>k. bit c1h_v k = odd k) [0..<64]" by eval
lemma mc1h: "bit c1h_v k = (k < 64 \<and> odd k)"
  using mc1h_all by (cases "k < 64") (auto simp: list_all_iff impossible_bit)
lemma mc2l_all: "list_all (\<lambda>k. bit c2l_v k = (k mod 4 < 2)) [0..<64]" by eval
lemma mc2l: "bit c2l_v k = (k < 64 \<and> k mod 4 < 2)"
  using mc2l_all by (cases "k < 64") (auto simp: list_all_iff impossible_bit)
lemma mc2h_all: "list_all (\<lambda>k. bit c2h_v k = (2 \<le> k mod 4)) [0..<64]" by eval
lemma mc2h: "bit c2h_v k = (k < 64 \<and> 2 \<le> k mod 4)"
  using mc2h_all by (cases "k < 64") (auto simp: list_all_iff impossible_bit)
lemma mc4l_all: "list_all (\<lambda>k. bit c4l_v k = (k mod 8 < 4)) [0..<64]" by eval
lemma mc4l: "bit c4l_v k = (k < 64 \<and> k mod 8 < 4)"
  using mc4l_all by (cases "k < 64") (auto simp: list_all_iff impossible_bit)
lemma mc4h_all: "list_all (\<lambda>k. bit c4h_v k = (4 \<le> k mod 8)) [0..<64]" by eval
lemma mc4h: "bit c4h_v k = (k < 64 \<and> 4 \<le> k mod 8)"
  using mc4h_all by (cases "k < 64") (auto simp: list_all_iff impossible_bit)

why3_open "Ada___ada___spark__crypto__aes_bs__ortho__pragargs__forall.xml"

\<comment> \<open>
  COMPLETE, machine-checked proof (no `sorry`; closed by `done`).  Discharges the harvested VC for
  AES_BS.Ortho's postcondition -- the 8x8 within-lane bit-transpose of the 12-swap ct64 Eklundh
  sequence -- which SMT cannot do even at --level=4 (it ranges over the SYMBOLIC bit position 8*M+B).

  Realization: importing Why3_BV (not Why3.Why3) makes the bv ops (and/or/drop_bit/push_bit/
  word_of_int) REAL HOL word operations (the earlier bug: with plain Why3.Why3 they stayed opaque
  axioms and no tactic could ever close them).

  Proof shape (see the annotated steps below): the 24 harvested Swapn-output hypotheses are the RAW
  `or (and _ C) (push_bit s (and _ C))` / `or (drop_bit s (and _ C)) (and _ C)`; we FOLD them into the
  opaque `swx`/`swy` first (else plain `simp` mangles `push_bit s (and Y C)` into `and (Y*2^s) (C*2^s)`
  and every bit-lemma match breaks, blowing up the 24-deep chain).  Then case-split i,m,b over 0..7
  (`enum8`) into 512 concrete cases and reduce each: `bridge`/`bridge0` turn the SPARK "Shift_Right and
  1" bit-test into a `bit`, `bit_drop_bit_eq` normalises the shift, the `qset` chain selects the output
  lane, `swx_bit`/`swy_bit` peel the 3 swap stages, and `mc1l..mc4h` evaluate every ct64 mask bit --
  collapsing each case to the transpose identity.  Independently validated over all 512 cases by a
  clean HOL-Library.Word model of the same goal (Ortho_Model, session Ortho_Model_Check).

  Wall-clock: `isabelle build` Finished in ~1h09m (~8 s/case; the 24 opaque-swap hypotheses per case).
\<close>
why3_vc defqtvc
  apply (tactic \<open>cut_facts_tac (Assumption.all_prems_of \<^context>) 1\<close>)
  \<comment> \<open>Fold each harvested Swapn output (raw `or (and _ C) (push_bit s (and _ C))` / `or (drop_bit
     s (and _ C)) (and _ C)`) into the opaque `swx`/`swy` BEFORE anything else, so `simp` cannot
     mangle the `push_bit`/`and` structure.\<close>
  apply (simp only: swx_def[symmetric] swy_def[symmetric])
  apply (subgoal_tac "i = 0 \<or> i = 1 \<or> i = 2 \<or> i = 3 \<or> i = 4 \<or> i = 5 \<or> i = 6 \<or> i = 7")
   prefer 2 apply (rule enum8; assumption)
  apply (subgoal_tac "m = 0 \<or> m = 1 \<or> m = 2 \<or> m = 3 \<or> m = 4 \<or> m = 5 \<or> m = 6 \<or> m = 7")
   prefer 2 apply (rule enum8; assumption)
  apply (subgoal_tac "b = 0 \<or> b = 1 \<or> b = 2 \<or> b = 3 \<or> b = 4 \<or> b = 5 \<or> b = 6 \<or> b = 7")
   prefer 2 apply (rule enum8; assumption)
  apply (elim disjE)
  \<comment> \<open>512 concrete (i,m,b) cases.  Each: `bridge` turns the SPARK bit-test into a `bit`, the
     `unat (word_of_int _)` shift reduces to a concrete position, the `qset` chain (concrete i)
     selects the right output lane, `swx_bit`/`swy_bit` peel the 3 swap stages, and the mask
     lemmas evaluate every mask bit -- collapsing each case to the transpose identity.\<close>
  apply (simp_all add: bridge bridge0 bit_drop_bit_eq qget_def qset_def fun_upd_apply id_def swx_bit swy_bit mc1l mc1h mc2l mc2h mc4l mc4h)
  \<comment> \<open>A few cases reduce both sides to the same bit but leave the position in `Suc`-vs-numeral form
     (e.g. `Suc (Suc (Suc 0))` vs `3`); `eval_nat_numeral` normalises and closes those tautologies.\<close>
  apply (simp_all add: eval_nat_numeral)
  done

why3_end
end

theory Ortho_Model
  imports "HOL-Library.Word"
begin

text \<open>Standalone machine-checked model of the AES-BS Eklundh ct64 transpose (SPARK AES_BS.Ortho),
  reproducing the harvested VC goal shape exactly (the SPARK "Shift_Right(x,pos) and 1" bit-test
  as "and (drop_bit (unat (word_of_int pos)) x) 1").  Used to validate that the per-case
  reduction tactic closes ALL 512 (i,m,b) cases BEFORE running the expensive real-VC build.\<close>

definition C1L::"64 word" where "C1L = 6148914691236517205"   \<comment> \<open>0x5555...\<close>
definition C1H::"64 word" where "C1H = 12297829382473034410"  \<comment> \<open>0xAAAA...\<close>
definition C2L::"64 word" where "C2L = 3689348814741910323"   \<comment> \<open>0x3333...\<close>
definition C2H::"64 word" where "C2H = 14757395258967641292"  \<comment> \<open>0xCCCC...\<close>
definition C4L::"64 word" where "C4L = 1085102592571150095"   \<comment> \<open>0x0F0F...\<close>
definition C4H::"64 word" where "C4H = 17361641481138401520"  \<comment> \<open>0xF0F0...\<close>

definition swx :: "nat \<Rightarrow> 64 word \<Rightarrow> 64 word \<Rightarrow> 64 word \<Rightarrow> 64 word" where
  "swx s C X Y = or (and X C) (push_bit s (and Y C))"
definition swy :: "nat \<Rightarrow> 64 word \<Rightarrow> 64 word \<Rightarrow> 64 word \<Rightarrow> 64 word" where
  "swy s C X Y = or (drop_bit s (and X C)) (and Y C)"

lemma swx_bit:
  "bit (swx s C X Y) k = ((bit X k \<and> bit C k) \<or> (s \<le> k \<and> k < 64 \<and> bit Y (k-s) \<and> bit C (k-s)))"
  by (auto simp: swx_def bit_simps)
lemma swy_bit:
  "bit (swy s C X Y) k = ((bit X (s+k) \<and> bit C (s+k)) \<or> (bit Y k \<and> bit C k))"
  by (auto simp: swy_def bit_simps)

lemma mC1L_all: "list_all (\<lambda>k. bit C1L k = even k) [0..<64]" by eval
lemma mC1L: "bit C1L k = (k < 64 \<and> even k)" using mC1L_all by (cases "k<64") (auto simp: list_all_iff impossible_bit)
lemma mC1H_all: "list_all (\<lambda>k. bit C1H k = odd k) [0..<64]" by eval
lemma mC1H: "bit C1H k = (k < 64 \<and> odd k)" using mC1H_all by (cases "k<64") (auto simp: list_all_iff impossible_bit)
lemma mC2L_all: "list_all (\<lambda>k. bit C2L k = (k mod 4 < 2)) [0..<64]" by eval
lemma mC2L: "bit C2L k = (k < 64 \<and> k mod 4 < 2)" using mC2L_all by (cases "k<64") (auto simp: list_all_iff impossible_bit)
lemma mC2H_all: "list_all (\<lambda>k. bit C2H k = (2 \<le> k mod 4)) [0..<64]" by eval
lemma mC2H: "bit C2H k = (k < 64 \<and> 2 \<le> k mod 4)" using mC2H_all by (cases "k<64") (auto simp: list_all_iff impossible_bit)
lemma mC4L_all: "list_all (\<lambda>k. bit C4L k = (k mod 8 < 4)) [0..<64]" by eval
lemma mC4L: "bit C4L k = (k < 64 \<and> k mod 8 < 4)" using mC4L_all by (cases "k<64") (auto simp: list_all_iff impossible_bit)
lemma mC4H_all: "list_all (\<lambda>k. bit C4H k = (4 \<le> k mod 8)) [0..<64]" by eval
lemma mC4H: "bit C4H k = (k < 64 \<and> 4 \<le> k mod 8)" using mC4H_all by (cases "k<64") (auto simp: list_all_iff impossible_bit)

lemma bridge: "and (drop_bit n (X::64 word)) 1 = (if bit X n then 1 else 0)"
  by (simp add: and_one_eq bit_iff_odd_drop_bit odd_iff_mod_2_eq_one even_iff_mod_2_eq_zero)
lemma bridge0: "and (X::64 word) 1 = (if bit X 0 then 1 else 0)"
  using bridge[of 0 X] by simp

definition swp :: "nat \<Rightarrow> 64 word \<Rightarrow> 64 word \<Rightarrow> (int \<Rightarrow> 64 word) \<Rightarrow> int \<Rightarrow> int \<Rightarrow> (int \<Rightarrow> 64 word)" where
  "swp s Cl Ch f a b = f(a := swx s Cl (f a) (f b), b := swy s Ch (f a) (f b))"

definition ortho :: "(int \<Rightarrow> 64 word) \<Rightarrow> (int \<Rightarrow> 64 word)" where
  "ortho f =
     swp 4 C4L C4H (swp 4 C4L C4H (swp 4 C4L C4H (swp 4 C4L C4H
     (swp 2 C2L C2H (swp 2 C2L C2H (swp 2 C2L C2H (swp 2 C2L C2H
     (swp 1 C1L C1H (swp 1 C1L C1H (swp 1 C1L C1H (swp 1 C1L C1H f 0 1) 2 3) 4 5) 6 7)
      0 2) 1 3) 4 6) 5 7)
      0 4) 1 5) 2 6) 3 7"

lemma enum8i:
  "0 \<le> (x::int) \<Longrightarrow> x \<le> 7 \<Longrightarrow> x = 0 \<or> x = 1 \<or> x = 2 \<or> x = 3 \<or> x = 4 \<or> x = 5 \<or> x = 6 \<or> x = 7"
  by presburger

theorem ortho_transpose:
  assumes "0 \<le> i" "i \<le> 7" "0 \<le> m" "m \<le> 7" "0 \<le> b" "b \<le> 7"
  shows "and (drop_bit (unat (word_of_int (8*m+b) :: 64 word)) (ortho r i)) 1
       = and (drop_bit (unat (word_of_int (8*m+i) :: 64 word)) (r b)) 1"
  using assms
  apply (subgoal_tac "i = 0 \<or> i = 1 \<or> i = 2 \<or> i = 3 \<or> i = 4 \<or> i = 5 \<or> i = 6 \<or> i = 7")
   prefer 2 apply (rule enum8i; assumption)
  apply (subgoal_tac "m = 0 \<or> m = 1 \<or> m = 2 \<or> m = 3 \<or> m = 4 \<or> m = 5 \<or> m = 6 \<or> m = 7")
   prefer 2 apply (rule enum8i; assumption)
  apply (subgoal_tac "b = 0 \<or> b = 1 \<or> b = 2 \<or> b = 3 \<or> b = 4 \<or> b = 5 \<or> b = 6 \<or> b = 7")
   prefer 2 apply (rule enum8i; assumption)
  apply (elim disjE)
  apply (simp_all add: ortho_def swp_def fun_upd_apply bridge bridge0 bit_drop_bit_eq swx_bit swy_bit mC1L mC1H mC2L mC2H mC4L mC4H)
  \<comment> \<open>A handful of cases reduce both sides to the same bit but leave the position in `Suc`-vs-numeral
     form (e.g. `Suc (Suc (Suc 0))` vs `3`); `eval_nat_numeral` normalises and closes those tautologies.\<close>
  apply (simp_all add: eval_nat_numeral)
  done

end

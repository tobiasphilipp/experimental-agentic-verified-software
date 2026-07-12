theory Ada___ada___spark__crypto__ml_kem__lemma_bit_at_of_byte__pragargs__cmp
imports Why3.Why3 "HOL-Library.Word"
begin

text \<open>
  Mode A realization of ML_KEM.Lemma_Bit_At_Of_Byte.  Under --no-inlining gnatprove keeps
  Bit_At opaque (only Post <=1), so SMT cannot see its value; here Bit_At gets its true meaning
  and the equality closes by the Euclidean split of the global bit position P=(B-First)*8+KK
  into byte index (P div 8) and bit offset (P mod 8).

  SPARK encoding realized: Byte_Array us_t (altname __t) = us_tqtmk elts rt, rt = tqtmk first
  last; Byte = bv.BV8 -> 8 word (value uint); Pow2 a positive-array map.  to_array/first/to_rep
  are Why3 *definitions* (unfold, via elts=u_elts / rec__first=r_first).
\<close>

type_synonym byte = "8 word"

typedecl bmap                                       \<comment> \<open>Array__Int__..byte.map\<close>
typedecl pmap                                       \<comment> \<open>Pow2 table map\<close>
datatype rng = mk_rng (r_first: int) (r_last: int)  \<comment> \<open>byte_array.t\<close>
datatype ust = mk_ust (u_elts: bmap) (u_rt: rng)    \<comment> \<open>byte_array.__t\<close>

consts b_get :: "bmap \<Rightarrow> int \<Rightarrow> byte"       \<comment> \<open>get\<close>
consts pget  :: "pmap \<Rightarrow> int \<Rightarrow> int"        \<comment> \<open>get1 (Pow2 value)\<close>
consts pow2m :: pmap                                \<comment> \<open>Pow2 table\<close>

definition bit_at :: "ust \<Rightarrow> int \<Rightarrow> int" where
  "bit_at d p =
     (uint (b_get (u_elts d) (r_first (u_rt d) + p div 8)) cdiv pget pow2m (p mod 8)) mod 2"

\<comment> \<open>gnatprove's _gnatprove_standard.Int_Division.mod (Ada 'mod'): for y>=0 it is the
   Isabelle mod, else it flips sign.  A distinct constant from HOL's mod, so we realize
   it explicitly rather than let the tool auto-define a clashing 'mod'.\<close>
definition imod :: "int \<Rightarrow> int \<Rightarrow> int" where
  "imod x y = (if 0 \<le> y then x emod y else - ((- x) emod y))"

\<comment> \<open>The pure Euclidean-split identity behind the lemma: the global bit position
   (b-f)*8+kk (0<=kk<=7) has byte index b and bit offset kk.  Proved clean, away
   from the VC's non-arithmetic clutter that stalls presburger in context.\<close>
lemma bit_split:
  fixes b f kk :: int
  assumes "0 \<le> kk" and "kk \<le> 7"
  shows "f + (b * 8 - f * 8 + kk) div 8 = b \<and> (b * 8 - f * 8 + kk) mod 8 = kk"
  using assms by presburger

why3_types
  "Ada___spark__crypto__byte_array.__t"           = ust
  "Ada___spark__crypto__byte_array.t"             = rng
  "Array__Int__Ada___spark__crypto__byte.map"     = bmap
  "Array__Int__Standard__positive.map"            = pmap
  "bv.BV8.t"                                      = byte
  "Ada___spark__crypto__byte.byte"                = byte
  "Ada___spark__crypto__byte___rep.rep_type"      = byte
  "Standard__integer.integer"                     = int
  "Standard__positive.positive"                   = int

why3_consts
  "Ada___spark__crypto__byte_array.__t'mk"                        = mk_ust
  "Ada___spark__crypto__byte_array.elts"                          = u_elts
  "Ada___spark__crypto__byte_array.rt"                            = u_rt
  "Ada___spark__crypto__byte_array.t'mk"                          = mk_rng
  "Ada___spark__crypto__byte_array.rec__first"                    = r_first
  "Ada___spark__crypto__byte_array.rec__last"                     = r_last
  "Array__Int__Ada___spark__crypto__byte.get"                     = b_get
  "Array__Int__Standard__positive.get"                            = pget
  "Ada___spark__crypto__byte___rep.to_rep"                        = id
  "Ada___spark__crypto__byte___rep.to_int"                        = uint
  "bv.BV8.t'int"                                                  = uint
  "Standard__integer.integer'int"                                = id
  "Standard__integer___rep.to_rep"                                = id
  "Standard__natural___rep.to_rep"                                = id
  "Standard__positive.positive'int"                               = id
  "Standard__positive___rep.to_rep"                               = id
  "Ada___ada___spark__crypto__ml_kem__pow2.pow2"                  = pow2m
  "Ada___ada___spark__crypto__ml_kem__bit_at___logic_fun.bit_at"  = bit_at

why3_defs
  "_gnatprove_standard.Int_Division.mod" = imod_def

why3_open "Ada___ada___spark__crypto__ml_kem__lemma_bit_at_of_byte__pragargs__cmp.xml"

why3_vc defqtvc
  apply (tactic \<open>cut_facts_tac (Assumption.all_prems_of \<^context>) 1\<close>)
  apply (simp add: bit_at_def to_array_def first_def to_rep_def to_rep1_def)
  apply (subgoal_tac
     "r_first (u_rt data) + (b * 8 - r_first (u_rt data) * 8 + kk) div 8 = b \<and>
      (b * 8 - r_first (u_rt data) * 8 + kk) mod 8 = kk")
   apply (erule conjE, simp add: imod_def emod_def)
  apply (subgoal_tac "0 \<le> kk")
   apply (rule bit_split; simp)
  apply (simp add: in_range2_def)
  done

why3_end
end

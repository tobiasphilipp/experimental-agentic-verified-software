(* A starting-point theory. Rename the file and the `theory` name to match
   (Isabelle requires: file My_Theory.thy  <->  theory My_Theory).
   Theory names are Camel_Underscore_Case; the file name must match exactly.     *)

theory My_Theory
  imports
    Main
    (* "HOL-Library.Multiset"      (* pull in extra library theories as needed *) *)
begin

section \<open>Definitions\<close>

text \<open>Prefer total functions and tight types. Use `datatype` for data,
  `fun`/`primrec` for recursion (structural = `primrec`), `definition` for
  non-recursive constants, `inductive` for relations. See references/formalization.md.\<close>

(* datatype 'a mytype = ... *)
(* fun f :: "'a mytype => nat" where ... *)


section \<open>Lemmas\<close>

text \<open>Sanity-check doubtful conjectures with `quickcheck` / `nitpick` FIRST,
  search with `find_theorems`, then prove. Write non-trivial proofs as
  structured Isar (see references/proof_style.md, maintainable_proofs.md).\<close>

lemma example:
  "True"
  by simp

(*  Structured-proof skeleton to copy:

lemma my_lemma:
  assumes "P x"
  shows   "Q x"
proof -
  have "R x" using assms by simp
  then show ?thesis by (auto simp: some_named_lemma)
qed

Induction skeleton:

lemma by_induction: "P (xs :: 'a list)"
proof (induction xs)
  case Nil
  then show ?case by simp
next
  case (Cons a xs)
  then show ?case by simp
qed
*)

end

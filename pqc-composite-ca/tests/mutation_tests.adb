with Certificates_Test_Support; use Certificates_Test_Support;
--  Deliberately-broken certificates (built with Cert_Mutate) must be rejected
--  by the verifier with the expected reason.  This both tests the mutation
--  utility and confirms the negative paths.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.Chain;        use SPARK.Certificates.Chain;
with Cert_Mutate;               use Cert_Mutate;

package body Mutation_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;

   NB  : constant String := "250101000000Z";
   NA  : constant String := "350101000000Z";
   Now : constant Chain.Time_String := "300101000000Z";

   CA_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, others => False), others => <>);
   Leaf_Spec : constant I.Cert_Spec :=
     (Has_Key_Usage => True, Usage => (Digital_Signature => True, others => False),
      others => <>);

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Mutations (T : in out Fixture) is
      pragma Unreferenced (T);
      PKr, PKl : Byte_Array (1 .. CS.Composite_PK_Len);
      SKr, SKl : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ESr, ESl : Byte_Array (1 .. CS.Ed_Seed_Len);
      Rb, Lb   : Builder;
      Ok       : Boolean;
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#C1#), PKr, SKr, ESr);
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#C2#), PKl, SKl, ESl);
      I.Self_Sign (SKr, ESr, "Root CA", PKr, NB, NA, CA_Spec, Rb, Ok);
      I.Issue (SKr, ESr, "Root CA", "Leaf", PKl, NB, NA, Leaf_Spec, "", Lb, Ok);

      declare
         Root : constant Byte_Array := To_Bytes (Rb);
         Leaf : constant Byte_Array := To_Bytes (Lb);
      begin
         --  Sanity: the unmodified chain is valid.
         Assert (Verify_Link (Leaf, Root, Now) = Valid, "good leaf verifies");

         --  Corrupted signature / public key -> Bad_Signature.
         Assert (Verify_Link (Flip (Leaf, Signature), Root, Now) = Bad_Signature,
                 "flipped signature rejected");
         Assert (Verify_Link (Flip (Leaf, Public_Key), Root, Now) = Bad_Signature,
                 "flipped public key rejected");
         Assert (Verify_Link (Flip (Leaf, TBS_Serial), Root, Now) = Bad_Signature,
                 "flipped serial (TBS) rejected");

         --  Corrupted issuer name -> linkage breaks first.
         Assert (Verify_Link (Flip (Leaf, Issuer_Name), Root, Now) = Broken_Chain,
                 "flipped issuer name rejected as broken chain");

         --  Validity window mutations.
         Assert (Verify_Link (Set_Not_After (Leaf, "200101000000Z"), Root, Now) = Expired,
                 "back-dated notAfter rejected as expired");
         Assert (Verify_Link (Set_Not_Before (Leaf, "350101000000Z"), Root, Now)
                   = Not_Yet_Valid,
                 "forward-dated notBefore rejected as not-yet-valid");

         --  Corrupting the root's own self-signature.
         Assert (Verify_Self_Signed (Flip (Root, Signature), Now) = Bad_Signature,
                 "root with corrupted self-signature rejected");
      end;
   end Test_Mutations;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Mutate: broken certs are rejected", Test_Mutations'Access));
      return S;
   end Suite;

end Mutation_Tests;

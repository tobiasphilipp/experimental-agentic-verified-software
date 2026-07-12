with Certificates_Test_Support; use Certificates_Test_Support;
--  Certification-path discovery + trust-anchor management: given an unordered
--  pool of intermediates (with decoys) and a trust store, Verify_To_Anchor must
--  find and validate the leaf -> intermediate -> trusted-root path, and reject
--  when the bridge is missing or the anchor is untrusted.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.Path;

package body Path_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;
   package P  renames SPARK.Certificates.Path;

   NB : constant String := "250101000000Z";
   NA : constant String := "350101000000Z";
   Now : constant String := "300101000000Z";

   CA_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Path_Len_Present => True, Path_Len => 2,
      Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, others => False), others => <>);
   Leaf_Spec : constant I.Cert_Spec :=
     (Has_Key_Usage => True, Usage => (Digital_Signature => True, others => False),
      others => <>);

   procedure Mk (Seed : Byte_Array; PK, SK, ES : out Byte_Array) is
   begin
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, ES);
   end Mk;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Path (T : in out Fixture) is
      pragma Unreferenced (T);
      PKr, PKi, PKl, PKd : Byte_Array (1 .. CS.Composite_PK_Len);
      SKr, SKi, SKl, SKd : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ESr, ESi, ESl, ESd : Byte_Array (1 .. CS.Ed_Seed_Len);
      Rb, Ib, Lb, Db, ODb : Builder;
      Ok : Boolean;
   begin
      Mk ((1 .. 32 => 16#11#), PKr, SKr, ESr);
      Mk ((1 .. 32 => 16#22#), PKi, SKi, ESi);
      Mk ((1 .. 32 => 16#33#), PKl, SKl, ESl);
      Mk ((1 .. 32 => 16#44#), PKd, SKd, ESd);

      I.Self_Sign (SKr, ESr, "Root CA", PKr, NB, NA, CA_Spec, Rb, Ok);
      I.Issue (SKr, ESr, "Root CA", "Issuing CA", PKi, NB, NA, CA_Spec, "", Ib, Ok);
      I.Issue (SKi, ESi, "Issuing CA", "leaf", PKl, NB, NA, Leaf_Spec, "", Lb, Ok);
      --  Unrelated decoy root + its own intermediate (noise in the pools).
      I.Self_Sign (SKd, ESd, "Decoy CA", PKd, NB, NA, CA_Spec, Db, Ok);
      I.Issue (SKd, ESd, "Decoy CA", "Decoy Sub", PKd, NB, NA, CA_Spec, "", ODb, Ok);

      declare
         Root  : constant Byte_Array := To_Bytes (Rb);
         Inter : constant Byte_Array := To_Bytes (Ib);
         Leaf  : constant Byte_Array := To_Bytes (Lb);
         Decoy : constant Byte_Array := To_Bytes (Db);
         OInt  : constant Byte_Array := To_Bytes (ODb);
         Inters, Anchors, Empty, Bad_Anchor : P.Cert_Store := P.Empty_Store;
         B : Boolean;
      begin
         --  Pool holds the real intermediate plus decoys, in mixed order.
         P.Add (Inters, OInt,  B);
         P.Add (Inters, Inter, B);
         P.Add (Anchors, Root, B);
         P.Add (Bad_Anchor, Decoy, B);

         Assert (P.Verify_To_Anchor (Leaf, Inters, Anchors, Now) = Valid,
                 "discovers leaf -> intermediate -> trusted root among decoys");
         Assert (P.Verify_To_Anchor (Leaf, Empty, Anchors, Now) = Broken_Chain,
                 "no intermediate to bridge => Broken_Chain");
         Assert (P.Verify_To_Anchor (Leaf, Inters, Bad_Anchor, Now) = Broken_Chain,
                 "untrusted anchor => Broken_Chain");
         Assert (P.Verify_To_Anchor (Leaf, Inters, Empty, Now) = Broken_Chain,
                 "empty trust store => Broken_Chain");
      end;
   end Test_Path;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Path: discovery + trust anchors", Test_Path'Access));
      return S;
   end Suite;

end Path_Tests;

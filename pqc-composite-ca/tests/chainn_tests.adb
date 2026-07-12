with Certificates_Test_Support; use Certificates_Test_Support;
--  Arbitrary-length chain verification: a 4-certificate chain
--  (root -> intermediate 1 -> intermediate 2 -> leaf) verifies, and a root
--  whose pathLenConstraint is too small for that depth is rejected.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.Chain;        use SPARK.Certificates.Chain;

package body ChainN_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;

   NB  : constant String := "250101000000Z";
   NA  : constant String := "350101000000Z";
   Now : constant Chain.Time_String := "300101000000Z";

   Leaf_Spec : constant I.Cert_Spec :=
     (Has_Key_Usage => True, Usage => (Digital_Signature => True, others => False),
      others => <>);

   procedure Mk
     (Seed : Byte_Array; PK : out Byte_Array; SK : out Byte_Array; ES : out Byte_Array) is
   begin
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, ES);
   end Mk;

   --  Build the 4-cert chain with the given CA spec for all CA certs; return the
   --  leaf..root array.
   procedure Build
     (CA : I.Cert_Spec; Certs : out Chain_Array; Ok_All : out Boolean)
   is
      PKr, PK1, PK2, PKl : Byte_Array (1 .. CS.Composite_PK_Len);
      SKr, SK1, SK2, SKl : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ESr, ES1, ES2, ESl : Byte_Array (1 .. CS.Ed_Seed_Len);
      Rb, B1, B2, Lb     : Builder;
      O1, O2, O3, O4     : Boolean;
   begin
      Mk ((1 .. 32 => 16#A1#), PKr, SKr, ESr);
      Mk ((1 .. 32 => 16#A2#), PK1, SK1, ES1);
      Mk ((1 .. 32 => 16#A3#), PK2, SK2, ES2);
      Mk ((1 .. 32 => 16#A4#), PKl, SKl, ESl);

      I.Self_Sign (SKr, ESr, "Root CA", PKr, NB, NA, CA, Rb, O1);
      I.Issue (SKr, ESr, "Root CA", "Intermediate 1", PK1, NB, NA, CA, "", B1, O2);
      I.Issue (SK1, ES1, "Intermediate 1", "Intermediate 2", PK2, NB, NA, CA, "", B2, O3);
      I.Issue (SK2, ES2, "Intermediate 2", "Leaf", PKl, NB, NA, Leaf_Spec, "", Lb, O4);
      Ok_All := O1 and O2 and O3 and O4;

      Certs (1) := To_Cert (To_Bytes (Lb));   --  leaf
      Certs (2) := To_Cert (To_Bytes (B2));   --  intermediate 2
      Certs (3) := To_Cert (To_Bytes (B1));   --  intermediate 1
      Certs (4) := To_Cert (To_Bytes (Rb));   --  root
   end Build;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Four (T : in out Fixture) is
      pragma Unreferenced (T);
      Certs : Chain_Array (1 .. 4);
      Ok    : Boolean;
      --  CA with no pathLen restriction.
      CA : constant I.Cert_Spec :=
        (Is_CA => True, Has_Key_Usage => True,
         Usage => (Key_Cert_Sign => True, others => False), others => <>);
   begin
      Build (CA, Certs, Ok);
      Assert (Ok, "all four certificates issued");
      Assert (Verify_Chain (Certs, Now) = Valid, "4-certificate chain verifies");
   end Test_Four;

   procedure Test_Path_Len_Depth (T : in out Fixture) is
      pragma Unreferenced (T);
      Certs : Chain_Array (1 .. 4);
      Ok    : Boolean;
      --  pathLen = 1 is too small: the root sits above two intermediate CAs.
      CA1 : constant I.Cert_Spec :=
        (Is_CA => True, Path_Len_Present => True, Path_Len => 1,
         Has_Key_Usage => True,
         Usage => (Key_Cert_Sign => True, others => False), others => <>);
   begin
      Build (CA1, Certs, Ok);
      Assert (Ok, "certificates issued");
      Assert (Verify_Chain (Certs, Now) = Path_Len_Exceeded,
              "pathLenConstraint too small for chain depth rejected");
   end Test_Path_Len_Depth;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("ChainN: 4-certificate chain", Test_Four'Access));
      S.Add_Test (Caller.Create ("ChainN: pathLen vs depth", Test_Path_Len_Depth'Access));
      return S;
   end Suite;

end ChainN_Tests;

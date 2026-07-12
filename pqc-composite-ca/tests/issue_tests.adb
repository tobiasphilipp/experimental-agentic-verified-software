with Certificates_Test_Support; use Certificates_Test_Support;
--  End-to-end issuance: build a real composite-signed chain entirely via the
--  proven Keys + Issue API, then verify it with Chain.Verify_Chain3.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;
with SPARK.Certificates.Chain;
with SPARK.Certificates.X509;

package body Issue_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;

   NB : constant String := "250101000000Z";
   NA : constant String := "350101000000Z";

   CA_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Path_Len_Present => True, Path_Len => 1,
      Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, CRL_Sign => True, others => False),
      others => <>);
   Leaf_Spec : constant I.Cert_Spec :=
     (Has_Key_Usage => True, Usage => (Digital_Signature => True, others => False),
      Has_EKU => True, EKU => (Server_Auth => True, others => False),
      others => <>);

   procedure Mk
     (Seed : Byte_Array; PK : out Byte_Array; SK : out Byte_Array; ES : out Byte_Array) is
   begin
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, ES);
   end Mk;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Issue_Chain (T : in out Fixture) is
      pragma Unreferenced (T);
      PKr, PKi, PKl : Byte_Array (1 .. CS.Composite_PK_Len);
      SKr, SKi, SKl : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ESr, ESi, ESl : Byte_Array (1 .. CS.Ed_Seed_Len);
      Root_B, Inter_B, Leaf_B : SPARK.Certificates.Writer.Builder;
      Ok : Boolean;
   begin
      Mk ((1 .. 32 => 16#11#), PKr, SKr, ESr);
      Mk ((1 .. 32 => 16#22#), PKi, SKi, ESi);
      Mk ((1 .. 32 => 16#33#), PKl, SKl, ESl);

      I.Self_Sign (SKr, ESr, "Root CA", PKr, NB, NA, CA_Spec, Root_B, Ok);
      Assert (Ok, "root self-signed");
      I.Issue (SKr, ESr, "Root CA", "Intermediate CA", PKi, NB, NA, CA_Spec, "", Inter_B, Ok);
      Assert (Ok, "intermediate issued");
      I.Issue (SKi, ESi, "Intermediate CA", "Leaf", PKl, NB, NA, Leaf_Spec,
               "leaf.example.com", Leaf_B, Ok);
      Assert (Ok, "leaf issued");

      declare
         use SPARK.Certificates.Writer;
         Root  : constant Byte_Array := To_Bytes (Root_B);
         Inter : constant Byte_Array := To_Bytes (Inter_B);
         Leaf  : constant Byte_Array := To_Bytes (Leaf_B);
      begin
         Assert (SPARK.Certificates.Chain.Verify_Chain3
                   (Leaf, Inter, Root, "300101000000Z") = Valid,
                 "issued chain verifies");
      end;
   end Test_Issue_Chain;

   --  Issued certs carry cRLDistributionPoints + AIA-OCSP when URLs are given.
   procedure Test_Distribution_Points (T : in out Fixture) is
      pragma Unreferenced (T);
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      Cb : SPARK.Certificates.Writer.Builder;
      Ok : Boolean;
      CI : SPARK.Certificates.X509.Cert_Info;
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#11#), PK, SK, ES);
      I.Issue_With_Names
        (SK, ES, I.Build_Name (CN => "Root"), I.Build_Name (CN => "leaf"), PK,
         (1 => 16#2A#), NB, NA, Leaf_Spec, "",
         CRL_URL => "http://crl.example.com/r.crl", OCSP_URL => "http://ocsp.example.com",
         Cert => Cb, Ok => Ok);
      Assert (Ok, "issued with distribution URLs");
      SPARK.Certificates.X509.Parse (To_Bytes (Cb), CI);
      Assert (CI.Status = Parse_OK, "issued cert parses");
      Assert (CI.Has_CRLDP, "cRLDistributionPoints present");
      Assert (CI.Has_AIA, "authorityInfoAccess (OCSP) present");
   end Test_Distribution_Points;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Issue: issue + verify full chain", Test_Issue_Chain'Access));
      S.Add_Test (Caller.Create ("Issue: cRLDistributionPoints + AIA-OCSP emitted",
                  Test_Distribution_Points'Access));
      return S;
   end Suite;

end Issue_Tests;

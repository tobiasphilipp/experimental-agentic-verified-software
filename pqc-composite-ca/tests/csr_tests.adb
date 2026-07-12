with Certificates_Test_Support; use Certificates_Test_Support;
--  PKCS#10 CSR: create + verify proof-of-possession, reject a tampered request,
--  and run the full CA step (issue a certificate from the CSR that then chains).

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;                use type Interfaces.Unsigned_8;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.CSR;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.Chain;

package body CSR_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;

   NB  : constant String := "250101000000Z";
   NA  : constant String := "350101000000Z";
   Now : constant Chain.Time_String := "300101000000Z";

   procedure Mk
     (Seed : Byte_Array; PK : out Byte_Array; SK : out Byte_Array; ES : out Byte_Array) is
   begin
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, ES);
   end Mk;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Create_Verify (T : in out Fixture) is
      pragma Unreferenced (T);
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      CSR_B : SPARK.Certificates.Writer.Builder;
      Ok : Boolean;
   begin
      Mk ((1 .. 32 => 21), PK, SK, ES);
      SPARK.Certificates.CSR.Create (SK, ES, "Requester", PK, CSR_B, Ok);
      Assert (Ok, "CSR created");
      declare
         CSR : Byte_Array := To_Bytes (CSR_B);
         R   : SPARK.Certificates.CSR.Request;
      begin
         SPARK.Certificates.CSR.Parse_And_Verify (CSR, R);
         Assert (R.Status = Parse_OK, "CSR parses");
         Assert (R.Valid_PoP, "proof-of-possession verifies");
         --  Tamper a byte deep in the signature -> PoP fails.
         CSR (CSR'Last - 10) := CSR (CSR'Last - 10) xor 16#FF#;
         SPARK.Certificates.CSR.Parse_And_Verify (CSR, R);
         Assert (not R.Valid_PoP, "tampered CSR rejected");
      end;
   end Test_Create_Verify;

   procedure Test_Issue_From_CSR (T : in out Fixture) is
      pragma Unreferenced (T);
      PKca, PKs : Byte_Array (1 .. CS.Composite_PK_Len);
      SKca, SKs : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ESca, ESs : Byte_Array (1 .. CS.Ed_Seed_Len);
      Root_B, CSR_B, Leaf_B : SPARK.Certificates.Writer.Builder;
      Ok : Boolean;
      CA_Spec : constant I.Cert_Spec :=
        (Is_CA => True, Has_Key_Usage => True,
         Usage => (Key_Cert_Sign => True, others => False), others => <>);
      Leaf_Spec : constant I.Cert_Spec :=
        (Has_Key_Usage => True, Usage => (Digital_Signature => True, others => False),
         others => <>);
   begin
      Mk ((1 .. 32 => 31), PKca, SKca, ESca);  --  CA / root
      Mk ((1 .. 32 => 32), PKs, SKs, ESs);     --  requesting subject

      I.Self_Sign (SKca, ESca, "Root CA", PKca, NB, NA, CA_Spec, Root_B, Ok);
      Assert (Ok, "root issued");
      SPARK.Certificates.CSR.Create (SKs, ESs, "Service", PKs, CSR_B, Ok);
      Assert (Ok, "CSR created");

      declare
         CSR : constant Byte_Array := To_Bytes (CSR_B);
      begin
         SPARK.Certificates.CSR.Issue_From_CSR
           (CSR, SKca, ESca, "Root CA", NB, NA, Leaf_Spec, Leaf_B, Ok);
         Assert (Ok, "certificate issued from CSR");
      end;

      declare
         Root : constant Byte_Array := To_Bytes (Root_B);
         Leaf : constant Byte_Array := To_Bytes (Leaf_B);
      begin
         Assert (SPARK.Certificates.Chain.Verify_Link (Leaf, Root, Now) = Valid,
                 "CSR-issued certificate chains to the CA");
      end;
   end Test_Issue_From_CSR;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("CSR: create + verify PoP + tamper", Test_Create_Verify'Access));
      S.Add_Test (Caller.Create ("CSR: CA issuance from request", Test_Issue_From_CSR'Access));
      return S;
   end Suite;

end CSR_Tests;

with Certificates_Test_Support; use Certificates_Test_Support;
--  Pure ML-DSA issuance via the proven SPARK.Certificates.MLDSA_Issue API: generate
--  keys, issue a root + leaf, and verify the chain.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Issue;
with SPARK.Certificates.MLDSA_Issue;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.Chain;        use SPARK.Certificates.Chain;

package body MLDSA_Issue_Tests is

   package MI renames SPARK.Certificates.MLDSA_Issue;
   package ISU renames SPARK.Certificates.Issue;

   NB  : constant String := "250101000000Z";
   NA  : constant String := "350101000000Z";
   Now : constant Chain.Time_String := "300101000000Z";

   CA_Spec : constant ISU.Cert_Spec :=
     (Is_CA => True, Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, others => False), others => <>);
   Leaf_Spec : constant ISU.Cert_Spec :=
     (Has_Key_Usage => True, Usage => (Digital_Signature => True, others => False),
      others => <>);

   function Str (S : String) return Byte_Array is
      V : Byte_Array (1 .. S'Length);
   begin
      for K in 0 .. S'Length - 1 loop
         V (1 + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return V;
   end Str;

   function CN_Name (CN : String) return Builder is
     (Seq (Set_TLV (Seq (OID_V ((16#55#, 16#04#, 16#03#)) & Wrap (16#13#, Raw (Str (CN)))))));

   function Run (V : MI.Variant; Seed_R, Seed_L : Byte) return Verify_Status is
      R_PK : Byte_Array (1 .. MI.Pub_Key_Length (V));
      L_PK : Byte_Array (1 .. MI.Pub_Key_Length (V));
      R_SK : Byte_Array (1 .. MI.Secret_Key_Length (V));
      L_SK : Byte_Array (1 .. MI.Secret_Key_Length (V));
      Rb, Lb : Builder;
      Ok     : Boolean;
   begin
      MI.Gen (V, (1 .. 32 => Seed_R), R_PK, R_SK);
      MI.Gen (V, (1 .. 32 => Seed_L), L_PK, L_SK);
      MI.Issue (V, R_SK, "Root", CN_Name ("Root"), R_PK, (1 => 1), NB, NA,
                CA_Spec, "", Cert => Rb, Ok => Ok);
      MI.Issue (V, R_SK, "Root", CN_Name ("Leaf"), L_PK, (1 => 2), NB, NA,
                Leaf_Spec, "host.example.com", Cert => Lb, Ok => Ok);
      declare
         Certs : Chain_Array (1 .. 2);
      begin
         Certs (1) := To_Cert (To_Bytes (Lb));
         Certs (2) := To_Cert (To_Bytes (Rb));
         return Verify_Chain (Certs, Now);
      end;
   end Run;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_65 (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Run (MI.V65, 16#61#, 16#62#) = Valid, "issued pure ML-DSA-65 chain verifies");
   end Test_65;

   procedure Test_44_87 (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Run (MI.V44, 16#41#, 16#42#) = Valid, "issued pure ML-DSA-44 chain verifies");
      Assert (Run (MI.V87, 16#81#, 16#82#) = Valid, "issued pure ML-DSA-87 chain verifies");
   end Test_44_87;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("MLDSA-Issue: ML-DSA-65 issue+verify", Test_65'Access));
      S.Add_Test (Caller.Create ("MLDSA-Issue: ML-DSA-44/87 issue+verify", Test_44_87'Access));
      return S;
   end Suite;

end MLDSA_Issue_Tests;

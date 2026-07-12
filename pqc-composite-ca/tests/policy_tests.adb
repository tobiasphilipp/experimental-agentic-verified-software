with Certificates_Test_Support; use Certificates_Test_Support;
--  certificatePolicies processing: membership (with anyPolicy wildcard) on
--  hand-built certificatePolicies DER, and the chain-level satisfaction check.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.OID;
with SPARK.Certificates.Chain;
with SPARK.Certificates.Policy;

package body Policy_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;
   package PL renames SPARK.Certificates.Policy;
   package CH renames SPARK.Certificates.Chain;

   P_A : constant Byte_Array := (16#2A#, 16#03#, 16#04#);
   P_B : constant Byte_Array := (16#2A#, 16#03#, 16#05#);

   CA_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, others => False), others => <>);

   --  PolicyInformation = SEQUENCE { policyIdentifier OID }.
   function Pol (Oid : Byte_Array) return Builder is (Seq (OID_V (Oid)));
   function CP1 (A : Byte_Array) return Byte_Array is (To_Bytes (Seq (Pol (A))));
   function CP2 (A, B : Byte_Array) return Byte_Array is
     (To_Bytes (Seq (Pol (A) & Pol (B))));

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Has_Policy (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (PL.Has_Policy (CP1 (P_A), P_A), "policies list contains the wanted OID");
      Assert (not PL.Has_Policy (CP1 (P_A), P_B), "wanted OID absent => False");
      Assert (PL.Has_Policy (CP1 (OID.Any_Policy), P_B), "anyPolicy is a wildcard");
      Assert (PL.Has_Policy (CP2 (P_A, P_B), P_B), "second listed policy matched");
   end Test_Has_Policy;

   procedure Test_Chain (T : in out Fixture) is
      pragma Unreferenced (T);
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      CA_B : Builder;
      Ok : Boolean;
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#11#), PK, SK, ES);
      I.Self_Sign (SK, ES, "Root CA", PK, "260101000000Z", "300101000000Z",
                   CA_Spec, CA_B, Ok);
      Assert (Ok, "CA self-signed");
      declare
         CA  : constant Byte_Array := To_Bytes (CA_B);
         Arr : constant CH.Chain_Array (1 .. 1) := (1 => CH.To_Cert (CA));
      begin
         --  A certificate that asserts no policies is unconstrained.
         Assert (PL.Cert_Satisfies (CA, P_A),
                 "cert without certificatePolicies is unconstrained");
         Assert (PL.Chain_Satisfies (Arr, P_A),
                 "chain of unconstrained certs satisfies any required policy");
      end;
   end Test_Chain;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Policy: certificatePolicies membership", Test_Has_Policy'Access));
      S.Add_Test (Caller.Create ("Policy: cert + chain satisfaction", Test_Chain'Access));
      return S;
   end Suite;

end Policy_Tests;

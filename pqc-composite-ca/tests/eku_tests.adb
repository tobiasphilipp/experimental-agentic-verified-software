with Certificates_Test_Support; use Certificates_Test_Support;
--  Enforcement of keyUsage/EKU consistency in path validation:
--    * EKU nesting — a child's extendedKeyUsage must be permitted by its issuer's.
--    * keyCertSign asserted on a non-CA is rejected (RFC 5280 §4.2.1.9).

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;
with SPARK.Certificates.Chain;

package body EKU_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;
   use SPARK.Certificates.Writer;

   NB  : constant String := "250101000000Z";
   NA  : constant String := "350101000000Z";
   Now : constant String := "300101000000Z";

   Root_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Path_Len_Present => True, Path_Len => 1,
      Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, CRL_Sign => True, others => False),
      others => <>);

   --  An intermediate CA constrained to serverAuth + clientAuth purposes.
   Inter_SC : constant I.Cert_Spec :=
     (Is_CA => True, Path_Len_Present => True, Path_Len => 0,
      Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, others => False),
      Has_EKU => True, EKU => (Server_Auth => True, Client_Auth => True, others => False),
      others => <>);

   --  An intermediate CA constrained to clientAuth only.
   Inter_C : constant I.Cert_Spec :=
     (Is_CA => True, Path_Len_Present => True, Path_Len => 0,
      Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, others => False),
      Has_EKU => True, EKU => (Client_Auth => True, others => False),
      others => <>);

   Leaf_Server : constant I.Cert_Spec :=
     (Has_Key_Usage => True, Usage => (Digital_Signature => True, others => False),
      Has_EKU => True, EKU => (Server_Auth => True, others => False),
      others => <>);

   --  A leaf that (incorrectly) asserts keyCertSign without being a CA.
   Leaf_Bad_KU : constant I.Cert_Spec :=
     (Is_CA => False, Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, others => False),
      others => <>);

   procedure Mk
     (Seed : Byte_Array; PK : out Byte_Array; SK : out Byte_Array; ES : out Byte_Array) is
   begin
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, ES);
   end Mk;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  Build a Root <- Intermediate <- Leaf chain with the given specs and run
   --  Verify_Chain3.  Returns the verdict.
   function Run (Inter_Spec, Leaf_Spec : I.Cert_Spec) return Verify_Status is
      PKr, PKi, PKl : Byte_Array (1 .. CS.Composite_PK_Len);
      SKr, SKi, SKl : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ESr, ESi, ESl : Byte_Array (1 .. CS.Ed_Seed_Len);
      Rb, Ib, Lb    : SPARK.Certificates.Writer.Builder;
      Ok : Boolean;
   begin
      Mk ((1 .. 32 => 16#11#), PKr, SKr, ESr);
      Mk ((1 .. 32 => 16#22#), PKi, SKi, ESi);
      Mk ((1 .. 32 => 16#33#), PKl, SKl, ESl);

      I.Self_Sign (SKr, ESr, "Root CA", PKr, NB, NA, Root_Spec, Rb, Ok);
      if not Ok then
         return Bad_Encoding;
      end if;
      I.Issue (SKr, ESr, "Root CA", "Intermediate CA", PKi, NB, NA, Inter_Spec, "", Ib, Ok);
      if not Ok then
         return Bad_Encoding;
      end if;
      I.Issue (SKi, ESi, "Intermediate CA", "Leaf", PKl, NB, NA, Leaf_Spec,
               "leaf.example.com", Lb, Ok);
      if not Ok then
         return Bad_Encoding;
      end if;

      return SPARK.Certificates.Chain.Verify_Chain3
               (To_Bytes (Lb), To_Bytes (Ib), To_Bytes (Rb), Now);
   end Run;

   --  serverAuth leaf under a {serverAuth, clientAuth} CA: permitted.
   procedure Test_EKU_Subset_OK (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Run (Inter_SC, Leaf_Server) = Valid,
              "EKU subset (serverAuth within {serverAuth,clientAuth}) must verify");
   end Test_EKU_Subset_OK;

   --  serverAuth leaf under a clientAuth-only CA: not permitted.
   procedure Test_EKU_Not_Permitted (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Run (Inter_C, Leaf_Server) = Bad_Ext_Key_Usage,
              "serverAuth leaf under clientAuth-only CA must be rejected");
   end Test_EKU_Not_Permitted;

   --  keyCertSign on a non-CA leaf: rejected.
   procedure Test_KeyCertSign_NonCA (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Run (Inter_SC, Leaf_Bad_KU) = Bad_Key_Usage,
              "non-CA asserting keyCertSign must be rejected");
   end Test_KeyCertSign_NonCA;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("EKU: subset permitted", Test_EKU_Subset_OK'Access));
      S.Add_Test (Caller.Create ("EKU: non-subset rejected", Test_EKU_Not_Permitted'Access));
      S.Add_Test (Caller.Create ("keyUsage: keyCertSign on non-CA rejected",
                  Test_KeyCertSign_NonCA'Access));
      return S;
   end Suite;

end EKU_Tests;

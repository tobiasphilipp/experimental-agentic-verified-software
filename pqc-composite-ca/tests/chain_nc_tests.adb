with Certificates_Test_Support; use Certificates_Test_Support;
--  End-to-end nameConstraints: an intermediate CA constrained to permit only
--  *.example.com rejects a subordinate whose SAN is outside that subtree, and
--  accepts one inside it.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.Chain;        use SPARK.Certificates.Chain;

package body Chain_NC_Tests is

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

   procedure Mk
     (Seed : Byte_Array; PK : out Byte_Array; SK : out Byte_Array; ES : out Byte_Array) is
   begin
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, ES);
   end Mk;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  Returns the Verify_Chain status of [leaf(with SAN) <- intermediate(NC) <- root].
   function Run (Leaf_SAN : String) return Verify_Status is
      PKr, PKi, PKl : Byte_Array (1 .. CS.Composite_PK_Len);
      SKr, SKi, SKl : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ESr, ESi, ESl : Byte_Array (1 .. CS.Ed_Seed_Len);
      Rb, Ib, Lb    : Builder;
      Ok            : Boolean;
   begin
      Mk ((1 .. 32 => 16#D1#), PKr, SKr, ESr);
      Mk ((1 .. 32 => 16#D2#), PKi, SKi, ESi);
      Mk ((1 .. 32 => 16#D3#), PKl, SKl, ESl);

      I.Self_Sign (SKr, ESr, "Root CA", PKr, NB, NA, CA_Spec, Rb, Ok);
      --  Intermediate is name-constrained to *.example.com.
      I.Issue_With_Subject
        (SKr, ESr, "Root CA", CN_Name ("Constrained CA"), PKi, (1 => 16#02#), NB, NA,
         CA_Spec, SAN_DNS => "", NC_Permit => "example.com", NC_Exclude => "",
         Cert => Ib, Ok => Ok);
      I.Issue (SKi, ESi, "Constrained CA", "leaf", PKl, NB, NA, Leaf_Spec, Leaf_SAN, Lb, Ok);

      declare
         Certs : Chain_Array (1 .. 3);
      begin
         Certs (1) := To_Cert (To_Bytes (Lb));
         Certs (2) := To_Cert (To_Bytes (Ib));
         Certs (3) := To_Cert (To_Bytes (Rb));
         return Verify_Chain (Certs, Now);
      end;
   end Run;

   procedure Test_Within (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Run ("host.example.com") = Valid,
              "leaf within the permitted subtree verifies");
   end Test_Within;

   procedure Test_Outside (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Run ("host.evil.org") = Name_Constraint_Violation,
              "leaf outside the permitted subtree rejected");
   end Test_Outside;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Chain+NC: name within permitted subtree", Test_Within'Access));
      S.Add_Test (Caller.Create ("Chain+NC: name outside subtree rejected", Test_Outside'Access));
      return S;
   end Suite;

end Chain_NC_Tests;

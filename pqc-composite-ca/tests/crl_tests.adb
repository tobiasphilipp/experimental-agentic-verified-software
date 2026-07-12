with Certificates_Test_Support; use Certificates_Test_Support;
--  CRL (RFC 5280 §5) revocation: build a real composite-signed CRL via the
--  Writer + Composite_Sig.Sign, then verify it with SPARK.Certificates.CRL.Check.

with Interfaces; use type Interfaces.Unsigned_8;
with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.OID;
with SPARK.Certificates.CRL;

package body CRL_Tests is

   package CS  renames SPARK.Certificates.Composite_Sig;
   package I   renames SPARK.Certificates.Issue;
   package RV  renames SPARK.Certificates.CRL;

   Empty_Ctx : constant Byte_Array (1 .. 0)  := (others => 0);
   Zero_Rnd  : constant Byte_Array (1 .. 32) := (others => 0);
   CN_OID    : constant Byte_Array := (16#55#, 16#04#, 16#03#);
   Comp_OID  : Byte_Array renames OID.Composite_MLDSA65_Ed25519;

   TU       : constant String := "260101000000Z";
   NU       : constant String := "270101000000Z";
   Now_OK   : constant RV.Time_String := "260601000000Z";
   Now_Late : constant RV.Time_String := "280101000000Z";
   Now_Early: constant RV.Time_String := "250101000000Z";

   CA_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Path_Len_Present => True, Path_Len => 1,
      Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, CRL_Sign => True, others => False),
      others => <>);

   function Str (S : String) return Byte_Array is
      V : Byte_Array (1 .. S'Length);
   begin
      for K in 0 .. S'Length - 1 loop
         V (1 + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return V;
   end Str;

   function PS (S : String) return Builder is (Wrap (16#13#, Raw (Str (S))));
   --  Must match Issue.Name byte-for-byte for the issuer-linkage check.
   function CN_Name (CN : String) return Builder is
     (Seq (Set_TLV (Seq (OID_V (CN_OID) & PS (CN)))));

   --  Build a CRL listing the single serial Serial, signed by (SK, ES) as CN.
   function Build_CRL
     (SK, ES : Byte_Array; CN : String; This_U, Next_U : String;
      Serial : Byte_Array) return Byte_Array
   is
      Entry1  : constant Builder := Seq (Int_V (Serial) & UTCTime (This_U));
      Revoked : constant Builder := Seq (Entry1);
      TBS     : constant Builder :=
        Seq (Int_V ((1 => 1))
             & Seq (OID_V (Comp_OID))
             & CN_Name (CN)
             & UTCTime (This_U) & UTCTime (Next_U)
             & Revoked);
      TBSb : constant Byte_Array := To_Bytes (TBS);
      Sig  : Byte_Array (1 .. CS.Composite_Sig_Len);
      Ok   : Boolean;
   begin
      CS.Sign (SK, ES, TBSb, Empty_Ctx, Zero_Rnd, Sig, Ok);
      return To_Bytes (Seq (Raw (TBSb) & Seq (OID_V (Comp_OID)) & Bits (Sig)));
   end Build_CRL;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_CRL (T : in out Fixture) is
      pragma Unreferenced (T);
      PK, PK2 : Byte_Array (1 .. CS.Composite_PK_Len);
      SK, SK2 : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES, ES2 : Byte_Array (1 .. CS.Ed_Seed_Len);
      CA_B, CA2_B : Builder;
      Ok : Boolean;
      Target  : constant Byte_Array := (1 => 16#2A#);   --  revoked serial
      Other   : constant Byte_Array := (1 => 16#99#);   --  not on the CRL
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#11#), PK, SK, ES);
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#22#), PK2, SK2, ES2);
      I.Self_Sign (SK, ES, "Root CA", PK, "260101000000Z", "300101000000Z",
                   CA_Spec, CA_B, Ok);
      Assert (Ok, "root CA self-signed");
      I.Self_Sign (SK2, ES2, "Other CA", PK2, "260101000000Z", "300101000000Z",
                   CA_Spec, CA2_B, Ok);
      Assert (Ok, "other CA self-signed");

      declare
         CA   : constant Byte_Array := To_Bytes (CA_B);
         CA2  : constant Byte_Array := To_Bytes (CA2_B);
         Crl  : constant Byte_Array := Build_CRL (SK, ES, "Root CA", TU, NU, Target);
         Bad  : Byte_Array := Crl;
      begin
         --  Listed serial on a valid CRL: Revoked.
         Assert (RV.Check (Crl, CA, Target, Now_OK) = Revoked,
                 "revoked serial reported Revoked");
         --  Serial not on the list: Valid.
         Assert (RV.Check (Crl, CA, Other, Now_OK) = Valid,
                 "unlisted serial reported Valid");
         --  CRL not yet valid / expired by thisUpdate / nextUpdate window.
         Assert (RV.Check (Crl, CA, Target, Now_Early) = Not_Yet_Valid,
                 "before thisUpdate => Not_Yet_Valid");
         Assert (RV.Check (Crl, CA, Target, Now_Late) = Expired,
                 "after nextUpdate => Expired");
         --  Signed by a different CA than the one presented: Broken_Chain.
         Assert (RV.Check (Crl, CA2, Target, Now_OK) = Broken_Chain,
                 "issuer mismatch => Broken_Chain");
         --  Tampered signature: Bad_Signature.
         Bad (Bad'Last) := Bad (Bad'Last) xor 16#FF#;
         Assert (RV.Check (Bad, CA, Target, Now_OK) = Bad_Signature,
                 "tampered CRL => Bad_Signature");
      end;
   end Test_CRL;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("CRL: parse + verify + revocation lookup", Test_CRL'Access));
      return S;
   end Suite;

end CRL_Tests;

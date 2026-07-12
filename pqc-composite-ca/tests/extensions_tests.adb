with Certificates_Test_Support; use Certificates_Test_Support;
--  Path-validation enforcement of X.509v3 extensions (RFC 5280 §6): an issuer
--  CA whose keyUsage lacks keyCertSign, a pathLenConstraint that is too small,
--  and an unrecognized critical extension are each rejected.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.Chain;

package body Extensions_Tests is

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

   --  Intermediate CA whose keyUsage omits keyCertSign must be rejected as issuer.
   procedure Test_Bad_Key_Usage (T : in out Fixture) is
      pragma Unreferenced (T);
      PKr, PKi, PKl : Byte_Array (1 .. CS.Composite_PK_Len);
      SKr, SKi, SKl : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ESr, ESi, ESl : Byte_Array (1 .. CS.Ed_Seed_Len);
      Rb, Ib, Lb    : Writer.Builder;
      Ok : Boolean;
      Good_CA : constant I.Cert_Spec :=
        (Is_CA => True, Has_Key_Usage => True,
         Usage => (Key_Cert_Sign => True, others => False), others => <>);
      Bad_CA : constant I.Cert_Spec :=    --  CA but only digitalSignature
        (Is_CA => True, Has_Key_Usage => True,
         Usage => (Digital_Signature => True, others => False), others => <>);
   begin
      Mk ((1 .. 32 => 1), PKr, SKr, ESr);
      Mk ((1 .. 32 => 2), PKi, SKi, ESi);
      Mk ((1 .. 32 => 3), PKl, SKl, ESl);
      I.Self_Sign (SKr, ESr, "Root CA", PKr, NB, NA, Good_CA, Rb, Ok);
      I.Issue (SKr, ESr, "Root CA", "Intermediate CA", PKi, NB, NA, Bad_CA, "", Ib, Ok);
      I.Issue (SKi, ESi, "Intermediate CA", "Leaf", PKl, NB, NA,
               (others => <>), "", Lb, Ok);
      Assert (Chain.Verify_Chain3 (To_Bytes (Lb), To_Bytes (Ib), To_Bytes (Rb), Now)
                = Bad_Key_Usage,
              "intermediate without keyCertSign rejected");
   end Test_Bad_Key_Usage;

   --  Root with pathLenConstraint = 0 cannot have a subordinate CA.
   procedure Test_Path_Len (T : in out Fixture) is
      pragma Unreferenced (T);
      PKr, PKi, PKl : Byte_Array (1 .. CS.Composite_PK_Len);
      SKr, SKi, SKl : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ESr, ESi, ESl : Byte_Array (1 .. CS.Ed_Seed_Len);
      Rb, Ib, Lb    : Writer.Builder;
      Ok : Boolean;
      Root0 : constant I.Cert_Spec :=
        (Is_CA => True, Path_Len_Present => True, Path_Len => 0,
         Has_Key_Usage => True, Usage => (Key_Cert_Sign => True, others => False),
         others => <>);
      CA : constant I.Cert_Spec :=
        (Is_CA => True, Has_Key_Usage => True,
         Usage => (Key_Cert_Sign => True, others => False), others => <>);
   begin
      Mk ((1 .. 32 => 4), PKr, SKr, ESr);
      Mk ((1 .. 32 => 5), PKi, SKi, ESi);
      Mk ((1 .. 32 => 6), PKl, SKl, ESl);
      I.Self_Sign (SKr, ESr, "Root CA", PKr, NB, NA, Root0, Rb, Ok);
      I.Issue (SKr, ESr, "Root CA", "Intermediate CA", PKi, NB, NA, CA, "", Ib, Ok);
      I.Issue (SKi, ESi, "Intermediate CA", "Leaf", PKl, NB, NA,
               (others => <>), "", Lb, Ok);
      Assert (Chain.Verify_Chain3 (To_Bytes (Lb), To_Bytes (Ib), To_Bytes (Rb), Now)
                = Path_Len_Exceeded,
              "pathLenConstraint 0 with a subordinate CA rejected");
   end Test_Path_Len;

   --  A certificate with an unrecognized *critical* extension must be rejected.
   procedure Test_Unknown_Critical (T : in out Fixture) is
      pragma Unreferenced (T);
      Composite_OID : constant Byte_Array :=
        (16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#06#, 16#30#);
      CN_OID  : constant Byte_Array := (16#55#, 16#04#, 16#03#);
      Bad_OID : constant Byte_Array := (16#55#, 16#1D#, 16#63#);  --  2.5.29.99 (unknown)
      Dummy_PK : constant Byte_Array (1 .. CS.Composite_PK_Len)  := (others => 16#11#);
      Dummy_Sig: constant Byte_Array (1 .. CS.Composite_Sig_Len) := (others => 16#22#);

      function Name (CN : String) return Builder is
         V : Byte_Array (1 .. CN'Length);
      begin
         for K in 0 .. CN'Length - 1 loop
            V (1 + K) := Byte (Character'Pos (CN (CN'First + K)));
         end loop;
         return Seq (Set_TLV (Seq (OID_V (CN_OID) & Wrap (16#13#, Raw (V)))));
      end Name;

      Alg : constant Builder := Seq (OID_V (Composite_OID));
      BC  : constant Builder :=
        Seq (OID_V ((16#55#, 16#1D#, 16#13#)) & Bool (True)
             & Oct (Seq (Bool (True))));
      Unknown : constant Builder :=             --  critical = TRUE, unrecognized OID
        Seq (OID_V (Bad_OID) & Bool (True) & Oct (Raw ((1 => 0))));
      Exts : constant Builder := Explicit (16#A3#, Seq (BC & Unknown));
      TBS : constant Builder :=
        Seq (Explicit (16#A0#, Int_V ((1 => 2))) & Int_V ((1 => 1)) & Alg
             & Name ("Root CA")
             & Seq (UTCTime (NB) & UTCTime (NA))
             & Name ("Root CA")
             & Seq (Alg & Bits (Dummy_PK))
             & Exts);
      Cert : constant Builder := Seq (Raw (To_Bytes (TBS)) & Alg & Bits (Dummy_Sig));
   begin
      Assert (Ok (Cert), "test cert built");
      Assert (Chain.Verify_Self_Signed (To_Bytes (Cert), Now) = Unknown_Critical_Ext,
              "unrecognized critical extension rejected");
   end Test_Unknown_Critical;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Ext: issuer without keyCertSign", Test_Bad_Key_Usage'Access));
      S.Add_Test (Caller.Create ("Ext: pathLenConstraint exceeded", Test_Path_Len'Access));
      S.Add_Test (Caller.Create ("Ext: unknown critical rejected", Test_Unknown_Critical'Access));
      return S;
   end Suite;

end Extensions_Tests;

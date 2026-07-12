with Certificates_Test_Support; use Certificates_Test_Support;
--  Pure ML-DSA (FIPS 204) certificate chains: build root+leaf certs signed with
--  ML-DSA-65 and ML-DSA-87 (no Ed25519, no composite M'), then verify the chain
--  through the multi-algorithm dispatch.  Certificates are hand-built here (test
--  tooling), exercising the proven verifier.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;                use type Interfaces.Unsigned_8;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.OID;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.Chain;        use SPARK.Certificates.Chain;
with SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.MLDSA_65;
with SPARK.Crypto.ML_DSA.MLDSA_87;

package body Pure_MLDSA_Tests is

   package MD  renames SPARK.Crypto.ML_DSA;
   package M65 renames SPARK.Crypto.ML_DSA.MLDSA_65;
   package M87 renames SPARK.Crypto.ML_DSA.MLDSA_87;

   NB  : constant String := "250101000000Z";
   NA  : constant String := "350101000000Z";
   Now : constant Chain.Time_String := "300101000000Z";

   BC_OID : constant Byte_Array := (16#55#, 16#1D#, 16#13#);
   KU_OID : constant Byte_Array := (16#55#, 16#1D#, 16#0F#);
   CN_OID : constant Byte_Array := (16#55#, 16#04#, 16#03#);

   function Str (S : String) return Byte_Array is
      V : Byte_Array (1 .. S'Length);
   begin
      for K in 0 .. S'Length - 1 loop
         V (1 + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return V;
   end Str;

   function Name (CN : String) return Builder is
     (Seq (Set_TLV (Seq (OID_V (CN_OID) & Wrap (16#13#, Raw (Str (CN)))))));

   function KU (Is_CA : Boolean) return Builder is
      B      : constant Byte := (if Is_CA then 16#04# else 16#80#);  -- keyCertSign / digitalSignature
      Unused : constant Byte := (if Is_CA then 2 else 7);
   begin
      return Seq (OID_V (KU_OID) & Bool (True) & Oct (Wrap (16#03#, Raw ((Unused, B)))));
   end KU;

   function Exts (Is_CA : Boolean) return Builder is
      BC : constant Builder :=
        (if Is_CA then Seq (OID_V (BC_OID) & Bool (True) & Oct (Seq (Bool (True)))) else Empty);
   begin
      return Explicit (16#A3#, Seq (BC & KU (Is_CA)));
   end Exts;

   function TBS_Body
     (Alg_OID, Subject_PK : Byte_Array; Issuer_CN, Subject_CN : String; Is_CA : Boolean)
      return Builder
   is
      Alg : constant Builder := Seq (OID_V (Alg_OID));
   begin
      return Seq (Explicit (16#A0#, Int_V ((1 => 2))) & Int_V ((1 => 1)) & Alg
                  & Name (Issuer_CN) & Seq (UTCTime (NB) & UTCTime (NA))
                  & Name (Subject_CN) & Seq (Alg & Bits (Subject_PK)) & Exts (Is_CA));
   end TBS_Body;

   --  ML-DSA-65 certificate signed by Issuer_SK.
   function Make_65
     (Issuer_SK  : MD.Byte_Array; Issuer_CN, Subject_CN : String;
      Subject_PK : Byte_Array; Is_CA : Boolean) return Byte_Array
   is
      Alg   : constant Byte_Array := OID.Pure_MLDSA_65;
      TBS_B : constant Byte_Array :=
        To_Bytes (TBS_Body (Alg, Subject_PK, Issuer_CN, Subject_CN, Is_CA));
      Sig   : MD.Byte_Array (1 .. 3309);
      Rnd   : constant MD.Byte_Array (1 .. 32) := (others => 0);
      Ectx  : constant MD.Byte_Array (1 .. 0)  := (others => 0);
      Ok    : Boolean;
   begin
      M65.Sign (Issuer_SK, MD.Byte_Array (TBS_B), Ectx, Rnd, Sig, Ok);
      return To_Bytes (Seq (Raw (TBS_B) & Seq (OID_V (Alg)) & Bits (Byte_Array (Sig))));
   end Make_65;

   function Make_87
     (Issuer_SK  : MD.Byte_Array; Issuer_CN, Subject_CN : String;
      Subject_PK : Byte_Array; Is_CA : Boolean) return Byte_Array
   is
      Alg   : constant Byte_Array := OID.Pure_MLDSA_87;
      TBS_B : constant Byte_Array :=
        To_Bytes (TBS_Body (Alg, Subject_PK, Issuer_CN, Subject_CN, Is_CA));
      Sig   : MD.Byte_Array (1 .. 4627);
      Rnd   : constant MD.Byte_Array (1 .. 32) := (others => 0);
      Ectx  : constant MD.Byte_Array (1 .. 0)  := (others => 0);
      Ok    : Boolean;
   begin
      M87.Sign (Issuer_SK, MD.Byte_Array (TBS_B), Ectx, Rnd, Sig, Ok);
      return To_Bytes (Seq (Raw (TBS_B) & Seq (OID_V (Alg)) & Bits (Byte_Array (Sig))));
   end Make_87;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_MLDSA65 (T : in out Fixture) is
      pragma Unreferenced (T);
      R_PK, L_PK : MD.Byte_Array (1 .. 1952);
      R_SK, L_SK : MD.Byte_Array (1 .. 4032);
   begin
      M65.KeyGen_Internal ((1 .. 32 => 16#51#), R_PK, R_SK);
      M65.KeyGen_Internal ((1 .. 32 => 16#52#), L_PK, L_SK);
      declare
         Root  : constant Byte_Array := Make_65 (R_SK, "Root", "Root", Byte_Array (R_PK), True);
         Leaf  : constant Byte_Array := Make_65 (R_SK, "Root", "Leaf", Byte_Array (L_PK), False);
         Certs : Chain_Array (1 .. 2);
         Bad   : Byte_Array := Leaf;
      begin
         Certs (1) := To_Cert (Leaf);
         Certs (2) := To_Cert (Root);
         Assert (Verify_Chain (Certs, Now) = Valid, "pure ML-DSA-65 chain verifies");
         --  Tamper the leaf signature.
         Bad (Bad'Last - 10) := Bad (Bad'Last - 10) xor 16#FF#;
         Certs (1) := To_Cert (Bad);
         Assert (Verify_Chain (Certs, Now) = Bad_Signature, "tampered ML-DSA-65 leaf rejected");
      end;
   end Test_MLDSA65;

   procedure Test_MLDSA87 (T : in out Fixture) is
      pragma Unreferenced (T);
      R_PK, L_PK : MD.Byte_Array (1 .. 2592);
      R_SK, L_SK : MD.Byte_Array (1 .. 4896);
   begin
      M87.KeyGen_Internal ((1 .. 32 => 16#71#), R_PK, R_SK);
      M87.KeyGen_Internal ((1 .. 32 => 16#72#), L_PK, L_SK);
      declare
         Root  : constant Byte_Array := Make_87 (R_SK, "Root87", "Root87", Byte_Array (R_PK), True);
         Leaf  : constant Byte_Array := Make_87 (R_SK, "Root87", "Leaf87", Byte_Array (L_PK), False);
         Certs : Chain_Array (1 .. 2);
      begin
         Certs (1) := To_Cert (Leaf);
         Certs (2) := To_Cert (Root);
         Assert (Verify_Chain (Certs, Now) = Valid, "pure ML-DSA-87 chain verifies");
      end;
   end Test_MLDSA87;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Pure ML-DSA-65: chain verifies + tamper", Test_MLDSA65'Access));
      S.Add_Test (Caller.Create ("Pure ML-DSA-87: chain verifies", Test_MLDSA87'Access));
      return S;
   end Suite;

end Pure_MLDSA_Tests;

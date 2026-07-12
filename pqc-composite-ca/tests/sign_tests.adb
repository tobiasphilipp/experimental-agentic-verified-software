--  Proven signing exercised: Keys.Gen -> Sign -> Verify round-trips, tamper and
--  wrong-context are rejected, and signing is deterministic with zero Rnd.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;                use type Interfaces.Unsigned_8;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with Certificates_Test_Support; use Certificates_Test_Support;

package body Sign_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;

   Empty : constant Byte_Array (1 .. 0) := (others => 0);
   Zero  : constant Byte_Array (1 .. 32) := (others => 0);

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Roundtrip (T : in out Fixture) is
      pragma Unreferenced (T);
      Seed : constant Byte_Array (1 .. 32) := (others => 7);
      PK   : Byte_Array (1 .. CS.Composite_PK_Len);
      SK   : Byte_Array (1 .. CS.MLDSA_SK_Len);
      EdS  : Byte_Array (1 .. CS.Ed_Seed_Len);
      Msg  : constant Byte_Array := From_Hex ("00010203040506");
      Sig  : Byte_Array (1 .. CS.Composite_Sig_Len);
      Sig2 : Byte_Array (1 .. CS.Composite_Sig_Len);
      Bad  : Byte_Array (1 .. CS.Composite_Sig_Len);
      Ok   : Boolean;
   begin
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, EdS);

      CS.Sign (SK, EdS, Msg, Empty, Zero, Sig, Ok);
      Assert (Ok, "signing succeeded");
      Assert (CS.Verify (PK, Msg, Sig, Empty), "our Verify accepts our Sign");

      --  Determinism with zero Rnd.
      CS.Sign (SK, EdS, Msg, Empty, Zero, Sig2, Ok);
      Assert (To_Hex (Sig) = To_Hex (Sig2), "deterministic signature (zero Rnd)");

      --  Tamper each half.
      Bad := Sig;
      Bad (1) := Bad (1) xor 1;
      Assert (not CS.Verify (PK, Msg, Bad, Empty), "tampered ML-DSA half rejected");
      Bad := Sig;
      Bad (Bad'Last) := Bad (Bad'Last) xor 1;
      Assert (not CS.Verify (PK, Msg, Bad, Empty), "tampered Ed25519 half rejected");
   end Test_Roundtrip;

   procedure Test_Context (T : in out Fixture) is
      pragma Unreferenced (T);
      Seed : constant Byte_Array (1 .. 32) := (others => 9);
      PK   : Byte_Array (1 .. CS.Composite_PK_Len);
      SK   : Byte_Array (1 .. CS.MLDSA_SK_Len);
      EdS  : Byte_Array (1 .. CS.Ed_Seed_Len);
      Msg  : constant Byte_Array := From_Hex ("deadbeef");
      Ctx  : constant Byte_Array := From_Hex ("a1b2c3");
      Sig  : Byte_Array (1 .. CS.Composite_Sig_Len);
      Ok   : Boolean;
   begin
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, EdS);
      CS.Sign (SK, EdS, Msg, Ctx, Zero, Sig, Ok);
      Assert (Ok, "signing with context succeeded");
      Assert (CS.Verify (PK, Msg, Sig, Ctx), "verifies under the same context");
      Assert (not CS.Verify (PK, Msg, Sig, Empty), "wrong (empty) context rejected");
   end Test_Context;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Sign: keygen/sign/verify round-trip", Test_Roundtrip'Access));
      S.Add_Test (Caller.Create ("Sign: application context binding", Test_Context'Access));
      return S;
   end Suite;

end Sign_Tests;

with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;          use type Interfaces.Unsigned_8;
with SPARK.Crypto.XMSS;

package body XMSS_Tests is

   package X renames SPARK.Crypto.XMSS;
   use type X.Byte;
   use type X.Byte_Array;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   SK_Seed  : constant X.Byte_Array (1 .. 32) := (others => 16#11#);
   SK_PRF   : constant X.Byte_Array (1 .. 32) := (others => 16#22#);
   Pub_Seed : constant X.Byte_Array (1 .. 32) := (others => 16#33#);
   Msg      : constant X.Byte_Array (1 .. 7) :=
     (16#58#, 16#4d#, 16#53#, 16#53#, 16#74#, 16#73#, 16#74#);

   --  Single-tree XMSS round-trip, tamper, wrong message, state advance.
   procedure Test_XMSS (T : in out Fixture) is
      pragma Unreferenced (T);
      P   : constant X.Parameter_Set := X.XMSS_SHA2_10_256;
      SK, SK2 : X.Private_Key;
      PK, PK2 : X.Byte_Array (1 .. X.XMSS_Public_Key_Length);
      Sig : X.Byte_Array (1 .. X.XMSS_Signature_Length (P));
      Ok  : Boolean;
   begin
      X.KeyGen (P, SK_Seed, SK_PRF, Pub_Seed, SK, PK);
      X.KeyGen (P, SK_Seed, SK_PRF, Pub_Seed, SK2, PK2);
      Assert (PK = PK2, "XMSS keygen is deterministic");

      X.Sign (SK, Msg, Sig, Ok);
      Assert (Ok and then X.Verify (PK, Msg, Sig), "XMSS round-trip verifies");

      declare
         Bad : X.Byte_Array := Sig;
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;
         Assert (not X.Verify (PK, Msg, Bad), "tampered XMSS signature rejected");
      end;
      declare
         Other : constant X.Byte_Array (1 .. 7) := (others => 0);
      begin
         Assert (not X.Verify (PK, Other, Sig), "wrong message rejected (XMSS)");
      end;

      X.Sign (SK, Msg, Sig, Ok);
      Assert (Ok and then X.Verify (PK, Msg, Sig), "second XMSS signature verifies");
   end Test_XMSS;

   --  Multi-tree XMSS^MT round-trip and tamper, for 20/4 and 20/2.
   procedure Test_XMSSMT (T : in out Fixture) is
      pragma Unreferenced (T);

      procedure One (P : X.MT_Parameter_Set) is
         SK  : X.MT_Private_Key;
         PK  : X.Byte_Array (1 .. X.MT_Public_Key_Length);
         Sig : X.Byte_Array (1 .. X.MT_Signature_Length (P));
         Ok  : Boolean;
      begin
         X.MT_KeyGen (P, SK_Seed, SK_PRF, Pub_Seed, SK, PK);
         X.MT_Sign (SK, Msg, Sig, Ok);
         Assert (Ok and then X.MT_Verify (PK, Msg, Sig), "XMSS^MT round-trip verifies");
         declare
            Bad : X.Byte_Array := Sig;
         begin
            Bad (Bad'Last) := Bad (Bad'Last) xor 1;
            Assert (not X.MT_Verify (PK, Msg, Bad), "tampered XMSS^MT signature rejected");
         end;
      end One;
   begin
      One (X.XMSSMT_SHA2_20_4_256);
      One (X.XMSSMT_SHA2_20_2_256);
   end Test_XMSSMT;

   procedure Test_Sizes (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (X.XMSS_Public_Key_Length = 68, "XMSS public key is 68 bytes");
      Assert (X.XMSS_Signature_Length (X.XMSS_SHA2_10_256) = 4 + 32 + 67 * 32 + 10 * 32,
              "XMSS-10 signature length");
      Assert (X.MT_Sub_Height (X.XMSSMT_SHA2_20_4_256) = 5, "XMSS^MT 20/4 sub-height");
   end Test_Sizes;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("XMSS: single-tree round-trip + tamper", Test_XMSS'Access));
      S.Add_Test (Caller.Create ("XMSS: XMSS^MT round-trip + tamper", Test_XMSSMT'Access));
      S.Add_Test (Caller.Create ("XMSS: sizes", Test_Sizes'Access));
      return S;
   end Suite;

end XMSS_Tests;

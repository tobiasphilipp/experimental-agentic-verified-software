with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;          use type Interfaces.Unsigned_8;
with SPARK.Crypto.LMS;

package body LMS_Tests is

   package C renames SPARK.Crypto.LMS;
   use type C.Byte;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   Ident  : constant C.Byte_Array (1 .. 16) := (others => 16#A5#);
   Sd     : constant C.Byte_Array (1 .. 32) := (others => 16#5A#);
   Master : constant C.Byte_Array (1 .. 32) := (others => 16#3C#);
   Msg    : constant C.Byte_Array (1 .. 8)  := (16#4c#, 16#4d#, 16#53#, 16#21#,
                                                16#61#, 16#62#, 16#63#, 16#64#);

   --  Single-tree LMS keygen -> sign -> verify, tamper, and state advance.
   procedure Test_LMS (T : in out Fixture) is
      pragma Unreferenced (T);
      SK  : C.Private_Key;
      PK  : C.Byte_Array (1 .. C.LMS_Public_Key_Length);
      Sig : C.Byte_Array (1 .. C.LMS_Signature_Length
              (C.LMS_SHA256_M32_H5, C.LMOTS_SHA256_N32_W4));
      Ok  : Boolean;
   begin
      C.LMS_KeyGen (C.LMS_SHA256_M32_H5, C.LMOTS_SHA256_N32_W4, Ident, Sd, SK, PK);
      C.LMS_Sign (SK, Msg, Sig, Ok);
      Assert (Ok, "LMS sign succeeds");
      Assert (C.LMS_Verify (PK, Msg, Sig), "LMS signature verifies");

      declare
         Bad : C.Byte_Array := Sig;
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;
         Assert (not C.LMS_Verify (PK, Msg, Bad), "tampered LMS signature rejected");
      end;

      --  Wrong message must not verify against the genuine signature.
      declare
         Other : constant C.Byte_Array (1 .. 8) := (others => 16#00#);
      begin
         Assert (not C.LMS_Verify (PK, Other, Sig), "wrong message rejected");
      end;

      --  Second signature uses the next leaf and still verifies.
      C.LMS_Sign (SK, Msg, Sig, Ok);
      Assert (Ok and then C.LMS_Verify (PK, Msg, Sig), "second LMS signature verifies");
   end Test_LMS;

   --  Multi-level HSS keygen -> sign -> verify and tamper, for L = 2 and 3.
   procedure Test_HSS (T : in out Fixture) is
      pragma Unreferenced (T);

      procedure One (Levels : Positive; Ots : C.LMOTS_Algorithm) is
         SK   : C.HSS_Private_Key;
         PK   : C.Byte_Array (1 .. C.HSS_Public_Key_Length);
         Sig  : C.Byte_Array (1 .. C.Max_Signature);
         SLen : Natural;
         Ok   : Boolean;
      begin
         C.HSS_KeyGen (Levels, C.LMS_SHA256_M32_H5, Ots, Master, SK, PK);
         C.HSS_Sign (SK, Msg, Sig, SLen, Ok);
         Assert (Ok, "HSS sign succeeds");
         Assert (C.HSS_Verify (PK, Msg, Sig (1 .. SLen)), "HSS signature verifies");
         declare
            Bad : C.Byte_Array := Sig (1 .. SLen);
         begin
            Bad (Bad'Last) := Bad (Bad'Last) xor 1;
            Assert (not C.HSS_Verify (PK, Msg, Bad), "tampered HSS signature rejected");
         end;
      end One;
   begin
      One (1, C.LMOTS_SHA256_N32_W4);
      One (2, C.LMOTS_SHA256_N32_W4);
      One (3, C.LMOTS_SHA256_N32_W8);
   end Test_HSS;

   procedure Test_Sizes (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (C.LMS_Public_Key_Length = 56, "LMS public key is 56 bytes");
      Assert (C.LMS_Signature_Length (C.LMS_SHA256_M32_H5, C.LMOTS_SHA256_N32_W8)
              = 4 + (4 + 32 + 34 * 32) + 4 + 5 * 32, "LMS H5/W8 signature length");
      Assert (C.HSS_Public_Key_Length = 60, "HSS public key is 60 bytes");
   end Test_Sizes;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("LMS: single-tree round-trip + tamper", Test_LMS'Access));
      S.Add_Test (Caller.Create ("LMS: HSS multi-level round-trip + tamper", Test_HSS'Access));
      S.Add_Test (Caller.Create ("LMS: sizes", Test_Sizes'Access));
      return S;
   end Suite;

end LMS_Tests;

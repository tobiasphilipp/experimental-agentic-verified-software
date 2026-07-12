with AUnit.Assertions; use AUnit.Assertions;
with Ada.Streams;       use Ada.Streams;
with Interfaces.C;

package body SSH.Crypto.Tests is

   overriding function Name (Test : Crypto_Test) return AUnit.Message_String is
      pragma Unreferenced (Test);
   begin
      return AUnit.Format ("SSH.Crypto (SPARK backend)");
   end Name;

   overriding procedure Register_Tests (Test : in out Crypto_Test) is
      use AUnit.Test_Cases.Registration;
   begin
      Register_Routine (Test, Test_SHA256'Access, "SHA-256 KAT");
      Register_Routine (Test, Test_Sign_Verify'Access, "Ed25519 sign/verify");
      Register_Routine (Test, Test_X25519_Agreement'Access, "X25519 agreement");
   end Register_Tests;

   procedure Test_SHA256 (Test : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (Test);
      ABC : constant Stream_Element_Array (1 .. 3) := [16#61#, 16#62#, 16#63#];
      Expected : constant Digest_32 :=
        [16#ba#, 16#78#, 16#16#, 16#bf#, 16#8f#, 16#01#, 16#cf#, 16#ea#,
         16#41#, 16#41#, 16#40#, 16#de#, 16#5d#, 16#ae#, 16#22#, 16#23#,
         16#b0#, 16#03#, 16#61#, 16#a3#, 16#96#, 16#17#, 16#7a#, 16#9c#,
         16#b4#, 16#10#, 16#ff#, 16#61#, 16#f2#, 16#00#, 16#15#, 16#ad#];
      Empty : constant Stream_Element_Array (1 .. 0) := [others => 0];
      E_Empty : constant Digest_32 :=
        [16#e3#, 16#b0#, 16#c4#, 16#42#, 16#98#, 16#fc#, 16#1c#, 16#14#,
         16#9a#, 16#fb#, 16#f4#, 16#c8#, 16#99#, 16#6f#, 16#b9#, 16#24#,
         16#27#, 16#ae#, 16#41#, 16#e4#, 16#64#, 16#9b#, 16#93#, 16#4c#,
         16#a4#, 16#95#, 16#99#, 16#1b#, 16#78#, 16#52#, 16#b8#, 16#55#];
   begin
      Assert (SHA256 (ABC) = Expected, "SHA-256(abc) mismatch");
      Assert (SHA256 (Empty) = E_Empty, "SHA-256(empty) mismatch");
      --  Interleave: same input twice is deterministic.
      Assert (SHA256 (ABC) = SHA256 (ABC), "SHA-256 not deterministic");
   end Test_SHA256;

   procedure Test_Sign_Verify (Test : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (Test);
      --  RFC 8032 test 1: seed, and the signature over the empty message.
      Seed : constant Key_32 :=
        [16#9d#, 16#61#, 16#b1#, 16#9d#, 16#ef#, 16#fd#, 16#5a#, 16#60#,
         16#ba#, 16#84#, 16#4a#, 16#f4#, 16#92#, 16#ec#, 16#2c#, 16#c4#,
         16#44#, 16#49#, 16#c5#, 16#69#, 16#7b#, 16#32#, 16#69#, 16#19#,
         16#70#, 16#3b#, 16#ac#, 16#03#, 16#1c#, 16#ae#, 16#7f#, 16#60#];
      Empty : constant Stream_Element_Array (1 .. 0) := [others => 0];
      Msg   : constant Stream_Element_Array (1 .. 3) := [16#61#, 16#62#, 16#63#];
      Pub   : Key_32;
      Sig   : Signature_64;
      Sig2  : Signature_64;
   begin
      Ed25519_Public_Key (Seed, Pub);
      --  Sign and verify the empty message.
      Sign (Seed, Empty, Sig);
      Assert (Verify (Pub, Empty, Sig), "Ed25519 verify(empty) failed");
      --  A different message gets a different, still-valid signature.
      Sign (Seed, Msg, Sig2);
      Assert (Verify (Pub, Msg, Sig2), "Ed25519 verify(abc) failed");
      --  Cross-checks must fail: wrong message, and a tampered signature.
      Assert (not Verify (Pub, Msg, Sig), "Ed25519 accepted wrong message");
      Sig2 (Sig2'Last) := Sig2 (Sig2'Last) xor 1;
      Assert (not Verify (Pub, Msg, Sig2), "Ed25519 accepted tampered sig");
   end Test_Sign_Verify;

   procedure Test_X25519_Agreement
     (Test : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (Test);
      use type Interfaces.C.int;
      A_Pub, A_Priv, B_Pub, B_Priv : Key_32;
      A_Secret, B_Secret           : Key_32;
      Res                          : Interfaces.C.int;
   begin
      Generate_Ephemeral_Keypair (A_Pub, A_Priv, Res);
      Assert (Res = 1, "keygen A failed");
      Generate_Ephemeral_Keypair (B_Pub, B_Priv, Res);
      Assert (Res = 1, "keygen B failed");

      --  Both sides must derive the identical shared secret.
      Derive_Shared_Secret (A_Priv, B_Pub, A_Secret, Res);
      Derive_Shared_Secret (B_Priv, A_Pub, B_Secret, Res);
      Assert (A_Secret = B_Secret, "X25519 shared secrets disagree");

      --  A fresh pair yields a different secret (sanity, not all-zero).
      declare
         C_Pub, C_Priv, C_Secret : Key_32;
      begin
         Generate_Ephemeral_Keypair (C_Pub, C_Priv, Res);
         Derive_Shared_Secret (A_Priv, C_Pub, C_Secret, Res);
         Assert (C_Secret /= A_Secret, "distinct peers gave same secret");
      end;
   end Test_X25519_Agreement;

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      use AUnit.Test_Suites;
      S : constant Access_Test_Suite := New_Suite;
      T : constant access Crypto_Test := new Crypto_Test;
   begin
      Add_Test (S, T);
      return S;
   end Suite;

end SSH.Crypto.Tests;

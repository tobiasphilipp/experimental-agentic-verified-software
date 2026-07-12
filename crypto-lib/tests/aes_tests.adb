with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;          use type Interfaces.Unsigned_8;
with SPARK.Crypto.AES;
with Symmetric_Test_Support; use Symmetric_Test_Support;

package body AES_Tests is

   package A renames SPARK.Crypto.AES;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  FIPS 197 Appendix C single block.
   PT : constant Byte_Array := From_Hex ("00112233445566778899aabbccddeeff");

   procedure Test_AES128 (T : in out Fixture) is
      pragma Unreferenced (T);
      Out16 : Byte_Array (1 .. 16);
   begin
      --  FIPS 197 C.1
      A.AES128_ECB (From_Hex ("000102030405060708090a0b0c0d0e0f"), PT, Out16);
      Eq (Out16, "69c4e0d86a7b0430d8cdb78070b4c55a", "AES-128 C.1");
      --  All-zero key/block known-answer.
      A.AES128_ECB (From_Hex ("00000000000000000000000000000000"),
                    From_Hex ("00000000000000000000000000000000"), Out16);
      Eq (Out16, "66e94bd4ef8a2c3b884cfa59ca342b2e", "AES-128 zero");
      --  NIST SP 800-38A ECB-AES128 block 1.
      A.AES128_ECB (From_Hex ("2b7e151628aed2a6abf7158809cf4f3c"),
                    From_Hex ("6bc1bee22e409f96e93d7e117393172a"), Out16);
      Eq (Out16, "3ad77bb40d7a3660a89ecaf32466ef97", "AES-128 SP800-38A");
   end Test_AES128;

   procedure Test_AES256 (T : in out Fixture) is
      pragma Unreferenced (T);
      Out16 : Byte_Array (1 .. 16);
   begin
      --  FIPS 197 C.3
      A.AES256_ECB
        (From_Hex ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
         PT, Out16);
      Eq (Out16, "8ea2b7ca516745bfeafc49904b496089", "AES-256 C.3");
      --  All-zero key/block known-answer.
      A.AES256_ECB (From_Hex ("00000000000000000000000000000000"
                            & "00000000000000000000000000000000"),
                    From_Hex ("00000000000000000000000000000000"), Out16);
      Eq (Out16, "dc95c078a2408989ad48a21492842087", "AES-256 zero");
      --  NIST SP 800-38A ECB-AES256 block 1.
      A.AES256_ECB (From_Hex ("603deb1015ca71be2b73aef0857d7781"
                            & "1f352c073b6108d72d9810a30914dff4"),
                    From_Hex ("6bc1bee22e409f96e93d7e117393172a"), Out16);
      Eq (Out16, "f3eed1bdb5d2a03c064b5a7e3db181f8", "AES-256 SP800-38A");
   end Test_AES256;

   --  Negative / sensitivity test: a corrupted expected value is rejected, and
   --  a one-bit change to key or plaintext changes the ciphertext.
   procedure Test_Negative (T : in out Fixture) is
      pragma Unreferenced (T);
      Key   : constant Byte_Array := From_Hex ("000102030405060708090a0b0c0d0e0f");
      Out16, Out2 : Byte_Array (1 .. 16);
   begin
      A.AES128_ECB (Key, PT, Out16);
      Neq (Out16, "79c4e0d86a7b0430d8cdb78070b4c55a", "AES-128 vs corrupted ct");
      --  Flip one plaintext bit -> different ciphertext.
      A.AES128_ECB (Key, Flip_Bit (PT, 0), Out2);
      Assert (To_Hex (Out16) /= To_Hex (Out2), "AES-128 plaintext sensitivity");
      --  Flip one key bit -> different ciphertext.
      A.AES128_ECB (Flip_Bit (Key, 5), PT, Out2);
      Assert (To_Hex (Out16) /= To_Hex (Out2), "AES-128 key sensitivity");
   end Test_Negative;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("AES: AES-128-ECB", Test_AES128'Access));
      S.Add_Test (Caller.Create ("AES: AES-256-ECB", Test_AES256'Access));
      S.Add_Test (Caller.Create ("AES: negative/sensitivity", Test_Negative'Access));
      return S;
   end Suite;

end AES_Tests;

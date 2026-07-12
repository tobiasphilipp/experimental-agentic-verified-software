with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;          use type Interfaces.Unsigned_8;
with SPARK.Crypto.AES_BS;
with SPARK.Crypto.AES_CTR;
with Symmetric_Test_Support; use Symmetric_Test_Support;

package body AES_BS_Tests is

   package BS  renames SPARK.Crypto.AES_BS;
   package Ref renames SPARK.Crypto.AES_CTR;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   K128 : constant Byte_Array := From_Hex ("2b7e151628aed2a6abf7158809cf4f3c");
   K256 : constant Byte_Array := From_Hex
     ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
   IV   : constant Byte_Array := From_Hex ("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
   PT   : constant Byte_Array := From_Hex
     ("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
      & "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");

   --  NIST SP 800-38A F.5 known-answer (OpenSSL cross-checked).
   procedure Test_KAT (T : in out Fixture) is
      pragma Unreferenced (T);
      O : Byte_Array (1 .. PT'Length);
   begin
      BS.Crypt_From_IV (K128, IV, PT, O);
      Eq (O, "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
            & "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee",
          "AES-128-BS-CTR SP800-38A");
      BS.Crypt_From_IV (K256, IV, PT, O);
      Eq (O, "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"
            & "2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6",
          "AES-256-BS-CTR SP800-38A");
      --  CTR is its own inverse.
      declare
         R : Byte_Array (1 .. PT'Length);
      begin
         BS.Crypt_From_IV (K256, IV, O, R);
         Assert (To_Hex (R) = To_Hex (PT), "AES-256-BS-CTR roundtrip");
      end;
   end Test_KAT;

   --  Equivalence to the proven AES_CTR across tail lengths that exercise the
   --  4-block group boundary (1, 7, 8, 9, 16 blocks).
   procedure Test_Equiv_Tails (T : in out Fixture) is
      pragma Unreferenced (T);
      Lengths : constant array (1 .. 5) of Natural := (1, 7, 8, 9, 16);
   begin
      for L of Lengths loop
         declare
            P  : constant Byte_Array := Pattern (L * 16);
            B  : Byte_Array (1 .. L * 16);
            C  : Byte_Array (1 .. L * 16);
         begin
            BS.Crypt_From_IV  (K256, IV, P, B);
            Ref.Crypt_From_IV (K256, IV, P, C);
            Assert (To_Hex (B) = To_Hex (C),
              "AES_BS == AES_CTR, blocks =" & Natural'Image (L));
         end;
      end loop;
   end Test_Equiv_Tails;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("AES_BS: NIST SP800-38A CTR KAT", Test_KAT'Access));
      S.Add_Test (Caller.Create ("AES_BS: equals AES_CTR across tails",
        Test_Equiv_Tails'Access));
      return S;
   end Suite;

end AES_BS_Tests;

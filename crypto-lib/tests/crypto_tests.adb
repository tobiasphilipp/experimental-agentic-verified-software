with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Crypto.ML_DSA;              use SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.Crypto;
with ML_DSA_Test_Support;        use ML_DSA_Test_Support;

package body Crypto_Tests is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  Known-answer tests for the OpenSSL XOF/digest bindings.  These pin the
   --  primitives we build the whole scheme on, against published NIST values.

   procedure Test_SHAKE256_Empty (T : in out Fixture) is
      pragma Unreferenced (T);
      Out_Buf : Byte_Array (1 .. 32);
   begin
      SPARK.Crypto.ML_DSA.Crypto.SHAKE256 (From_Hex (""), Out_Buf);
      Assert_Equal
        (Out_Buf,
         From_Hex
           ("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"),
         "SHAKE256(empty,32)");
   end Test_SHAKE256_Empty;

   procedure Test_SHAKE128_Empty (T : in out Fixture) is
      pragma Unreferenced (T);
      Out_Buf : Byte_Array (1 .. 32);
   begin
      SPARK.Crypto.ML_DSA.Crypto.SHAKE128 (From_Hex (""), Out_Buf);
      Assert_Equal
        (Out_Buf,
         From_Hex
           ("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
         "SHAKE128(empty,32)");
   end Test_SHAKE128_Empty;

   procedure Test_SHA256_Abc (T : in out Fixture) is
      pragma Unreferenced (T);
      Out_Buf : Byte_Array (1 .. 32);
   begin
      --  "abc" = 616263
      SPARK.Crypto.ML_DSA.Crypto.SHA256 (From_Hex ("616263"), Out_Buf);
      Assert_Equal
        (Out_Buf,
         From_Hex
           ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
         "SHA256(abc)");
   end Test_SHA256_Abc;

   procedure Test_SHA512_Abc (T : in out Fixture) is
      pragma Unreferenced (T);
      Out_Buf : Byte_Array (1 .. 64);
   begin
      SPARK.Crypto.ML_DSA.Crypto.SHA512 (From_Hex ("616263"), Out_Buf);
      Assert_Equal
        (Out_Buf,
         From_Hex
           ("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            & "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
         "SHA512(abc)");
   end Test_SHA512_Abc;

   procedure Test_SHAKE256_Long (T : in out Fixture) is
      pragma Unreferenced (T);
      --  SHAKE256 of "abc" at 64 bytes (NIST example value).
      Out_Buf : Byte_Array (1 .. 64);
   begin
      SPARK.Crypto.ML_DSA.Crypto.SHAKE256 (From_Hex ("616263"), Out_Buf);
      Assert_Equal
        (Out_Buf,
         From_Hex
           ("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
            & "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"),
         "SHAKE256(abc,64)");
   end Test_SHAKE256_Long;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Crypto: SHAKE256(empty)", Test_SHAKE256_Empty'Access));
      S.Add_Test (Caller.Create ("Crypto: SHAKE128(empty)", Test_SHAKE128_Empty'Access));
      S.Add_Test (Caller.Create ("Crypto: SHA256(abc)", Test_SHA256_Abc'Access));
      S.Add_Test (Caller.Create ("Crypto: SHA512(abc)", Test_SHA512_Abc'Access));
      S.Add_Test (Caller.Create ("Crypto: SHAKE256(abc,64)", Test_SHAKE256_Long'Access));
      return S;
   end Suite;

end Crypto_Tests;

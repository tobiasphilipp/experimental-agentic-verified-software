with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;          use type Interfaces.Unsigned_8;
with SPARK.Crypto.SHA3;
with Symmetric_Test_Support; use Symmetric_Test_Support;

package body SHA3_Tests is

   package H renames SPARK.Crypto.SHA3;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   Empty : constant Byte_Array (1 .. 0) := (others => 0);
   ABC   : constant Byte_Array := From_Hex ("616263");

   --  SHAKE -----------------------------------------------------------------
   procedure Test_SHAKE128 (T : in out Fixture) is
      pragma Unreferenced (T);
      O32  : Byte_Array (1 .. 32);
      O200 : Byte_Array (1 .. 200);
   begin
      H.SHAKE128 (Empty, O32);
      Eq (O32, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26", "SHAKE128(empty,32)");
      --  boundary cases around the 168-byte rate
      H.SHAKE128 (Pattern (167), O32);
      Eq (O32, "f556a4f5ec6d8c971f1d0ca3c0dc1a33f4c2878b8c54d313560a66be26b6266f", "SHAKE128(167)");
      H.SHAKE128 (Pattern (168), O32);
      Eq (O32, "0a0378144caa796f9bc4af37b5329eefbf846dd0f089d87ce1f0665e033f7d26", "SHAKE128(168)");
      H.SHAKE128 (Pattern (169), O32);
      Eq (O32, "66469aa3d4eee62f2073f88dedd39e88c41bda26cd5989d02d74de48c57910a7", "SHAKE128(169)");
      --  long output: spans multiple squeeze blocks (rate 168)
      H.SHAKE128 (Empty, O200);
      Eq (O200,
          "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
          & "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2"
          & "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2"
          & "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea"
          & "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdef"
          & "aee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d"
          & "ef58538b8d23f877", "SHAKE128(empty,200)");
   end Test_SHAKE128;

   procedure Test_SHAKE256 (T : in out Fixture) is
      pragma Unreferenced (T);
      O32 : Byte_Array (1 .. 32);
      O64 : Byte_Array (1 .. 64);
   begin
      H.SHAKE256 (Empty, O32);
      Eq (O32, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f", "SHAKE256(empty,32)");
      H.SHAKE256 (ABC, O64);
      Eq (O64,
          "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
          & "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
          "SHAKE256(abc,64)");
      H.SHAKE256 (Pattern (300), O64);
      Eq (O64,
          "07eddb1a8780d5425374583dfe77c2a6eaa2fe9850561ec5da43b53ca1fa3cbd"
          & "4dc16e8a821a9ff9444ad8018c562c9532065205608969e0962931777a7a4522",
          "SHAKE256(300,64)");
   end Test_SHAKE256;

   --  SHA3 ------------------------------------------------------------------
   procedure Test_SHA3_224 (T : in out Fixture) is
      pragma Unreferenced (T);
      O : Byte_Array (1 .. 28);
   begin
      H.SHA3_224 (Empty, O);
      Eq (O, "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7", "SHA3-224(empty)");
      H.SHA3_224 (ABC, O);
      Eq (O, "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf", "SHA3-224(abc)");
      H.SHA3_224 (Pattern (100), O);
      Eq (O, "6a77cc8b1fc39274353b791ed50198fe078043cfe9b5c14739df6610", "SHA3-224(100)");
      H.SHA3_224 (Pattern (200), O);
      Eq (O, "6c522115fcc727c4c58e4dd4da4700b93770e6949bc6c48340fe7690", "SHA3-224(200)");
      --  boundary cases around the 144-byte rate
      H.SHA3_224 (Pattern (143), O);
      Eq (O, "c2a9309fc6515d9fbe5ef7a3e0564db624dd09b929ca2b1ffa18812a", "SHA3-224(143)");
      H.SHA3_224 (Pattern (144), O);
      Eq (O, "5ef3b6997c26cd80851aa0f2e8cd45092f5799fb34a71108d0e7b290", "SHA3-224(144)");
      H.SHA3_224 (Pattern (145), O);
      Eq (O, "c3ca7fa2c4672bc1a45dced7644fc0b2c80050fdcb141e6f4357c493", "SHA3-224(145)");
   end Test_SHA3_224;

   procedure Test_SHA3_384 (T : in out Fixture) is
      pragma Unreferenced (T);
      O : Byte_Array (1 .. 48);
   begin
      H.SHA3_384 (Empty, O);
      Eq (O, "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bb"
           & "ee983a2ac3713831264adb47fb6bd1e058d5f004", "SHA3-384(empty)");
      H.SHA3_384 (ABC, O);
      Eq (O, "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0"
           & "e49be4b298d88cea927ac7f539f1edf228376d25", "SHA3-384(abc)");
      H.SHA3_384 (Pattern (100), O);
      Eq (O, "f86d269be5daf8e61d1820473094712390d6e96040f2b34a71826e90"
           & "ee2986dd23a4c418613dfbeecc7f95a9d51d10e3", "SHA3-384(100)");
      H.SHA3_384 (Pattern (200), O);
      Eq (O, "f19282411f575334d68cc97bd73456b4b134ad35193dc5a4298d8994"
           & "0da9f49d7611babe56348a93c2135e29194f9403", "SHA3-384(200)");
      --  boundary cases around the 104-byte rate
      H.SHA3_384 (Pattern (103), O);
      Eq (O, "8369e3de16e4eaf50c26d53776bea03d2b8e7642d30ff4837aa04fba"
           & "76f33bf7ee9ecdefc4a6a3fef9239af7618a7680", "SHA3-384(103)");
      H.SHA3_384 (Pattern (104), O);
      Eq (O, "e2e0f67ac96a8f64ad89128948389b2a995ecae22470af041e34ede4"
           & "d915dbb5494dfa157f9bb12c2ab13ac23b1cf14b", "SHA3-384(104)");
      H.SHA3_384 (Pattern (105), O);
      Eq (O, "7c80f0b2b25f7d23d443bd2617ec586e3f784554360b8ad7d1ea5914"
           & "64991633fc98f6b8c022ac11a7ee9f81994cc651", "SHA3-384(105)");
   end Test_SHA3_384;

   procedure Test_SHA3_256 (T : in out Fixture) is
      pragma Unreferenced (T);
      O : Byte_Array (1 .. 32);
   begin
      H.SHA3_256 (Empty, O);
      Eq (O, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", "SHA3-256(empty)");
      H.SHA3_256 (ABC, O);
      Eq (O, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", "SHA3-256(abc)");
      H.SHA3_256 (Pattern (200), O);
      Eq (O, "1bea1a85c82f141d118988be6f7a7c0875a45c1a9820f2e1d7797061d2b3d86a", "SHA3-256(200)");
   end Test_SHA3_256;

   procedure Test_SHA3_512 (T : in out Fixture) is
      pragma Unreferenced (T);
      O : Byte_Array (1 .. 64);
   begin
      H.SHA3_512 (Empty, O);
      Eq (O,
          "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
          & "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
          "SHA3-512(empty)");
      H.SHA3_512 (ABC, O);
      Eq (O,
          "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
          & "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
          "SHA3-512(abc)");
      H.SHA3_512 (Pattern (100), O);
      Eq (O,
          "fd884e0e19f8ba1e23e939e5149c4b7afa382ecb404f0bb54a799fa71634ff4c"
          & "0712217f479f20d64a6f5f51841c7d5ebeff9f89fa578efc91c02e98dc13641f",
          "SHA3-512(100)");
   end Test_SHA3_512;

   --  Negative / sensitivity test.
   procedure Test_Negative (T : in out Fixture) is
      pragma Unreferenced (T);
      O, O2 : Byte_Array (1 .. 32);
   begin
      H.SHA3_256 (ABC, O);
      Neq (O, "4a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
           "SHA3-256(abc) vs corrupted-first-nibble");
      H.SHA3_256 (Flip_Bit (ABC, 0), O2);
      Assert (To_Hex (O) /= To_Hex (O2), "SHA3-256 avalanche bit 0");
      H.SHA3_256 (Flip_Bit (ABC, 17), O2);
      Assert (To_Hex (O) /= To_Hex (O2), "SHA3-256 avalanche bit 17");
   end Test_Negative;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("SHA3: SHAKE128", Test_SHAKE128'Access));
      S.Add_Test (Caller.Create ("SHA3: SHAKE256", Test_SHAKE256'Access));
      S.Add_Test (Caller.Create ("SHA3: SHA3-224", Test_SHA3_224'Access));
      S.Add_Test (Caller.Create ("SHA3: SHA3-256", Test_SHA3_256'Access));
      S.Add_Test (Caller.Create ("SHA3: SHA3-384", Test_SHA3_384'Access));
      S.Add_Test (Caller.Create ("SHA3: SHA3-512", Test_SHA3_512'Access));
      S.Add_Test (Caller.Create ("SHA3: negative/sensitivity", Test_Negative'Access));
      return S;
   end Suite;

end SHA3_Tests;

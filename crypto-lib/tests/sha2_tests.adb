with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;          use type Interfaces.Unsigned_8;
with SPARK.Crypto.SHA2;
with Symmetric_Test_Support; use Symmetric_Test_Support;

package body SHA2_Tests is

   package H renames SPARK.Crypto.SHA2;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   Empty : constant Byte_Array (1 .. 0) := (others => 0);
   ABC   : constant Byte_Array := From_Hex ("616263");

   --  SHA-256 core variants -------------------------------------------------
   procedure Test_SHA224 (T : in out Fixture) is
      pragma Unreferenced (T);
      O : Byte_Array (1 .. 28);
   begin
      H.SHA224 (Empty, O);
      Eq (O, "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f", "SHA-224(empty)");
      H.SHA224 (ABC, O);
      Eq (O, "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7", "SHA-224(abc)");
      H.SHA224 (Pattern (200), O);
      Eq (O, "8edb89dce72856ad1b70210c7238d8d73ffa7bea8996697db6aad346", "SHA-224(200)");
      --  block-boundary lengths (one-block vs two-block padding split at 55/56)
      H.SHA224 (Pattern (55), O);
      Eq (O, "4536f7e80b16d78a4bb94614bc8c56efeba723f643ab709b34105e29", "SHA-224(55)");
      H.SHA224 (Pattern (56), O);
      Eq (O, "ffa2976feb279be945a932fbc6b08536b606ba124d8f7c0cc4d5ca68", "SHA-224(56)");
      H.SHA224 (Pattern (64), O);
      Eq (O, "f7ebe2caa6adf802424414ed9ae3d1887a1f662b56706704edb54027", "SHA-224(64)");
      H.SHA224 (Pattern (128), O);
      Eq (O, "2e46e444bd988b20a60ff9c398b5241c97305ebfda69e45607dc2a0a", "SHA-224(128)");
   end Test_SHA224;

   procedure Test_SHA256 (T : in out Fixture) is
      pragma Unreferenced (T);
      O : Byte_Array (1 .. 32);
   begin
      H.SHA256 (Empty, O);
      Eq (O, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256(empty)");
      H.SHA256 (ABC, O);
      Eq (O, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256(abc)");
      H.SHA256 (Pattern (200), O);
      Eq (O, "397276ea1f65a10cbd90e9d622ab533cf9fc4e14056fc9915feb8f4a52d47dc7", "SHA-256(200)");
      --  block-boundary lengths around 55/56 (one vs two block) and 64/128.
      H.SHA256 (Pattern (55), O);
      Eq (O, "16fa57a0a3423a715d594516339f36189d6b5f93754a9714fef202616a9fabfe", "SHA-256(55)");
      H.SHA256 (Pattern (56), O);
      Eq (O, "c37b44e5f1b18554b36966f4f8e08bfbf3164c4b6c10374d12d89850892073c5", "SHA-256(56)");
      H.SHA256 (Pattern (63), O);
      Eq (O, "bbba992d2c85af960fb2987a1fd05e0aa82a3db3c740dd8982a9e273b75e36a3", "SHA-256(63)");
      H.SHA256 (Pattern (64), O);
      Eq (O, "66bd4633ed6f71c4ecfa4763bf7ba1c8ec7612de9aa6c0578a7b675207c71e0b", "SHA-256(64)");
      H.SHA256 (Pattern (119), O);
      Eq (O, "a3ed307b730fa77c07531300c6e4a282330011d4d4caf6bb7b63ae05950f4b66", "SHA-256(119)");
      H.SHA256 (Pattern (120), O);
      Eq (O, "8e3b15d9fea7472655aa069620b7f8c2e55ee1499f763200a7515fe826e99d20", "SHA-256(120)");
      H.SHA256 (Pattern (127), O);
      Eq (O, "44480fb9672845177f5368a08b69ea263275f2a5ec42e06a933370fe0d2968a4", "SHA-256(127)");
      H.SHA256 (Pattern (128), O);
      Eq (O, "e462c130fef8c97e34f7dc3ff3ad2f8b3533ab849af21c10531552a2852387a4", "SHA-256(128)");
   end Test_SHA256;

   --  SHA-512 core variants -------------------------------------------------
   procedure Test_SHA384 (T : in out Fixture) is
      pragma Unreferenced (T);
      O : Byte_Array (1 .. 48);
   begin
      H.SHA384 (Empty, O);
      Eq (O, "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf"
           & "63f6e1da274edebfe76f65fbd51ad2f14898b95b", "SHA-384(empty)");
      H.SHA384 (ABC, O);
      Eq (O, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a"
           & "43ff5bed8086072ba1e7cc2358baeca134c825a7", "SHA-384(abc)");
      H.SHA384 (Pattern (200), O);
      Eq (O, "bc15bdb8bb58fcb4f3aa0d4980b2af27de572045abfe61fb0599f7a4"
           & "c5b449d88f8612b8ac2492837637dfc6ed4d6963", "SHA-384(200)");
      --  block-boundary lengths around 111/112 (one vs two block) and 128.
      H.SHA384 (Pattern (111), O);
      Eq (O, "89c1d81d1cbc65ca869e61315165f6c3c2468b518cd03f641fac6cf9"
           & "d1e857889807399d23113dc8ba27f5eac8b68ac2", "SHA-384(111)");
      H.SHA384 (Pattern (112), O);
      Eq (O, "7b412ee8bc1953a28becb4f3417b3f0ceb41b4fc74d40f3054156e7c"
           & "b3220b9adf7589cb9a92bc17537873b7ce1161c8", "SHA-384(112)");
      H.SHA384 (Pattern (128), O);
      Eq (O, "147ae27db2fd5e4381c21983e753d8f761190fac65a833746ff2558a"
           & "bc9c3244279b8c880537ca2990aacee7bf20358e", "SHA-384(128)");
   end Test_SHA384;

   procedure Test_SHA512 (T : in out Fixture) is
      pragma Unreferenced (T);
      O : Byte_Array (1 .. 64);
   begin
      H.SHA512 (Empty, O);
      Eq (O, "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
           & "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
           "SHA-512(empty)");
      H.SHA512 (ABC, O);
      Eq (O, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
           & "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
           "SHA-512(abc)");
      H.SHA512 (Pattern (200), O);
      Eq (O, "f406d7af1ebe5b4517bf7d1c1ec07874b5df9ede1495c9450daca8ce37570bc2"
           & "76ba10cca3d4688108e75cee557ec24e9cc15545243d64378339351e9d12cb5e",
           "SHA-512(200)");
      --  block-boundary lengths around 111/112 (one vs two block), 128, 239/240.
      H.SHA512 (Pattern (111), O);
      Eq (O, "3dfde1184fd99f233f98be4250f4edb9b535157909b668334370742204d97e04"
           & "7f1fd6a74bb5ba447f337286f421d9af957811f7ef62a458771457da126cb65e",
           "SHA-512(111)");
      H.SHA512 (Pattern (112), O);
      Eq (O, "acc96c509e6d01787330a4c6a241e2cda9dcc2529dbe4288dbbcc3812133233c"
           & "4698831127cf6ed0b333632b22715a5ce53a0a1002a684367b71c98aa6d1d900",
           "SHA-512(112)");
      H.SHA512 (Pattern (128), O);
      Eq (O, "31f33a52b36dc2e70c83b604fa999a5cabf33bf70e4556fbed7bff10870c1b7b"
           & "241dd3f15d1ade24599f068fc58ab51e0028b0f0c98895c23358e8dee032ce06",
           "SHA-512(128)");
      H.SHA512 (Pattern (240), O);
      Eq (O, "67b19552bd96d84b251b262b7eef6fe73b2fdeabc4a4a0e4de2c8c621ee39572"
           & "9b3877c85c2b0fa79e379ca718f1a00d7508d8a5c04967fe240d4608edf05c10",
           "SHA-512(240)");
   end Test_SHA512;

   --  Truncated SHA-512 variants (NIST-published empty/abc; multi-block oracle)
   procedure Test_SHA512_224 (T : in out Fixture) is
      pragma Unreferenced (T);
      O : Byte_Array (1 .. 28);
   begin
      H.SHA512_224 (Empty, O);
      Eq (O, "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4", "SHA-512/224(empty)");
      H.SHA512_224 (ABC, O);
      Eq (O, "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa", "SHA-512/224(abc)");
      H.SHA512_224 (Pattern (200), O);
      Eq (O, "658b7a62a4ad3c08650a56d0b25d54471a7ee0e7462d0dc502cf9e52", "SHA-512/224(200)");
   end Test_SHA512_224;

   procedure Test_SHA512_256 (T : in out Fixture) is
      pragma Unreferenced (T);
      O : Byte_Array (1 .. 32);
   begin
      H.SHA512_256 (Empty, O);
      Eq (O, "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a", "SHA-512/256(empty)");
      H.SHA512_256 (ABC, O);
      Eq (O, "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23", "SHA-512/256(abc)");
      H.SHA512_256 (Pattern (200), O);
      Eq (O, "40d91e923fa0996cee4f885e3cbd3ace3b6277a318319312a31b0926f660c59a", "SHA-512/256(200)");
      --  block-boundary lengths around 111/112 and 128.
      H.SHA512_256 (Pattern (111), O);
      Eq (O, "4029d3ebe870f8fbbe5581f06af38bacdb2668f163b2e029e25df76d4d1c821f", "SHA-512/256(111)");
      H.SHA512_256 (Pattern (112), O);
      Eq (O, "fe94f52a770b70981e9f93f552e5c3220511bf1649da73f01ff750ff2dc0b783", "SHA-512/256(112)");
      H.SHA512_256 (Pattern (128), O);
      Eq (O, "053663d67952eb1446db66a0346dac5cc47ba6aca7e350a2b0ffdfa29cf21e7c", "SHA-512/256(128)");
   end Test_SHA512_256;

   --  Negative / sensitivity tests: the harness genuinely discriminates, and
   --  the primitive is input-sensitive (one-bit avalanche).
   procedure Test_Negative (T : in out Fixture) is
      pragma Unreferenced (T);
      O, O2 : Byte_Array (1 .. 32);
   begin
      H.SHA256 (ABC, O);
      --  A one-nibble corruption of the known-good digest must NOT match.
      Neq (O, "ca7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
           "SHA-256(abc) vs corrupted-first-nibble");
      Neq (O, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ae",
           "SHA-256(abc) vs corrupted-last-nibble");
      --  Flipping one input bit changes the digest (avalanche).
      H.SHA256 (Flip_Bit (ABC, 0), O2);
      Assert (To_Hex (O) /= To_Hex (O2), "SHA-256 avalanche bit 0");
      H.SHA256 (Flip_Bit (ABC, 23), O2);
      Assert (To_Hex (O) /= To_Hex (O2), "SHA-256 avalanche bit 23");
   end Test_Negative;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("SHA2: SHA-224", Test_SHA224'Access));
      S.Add_Test (Caller.Create ("SHA2: SHA-256", Test_SHA256'Access));
      S.Add_Test (Caller.Create ("SHA2: SHA-384", Test_SHA384'Access));
      S.Add_Test (Caller.Create ("SHA2: SHA-512", Test_SHA512'Access));
      S.Add_Test (Caller.Create ("SHA2: SHA-512/224", Test_SHA512_224'Access));
      S.Add_Test (Caller.Create ("SHA2: SHA-512/256", Test_SHA512_256'Access));
      S.Add_Test (Caller.Create ("SHA2: negative/sensitivity", Test_Negative'Access));
      return S;
   end Suite;

end SHA2_Tests;

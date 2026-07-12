with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;          use type Interfaces.Unsigned_8;
with SPARK.Crypto.Ed25519;
with Symmetric_Test_Support; use Symmetric_Test_Support;

package body Ed25519_Tests is

   package E renames SPARK.Crypto.Ed25519;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  RFC 8032 §7.1 test 2 (1-byte message) and test 3 (2-byte message).
   procedure Test_Vectors (T : in out Fixture) is
      pragma Unreferenced (T);
      Pub : Byte_Array (1 .. 32);
      Sig : Byte_Array (1 .. 64);
   begin
      E.Keypair
        (From_Hex ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
         Pub);
      Eq (Pub, "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
          "RFC 8032 test2 public key");
      E.Sign
        (From_Hex ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
         From_Hex ("72"), Sig);
      Eq (Sig, "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
             & "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
          "RFC 8032 test2 signature");
      Assert
        (E.Verify
           (From_Hex ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
            From_Hex ("72"),
            From_Hex ("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                    & "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")),
         "RFC 8032 test2 verify");
   end Test_Vectors;

   --  Empty-message case (RFC 8032 test 1).
   procedure Test_Empty (T : in out Fixture) is
      pragma Unreferenced (T);
      Empty : constant Byte_Array (1 .. 0) := (others => 0);
      Sig   : Byte_Array (1 .. 64);
   begin
      E.Sign
        (From_Hex ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
         Empty, Sig);
      Eq (Sig, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e0652249015"
             & "55fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
          "RFC 8032 test1 (empty message) signature");
   end Test_Empty;

   --  Round-trip + negative: tampered signature, wrong message, wrong key.
   procedure Test_Negative (T : in out Fixture) is
      pragma Unreferenced (T);
      Seed : constant Byte_Array :=
        From_Hex ("0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210");
      Msg  : constant Byte_Array := From_Hex ("48656c6c6f2c20454432353531392e");  --  "Hello, Ed25519."
      Pub, Pub2 : Byte_Array (1 .. 32);
      Sig  : Byte_Array (1 .. 64);
      Bad  : Byte_Array (1 .. 64);
   begin
      E.Keypair (Seed, Pub);
      E.Sign (Seed, Msg, Sig);
      Assert (E.Verify (Pub, Msg, Sig), "round-trip verify");
      --  Tampered signature.
      Bad := Sig;
      Bad (Bad'Last) := Bad (Bad'Last) xor 1;
      Assert (not E.Verify (Pub, Msg, Bad), "tampered signature rejected");
      --  Wrong message.
      Assert (not E.Verify (Pub, Flip_Bit (Msg, 0), Sig), "wrong message rejected");
      --  Wrong key.
      E.Keypair (Flip_Bit (Seed, 7), Pub2);
      Assert (not E.Verify (Pub2, Msg, Sig), "wrong key rejected");
      --  Determinism.
      declare
         Sig2 : Byte_Array (1 .. 64);
      begin
         E.Sign (Seed, Msg, Sig2);
         Assert (To_Hex (Sig) = To_Hex (Sig2), "deterministic signature");
      end;
   end Test_Negative;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Ed25519: RFC 8032 vectors", Test_Vectors'Access));
      S.Add_Test (Caller.Create ("Ed25519: empty message", Test_Empty'Access));
      S.Add_Test (Caller.Create ("Ed25519: negative/round-trip", Test_Negative'Access));
      return S;
   end Suite;

end Ed25519_Tests;

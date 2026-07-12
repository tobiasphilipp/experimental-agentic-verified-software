with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Crypto.X25519;
with Symmetric_Test_Support; use Symmetric_Test_Support;

package body X25519_Tests is

   package X renames SPARK.Crypto.X25519;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  RFC 7748 §5.2 vectors.
   procedure Test_Vectors (T : in out Fixture) is
      pragma Unreferenced (T);
      Out32 : Byte_Array (1 .. 32);
   begin
      X.X25519
        (From_Hex ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
         From_Hex ("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
         Out32);
      Eq (Out32, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
          "RFC 7748 vector 1");
      X.X25519
        (From_Hex ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
         From_Hex ("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
         Out32);
      Eq (Out32, "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
          "RFC 7748 vector 2");
   end Test_Vectors;

   --  RFC 7748 §6.1 Diffie-Hellman: both parties derive the same secret.
   procedure Test_DH (T : in out Fixture) is
      pragma Unreferenced (T);
      A_Priv : constant Byte_Array :=
        From_Hex ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
      B_Priv : constant Byte_Array :=
        From_Hex ("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
      A_Pub, B_Pub, S1, S2 : Byte_Array (1 .. 32);
   begin
      X.Public_Key (A_Priv, A_Pub);
      Eq (A_Pub, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
          "Alice public");
      X.Public_Key (B_Priv, B_Pub);
      Eq (B_Pub, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
          "Bob public");
      X.X25519 (A_Priv, B_Pub, S1);
      X.X25519 (B_Priv, A_Pub, S2);
      Eq (S1, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
          "shared secret (Alice)");
      Assert (To_Hex (S1) = To_Hex (S2), "X25519: both parties agree");
   end Test_DH;

   --  Negative: a one-bit change to the peer key changes the shared secret.
   procedure Test_Negative (T : in out Fixture) is
      pragma Unreferenced (T);
      Priv : constant Byte_Array :=
        From_Hex ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
      Peer : constant Byte_Array :=
        From_Hex ("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
      S, S2 : Byte_Array (1 .. 32);
   begin
      X.X25519 (Priv, Peer, S);
      Neq (S, "5a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
           "shared vs corrupted");
      X.X25519 (Priv, Flip_Bit (Peer, 3), S2);
      Assert (To_Hex (S) /= To_Hex (S2), "X25519: peer-key sensitivity");
   end Test_Negative;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("X25519: RFC 7748 vectors", Test_Vectors'Access));
      S.Add_Test (Caller.Create ("X25519: Diffie-Hellman agreement", Test_DH'Access));
      S.Add_Test (Caller.Create ("X25519: negative/sensitivity", Test_Negative'Access));
      return S;
   end Suite;

end X25519_Tests;

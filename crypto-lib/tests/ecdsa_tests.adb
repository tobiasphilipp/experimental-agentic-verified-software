--  ECDSA P-256 signature-verification KAT.  Vectors generated with OpenSSL: a
--  prime256v1 key signs the ASCII message "hello SPARK ECDSA verify" with
--  SHA-256.  Pub is the uncompressed point (0x04 || X || Y); Sig is the ASN.1
--  DER ECDSA-Sig-Value.  Verify must accept the real signature and reject
--  tampered ones.
with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Crypto.ECDSA_P256;
with Symmetric_Test_Support; use Symmetric_Test_Support;

package body ECDSA_Tests is

   package EC renames SPARK.Crypto.ECDSA_P256;

   Pub : constant String :=
     "04f916a1167454670aca3fdf5ebb5a990b2cb4c93cffe65576721ee5e6cd2868" &
     "cbedbb1d18ffedf85871c1e28b0cb24da78c14b03d67eeec230eb95d32105f0d57";
   Sig : constant String :=
     "304402206ed421e79f790013bf66437d5bec83514cd23ce2ae14ecf2092b14b1" &
     "df16f36102202e003657827487b5b16408ed9c4eda89eee1a82f017004d21efd" &
     "b52f6514c584";
   --  "hello SPARK ECDSA verify"
   Msg : constant String :=
     "68656c6c6f20535041524b20454344534120766572696679";

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Verify (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (EC.Verify_DER_SHA256
                (From_Hex (Pub), From_Hex (Sig), From_Hex (Msg)),
              "ECDSA P-256 / SHA-256 OpenSSL signature verifies");
      Assert (not EC.Verify_DER_SHA256
                (From_Hex (Pub), From_Hex (Sig), Flip_Bit (From_Hex (Msg), 0)),
              "wrong message rejected");
      Assert (not EC.Verify_DER_SHA256
                (Flip_Bit (From_Hex (Pub), 16), From_Hex (Sig), From_Hex (Msg)),
              "wrong public key rejected");
      Assert (not EC.Verify_DER_SHA256
                (From_Hex (Pub), Flip_Bit (From_Hex (Sig), 60), From_Hex (Msg)),
              "tampered signature rejected");
   end Test_Verify;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("ECDSA-P256: SHA-256 DER (OpenSSL KAT)",
                                 Test_Verify'Access));
      return S;
   end Suite;

end ECDSA_Tests;

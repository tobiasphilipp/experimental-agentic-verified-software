with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;          use type Interfaces.Unsigned_8;
with SPARK.Crypto.AES_GCM;
with Symmetric_Test_Support; use Symmetric_Test_Support;

package body AES_GCM_Tests is

   package G renames SPARK.Crypto.AES_GCM;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   K256 : constant Byte_Array :=
     From_Hex ("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
   IV   : constant Byte_Array := From_Hex ("cafebabefacedbaddecaf888");
   AAD  : constant Byte_Array := From_Hex ("feedfacedeadbeeffeedfacedeadbeefabaddad2");
   PT   : constant Byte_Array :=
     From_Hex ("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
             & "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");

   --  NIST SP 800-38D / McGrew test case 16 (AES-256 with AAD).
   procedure Test_Vector (T : in out Fixture) is
      pragma Unreferenced (T);
      CT  : Byte_Array (1 .. PT'Length);
      Tag : Byte_Array (1 .. 16);
   begin
      G.Encrypt (K256, IV, AAD, PT, CT, Tag);
      Eq (CT, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
            & "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
          "tc16 ciphertext");
      Eq (Tag, "76fc6ece0f4e1768cddf8853bb2d551b", "tc16 tag");
   end Test_Vector;

   --  Round-trip and AEAD authentication failures.
   procedure Test_Negative (T : in out Fixture) is
      pragma Unreferenced (T);
      CT   : Byte_Array (1 .. PT'Length);
      Tag  : Byte_Array (1 .. 16);
      Dec  : Byte_Array (1 .. PT'Length);
      Ok   : Boolean;
   begin
      G.Encrypt (K256, IV, AAD, PT, CT, Tag);
      --  Genuine decryption recovers the plaintext.
      G.Decrypt (K256, IV, AAD, CT, Tag, Dec, Ok);
      Assert (Ok, "round-trip Valid");
      Assert (To_Hex (Dec) = To_Hex (PT), "round-trip plaintext");
      --  Tampered ciphertext is rejected and the output is zeroed.
      G.Decrypt (K256, IV, AAD, Flip_Bit (CT, 0), Tag, Dec, Ok);
      Assert (not Ok, "tampered ciphertext rejected");
      Assert (To_Hex (Dec) = To_Hex (Byte_Array'(1 .. PT'Length => 0)),
              "rejected plaintext zeroed");
      --  Tampered AAD is rejected.
      G.Decrypt (K256, IV, Flip_Bit (AAD, 5), CT, Tag, Dec, Ok);
      Assert (not Ok, "tampered AAD rejected");
      --  Tampered tag is rejected.
      declare
         Bad : Byte_Array := Tag;
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;
         G.Decrypt (K256, IV, AAD, CT, Bad, Dec, Ok);
         Assert (not Ok, "tampered tag rejected");
      end;
   end Test_Negative;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("AES-GCM: NIST SP 800-38D vector", Test_Vector'Access));
      S.Add_Test (Caller.Create ("AES-GCM: AEAD negative/round-trip", Test_Negative'Access));
      return S;
   end Suite;

end AES_GCM_Tests;

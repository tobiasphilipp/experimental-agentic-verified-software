--  RSA signature-verification KAT.  Vectors generated with OpenSSL: an RSA-2048
--  key signs the ASCII message "hello SPARK RSA verify" with PKCS#1 v1.5 and
--  with PSS (salt = digest length), both SHA-256.  Verify must accept the real
--  signatures and reject tampered ones.
with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Crypto.RSA;
with Symmetric_Test_Support; use Symmetric_Test_Support;

package body RSA_Tests is

   package R renames SPARK.Crypto.RSA;

   N : constant String :=
     "dc1a973b03987859bcc108f36c0b78d8f4de4afc502d5ea6dcc8ce9f67909e04" &
     "225c4f43b8d48c3498027231b0dc655c1799820168f3b6146545dc401c736d79" &
     "e103e017ff4353bed47a8e236b0c16969696d35ed7073805317a72ec5581450e" &
     "28b5168658ffa3fa8c3f810c73cabc646f36ec223ee70c55a16a44116faa6e02" &
     "4573a224b7f6da2c675da414ea31c8b5ece1e66b32492472c3de01c908229100" &
     "c8ec4cd78621e59784a258abbe9e8e30e2ac8e876026d30a08ce45fdad391ce8" &
     "57c7c13f48d974a6893a4a256ebc01114f0a26037cb303391b87b6bb504822984c7" &
     "fdc42e2ad4e3418e189aa15228392a81274cfa23f4569046160a7f3805a3b";
   E : constant String := "010001";
   Sig_PKCS1 : constant String :=
     "d4345cd599f86566fa3cf18df519ce6efb239229d8fd843a3ad0e6dc30a218f0" &
     "bf9c6966a7f344279c00a4ea7fd1c377a72563ad9b818ec50f7cfb8c5f72aaca" &
     "99b554047463dc30a53bce5dc7dfd2e97f5a9c8e0987b2aab97aa896fc4c1738" &
     "3b70ba68e1780d86def7a16ab3442f8904c15399b9de17d18b38b8e98a539a75" &
     "258a09439ae9ff1652c6d5684566b609710a52e3d479d58f5b245e23c6e9ab64" &
     "08ec3bdcb5d4f61be01e35e8534783e9b972714c75738e65809712c1cc149ec5" &
     "96a509de4d7e17ecb27984fb6befbe37c22d0bfe564258b16316d6f9a38cccc0" &
     "5f84e1bec85e6d5a7fd3d5945bc67adf72c1ef73221a256fdd036859549e9cda";
   Sig_PSS : constant String :=
     "8071fa615f2ec281fd86a2acf118c29bf374408115b6a2f4be371a6fa71e8f85" &
     "6b5d20294a213d16c0ad23b7bca247fa2ac835de05eab9e9c1b91f163968b55a" &
     "14fbb2e6a7764b92e682606c7946544b567b7cf1924d88ea29c48ec8a6c62480" &
     "e812fff760a743f79aec05e80beed8fa8417c5eb3a2fc3246a97f8492beef424" &
     "0e24673b590e9417f5f59097e751b881f4bb56cdd54ec0829a8d90a0c8238674" &
     "4a5b50b468dee170b16d983dc719b673730c7dfb3f84268098be602d0b329320" &
     "c622df320a69c65220e8b2adbbb85d927bb9e1498778432c142d9e47c2318bec" &
     "6021dd56683655d6101c87e8e6f78bcf76ecc0768223bce967c516f3fe1c3041";
   --  "hello SPARK RSA verify"
   Msg : constant String := "68656c6c6f20535041524b2052534120766572696679";

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_PKCS1 (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (R.Verify_PKCS1_SHA256
                (From_Hex (N), From_Hex (E), From_Hex (Sig_PKCS1), From_Hex (Msg)),
              "RSA-2048 PKCS#1 v1.5 / SHA-256 OpenSSL signature verifies");
      Assert (not R.Verify_PKCS1_SHA256
                (From_Hex (N), From_Hex (E),
                 Flip_Bit (From_Hex (Sig_PKCS1), 7), From_Hex (Msg)),
              "tampered PKCS#1 signature rejected");
      Assert (not R.Verify_PKCS1_SHA256
                (From_Hex (N), From_Hex (E),
                 From_Hex (Sig_PKCS1), Flip_Bit (From_Hex (Msg), 0)),
              "wrong message rejected (PKCS#1)");
   end Test_PKCS1;

   procedure Test_PSS (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (R.Verify_PSS_SHA256
                (From_Hex (N), From_Hex (E), From_Hex (Sig_PSS), From_Hex (Msg)),
              "RSA-2048 PSS / SHA-256 OpenSSL signature verifies");
      Assert (not R.Verify_PSS_SHA256
                (From_Hex (N), From_Hex (E),
                 From_Hex (Sig_PSS), Flip_Bit (From_Hex (Msg), 0)),
              "wrong message rejected (PSS)");
      Assert (not R.Verify_PSS_SHA256
                (From_Hex (N), From_Hex (E),
                 Flip_Bit (From_Hex (Sig_PSS), 3), From_Hex (Msg)),
              "tampered PSS signature rejected");
   end Test_PSS;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("RSA: PKCS#1 v1.5 SHA-256 (OpenSSL KAT)",
                                 Test_PKCS1'Access));
      S.Add_Test (Caller.Create ("RSA: PSS SHA-256 (OpenSSL KAT)",
                                 Test_PSS'Access));
      return S;
   end Suite;

end RSA_Tests;

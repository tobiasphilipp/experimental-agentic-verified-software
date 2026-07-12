with Frodo_Tests_G;
with SPARK.Crypto.Frodo.Frodo_640_AES;
with SPARK.Crypto.Frodo.Frodo_640_SHAKE;
with SPARK.Crypto.Frodo.Frodo_976_AES;
with SPARK.Crypto.Frodo.Frodo_976_SHAKE;
with SPARK.Crypto.Frodo.Frodo_1344_AES;
with SPARK.Crypto.Frodo.Frodo_1344_SHAKE;

package body Frodo_Tests is

   Dir : constant String := "tests/KAT/";

   package T_640_AES is new Frodo_Tests_G
     (SPARK.Crypto.Frodo.Frodo_640_AES, "FrodoKEM-640-AES",
      Dir & "PQCkemKAT_19888.rsp", 9_616, 19_888, 9_752, 16);
   package T_640_SHAKE is new Frodo_Tests_G
     (SPARK.Crypto.Frodo.Frodo_640_SHAKE, "FrodoKEM-640-SHAKE",
      Dir & "PQCkemKAT_19888_shake.rsp", 9_616, 19_888, 9_752, 16);
   package T_976_AES is new Frodo_Tests_G
     (SPARK.Crypto.Frodo.Frodo_976_AES, "FrodoKEM-976-AES",
      Dir & "PQCkemKAT_31296.rsp", 15_632, 31_296, 15_792, 24);
   package T_976_SHAKE is new Frodo_Tests_G
     (SPARK.Crypto.Frodo.Frodo_976_SHAKE, "FrodoKEM-976-SHAKE",
      Dir & "PQCkemKAT_31296_shake.rsp", 15_632, 31_296, 15_792, 24);
   package T_1344_AES is new Frodo_Tests_G
     (SPARK.Crypto.Frodo.Frodo_1344_AES, "FrodoKEM-1344-AES",
      Dir & "PQCkemKAT_43088.rsp", 21_520, 43_088, 21_696, 32);
   package T_1344_SHAKE is new Frodo_Tests_G
     (SPARK.Crypto.Frodo.Frodo_1344_SHAKE, "FrodoKEM-1344-SHAKE",
      Dir & "PQCkemKAT_43088_shake.rsp", 21_520, 43_088, 21_696, 32);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (T_640_AES.Suite);
      S.Add_Test (T_640_SHAKE.Suite);
      S.Add_Test (T_976_AES.Suite);
      S.Add_Test (T_976_SHAKE.Suite);
      S.Add_Test (T_1344_AES.Suite);
      S.Add_Test (T_1344_SHAKE.Suite);
      return S;
   end Suite;

end Frodo_Tests;

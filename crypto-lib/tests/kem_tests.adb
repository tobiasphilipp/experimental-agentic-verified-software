with KEM_Tests_G;
with SPARK.Crypto.ML_KEM;

package body KEM_Tests is

   package T512  is new KEM_Tests_G (SPARK.Crypto.ML_KEM.ML_KEM_512,  '2');
   package T768  is new KEM_Tests_G (SPARK.Crypto.ML_KEM.ML_KEM_768,  '7');
   package T1024 is new KEM_Tests_G (SPARK.Crypto.ML_KEM.ML_KEM_1024, '0');

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (T512.Suite);
      S.Add_Test (T768.Suite);
      S.Add_Test (T1024.Suite);
      return S;
   end Suite;

end KEM_Tests;

with Scheme_Tests_G;
with SPARK.Crypto.ML_DSA.MLDSA_44;
with SPARK.Crypto.ML_DSA.MLDSA_65;
with SPARK.Crypto.ML_DSA.MLDSA_87;

package body Scheme_Tests is

   package T44 is new Scheme_Tests_G (SPARK.Crypto.ML_DSA.MLDSA_44, '4');
   package T65 is new Scheme_Tests_G (SPARK.Crypto.ML_DSA.MLDSA_65, '6');
   package T87 is new Scheme_Tests_G (SPARK.Crypto.ML_DSA.MLDSA_87, '8');

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (T44.Suite);
      S.Add_Test (T65.Suite);
      S.Add_Test (T87.Suite);
      return S;
   end Suite;

end Scheme_Tests;

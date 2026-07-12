with Crypto_Tests;
with Arithmetic_Tests;
with Reduce_Hint_Tests;
with NTT_Tests;
with Encoding_Tests;
with Sampling_Tests;
with Scheme_Tests;

package body ML_DSA_Suite is

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Crypto_Tests.Suite);
      S.Add_Test (Arithmetic_Tests.Suite);
      S.Add_Test (Reduce_Hint_Tests.Suite);
      S.Add_Test (NTT_Tests.Suite);
      S.Add_Test (Encoding_Tests.Suite);
      S.Add_Test (Sampling_Tests.Suite);
      S.Add_Test (Scheme_Tests.Suite);
      return S;
   end Suite;

end ML_DSA_Suite;

with KEM_Tests;
with ML_KEM_Bit_Bridge_Fuzz;

package body ML_KEM_Suite is

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (KEM_Tests.Suite);
      S.Add_Test (ML_KEM_Bit_Bridge_Fuzz.Suite);
      return S;
   end Suite;

end ML_KEM_Suite;

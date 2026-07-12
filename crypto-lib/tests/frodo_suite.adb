with Frodo_Tests;

package body Frodo_Suite is

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Frodo_Tests.Suite);
      return S;
   end Suite;

end Frodo_Suite;

with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Crypto.Self_Test;

package body Self_Test_Tests is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_POST (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (SPARK.Crypto.Self_Test.Run_All,
              "SPARK.Crypto.Self_Test.Run_All reported a primitive failure");
   end Test_POST;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("SelfTest: power-on self-test", Test_POST'Access));
      return S;
   end Suite;

end Self_Test_Tests;

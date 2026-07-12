with AUnit.Test_Cases;

package Matrix_E2E_Tests is
   type Test is new AUnit.Test_Cases.Test_Case with null record;
   overriding function Name (T : Test) return AUnit.Message_String;
   overriding procedure Register_Tests (T : in out Test);
end Matrix_E2E_Tests;

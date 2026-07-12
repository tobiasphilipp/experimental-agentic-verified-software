with AUnit.Test_Cases;
with AUnit.Test_Suites;

package SSH.Transport.KEX.Tests is

   type KEX_Test is new AUnit.Test_Cases.Test_Case with null record;

   overriding procedure Register_Tests (Test : in out KEX_Test);
   overriding function Name (Test : KEX_Test) return AUnit.Message_String;

   function Suite return AUnit.Test_Suites.Access_Test_Suite;

   procedure Test_Negotiate_Success (Test : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Test_Negotiate_No_Overlap (Test : in out AUnit.Test_Cases.Test_Case'Class);

end SSH.Transport.KEX.Tests;

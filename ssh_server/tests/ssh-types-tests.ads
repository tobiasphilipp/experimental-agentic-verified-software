with AUnit.Test_Cases;
with AUnit.Test_Suites;

package SSH.Types.Tests is

   type Types_Test is new AUnit.Test_Cases.Test_Case with null record;

   overriding procedure Register_Tests (Test : in out Types_Test);
   overriding function Name (Test : Types_Test) return AUnit.Message_String;

   function Suite return AUnit.Test_Suites.Access_Test_Suite;

   procedure Test_Encode_Uint32 (Test : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Test_Encode_String (Test : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Test_Decode_String (Test : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Test_Encode_Blob (Test : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Test_Encode_Mpint (Test : in out AUnit.Test_Cases.Test_Case'Class);

end SSH.Types.Tests;

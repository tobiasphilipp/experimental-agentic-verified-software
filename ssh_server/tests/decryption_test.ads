with AUnit.Test_Cases;
with AUnit.Test_Suites;
use AUnit.Test_Suites;
with SSH.Transport.IO;
with SSH.Transport.Protocol;
with Ada.Streams;
with Interfaces;

package Decryption_Test is
   type Test_Case is new AUnit.Test_Cases.Test_Case with null record;
   overriding function Name (T : Test_Case) return AUnit.Message_String;
   overriding procedure Register_Tests (T : in out Test_Case);
   procedure Test_Decryption (Test : in out AUnit.Test_Cases.Test_Case'Class);
   function Suite return Access_Test_Suite;
end Decryption_Test;

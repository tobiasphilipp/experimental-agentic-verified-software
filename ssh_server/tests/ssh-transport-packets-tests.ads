with AUnit.Test_Suites;
with AUnit.Test_Cases;
with AUnit;

package SSH.Transport.Packets.Tests is

   type Packet_Test is new AUnit.Test_Cases.Test_Case with null record;

   overriding function Name (Test : Packet_Test) return AUnit.Message_String;
   overriding procedure Register_Tests (Test : in out Packet_Test);

   procedure Test_Decode_Simple (Test : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Test_Encode (Test : in out AUnit.Test_Cases.Test_Case'Class);

   function Suite return AUnit.Test_Suites.Access_Test_Suite;

end SSH.Transport.Packets.Tests;

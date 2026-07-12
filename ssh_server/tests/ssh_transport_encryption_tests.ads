with AUnit.Test_Cases;
with AUnit.Assertions;
with Ada.Streams;
with SSH.Transport.Encryption;
with SSH.Transport.Protocol;

package Ssh_Transport_Encryption_Tests is

   type Test_Case is new AUnit.Test_Cases.Test_Case with null record;

   function Name (T : Test_Case) return AUnit.Message_String;

   procedure Register_Tests (T : in out Test_Case);

   procedure Test_Compute_MAC (Test : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Test_Ed25519_Signature (Test : in out AUnit.Test_Cases.Test_Case'Class);

end Ssh_Transport_Encryption_Tests;

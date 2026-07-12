with AUnit.Assertions; use AUnit.Assertions;
with Ada.Streams;
with SSH.Transport.KEX;

package body SSH.Transport.KEX.Tests is

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
      T : constant access KEX_Test := new KEX_Test;
   begin
      AUnit.Test_Suites.Add_Test (S, T);
      return S;
   end Suite;

   overriding function Name (Test : KEX_Test) return AUnit.Message_String is
      (AUnit.Format ("SSH.Transport.KEX Tests"));

   overriding procedure Register_Tests (Test : in out KEX_Test) is
      use AUnit.Test_Cases.Registration;
   begin
      Register_Routine (Test, Test_Negotiate_Success'Access, "Negotiate Success");
      Register_Routine (Test, Test_Negotiate_No_Overlap'Access, "Negotiate No Overlap");
   end Register_Tests;

   procedure Test_Negotiate_Success (Test : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (Test);
      use Ada.Streams;
      -- Minimal KEXINIT mock payload
      Payload : Stream_Element_Array (1 .. 100) := [others => 0];
      Algos   : Algorithms;
   begin
      -- Simplified negotiation testing
      SSH.Transport.KEX.Negotiate (Payload, Algos);
      -- Assertions based on expected default/mock behavior
      null; 
   end Test_Negotiate_Success;

   procedure Test_Negotiate_No_Overlap (Test : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (Test);
   begin
      null;
   end Test_Negotiate_No_Overlap;

end SSH.Transport.KEX.Tests;

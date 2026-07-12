with AUnit.Reporter.Text;
with AUnit.Run;
with AUnit.Test_Suites;
with Ada.Text_IO;
with SSH.Transport.Packets.Tests;
with SSH.Crypto.Tests;
with SSH.Types.Tests;
with SSH.Transport.KEX.Tests;
with Decryption_Test;

procedure Test_Runner is
   function Combined_Suite return AUnit.Test_Suites.Access_Test_Suite is
      use AUnit.Test_Suites;
      S : constant Access_Test_Suite := New_Suite;
   begin
      Add_Test (S, SSH.Transport.Packets.Tests.Suite);
      Add_Test (S, SSH.Crypto.Tests.Suite);
      Add_Test (S, SSH.Types.Tests.Suite);
      Add_Test (S, SSH.Transport.KEX.Tests.Suite);
      Add_Test (S, Decryption_Test.Suite);
      return S;
   end Combined_Suite;

   procedure Run is new AUnit.Run.Test_Runner (Combined_Suite);
   Reporter : AUnit.Reporter.Text.Text_Reporter;
begin
   Ada.Text_IO.Put_Line ("Starting Test_Runner");
   Run (Reporter);
end Test_Runner;

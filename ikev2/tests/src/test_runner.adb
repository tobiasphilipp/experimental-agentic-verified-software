--  AUnit entry point for the IKEv2 test suite.
with AUnit.Run;
with AUnit.Reporter.Text;
with IKEv2_Suite;

procedure Test_Runner is
   procedure Run is new AUnit.Run.Test_Runner (IKEv2_Suite.Suite);
   Reporter : AUnit.Reporter.Text.Text_Reporter;
begin
   Run (Reporter);
end Test_Runner;

--  AUnit entry point for the SPARK.Network.TLS test suite.
with AUnit.Run;
with AUnit.Reporter.Text;
with TLS_Suite;

procedure Test_Runner is
   procedure Run is new AUnit.Run.Test_Runner (TLS_Suite.Suite);
   Reporter : AUnit.Reporter.Text.Text_Reporter;
begin
   Run (Reporter);
end Test_Runner;

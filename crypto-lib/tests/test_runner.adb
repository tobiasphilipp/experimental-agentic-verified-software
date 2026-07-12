--  Single AUnit driver for the whole SPARK.Crypto library: runs the ML-DSA,
--  ML-KEM and FrodoKEM suites and sets a non-zero exit status on any failure.

with Ada.Command_Line;
with AUnit; use AUnit;
with AUnit.Run;
with AUnit.Reporter.Text;
with Combined_Suite;

procedure Test_Runner is
   function Run is new AUnit.Run.Test_Runner_With_Status (Combined_Suite.Suite);
   Reporter : AUnit.Reporter.Text.Text_Reporter;
   Status   : AUnit.Status;
begin
   Status := Run (Reporter);
   if Status /= AUnit.Success then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_Runner;

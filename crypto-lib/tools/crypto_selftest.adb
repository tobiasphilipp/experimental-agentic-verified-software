--  Power-on self-test runner: invokes the verified SPARK.Crypto.Self_Test KATs
--  and consistency checks, reporting the result and exiting non-zero on failure.

with Ada.Command_Line;
with Ada.Text_IO; use Ada.Text_IO;
with SPARK.Crypto.Self_Test;

procedure Crypto_Selftest is
begin
   if SPARK.Crypto.Self_Test.Run_All then
      Put_Line ("SPARK.Crypto self-test: ALL PRIMITIVES OK");
   else
      Put_Line ("SPARK.Crypto self-test: FAILED");
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Crypto_Selftest;

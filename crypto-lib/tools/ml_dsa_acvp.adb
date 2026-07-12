--  Command-line ACVP conformance harness.
--    ml_dsa_acvp <mode> <ML-DSA-44|65|87> <hex-args...>
--  Prints "key=value" lines consumed by scripts/acvp_kat.py.

with Ada.Command_Line;  use Ada.Command_Line;
with Ada.Text_IO;       use Ada.Text_IO;
with ACVP_Harness_G;
with SPARK.Crypto.ML_DSA.MLDSA_44;
with SPARK.Crypto.ML_DSA.MLDSA_65;
with SPARK.Crypto.ML_DSA.MLDSA_87;

procedure ML_DSA_ACVP is
   package H44 is new ACVP_Harness_G (SPARK.Crypto.ML_DSA.MLDSA_44);
   package H65 is new ACVP_Harness_G (SPARK.Crypto.ML_DSA.MLDSA_65);
   package H87 is new ACVP_Harness_G (SPARK.Crypto.ML_DSA.MLDSA_87);
begin
   if Argument_Count < 2 then
      Put_Line (Standard_Error, "usage: ml_dsa_acvp <mode> <param> <hex...>");
      Set_Exit_Status (Failure);
      return;
   end if;

   declare
      Mode  : constant String := Argument (1);
      Param : constant String := Argument (2);
   begin
      if Param = "ML-DSA-44" or else Param = "44" then
         H44.Execute (Mode);
      elsif Param = "ML-DSA-65" or else Param = "65" then
         H65.Execute (Mode);
      elsif Param = "ML-DSA-87" or else Param = "87" then
         H87.Execute (Mode);
      else
         Put_Line (Standard_Error, "unknown parameter set: " & Param);
         Set_Exit_Status (Failure);
      end if;
   end;
exception
   when others =>
      Put_Line (Standard_Error, "ml_dsa_acvp: error");
      Set_Exit_Status (Failure);
end ML_DSA_ACVP;

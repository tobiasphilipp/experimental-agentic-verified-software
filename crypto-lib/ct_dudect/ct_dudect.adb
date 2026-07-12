with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces.C;
with CT_Ops;
pragma Unreferenced (CT_Ops);   --  pulls in the exported ops for the C harness

--  Ada entry point for the dudect harness: elaborates the runtime, then hands
--  off to the C dudect loop (run_dudect).  Usage:
--      ./bin/ct_dudect aes|x25519|ed25519 [batches]
procedure CT_Dudect is

   function Run_Dudect (Which, Batches, Measurements : Interfaces.C.int)
                        return Interfaces.C.int
     with Import, Convention => C, External_Name => "run_dudect";

   use type Interfaces.C.int;

   Name    : constant String := (if Argument_Count >= 1 then Argument (1) else "");
   Batches : constant Interfaces.C.int :=
     (if Argument_Count >= 2 then Interfaces.C.int'Value (Argument (2)) else 40);
   Meas    : constant Interfaces.C.int :=
     (if Argument_Count >= 3 then Interfaces.C.int'Value (Argument (3)) else 100_000);
   Which   : Interfaces.C.int;
   RC      : Interfaces.C.int;
begin
   if    Name = "aes"     then Which := 0;
   elsif Name = "x25519"  then Which := 1;
   elsif Name = "ed25519" then Which := 2;
   elsif Name = "aesctr"  then Which := 3;
   elsif Name = "aesbs"   then Which := 4;
   elsif Name = "hmac"    then Which := 5;
   elsif Name = "sha512"  then Which := 6;
   else
      Put_Line ("usage: ct_dudect "
                & "aes|x25519|ed25519|aesctr|aesbs|hmac|sha512 [batches] [measurements]");
      Set_Exit_Status (2);
      return;
   end if;

   RC := Run_Dudect (Which, Batches, Meas);
   if RC = 1 then
      Put_Line (Name & ": dudect reports LEAKAGE (|t| exceeded threshold)");
      Set_Exit_Status (Failure);
   else
      Put_Line (Name & ": dudect found no timing-leakage evidence");
   end if;
end CT_Dudect;

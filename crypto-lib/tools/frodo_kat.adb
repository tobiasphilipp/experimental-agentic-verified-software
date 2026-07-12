--  Runs the vendored NIST .rsp known-answer tests through the generic SPARK.Crypto.Frodo
--  scheme for all six parameter sets.  Byte-exact (pk/sk/ct/ss) validation.

with Ada.Command_Line;
with Ada.Text_IO; use Ada.Text_IO;
with RSP_Harness_G;
with SPARK.Crypto.Frodo.Frodo_640_AES;
with SPARK.Crypto.Frodo.Frodo_640_SHAKE;
with SPARK.Crypto.Frodo.Frodo_976_AES;
with SPARK.Crypto.Frodo.Frodo_976_SHAKE;
with SPARK.Crypto.Frodo.Frodo_1344_AES;
with SPARK.Crypto.Frodo.Frodo_1344_SHAKE;

procedure Frodo_KAT is
   Limit : constant Natural :=
     (if Ada.Command_Line.Argument_Count >= 1
      then Natural'Value (Ada.Command_Line.Argument (1)) else 10);
   Dir   : constant String := "tests/KAT/";

   package H_640_AES    is new RSP_Harness_G (SPARK.Crypto.Frodo.Frodo_640_AES);
   package H_640_SHAKE  is new RSP_Harness_G (SPARK.Crypto.Frodo.Frodo_640_SHAKE);
   package H_976_AES    is new RSP_Harness_G (SPARK.Crypto.Frodo.Frodo_976_AES);
   package H_976_SHAKE  is new RSP_Harness_G (SPARK.Crypto.Frodo.Frodo_976_SHAKE);
   package H_1344_AES   is new RSP_Harness_G (SPARK.Crypto.Frodo.Frodo_1344_AES);
   package H_1344_SHAKE is new RSP_Harness_G (SPARK.Crypto.Frodo.Frodo_1344_SHAKE);

   Total : Natural := 0;
   procedure Report (Label : String; N : Natural) is
   begin
      Put_Line ("ok - " & Label & " KAT (" & N'Image & " records)");
      Total := Total + N;
   end Report;
begin
   Report ("FrodoKEM-640-AES",    H_640_AES.Run    (Dir & "PQCkemKAT_19888.rsp", Limit));
   Report ("FrodoKEM-640-SHAKE",  H_640_SHAKE.Run  (Dir & "PQCkemKAT_19888_shake.rsp", Limit));
   Report ("FrodoKEM-976-AES",    H_976_AES.Run    (Dir & "PQCkemKAT_31296.rsp", Limit));
   Report ("FrodoKEM-976-SHAKE",  H_976_SHAKE.Run  (Dir & "PQCkemKAT_31296_shake.rsp", Limit));
   Report ("FrodoKEM-1344-AES",   H_1344_AES.Run   (Dir & "PQCkemKAT_43088.rsp", Limit));
   Report ("FrodoKEM-1344-SHAKE", H_1344_SHAKE.Run (Dir & "PQCkemKAT_43088_shake.rsp", Limit));
   Put_Line ("ok - all FrodoKEM KAT vectors passed (" & Total'Image & " total)");
end Frodo_KAT;

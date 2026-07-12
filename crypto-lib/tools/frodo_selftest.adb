--  Roundtrip self-test: for one AES instance and one SHAKE instance, run
--  Keygen -> Encaps -> Decaps and confirm the decapsulated shared secret
--  equals the encapsulated one.  Exits non-zero on any mismatch.

with Ada.Command_Line;
with Ada.Text_IO; use Ada.Text_IO;
with SPARK.Crypto.Frodo;
with SPARK.Crypto.Frodo.Frodo_640_AES;
with SPARK.Crypto.Frodo.Frodo_976_SHAKE;

procedure Frodo_Selftest is
   use type SPARK.Crypto.Frodo.Byte_Array;

   Failures : Natural := 0;

   procedure Check_640_AES is
      package S renames SPARK.Crypto.Frodo.Frodo_640_AES;
      PK : S.Public_Key;
      SK : S.Secret_Key;
      CT : S.Ciphertext;
      SS_E, SS_D : S.Shared_Key;
   begin
      S.Keygen (PK, SK);
      S.Encaps (PK, CT, SS_E);
      S.Decaps (CT, SK, SS_D);
      if SS_E = SS_D then
         Put_Line ("Frodo_640_AES  (AES)  : roundtrip OK");
      else
         Put_Line ("Frodo_640_AES  (AES)  : MISMATCH");
         Failures := Failures + 1;
      end if;
   end Check_640_AES;

   procedure Check_976_SHAKE is
      package S renames SPARK.Crypto.Frodo.Frodo_976_SHAKE;
      PK : S.Public_Key;
      SK : S.Secret_Key;
      CT : S.Ciphertext;
      SS_E, SS_D : S.Shared_Key;
   begin
      S.Keygen (PK, SK);
      S.Encaps (PK, CT, SS_E);
      S.Decaps (CT, SK, SS_D);
      if SS_E = SS_D then
         Put_Line ("Frodo_976_SHAKE (SHAKE): roundtrip OK");
      else
         Put_Line ("Frodo_976_SHAKE (SHAKE): MISMATCH");
         Failures := Failures + 1;
      end if;
   end Check_976_SHAKE;

begin
   Check_640_AES;
   Check_976_SHAKE;
   if Failures = 0 then
      Put_Line ("ALL ROUNDTRIPS PASSED");
   else
      Put_Line ("FAILURES:" & Natural'Image (Failures));
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Frodo_Selftest;

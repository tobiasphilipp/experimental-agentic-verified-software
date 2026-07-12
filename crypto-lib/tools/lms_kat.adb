--  RFC 8554 Appendix F known-answer test runner for SPARK.Crypto.LMS (HSS
--  verification).  Reads the extracted vectors file (label hex per line) and
--  checks each HSS test case: the genuine signature must verify, and a one-bit
--  tamper of the signature must be rejected.

with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use type Interfaces.Unsigned_8;
with SPARK.Crypto.LMS;

procedure LMS_KAT is
   package L renames SPARK.Crypto.LMS;
   use type L.Byte;

   Path : constant String :=
     (if Argument_Count >= 1 then Argument (1)
      else "tests/vectors/lms_rfc8554_appf.txt");

   subtype Byte is L.Byte;
   type Holder is access L.Byte_Array;

   PK1, MSG1, SIG1, PK2, MSG2, SIG2 : Holder;
   Failures : Natural := 0;

   function Nibble (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when others     => raise Constraint_Error;
      end case;
   end Nibble;

   function From_Hex (Hex : String) return L.Byte_Array is
      R : L.Byte_Array (1 .. Hex'Length / 2);
      P : Natural := Hex'First;
   begin
      for I in R'Range loop
         R (I) := 16 * Nibble (Hex (P)) + Nibble (Hex (P + 1));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   procedure Store (Label, Hex : String) is
      V : constant L.Byte_Array := From_Hex (Hex);
   begin
      if    Label = "TC1_PK"  then PK1  := new L.Byte_Array'(V);
      elsif Label = "TC1_MSG" then MSG1 := new L.Byte_Array'(V);
      elsif Label = "TC1_SIG" then SIG1 := new L.Byte_Array'(V);
      elsif Label = "TC2_PK"  then PK2  := new L.Byte_Array'(V);
      elsif Label = "TC2_MSG" then MSG2 := new L.Byte_Array'(V);
      elsif Label = "TC2_SIG" then SIG2 := new L.Byte_Array'(V);
      end if;
   end Store;

   procedure Check (Name : String; PK, MSG, SIG : Holder) is
      Tampered : L.Byte_Array := SIG.all;
   begin
      if L.HSS_Verify (PK.all, MSG.all, SIG.all) then
         Put_Line ("ok - " & Name & " verifies");
      else
         Put_Line ("not ok - " & Name & " failed to verify");
         Failures := Failures + 1;
      end if;
      Tampered (Tampered'Last) := Tampered (Tampered'Last) xor 1;
      if not L.HSS_Verify (PK.all, MSG.all, Tampered) then
         Put_Line ("ok - " & Name & " rejects tampered signature");
      else
         Put_Line ("not ok - " & Name & " accepted tampered signature");
         Failures := Failures + 1;
      end if;
   end Check;

   --  Deterministic keygen -> sign -> verify round-trip for one parameter set.
   procedure Roundtrip (Name : String; Lms : L.LMS_Algorithm; Ots : L.LMOTS_Algorithm) is
      Ident : constant L.Byte_Array (1 .. 16) := (others => 16#A5#);
      Sd    : constant L.Byte_Array (1 .. 32) := (others => 16#5A#);
      Msg   : constant L.Byte_Array := From_Hex ("4c4d53206d736721");   --  "LMS msg!"
      SK    : L.Private_Key;
      PK    : L.Byte_Array (1 .. L.LMS_Public_Key_Length);
      Sig   : L.Byte_Array (1 .. L.LMS_Signature_Length (Lms, Ots));
      Ok    : Boolean;
   begin
      L.LMS_KeyGen (Lms, Ots, Ident, Sd, SK, PK);
      L.LMS_Sign (SK, Msg, Sig, Ok);
      if Ok and then L.LMS_Verify (PK, Msg, Sig) then
         Put_Line ("ok - " & Name & " keygen/sign/verify round-trip");
      else
         Put_Line ("not ok - " & Name & " round-trip");
         Failures := Failures + 1;
      end if;
      declare
         Bad : L.Byte_Array := Sig;
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;
         if L.LMS_Verify (PK, Msg, Bad) then
            Put_Line ("not ok - " & Name & " accepted tampered signature");
            Failures := Failures + 1;
         else
            Put_Line ("ok - " & Name & " rejects tampered signature");
         end if;
      end;
      --  Second signature uses the next leaf (state advanced) and still verifies.
      L.LMS_Sign (SK, Msg, Sig, Ok);
      if Ok and then L.LMS_Verify (PK, Msg, Sig) then
         Put_Line ("ok - " & Name & " second signature (q advanced) verifies");
      else
         Put_Line ("not ok - " & Name & " second signature");
         Failures := Failures + 1;
      end if;
   end Roundtrip;

   --  Deterministic HSS keygen -> sign -> verify round-trip for L levels.
   procedure HSS_Roundtrip (Name : String; Levels : Positive;
                            Lms : L.LMS_Algorithm; Ots : L.LMOTS_Algorithm) is
      Master : constant L.Byte_Array (1 .. 32) := (others => 16#3C#);
      Msg    : constant L.Byte_Array := From_Hex ("48535320746573742e");   --  "HSS test."
      SK     : L.HSS_Private_Key;
      PK     : L.Byte_Array (1 .. L.HSS_Public_Key_Length);
      Sig    : L.Byte_Array (1 .. L.Max_Signature);
      SLen   : Natural;
      Ok     : Boolean;
   begin
      L.HSS_KeyGen (Levels, Lms, Ots, Master, SK, PK);
      L.HSS_Sign (SK, Msg, Sig, SLen, Ok);
      if Ok and then L.HSS_Verify (PK, Msg, Sig (1 .. SLen)) then
         Put_Line ("ok - " & Name & " HSS keygen/sign/verify round-trip");
      else
         Put_Line ("not ok - " & Name & " HSS round-trip");
         Failures := Failures + 1;
      end if;
      declare
         Bad : L.Byte_Array := Sig (1 .. SLen);
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;
         if L.HSS_Verify (PK, Msg, Bad) then
            Put_Line ("not ok - " & Name & " HSS accepted tampered signature");
            Failures := Failures + 1;
         else
            Put_Line ("ok - " & Name & " HSS rejects tampered signature");
         end if;
      end;
   end HSS_Roundtrip;

   --  Verify the CASE/PK/MSG/SIG triples harvested from cisco/hash-sigs.
   procedure Check_Ref_File (Ref_Path : String) is
      F        : File_Type;
      Ln       : String (1 .. 20000);
      L2       : Natural;
      CurPK, CurMSG, CurSIG : Holder;
      Name     : String (1 .. 64) := (others => ' ');
      NL       : Natural := 0;
   begin
      begin
         Open (F, In_File, Ref_Path);
      exception
         when others =>
            Put_Line ("note: " & Ref_Path & " absent; skipping reference KATs");
            return;
      end;
      while not End_Of_File (F) loop
         Get_Line (F, Ln, L2);
         if L2 > 0 and then Ln (1) /= '#' then
            declare
               Sp : Natural := 0;
            begin
               for I in 1 .. L2 loop
                  if Ln (I) = ' ' then Sp := I; exit; end if;
               end loop;
               if Sp > 0 then
                  declare
                     Tag : constant String := Ln (1 .. Sp - 1);
                     Val : constant String := Ln (Sp + 1 .. L2);
                  begin
                     if Tag = "CASE" then
                        NL := Val'Length;
                        Name (1 .. NL) := Val;
                     elsif Tag = "PK" then CurPK := new L.Byte_Array'(From_Hex (Val));
                     elsif Tag = "MSG" then CurMSG := new L.Byte_Array'(From_Hex (Val));
                     elsif Tag = "SIG" then
                        CurSIG := new L.Byte_Array'(From_Hex (Val));
                        if CurPK /= null and CurMSG /= null then
                           Check ("hash-sigs ref " & Name (1 .. NL), CurPK, CurMSG, CurSIG);
                        end if;
                     end if;
                  end;
               end if;
            end;
         end if;
      end loop;
      Close (F);
   end Check_Ref_File;

   File : File_Type;
   Line : String (1 .. 20000);
   Last : Natural;
begin
   Open (File, In_File, Path);
   while not End_Of_File (File) loop
      Get_Line (File, Line, Last);
      if Last > 0 and then Line (1) /= '#' then
         declare
            Sp : Natural := 0;
         begin
            for I in 1 .. Last loop
               if Line (I) = ' ' then Sp := I; exit; end if;
            end loop;
            if Sp > 0 then
               Store (Line (1 .. Sp - 1), Line (Sp + 1 .. Last));
            end if;
         end;
      end if;
   end loop;
   Close (File);

   Roundtrip ("LMS H5/W1",  L.LMS_SHA256_M32_H5,  L.LMOTS_SHA256_N32_W1);
   Roundtrip ("LMS H5/W4",  L.LMS_SHA256_M32_H5,  L.LMOTS_SHA256_N32_W4);
   Roundtrip ("LMS H5/W8",  L.LMS_SHA256_M32_H5,  L.LMOTS_SHA256_N32_W8);
   Roundtrip ("LMS H10/W8", L.LMS_SHA256_M32_H10, L.LMOTS_SHA256_N32_W8);

   HSS_Roundtrip ("L1 H5/W4",  1, L.LMS_SHA256_M32_H5, L.LMOTS_SHA256_N32_W4);
   HSS_Roundtrip ("L2 H5/W4",  2, L.LMS_SHA256_M32_H5, L.LMOTS_SHA256_N32_W4);
   HSS_Roundtrip ("L3 H5/W8",  3, L.LMS_SHA256_M32_H5, L.LMOTS_SHA256_N32_W8);

   if PK1 /= null and MSG1 /= null and SIG1 /= null then
      Check ("LMS/HSS RFC8554 Test Case 1", PK1, MSG1, SIG1);
   end if;
   if PK2 /= null and MSG2 /= null and SIG2 /= null then
      Check ("LMS/HSS RFC8554 Test Case 2", PK2, MSG2, SIG2);
   end if;

   if Argument_Count >= 2 then
      Check_Ref_File (Argument (2));
   end if;

   if Failures = 0 then
      Put_Line ("ok - all LMS/HSS KATs passed");
   else
      Put_Line ("not ok - LMS/HSS KAT failures:" & Natural'Image (Failures));
      Set_Exit_Status (Failure);
   end if;
end LMS_KAT;

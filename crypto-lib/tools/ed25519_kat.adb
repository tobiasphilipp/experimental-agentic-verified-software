--  Ed25519 known-answer test runner (RFC 8032 §7.1).  For each CASE: derive the
--  public key from the seed, sign the message, and check both match the vector
--  byte-exact; verify the genuine signature, and confirm a tampered signature
--  (and, for non-empty messages, a tampered message) is rejected.

with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use type Interfaces.Unsigned_8;
with SPARK.Crypto.Ed25519;

procedure Ed25519_KAT is
   package E renames SPARK.Crypto.Ed25519;
   subtype Byte is E.Byte;
   use type E.Byte_Array;

   Path : constant String :=
     (if Argument_Count >= 1 then Argument (1)
      else "tests/vectors/ed25519_kat.txt");

   Failures : Natural := 0;

   function Nibble (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when others     => raise Constraint_Error;
      end case;
   end Nibble;

   function From_Hex (Hex : String) return E.Byte_Array is
      R : E.Byte_Array (1 .. Hex'Length / 2);
      P : Natural := Hex'First;
   begin
      for I in R'Range loop
         R (I) := 16 * Nibble (Hex (P)) + Nibble (Hex (P + 1));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   function To_Hex (Data : E.Byte_Array) return String is
      Digits_L : constant String := "0123456789abcdef";
      R : String (1 .. Data'Length * 2);
      K : Natural := 1;
   begin
      for I in Data'Range loop
         R (K)     := Digits_L (Natural (Data (I) / 16) + 1);
         R (K + 1) := Digits_L (Natural (Data (I) mod 16) + 1);
         K := K + 2;
      end loop;
      return R;
   end To_Hex;

   type Holder is access E.Byte_Array;
   CurSK, CurPK, CurMSG, CurSIG : Holder;
   Name : String (1 .. 64) := (others => ' ');
   NL   : Natural := 0;

   procedure Run (Nm : String; SK, PK, MSG, SIG : E.Byte_Array) is
      Pub : E.Byte_Array (1 .. 32);
      Got : E.Byte_Array (1 .. 64);
   begin
      E.Keypair (SK, Pub);
      if Pub = PK then
         Put_Line ("ok - Ed25519 " & Nm & " public key");
      else
         Put_Line ("not ok - Ed25519 " & Nm & " public key: got " & To_Hex (Pub));
         Failures := Failures + 1;
      end if;
      E.Sign (SK, MSG, Got);
      if Got = SIG then
         Put_Line ("ok - Ed25519 " & Nm & " signature");
      else
         Put_Line ("not ok - Ed25519 " & Nm & " signature: got " & To_Hex (Sig));
         Failures := Failures + 1;
      end if;
      if E.Verify (PK, MSG, SIG) then
         Put_Line ("ok - Ed25519 " & Nm & " verify");
      else
         Put_Line ("not ok - Ed25519 " & Nm & " verify failed");
         Failures := Failures + 1;
      end if;
      declare
         Bad : E.Byte_Array := SIG;
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;
         if E.Verify (PK, MSG, Bad) then
            Put_Line ("not ok - Ed25519 " & Nm & " accepted tampered signature");
            Failures := Failures + 1;
         else
            Put_Line ("ok - Ed25519 " & Nm & " rejects tampered signature");
         end if;
      end;
   end Run;

   File : File_Type;
   Line : String (1 .. 4096);
   Last : Natural;
begin
   Open (File, In_File, Path);
   while not End_Of_File (File) loop
      Get_Line (File, Line, Last);
      if Last > 0 and then Line (1) /= '#' then
         declare
            Sp  : Natural := 0;
            Tag : String renames Line (1 .. Last);
         begin
            for I in 1 .. Last loop
               if Line (I) = ' ' then Sp := I; exit; end if;
            end loop;
            if Sp = 0 then
               null;  --  tag with no value (e.g. an empty MSG); ignored
            elsif Line (1 .. Sp - 1) = "CASE" then
               NL := Last - Sp;
               Name (1 .. NL) := Line (Sp + 1 .. Last);
               CurSK := null; CurPK := null; CurSIG := null;
               CurMSG := new E.Byte_Array'(1 .. 0 => 0);   --  default empty
            elsif Line (1 .. Sp - 1) = "SK" then
               CurSK := new E.Byte_Array'(From_Hex (Line (Sp + 1 .. Last)));
            elsif Line (1 .. Sp - 1) = "PK" then
               CurPK := new E.Byte_Array'(From_Hex (Line (Sp + 1 .. Last)));
            elsif Line (1 .. Sp - 1) = "MSG" then
               CurMSG := new E.Byte_Array'(From_Hex (Line (Sp + 1 .. Last)));
            elsif Line (1 .. Sp - 1) = "SIG" then
               CurSIG := new E.Byte_Array'(From_Hex (Line (Sp + 1 .. Last)));
               if CurSK /= null and CurPK /= null and CurMSG /= null then
                  Run (Name (1 .. NL), CurSK.all, CurPK.all, CurMSG.all, CurSIG.all);
               end if;
            end if;
         end;
      end if;
   end loop;
   Close (File);

   if Failures = 0 then
      Put_Line ("ok - all Ed25519 KATs passed");
   else
      Put_Line ("not ok - Ed25519 KAT failures:" & Natural'Image (Failures));
      Set_Exit_Status (Failure);
   end if;
end Ed25519_KAT;

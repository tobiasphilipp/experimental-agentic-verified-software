--  AES-GCM known-answer test runner (NIST SP 800-38D / McGrew-Viega vectors).
--  For each CASE: encrypt and check (CT, TAG) byte-exact, decrypt and check the
--  recovered plaintext + Valid, and confirm a tampered tag is rejected.

with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use type Interfaces.Unsigned_8;
with SPARK.Crypto.AES_GCM;

procedure AES_GCM_KAT is
   package G renames SPARK.Crypto.AES_GCM;
   subtype Byte is G.Byte;
   use type G.Byte_Array;

   Path : constant String :=
     (if Argument_Count >= 1 then Argument (1)
      else "tests/vectors/aes_gcm_kat.txt");
   Failures : Natural := 0;

   function Nibble (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when others     => raise Constraint_Error;
      end case;
   end Nibble;

   function From_Hex (Hex : String) return G.Byte_Array is
      R : G.Byte_Array (1 .. Hex'Length / 2);
      P : Natural := Hex'First;
   begin
      for I in R'Range loop
         R (I) := 16 * Nibble (Hex (P)) + Nibble (Hex (P + 1));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   function To_Hex (Data : G.Byte_Array) return String is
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

   type Holder is access all G.Byte_Array;
   Key, IV, AAD, PT, CT, Tag : Holder;
   Name : String (1 .. 64) := (others => ' ');
   NL   : Natural := 0;

   procedure Run is
      GotCT : G.Byte_Array (1 .. PT'Length);
      GotT  : G.Byte_Array (1 .. 16);
      GotPT : G.Byte_Array (1 .. CT'Length);
      Valid : Boolean;
   begin
      G.Encrypt (Key.all, IV.all, AAD.all, PT.all, GotCT, GotT);
      if GotCT = CT.all and then GotT = Tag.all then
         Put_Line ("ok - AES-GCM " & Name (1 .. NL) & " encrypt");
      else
         Put_Line ("not ok - AES-GCM " & Name (1 .. NL) & " encrypt: ct="
                   & To_Hex (GotCT) & " tag=" & To_Hex (GotT));
         Failures := Failures + 1;
      end if;
      G.Decrypt (Key.all, IV.all, AAD.all, CT.all, Tag.all, GotPT, Valid);
      if Valid and then GotPT = PT.all then
         Put_Line ("ok - AES-GCM " & Name (1 .. NL) & " decrypt");
      else
         Put_Line ("not ok - AES-GCM " & Name (1 .. NL) & " decrypt");
         Failures := Failures + 1;
      end if;
      declare
         Bad : G.Byte_Array := Tag.all;
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;
         G.Decrypt (Key.all, IV.all, AAD.all, CT.all, Bad, GotPT, Valid);
         if Valid then
            Put_Line ("not ok - AES-GCM " & Name (1 .. NL) & " accepted bad tag");
            Failures := Failures + 1;
         else
            Put_Line ("ok - AES-GCM " & Name (1 .. NL) & " rejects bad tag");
         end if;
      end;
   end Run;

   File : File_Type;
   Line : String (1 .. 8192);
   Last : Natural;
begin
   Open (File, In_File, Path);
   AAD := new G.Byte_Array'(1 .. 0 => 0);
   PT  := new G.Byte_Array'(1 .. 0 => 0);
   while not End_Of_File (File) loop
      Get_Line (File, Line, Last);
      if Last > 0 and then Line (1) /= '#' then
         declare
            Sp : Natural := 0;
         begin
            for I in 1 .. Last loop
               if Line (I) = ' ' then Sp := I; exit; end if;
            end loop;
            if Sp = 0 then
               null;
            else
               declare
                  Tg : constant String := Line (1 .. Sp - 1);
                  Vl : constant String := Line (Sp + 1 .. Last);
               begin
                  if    Tg = "CASE" then
                     NL := Vl'Length; Name (1 .. NL) := Vl;
                     Key := null; IV := null; CT := null; Tag := null;
                     AAD := new G.Byte_Array'(1 .. 0 => 0); PT := new G.Byte_Array'(1 .. 0 => 0);
                  elsif Tg = "KEY" then Key := new G.Byte_Array'(From_Hex (Vl));
                  elsif Tg = "IV"  then IV  := new G.Byte_Array'(From_Hex (Vl));
                  elsif Tg = "AAD" then AAD := new G.Byte_Array'(From_Hex (Vl));
                  elsif Tg = "PT"  then PT  := new G.Byte_Array'(From_Hex (Vl));
                  elsif Tg = "CT"  then CT  := new G.Byte_Array'(From_Hex (Vl));
                  elsif Tg = "TAG" then
                     Tag := new G.Byte_Array'(From_Hex (Vl));
                     if Key /= null and IV /= null and Tag /= null then
                        if CT = null then CT := PT; end if;  --  empty-text case
                        Run;
                     end if;
                  end if;
               end;
            end if;
         end;
      end if;
   end loop;
   Close (File);

   if Failures = 0 then
      Put_Line ("ok - all AES-GCM KATs passed");
   else
      Put_Line ("not ok - AES-GCM KAT failures:" & Natural'Image (Failures));
      Set_Exit_Status (Failure);
   end if;
end AES_GCM_KAT;

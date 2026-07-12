--  HMAC-SHA-256 known-answer test runner (RFC 4231 test cases).  For each CASE
--  it computes HMAC_SHA256 (KEY, DATA) and checks it byte-exact against MAC.

with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use type Interfaces.Unsigned_8;
with SPARK.Crypto.HMAC;

procedure HMAC_KAT is
   package H renames SPARK.Crypto.HMAC;
   subtype Byte is H.Byte;
   use type H.Byte_Array;

   Path : constant String :=
     (if Argument_Count >= 1 then Argument (1)
      else "tests/vectors/hmac_sha256_kat.txt");
   Failures : Natural := 0;

   function Nibble (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when others     => raise Constraint_Error;
      end case;
   end Nibble;

   function From_Hex (Hex : String) return H.Byte_Array is
      R : H.Byte_Array (1 .. Hex'Length / 2);
      P : Natural := Hex'First;
   begin
      for I in R'Range loop
         R (I) := 16 * Nibble (Hex (P)) + Nibble (Hex (P + 1));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   function To_Hex (Data : H.Byte_Array) return String is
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

   type Holder is access all H.Byte_Array;
   Key, Data, Mac : Holder;
   Name : String (1 .. 64) := (others => ' ');
   NL   : Natural := 0;

   procedure Run is
      Got : H.Byte_Array (1 .. 32);
   begin
      H.HMAC_SHA256 (Key.all, Data.all, Got);
      if Got = Mac.all then
         Put_Line ("ok - HMAC-SHA256 " & Name (1 .. NL));
      else
         Put_Line ("not ok - HMAC-SHA256 " & Name (1 .. NL) & ": got=" & To_Hex (Got));
         Failures := Failures + 1;
      end if;
   end Run;

   File : File_Type;
   Line : String (1 .. 8192);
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
            if Sp /= 0 then
               declare
                  Tg : constant String := Line (1 .. Sp - 1);
                  Vl : constant String := Line (Sp + 1 .. Last);
               begin
                  if    Tg = "CASE" then
                     NL := Vl'Length; Name (1 .. NL) := Vl;
                     Key := null; Data := new H.Byte_Array'(1 .. 0 => 0); Mac := null;
                  elsif Tg = "KEY"  then Key  := new H.Byte_Array'(From_Hex (Vl));
                  elsif Tg = "DATA" then Data := new H.Byte_Array'(From_Hex (Vl));
                  elsif Tg = "MAC"  then
                     Mac := new H.Byte_Array'(From_Hex (Vl));
                     if Key /= null and then Mac /= null then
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
      Put_Line ("ok - all HMAC-SHA256 KATs passed");
   else
      Put_Line ("not ok - HMAC-SHA256 KAT failures:" & Natural'Image (Failures));
      Set_Exit_Status (Failure);
   end if;
end HMAC_KAT;

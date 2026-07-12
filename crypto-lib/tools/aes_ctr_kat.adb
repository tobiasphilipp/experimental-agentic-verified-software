--  AES-CTR known-answer test runner (NIST SP 800-38A F.5 vectors, OpenSSL-cross-
--  checked).  For each CASE: encrypt PT under (KEY, IV) and check CT byte-exact,
--  then decrypt CT and check it returns PT (CTR is its own inverse).

with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use type Interfaces.Unsigned_8;
with SPARK.Crypto.AES_CTR;

procedure AES_CTR_KAT is
   package C renames SPARK.Crypto.AES_CTR;
   subtype Byte is C.Byte;
   use type C.Byte_Array;

   Path : constant String :=
     (if Argument_Count >= 1 then Argument (1)
      else "tests/vectors/aes_ctr_kat.txt");
   Failures : Natural := 0;

   function Nibble (Ch : Character) return Byte is
   begin
      case Ch is
         when '0' .. '9' => return Byte (Character'Pos (Ch) - Character'Pos ('0'));
         when 'a' .. 'f' => return Byte (Character'Pos (Ch) - Character'Pos ('a') + 10);
         when others     => raise Constraint_Error;
      end case;
   end Nibble;

   function From_Hex (Hex : String) return C.Byte_Array is
      R : C.Byte_Array (1 .. Hex'Length / 2);
      P : Natural := Hex'First;
   begin
      for I in R'Range loop
         R (I) := 16 * Nibble (Hex (P)) + Nibble (Hex (P + 1));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   function To_Hex (Data : C.Byte_Array) return String is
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

   type Holder is access all C.Byte_Array;
   Key, IV, PT, CT : Holder;
   Name : String (1 .. 64) := (others => ' ');
   NL   : Natural := 0;

   procedure Run is
      GotCT : C.Byte_Array (1 .. PT'Length);
      GotPT : C.Byte_Array (1 .. CT'Length);
   begin
      C.Crypt_From_IV (Key.all, IV.all, PT.all, GotCT);
      if GotCT = CT.all then
         Put_Line ("ok - AES-CTR " & Name (1 .. NL) & " encrypt");
      else
         Put_Line ("not ok - AES-CTR " & Name (1 .. NL) & " encrypt: got="
                   & To_Hex (GotCT));
         Failures := Failures + 1;
      end if;
      C.Crypt_From_IV (Key.all, IV.all, CT.all, GotPT);
      if GotPT = PT.all then
         Put_Line ("ok - AES-CTR " & Name (1 .. NL) & " decrypt");
      else
         Put_Line ("not ok - AES-CTR " & Name (1 .. NL) & " decrypt");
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
                     Key := null; IV := null; PT := null; CT := null;
                  elsif Tg = "KEY" then Key := new C.Byte_Array'(From_Hex (Vl));
                  elsif Tg = "IV"  then IV  := new C.Byte_Array'(From_Hex (Vl));
                  elsif Tg = "PT"  then PT  := new C.Byte_Array'(From_Hex (Vl));
                  elsif Tg = "CT"  then
                     CT := new C.Byte_Array'(From_Hex (Vl));
                     if Key /= null and then IV /= null and then PT /= null then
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
      Put_Line ("ok - all AES-CTR KATs passed");
   else
      Put_Line ("not ok - AES-CTR KAT failures:" & Natural'Image (Failures));
      Set_Exit_Status (Failure);
   end if;
end AES_CTR_KAT;

with Ada.Streams.Stream_IO;

package body Test_Support is

   function Load_File (Path : String) return Byte_Buffer is
      package SIO renames Ada.Streams.Stream_IO;
      F : SIO.File_Type;
   begin
      SIO.Open (F, SIO.In_File, Path);
      declare
         Len : constant Natural := Natural (SIO.Size (F));
         R   : Byte_Buffer (1 .. Len) := (others => 0);
         SEA : Ada.Streams.Stream_Element_Array
                 (1 .. Ada.Streams.Stream_Element_Offset (Len));
         Last : Ada.Streams.Stream_Element_Offset;
         use type Ada.Streams.Stream_Element_Offset;
      begin
         SIO.Read (F, SEA, Last);
         SIO.Close (F);
         for I in 1 .. Len loop
            R (I) := Octet (SEA (Ada.Streams.Stream_Element_Offset (I)));
         end loop;
         return R;
      end;
   end Load_File;

   function Nibble (C : Character) return Octet is
   begin
      case C is
         when '0' .. '9' => return Octet (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return Octet (Character'Pos (C) - Character'Pos ('a') + 10);
         when 'A' .. 'F' => return Octet (Character'Pos (C) - Character'Pos ('A') + 10);
         when others => raise Constraint_Error;
      end case;
   end Nibble;

   function From_Hex (S : String) return Byte_Buffer is
      N : constant Natural := S'Length / 2;
      R : Byte_Buffer (1 .. N) := (others => 0);
      P : Natural := S'First;
   begin
      for I in 1 .. N loop
         R (I) := Nibble (S (P)) * 16 + Nibble (S (P + 1));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   function To_Hex (B : Byte_Buffer) return String is
      Digits_L : constant String := "0123456789abcdef";
      R : String (1 .. B'Length * 2) := (others => '0');
      P : Natural := 1;
   begin
      for I in B'Range loop
         R (P)     := Digits_L (Natural (B (I) / 16) + 1);
         R (P + 1) := Digits_L (Natural (B (I) mod 16) + 1);
         P := P + 2;
      end loop;
      return R;
   end To_Hex;

end Test_Support;

with AUnit.Assertions; use AUnit.Assertions;
with Interfaces; use type Interfaces.Unsigned_8;

package body Frodo_Test_Support is

   Hex_Digits : constant String := "0123456789abcdef";

   function Nibble (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when 'A' .. 'F' => return Byte (Character'Pos (C) - Character'Pos ('A') + 10);
         when others     => raise Constraint_Error with "non-hex character";
      end case;
   end Nibble;

   function From_Hex (Hex : String) return Byte_Array is
      Result : Byte_Array (0 .. Hex'Length / 2 - 1);
      P      : Natural := Hex'First;
   begin
      for I in Result'Range loop
         Result (I) := 16 * Nibble (Hex (P)) + Nibble (Hex (P + 1));
         P := P + 2;
      end loop;
      return Result;
   end From_Hex;

   function To_Hex (Data : Byte_Array) return String is
      Result : String (1 .. Data'Length * 2);
      P      : Natural := 1;
   begin
      for B of Data loop
         Result (P)     := Hex_Digits (Natural (B) / 16 + 1);
         Result (P + 1) := Hex_Digits (Natural (B) mod 16 + 1);
         P := P + 2;
      end loop;
      return Result;
   end To_Hex;

   procedure Assert_Equal
     (Actual, Expected : Byte_Array; Label : String)
   is
   begin
      Assert
        (Actual'Length = Expected'Length,
         Label & ": length " & Actual'Length'Image
         & " /= expected " & Expected'Length'Image);
      for I in 0 .. Actual'Length - 1 loop
         if Actual (Actual'First + I) /= Expected (Expected'First + I) then
            Assert
              (False,
               Label & ": first difference at byte " & I'Image
               & " got=" & To_Hex (Actual (Actual'First + I .. Actual'First + I))
               & " exp=" & To_Hex (Expected (Expected'First + I .. Expected'First + I)));
         end if;
      end loop;
   end Assert_Equal;

   function Pattern (Length : Natural; Start : Natural := 0) return Byte_Array is
      Result : Byte_Array (0 .. Length - 1);
   begin
      for I in Result'Range loop
         Result (I) := Byte ((Start + I) mod 256);
      end loop;
      return Result;
   end Pattern;

   function Msg (S : String) return AUnit.Message_String is
   begin
      return AUnit.Format (S);
   end Msg;

end Frodo_Test_Support;

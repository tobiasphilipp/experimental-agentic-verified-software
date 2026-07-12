with Interfaces; use type Interfaces.Unsigned_8;

package body Certificates_Test_Support is

   use SPARK.Certificates;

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
      Result : Byte_Array (1 .. Hex'Length / 2);
      P      : Natural := Hex'First;
   begin
      for I in Result'Range loop
         Result (I) := 16 * Nibble (Hex (P)) + Nibble (Hex (P + 1));
         P := P + 2;
      end loop;
      return Result;
   end From_Hex;

   function To_Bytes (B : Writer.Builder) return Byte_Array is
      Buf : Byte_Array (1 .. Writer.Max_Len);
      Len : Writer.Count;
   begin
      Writer.To_Bytes (B, Buf, Len);
      return Buf (1 .. Len);
   end To_Bytes;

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

end Certificates_Test_Support;

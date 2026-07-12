with AUnit.Assertions; use AUnit.Assertions;
with Interfaces;       use type Interfaces.Unsigned_8;

package body Symmetric_Test_Support is

   function Nibble (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when 'A' .. 'F' => return Byte (Character'Pos (C) - Character'Pos ('A') + 10);
         when others     => raise Constraint_Error;
      end case;
   end Nibble;

   function From_Hex (Hex : String) return Byte_Array is
      R : Byte_Array (1 .. Hex'Length / 2);
      P : Natural := Hex'First;
   begin
      for I in R'Range loop
         R (I) := 16 * Nibble (Hex (P)) + Nibble (Hex (P + 1));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   function To_Hex (Data : Byte_Array) return String is
      Hd : constant String := "0123456789abcdef";
      R  : String (1 .. Data'Length * 2);
      P  : Natural := 1;
   begin
      for B of Data loop
         R (P)     := Hd (Natural (B) / 16 + 1);
         R (P + 1) := Hd (Natural (B) mod 16 + 1);
         P := P + 2;
      end loop;
      return R;
   end To_Hex;

   function Pattern (N : Natural) return Byte_Array is
      R : Byte_Array (1 .. N);
   begin
      for I in R'Range loop
         R (I) := Byte (((I - 1) * 7 + 1) mod 256);
      end loop;
      return R;
   end Pattern;

   procedure Eq (Actual : Byte_Array; Expected : String; Label : String) is
   begin
      Assert (To_Hex (Actual) = Expected,
              Label & ": got " & To_Hex (Actual) & " exp " & Expected);
   end Eq;

   procedure Neq (Actual : Byte_Array; Bad_Expected : String; Label : String) is
   begin
      Assert (To_Hex (Actual) /= Bad_Expected,
              Label & ": unexpectedly matched corrupted value " & Bad_Expected);
   end Neq;

   function Flip_Bit (Data : Byte_Array; Bit : Natural) return Byte_Array is
      R   : Byte_Array := Data;
      Idx : constant Natural := Data'First + Bit / 8;
   begin
      R (Idx) := R (Idx) xor Interfaces.Shift_Left (Byte (1), Bit mod 8);
      return R;
   end Flip_Bit;

end Symmetric_Test_Support;

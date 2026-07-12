--  X25519 known-answer test runner (RFC 7748).  Reads CASE/SCALAR/U/OUT groups
--  from the vectors file and checks OUT = X25519(SCALAR, U); then runs the
--  RFC 7748 §5.2 iterated test (1 and 1000 iterations).

with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use type Interfaces.Unsigned_8;
with SPARK.Crypto.X25519;

procedure X25519_KAT is
   package X renames SPARK.Crypto.X25519;
   subtype Byte is X.Byte;
   use type X.Byte_Array;

   Path : constant String :=
     (if Argument_Count >= 1 then Argument (1)
      else "tests/vectors/x25519_kat.txt");

   Failures : Natural := 0;

   function Nibble (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when others     => raise Constraint_Error;
      end case;
   end Nibble;

   function From_Hex (Hex : String) return X.Byte_Array is
      R : X.Byte_Array (1 .. Hex'Length / 2);
      P : Natural := Hex'First;
   begin
      for I in R'Range loop
         R (I) := 16 * Nibble (Hex (P)) + Nibble (Hex (P + 1));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   function To_Hex (Data : X.Byte_Array) return String is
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

   procedure Check (Name : String; Scalar, U, Expected : X.Byte_Array) is
      Got : X.Byte_Array (1 .. X.Key_Length);
   begin
      X.X25519 (Scalar, U, Got);
      if Got = Expected then
         Put_Line ("ok - X25519 " & Name);
      else
         Put_Line ("not ok - X25519 " & Name & " : got " & To_Hex (Got));
         Failures := Failures + 1;
      end if;
   end Check;

   --  RFC 7748 §5.2 iterated test.
   procedure Iterated (Name : String; Count : Positive; Expected : X.Byte_Array) is
      K : X.Byte_Array (1 .. 32) := (1 => 9, others => 0);
      U : X.Byte_Array (1 .. 32) := (1 => 9, others => 0);
      R : X.Byte_Array (1 .. 32);
   begin
      for I in 1 .. Count loop
         X.X25519 (K, U, R);
         U := K;
         K := R;
      end loop;
      if K = Expected then
         Put_Line ("ok - X25519 iterated " & Name);
      else
         Put_Line ("not ok - X25519 iterated " & Name & " : got " & To_Hex (K));
         Failures := Failures + 1;
      end if;
   end Iterated;

   type Holder is access X.Byte_Array;
   CurScalar, CurU : Holder;
   Name : String (1 .. 64) := (others => ' ');
   NL   : Natural := 0;

   File : File_Type;
   Line : String (1 .. 4096);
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
               declare
                  Tag : constant String := Line (1 .. Sp - 1);
                  Val : constant String := Line (Sp + 1 .. Last);
               begin
                  if Tag = "CASE" then
                     NL := Val'Length;
                     Name (1 .. NL) := Val;
                  elsif Tag = "SCALAR" then CurScalar := new X.Byte_Array'(From_Hex (Val));
                  elsif Tag = "U" then CurU := new X.Byte_Array'(From_Hex (Val));
                  elsif Tag = "OUT" then
                     if CurScalar /= null and CurU /= null then
                        Check (Name (1 .. NL), CurScalar.all, CurU.all,
                               From_Hex (Val));
                     end if;
                  end if;
               end;
            end if;
         end;
      end if;
   end loop;
   Close (File);

   Iterated ("1",
     1, From_Hex ("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"));
   Iterated ("1000",
     1000, From_Hex ("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));

   if Failures = 0 then
      Put_Line ("ok - all X25519 KATs passed");
   else
      Put_Line ("not ok - X25519 KAT failures:" & Natural'Image (Failures));
      Set_Exit_Status (Failure);
   end if;
end X25519_KAT;

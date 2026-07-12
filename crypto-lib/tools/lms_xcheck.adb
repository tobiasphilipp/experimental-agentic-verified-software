--  SPARK side of the LMS/HSS reference cross-check (see interop/lms_ref.c).
--    gen <levels> <lmH> <w>            -> prints <pk_hex> / <msg_hex> / <sig_hex>
--    verify <pk_hex> <msg_hex> <sig_hex>  -> exit 0 if HSS_Verify accepts, else 1
with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use type Interfaces.Unsigned_8;
with SPARK.Crypto.LMS;

procedure LMS_Xcheck is
   package L renames SPARK.Crypto.LMS;
   use type L.Byte;

   function Nibble (C : Character) return L.Byte is
   begin
      case C is
         when '0' .. '9' => return L.Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return L.Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when 'A' .. 'F' => return L.Byte (Character'Pos (C) - Character'Pos ('A') + 10);
         when others     => raise Constraint_Error;
      end case;
   end Nibble;

   function From_Hex (H : String) return L.Byte_Array is
      R : L.Byte_Array (1 .. H'Length / 2);
      P : Natural := H'First;
   begin
      for I in R'Range loop
         R (I) := 16 * Nibble (H (P)) + Nibble (H (P + 1));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   procedure Put_Hex (D : L.Byte_Array) is
      Hd : constant String := "0123456789abcdef";
   begin
      for B of D loop
         Put (Hd (Natural (B) / 16 + 1)); Put (Hd (Natural (B) mod 16 + 1));
      end loop;
      New_Line;
   end Put_Hex;

   function LMS_Of (H : Integer) return L.LMS_Algorithm is
     (case H is when 5 => L.LMS_SHA256_M32_H5, when 10 => L.LMS_SHA256_M32_H10,
                when 15 => L.LMS_SHA256_M32_H15, when 20 => L.LMS_SHA256_M32_H20,
                when others => L.LMS_SHA256_M32_H25);
   function OTS_Of (W : Integer) return L.LMOTS_Algorithm is
     (case W is when 1 => L.LMOTS_SHA256_N32_W1, when 2 => L.LMOTS_SHA256_N32_W2,
                when 4 => L.LMOTS_SHA256_N32_W4, when others => L.LMOTS_SHA256_N32_W8);
begin
   if Argument_Count >= 4 and then Argument (1) = "gen" then
      declare
         Levels : constant Positive := Positive'Value (Argument (2));
         Lms    : constant L.LMS_Algorithm   := LMS_Of (Integer'Value (Argument (3)));
         Ots    : constant L.LMOTS_Algorithm := OTS_Of (Integer'Value (Argument (4)));
         Master : constant L.Byte_Array (1 .. 32) := (others => 16#3C#);
         Msg    : constant L.Byte_Array := From_Hex ("63726f73732d636865636b206d657373616765");
         SK     : L.HSS_Private_Key;
         PK     : L.Byte_Array (1 .. L.HSS_Public_Key_Length);
         Sig    : L.Byte_Array (1 .. L.Max_Signature);
         SLen   : Natural;
         Ok     : Boolean;
      begin
         L.HSS_KeyGen (Levels, Lms, Ots, Master, SK, PK);
         L.HSS_Sign (SK, Msg, Sig, SLen, Ok);
         if not Ok then Set_Exit_Status (Failure); return; end if;
         Put_Hex (PK);
         Put_Hex (Msg);
         Put_Hex (Sig (1 .. SLen));
      end;
   elsif Argument_Count = 4 and then Argument (1) = "verify" then
      declare
         PK  : constant L.Byte_Array := From_Hex (Argument (2));
         Msg : constant L.Byte_Array := From_Hex (Argument (3));
         Sig : constant L.Byte_Array := From_Hex (Argument (4));
      begin
         if L.HSS_Verify (PK, Msg, Sig) then
            Put_Line ("accept");
         else
            Put_Line ("reject");
            Set_Exit_Status (Failure);
         end if;
      end;
   else
      Put_Line (Standard_Error, "usage: lms_xcheck gen <L> <lmH> <w> | verify <pk> <msg> <sig>");
      Set_Exit_Status (Failure);
   end if;
end LMS_Xcheck;

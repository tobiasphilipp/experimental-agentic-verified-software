--  SPARK side of the XMSS / XMSS^MT reference cross-check (see interop/xmss_ref.c).
--    gen  xmss <oid>                    -> <pk_hex> / <msg_hex> / <sig_hex>   (oid 1..3)
--    gen  mt   <oid>                    -> ...                                (oid 1..8)
--    verify xmss <pk> <msg> <sig>       -> exit 0 if Verify accepts, else 1
--    verify mt   <pk> <msg> <sig>       -> exit 0 if MT_Verify accepts, else 1
with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use type Interfaces.Unsigned_8;
with SPARK.Crypto.XMSS;

procedure XMSS_Xcheck is
   package X renames SPARK.Crypto.XMSS;
   use type X.Byte;

   function Nibble (C : Character) return X.Byte is
   begin
      case C is
         when '0' .. '9' => return X.Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return X.Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when 'A' .. 'F' => return X.Byte (Character'Pos (C) - Character'Pos ('A') + 10);
         when others     => raise Constraint_Error;
      end case;
   end Nibble;

   function From_Hex (H : String) return X.Byte_Array is
      R : X.Byte_Array (1 .. H'Length / 2);
      P : Natural := H'First;
   begin
      for I in R'Range loop
         R (I) := 16 * Nibble (H (P)) + Nibble (H (P + 1));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   procedure Put_Hex (D : X.Byte_Array) is
      Hd : constant String := "0123456789abcdef";
   begin
      for B of D loop
         Put (Hd (Natural (B) / 16 + 1)); Put (Hd (Natural (B) mod 16 + 1));
      end loop;
      New_Line;
   end Put_Hex;

   S1  : constant X.Byte_Array (1 .. 32) := (others => 16#11#);
   S2  : constant X.Byte_Array (1 .. 32) := (others => 16#22#);
   S3  : constant X.Byte_Array (1 .. 32) := (others => 16#33#);
   Msg : constant X.Byte_Array := From_Hex ("63726f73732d636865636b206d657373616765");
begin
   if Argument_Count = 3 and then Argument (1) = "gen" and then Argument (2) = "xmss" then
      declare
         P   : constant X.Parameter_Set := X.Parameter_Set'Val (Integer'Value (Argument (3)) - 1);
         SK  : X.Private_Key;
         PK  : X.Byte_Array (1 .. X.XMSS_Public_Key_Length);
         Sig : X.Byte_Array (1 .. X.XMSS_Signature_Length (P));
         Ok  : Boolean;
      begin
         X.KeyGen (P, S1, S2, S3, SK, PK);
         X.Sign (SK, Msg, Sig, Ok);
         if not Ok then Set_Exit_Status (Failure); return; end if;
         Put_Hex (PK); Put_Hex (Msg); Put_Hex (Sig);
      end;
   elsif Argument_Count = 3 and then Argument (1) = "gen" and then Argument (2) = "mt" then
      declare
         P   : constant X.MT_Parameter_Set := X.MT_Parameter_Set'Val (Integer'Value (Argument (3)) - 1);
         SK  : X.MT_Private_Key;
         PK  : X.Byte_Array (1 .. X.MT_Public_Key_Length);
         Sig : X.Byte_Array (1 .. X.MT_Signature_Length (P));
         Ok  : Boolean;
      begin
         X.MT_KeyGen (P, S1, S2, S3, SK, PK);
         X.MT_Sign (SK, Msg, Sig, Ok);
         if not Ok then Set_Exit_Status (Failure); return; end if;
         Put_Hex (PK); Put_Hex (Msg); Put_Hex (Sig);
      end;
   elsif Argument_Count = 5 and then Argument (1) = "verify" then
      declare
         PK   : constant X.Byte_Array := From_Hex (Argument (3));
         M    : constant X.Byte_Array := From_Hex (Argument (4));
         Sig  : constant X.Byte_Array := From_Hex (Argument (5));
         Good : Boolean;
      begin
         if Argument (2) = "mt" then
            Good := X.MT_Verify (PK, M, Sig);
         else
            Good := X.Verify (PK, M, Sig);
         end if;
         if Good then Put_Line ("accept");
         else Put_Line ("reject"); Set_Exit_Status (Failure); end if;
      end;
   else
      Put_Line (Standard_Error,
                "usage: xmss_xcheck gen xmss|mt <oid> | verify xmss|mt <pk> <msg> <sig>");
      Set_Exit_Status (Failure);
   end if;
end XMSS_Xcheck;

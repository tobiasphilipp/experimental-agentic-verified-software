with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with SPARK.Crypto.ML_DSA;           use SPARK.Crypto.ML_DSA;

package body ACVP_Harness_G is

   function Nibble (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when 'A' .. 'F' => return Byte (Character'Pos (C) - Character'Pos ('A') + 10);
         when others     => raise Constraint_Error with "non-hex";
      end case;
   end Nibble;

   function From_Hex (Hex : String) return Byte_Array is
      use type Byte;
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
      Hex : constant String := "0123456789abcdef";
      R   : String (1 .. Data'Length * 2);
      P   : Natural := 1;
   begin
      for B of Data loop
         R (P)     := Hex (Natural (B) / 16 + 1);
         R (P + 1) := Hex (Natural (B) mod 16 + 1);
         P := P + 2;
      end loop;
      return R;
   end To_Hex;

   procedure Put_KV (Key : String; Data : Byte_Array) is
   begin
      Put_Line (Key & "=" & To_Hex (Data));
   end Put_KV;

   --  Map an ACVP hashAlg name onto a Pre_Hash_Alg.
   function Parse_Alg (Name : String) return Pre_Hash_Alg is
   begin
      if    Name = "SHA2-224"     then return PH_SHA224;
      elsif Name = "SHA2-256"     then return PH_SHA256;
      elsif Name = "SHA2-384"     then return PH_SHA384;
      elsif Name = "SHA2-512"     then return PH_SHA512;
      elsif Name = "SHA2-512/224" then return PH_SHA512_224;
      elsif Name = "SHA2-512/256" then return PH_SHA512_256;
      elsif Name = "SHA3-224"     then return PH_SHA3_224;
      elsif Name = "SHA3-256"     then return PH_SHA3_256;
      elsif Name = "SHA3-384"     then return PH_SHA3_384;
      elsif Name = "SHA3-512"     then return PH_SHA3_512;
      elsif Name = "SHAKE-128"    then return PH_SHAKE128;
      elsif Name = "SHAKE-256"    then return PH_SHAKE256;
      else raise Constraint_Error with "unknown hashAlg: " & Name;
      end if;
   end Parse_Alg;

   procedure Execute (Mode : String) is
   begin
      if Mode = "keygen" then
         declare
            Xi : constant Byte_Array := From_Hex (Argument (3));
            PK : Byte_Array (1 .. S.Public_Key_Length);
            SK : Byte_Array (1 .. S.Private_Key_Length);
         begin
            S.KeyGen_Internal (Xi, PK, SK);
            Put_KV ("pk", PK);
            Put_KV ("sk", SK);
         end;

      elsif Mode = "sign_internal" then
         --  args: sk_hex  message_hex  rnd_hex
         declare
            SK  : constant Byte_Array := From_Hex (Argument (3));
            Msg : constant Byte_Array := From_Hex (Argument (4));
            Rnd : constant Byte_Array := From_Hex (Argument (5));
            Sig : Byte_Array (1 .. S.Signature_Length);
            Ok  : Boolean;
         begin
            S.Sign_Internal (SK, Msg, Rnd, Sig, Ok);
            if Ok then
               Put_KV ("sig", Sig);
            else
               Put_Line ("sig=FAIL");
            end if;
         end;

      elsif Mode = "verify_internal" then
         --  args: pk_hex  message_hex  sig_hex
         declare
            PK  : constant Byte_Array := From_Hex (Argument (3));
            Msg : constant Byte_Array := From_Hex (Argument (4));
            Sig : constant Byte_Array := From_Hex (Argument (5));
         begin
            if PK'Length = S.Public_Key_Length
              and then Sig'Length = S.Signature_Length
            then
               Put_Line ("result=" & (if S.Verify_Internal (PK, Msg, Sig)
                                      then "true" else "false"));
            else
               Put_Line ("result=false");
            end if;
         end;

      elsif Mode = "sign_mu" then
         --  args: sk_hex  mu_hex  rnd_hex
         declare
            SK  : constant Byte_Array := From_Hex (Argument (3));
            Mu  : constant Byte_Array := From_Hex (Argument (4));
            Rnd : constant Byte_Array := From_Hex (Argument (5));
            Sig : Byte_Array (1 .. S.Signature_Length);
            Ok  : Boolean;
         begin
            S.Sign_Mu (SK, Mu, Rnd, Sig, Ok);
            Put_Line (if Ok then "sig=" & To_Hex (Sig) else "sig=FAIL");
         end;

      elsif Mode = "verify_mu" then
         --  args: pk_hex  mu_hex  sig_hex
         declare
            PK  : constant Byte_Array := From_Hex (Argument (3));
            Mu  : constant Byte_Array := From_Hex (Argument (4));
            Sig : constant Byte_Array := From_Hex (Argument (5));
         begin
            if PK'Length = S.Public_Key_Length
              and then Sig'Length = S.Signature_Length and then Mu'Length = 64
            then
               Put_Line ("result=" & (if S.Verify_Mu (PK, Mu, Sig)
                                      then "true" else "false"));
            else
               Put_Line ("result=false");
            end if;
         end;

      elsif Mode = "sign_ext" then
         --  args: sk_hex  message_hex  context_hex  rnd_hex
         declare
            SK  : constant Byte_Array := From_Hex (Argument (3));
            Msg : constant Byte_Array := From_Hex (Argument (4));
            Ctx : constant Byte_Array := From_Hex (Argument (5));
            Rnd : constant Byte_Array := From_Hex (Argument (6));
            Sig : Byte_Array (1 .. S.Signature_Length);
            Ok  : Boolean;
         begin
            S.Sign (SK, Msg, Ctx, Rnd, Sig, Ok);
            Put_Line (if Ok then "sig=" & To_Hex (Sig) else "sig=FAIL");
         end;

      elsif Mode = "verify_ext" then
         --  args: pk_hex  message_hex  sig_hex  context_hex
         declare
            PK  : constant Byte_Array := From_Hex (Argument (3));
            Msg : constant Byte_Array := From_Hex (Argument (4));
            Sig : constant Byte_Array := From_Hex (Argument (5));
            Ctx : constant Byte_Array := From_Hex (Argument (6));
         begin
            if PK'Length = S.Public_Key_Length
              and then Sig'Length = S.Signature_Length
            then
               Put_Line ("result=" & (if S.Verify (PK, Msg, Sig, Ctx)
                                      then "true" else "false"));
            else
               Put_Line ("result=false");
            end if;
         end;

      elsif Mode = "sign_prehash" then
         --  args: sk_hex  message_hex  context_hex  hashAlg  rnd_hex
         declare
            SK  : constant Byte_Array := From_Hex (Argument (3));
            Msg : constant Byte_Array := From_Hex (Argument (4));
            Ctx : constant Byte_Array := From_Hex (Argument (5));
            Alg : constant Pre_Hash_Alg := Parse_Alg (Argument (6));
            Rnd : constant Byte_Array := From_Hex (Argument (7));
            Sig : Byte_Array (1 .. S.Signature_Length);
            Ok  : Boolean;
         begin
            S.Sign_Prehash (SK, Msg, Ctx, Alg, Rnd, Sig, Ok);
            Put_Line (if Ok then "sig=" & To_Hex (Sig) else "sig=FAIL");
         end;

      elsif Mode = "verify_prehash" then
         --  args: pk_hex  message_hex  sig_hex  context_hex  hashAlg
         declare
            PK  : constant Byte_Array := From_Hex (Argument (3));
            Msg : constant Byte_Array := From_Hex (Argument (4));
            Sig : constant Byte_Array := From_Hex (Argument (5));
            Ctx : constant Byte_Array := From_Hex (Argument (6));
            Alg : constant Pre_Hash_Alg := Parse_Alg (Argument (7));
         begin
            if PK'Length = S.Public_Key_Length
              and then Sig'Length = S.Signature_Length
            then
               Put_Line ("result=" & (if S.Verify_Prehash (PK, Msg, Sig, Ctx, Alg)
                                      then "true" else "false"));
            else
               Put_Line ("result=false");
            end if;
         end;

      else
         Put_Line (Standard_Error, "unknown mode: " & Mode);
         Set_Exit_Status (Failure);
      end if;
   end Execute;

end ACVP_Harness_G;

with Ada.Command_Line;
with Ada.Exceptions;
with Ada.Text_IO;
with Interfaces;
with SPARK.Crypto.ML_KEM;

procedure ML_KEM_ACVP is
   use Ada.Command_Line;
   use Ada.Text_IO;
   use type Interfaces.Unsigned_8;

   function Parse_Params (S : String) return SPARK.Crypto.ML_KEM.Parameter_Set is
   begin
      if S = "ML-KEM-512" or else S = "512" then
         return SPARK.Crypto.ML_KEM.ML_KEM_512;
      elsif S = "ML-KEM-768" or else S = "768" then
         return SPARK.Crypto.ML_KEM.ML_KEM_768;
      elsif S = "ML-KEM-1024" or else S = "1024" then
         return SPARK.Crypto.ML_KEM.ML_KEM_1024;
      else
         raise Constraint_Error with "unknown parameter set: " & S;
      end if;
   end Parse_Params;

   function Nibble (C : Character) return Natural is
   begin
      case C is
         when '0' .. '9' => return Character'Pos (C) - Character'Pos ('0');
         when 'a' .. 'f' => return Character'Pos (C) - Character'Pos ('a') + 10;
         when 'A' .. 'F' => return Character'Pos (C) - Character'Pos ('A') + 10;
         when others     => raise Constraint_Error with "non-hex character";
      end case;
   end Nibble;

   procedure From_Hex (Hex : String; Output : out SPARK.Crypto.ML_KEM.Byte_Array) is
      P : Positive := Hex'First;
   begin
      if Hex'Length /= Output'Length * 2 then
         raise Constraint_Error with "wrong hex length";
      end if;
      for I in Output'Range loop
         Output (I) :=
           SPARK.Crypto.ML_KEM.Byte (16 * Nibble (Hex (P)) + Nibble (Hex (P + 1)));
         P := P + 2;
      end loop;
   end From_Hex;

   function Hex_Byte (B : SPARK.Crypto.ML_KEM.Byte) return String is
      Hex_Digits : constant String := "0123456789abcdef";
      V          : constant Natural := Natural (B);
   begin
      return Hex_Digits (V / 16 + 1) & Hex_Digits (V mod 16 + 1);
   end Hex_Byte;

   procedure Put_Hex (Label : String; Data : SPARK.Crypto.ML_KEM.Byte_Array) is
   begin
      Put (Label);
      Put ("=");
      for B of Data loop
         Put (Hex_Byte (B));
      end loop;
      New_Line;
   end Put_Hex;

   procedure Usage is
   begin
      Put_Line ("usage:");
      Put_Line ("  ml_kem_acvp keygen PARAM d_hex z_hex");
      Put_Line ("  ml_kem_acvp encaps PARAM ek_hex m_hex");
      Put_Line ("  ml_kem_acvp decaps PARAM dk_hex c_hex");
      Set_Exit_Status (Failure);
   end Usage;

begin
   if Argument_Count < 1 then
      Usage;
      return;
   end if;

   declare
      Mode : constant String := Argument (1);
   begin
      if Mode = "keygen" and then Argument_Count = 4 then
         declare
            Params : constant SPARK.Crypto.ML_KEM.Parameter_Set := Parse_Params (Argument (2));
            D      : SPARK.Crypto.ML_KEM.Seed;
            Z      : SPARK.Crypto.ML_KEM.Seed;
            EK     : SPARK.Crypto.ML_KEM.Byte_Array (1 .. SPARK.Crypto.ML_KEM.Encapsulation_Key_Length (Params));
            DK     : SPARK.Crypto.ML_KEM.Byte_Array (1 .. SPARK.Crypto.ML_KEM.Decapsulation_Key_Length (Params));
         begin
            From_Hex (Argument (3), D);
            From_Hex (Argument (4), Z);
            SPARK.Crypto.ML_KEM.KeyGen_Internal (Params, D, Z, EK, DK);
            Put_Hex ("ek", EK);
            Put_Hex ("dk", DK);
         end;
      elsif Mode = "encaps" and then Argument_Count = 4 then
         declare
            Params : constant SPARK.Crypto.ML_KEM.Parameter_Set := Parse_Params (Argument (2));
            EK     : SPARK.Crypto.ML_KEM.Byte_Array (1 .. SPARK.Crypto.ML_KEM.Encapsulation_Key_Length (Params));
            M      : SPARK.Crypto.ML_KEM.Seed;
            K      : SPARK.Crypto.ML_KEM.Shared_Secret;
            C      : SPARK.Crypto.ML_KEM.Byte_Array (1 .. SPARK.Crypto.ML_KEM.Ciphertext_Length (Params));
         begin
            From_Hex (Argument (3), EK);
            From_Hex (Argument (4), M);
            SPARK.Crypto.ML_KEM.Encaps_Internal (Params, EK, M, K, C);
            Put_Hex ("c", C);
            Put_Hex ("k", K);
         end;
      elsif Mode = "decaps" and then Argument_Count = 4 then
         declare
            Params : constant SPARK.Crypto.ML_KEM.Parameter_Set := Parse_Params (Argument (2));
            DK     : SPARK.Crypto.ML_KEM.Byte_Array (1 .. SPARK.Crypto.ML_KEM.Decapsulation_Key_Length (Params));
            C      : SPARK.Crypto.ML_KEM.Byte_Array (1 .. SPARK.Crypto.ML_KEM.Ciphertext_Length (Params));
            K      : SPARK.Crypto.ML_KEM.Shared_Secret;
         begin
            From_Hex (Argument (3), DK);
            From_Hex (Argument (4), C);
            SPARK.Crypto.ML_KEM.Decaps_Internal (Params, DK, C, K);
            Put_Hex ("k", K);
         end;
      else
         Usage;
      end if;
   end;
exception
   when E : others =>
      Put_Line (Standard_Error, "ml_kem_acvp: failed");
      Put_Line (Standard_Error, Ada.Exceptions.Exception_Message (E));
      Set_Exit_Status (Failure);
end ML_KEM_ACVP;

with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;            use Ada.Strings.Unbounded;
with Ada.Strings.Unbounded.Text_IO;
with Ada.Text_IO;                      use Ada.Text_IO;
with SPARK.Crypto.Frodo;                            use SPARK.Crypto.Frodo;
with SPARK.Crypto.Frodo.NIST_KAT_RNG;

package body RSP_Harness_G is

   use type SPARK.Crypto.Frodo.Byte;

   subtype Seed_48 is SPARK.Crypto.Frodo.Byte_Array (0 .. 47);

   function Hex_Value (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'A' .. 'F' => return Byte (Character'Pos (C) - Character'Pos ('A') + 10);
         when 'a' .. 'f' => return Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when others     => raise Program_Error with "invalid hex digit";
      end case;
   end Hex_Value;

   procedure Parse_Hex_Field (Line : String; Marker : String; Output : out Byte_Array) is
      Start : constant Natural := Ada.Strings.Fixed.Index (Line, Marker);
      Pos   : Natural;
   begin
      if Start = 0 then
         raise Program_Error with "missing marker " & Marker;
      end if;
      Pos := Start + Marker'Length;
      for I in Output'Range loop
         Output (I) := Byte (16) * Hex_Value (Line (Pos)) + Hex_Value (Line (Pos + 1));
         Pos := Pos + 2;
      end loop;
   end Parse_Hex_Field;

   procedure Read_Field (File : File_Type; Marker : String; Output : out Byte_Array) is
      Line : Unbounded_String;
   begin
      loop
         exit when End_Of_File (File);
         Line := Ada.Strings.Unbounded.Text_IO.Get_Line (File);
         if Ada.Strings.Fixed.Index (To_String (Line), Marker) = 1 then
            Parse_Hex_Field (To_String (Line), Marker, Output);
            return;
         end if;
      end loop;
      raise Program_Error with "missing field " & Marker;
   end Read_Field;

   procedure Read_Count (File : File_Type; Found : out Boolean) is
      Line : Unbounded_String;
   begin
      Found := False;
      loop
         exit when End_Of_File (File);
         Line := Ada.Strings.Unbounded.Text_IO.Get_Line (File);
         if Ada.Strings.Fixed.Index (To_String (Line), "count = ") = 1 then
            Found := True;
            return;
         end if;
      end loop;
   end Read_Count;

   function Equal (A, B : Byte_Array) return Boolean is
   begin
      if A'Length /= B'Length then
         return False;
      end if;
      for I in 0 .. A'Length - 1 loop
         if A (A'First + I) /= B (B'First + I) then
            return False;
         end if;
      end loop;
      return True;
   end Equal;

   procedure Check (Name : String; Condition : Boolean) is
   begin
      if not Condition then
         raise Program_Error with Name;
      end if;
   end Check;

   function Run (Path : String; Limit : Natural) return Natural is
      File    : File_Type;
      Found   : Boolean;
      Tested  : Natural := 0;
      Seed    : Seed_48;
      KG_Seed : S.Keygen_Seed;
      EN_Seed : S.Encaps_Seed;
      PK      : S.Public_Key;
      SK      : S.Secret_Key;
      CT      : S.Ciphertext;
      SS      : S.Shared_Key;
      SS_Dec  : S.Shared_Key;
      SS_Bad  : S.Shared_Key;
      Bad_CT  : S.Ciphertext;
      PK_Exp  : S.Public_Key;
      SK_Exp  : S.Secret_Key;
      CT_Exp  : S.Ciphertext;
      SS_Exp  : S.Shared_Key;
   begin
      Open (File, In_File, Path);
      while Tested < Limit loop
         Read_Count (File, Found);
         exit when not Found;

         Read_Field (File, "seed = ", Seed);
         Read_Field (File, "pk = ", PK_Exp);
         Read_Field (File, "sk = ", SK_Exp);
         Read_Field (File, "ct = ", CT_Exp);
         Read_Field (File, "ss = ", SS_Exp);

         SPARK.Crypto.Frodo.NIST_KAT_RNG.Init (SPARK.Crypto.Frodo.NIST_KAT_RNG.Seed_48 (Seed));
         SPARK.Crypto.Frodo.NIST_KAT_RNG.Random_Bytes (KG_Seed);
         S.Keygen_Deterministic (KG_Seed, PK, SK);
         Check ("pk mismatch", Equal (PK, PK_Exp));
         Check ("sk mismatch", Equal (SK, SK_Exp));

         SPARK.Crypto.Frodo.NIST_KAT_RNG.Random_Bytes (EN_Seed);
         S.Encaps_Deterministic (EN_Seed, PK, CT, SS);
         Check ("ct mismatch", Equal (CT, CT_Exp));
         Check ("ss mismatch", Equal (SS, SS_Exp));

         S.Decaps (CT, SK, SS_Dec);
         Check ("decaps mismatch", Equal (SS_Dec, SS_Exp));

         Bad_CT := CT;
         Bad_CT (Bad_CT'First) := Bad_CT (Bad_CT'First) xor 1;
         S.Decaps (Bad_CT, SK, SS_Bad);
         Check ("tampered decaps accepted", not Equal (SS_Bad, SS_Exp));

         Tested := Tested + 1;
      end loop;
      Close (File);
      return Tested;
   end Run;

end RSP_Harness_G;

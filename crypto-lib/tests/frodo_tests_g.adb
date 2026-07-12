with AUnit.Assertions;        use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;    use Ada.Strings.Unbounded;
with Ada.Strings.Unbounded.Text_IO;
with Ada.Text_IO;             use Ada.Text_IO;
with SPARK.Crypto.Frodo;                   use SPARK.Crypto.Frodo;
with SPARK.Crypto.Frodo.NIST_KAT_RNG;
with Frodo_Test_Support;            use Frodo_Test_Support;

package body Frodo_Tests_G is

   use type SPARK.Crypto.Frodo.Byte;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  Number of embedded KAT records to reproduce in-process.
   KAT_Records : constant := 2;

   subtype Seed_48 is SPARK.Crypto.Frodo.Byte_Array (0 .. 47);

   ----------------------------------------------------------------------
   --  Roundtrip / tamper / sizes
   ----------------------------------------------------------------------

   procedure Test_Roundtrip (T : in out Fixture) is
      pragma Unreferenced (T);
      PK     : S.Public_Key;
      SK     : S.Secret_Key;
      CT     : S.Ciphertext;
      SS     : S.Shared_Key;
      SS_Dec : S.Shared_Key;
   begin
      S.Keygen (PK, SK);
      S.Encaps (PK, CT, SS);
      S.Decaps (CT, SK, SS_Dec);
      Assert_Equal (SS_Dec, SS, Label & " encaps/decaps shared secret");
   end Test_Roundtrip;

   procedure Test_Tamper (T : in out Fixture) is
      pragma Unreferenced (T);
      PK     : S.Public_Key;
      SK     : S.Secret_Key;
      CT     : S.Ciphertext;
      SS     : S.Shared_Key;
      SS_Bad : S.Shared_Key;
      Bad_CT : S.Ciphertext;
   begin
      S.Keygen (PK, SK);
      S.Encaps (PK, CT, SS);
      Bad_CT := CT;
      Bad_CT (Bad_CT'First) := Bad_CT (Bad_CT'First) xor 1;
      S.Decaps (Bad_CT, SK, SS_Bad);
      Assert (SS_Bad /= SS, Label & " implicit rejection on tampered ciphertext");
   end Test_Tamper;

   procedure Test_Sizes (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (S.Public_Key_Bytes = PK_Bytes, Label & " public key bytes");
      Assert (S.Secret_Key_Bytes = SK_Bytes, Label & " secret key bytes");
      Assert (S.Ciphertext_Bytes = CT_Bytes, Label & " ciphertext bytes");
      Assert (S.Shared_Key_Bytes = SS_Bytes, Label & " shared key bytes");
   end Test_Sizes;

   ----------------------------------------------------------------------
   --  .rsp parsing (same logic as tools/rsp_harness_g.adb)
   ----------------------------------------------------------------------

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

   procedure Test_KAT (T : in out Fixture) is
      pragma Unreferenced (T);
      File    : File_Type;
      Found   : Boolean;
      Seed    : Seed_48;
      KG_Seed : S.Keygen_Seed;
      EN_Seed : S.Encaps_Seed;
      PK      : S.Public_Key;
      SK      : S.Secret_Key;
      CT      : S.Ciphertext;
      SS      : S.Shared_Key;
      SS_Dec  : S.Shared_Key;
      PK_Exp  : S.Public_Key;
      SK_Exp  : S.Secret_Key;
      CT_Exp  : S.Ciphertext;
      SS_Exp  : S.Shared_Key;
   begin
      Open (File, In_File, KAT_Path);
      for Rec in 1 .. KAT_Records loop
         Read_Count (File, Found);
         Assert (Found, Label & " KAT record" & Rec'Image & " present");
         exit when not Found;

         Read_Field (File, "seed = ", Seed);
         Read_Field (File, "pk = ", PK_Exp);
         Read_Field (File, "sk = ", SK_Exp);
         Read_Field (File, "ct = ", CT_Exp);
         Read_Field (File, "ss = ", SS_Exp);

         SPARK.Crypto.Frodo.NIST_KAT_RNG.Init (SPARK.Crypto.Frodo.NIST_KAT_RNG.Seed_48 (Seed));
         SPARK.Crypto.Frodo.NIST_KAT_RNG.Random_Bytes (KG_Seed);
         S.Keygen_Deterministic (KG_Seed, PK, SK);
         Assert_Equal (PK, PK_Exp, Label & " KAT pk");
         Assert_Equal (SK, SK_Exp, Label & " KAT sk");

         SPARK.Crypto.Frodo.NIST_KAT_RNG.Random_Bytes (EN_Seed);
         S.Encaps_Deterministic (EN_Seed, PK, CT, SS);
         Assert_Equal (CT, CT_Exp, Label & " KAT ct");
         Assert_Equal (SS, SS_Exp, Label & " KAT ss");

         S.Decaps (CT, SK, SS_Dec);
         Assert_Equal (SS_Dec, SS_Exp, Label & " KAT decaps");
      end loop;
      Close (File);
   end Test_KAT;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      Ste : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      Ste.Add_Test (Caller.Create (Label & " roundtrip", Test_Roundtrip'Access));
      Ste.Add_Test (Caller.Create (Label & " tamper rejected", Test_Tamper'Access));
      Ste.Add_Test (Caller.Create (Label & " sizes", Test_Sizes'Access));
      Ste.Add_Test (Caller.Create (Label & " KAT", Test_KAT'Access));
      return Ste;
   end Suite;

end Frodo_Tests_G;

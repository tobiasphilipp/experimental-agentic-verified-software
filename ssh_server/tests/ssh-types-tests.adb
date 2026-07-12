with AUnit.Assertions; use AUnit.Assertions;
with Ada.Streams;
with Interfaces;
with SSH.Types;

package body SSH.Types.Tests is

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
      T : constant access Types_Test := new Types_Test;
   begin
      AUnit.Test_Suites.Add_Test (S, T);
      return S;
   end Suite;

   overriding function Name (Test : Types_Test) return AUnit.Message_String is
      (AUnit.Format ("SSH.Types Tests"));

   overriding procedure Register_Tests (Test : in out Types_Test) is
      use AUnit.Test_Cases.Registration;
   begin
      Register_Routine (Test, Test_Encode_Uint32'Access, "Encode Uint32");
      Register_Routine (Test, Test_Encode_String'Access, "Encode String");
      Register_Routine (Test, Test_Decode_String'Access, "Decode String");
      Register_Routine (Test, Test_Encode_Blob'Access, "Encode Blob");
      Register_Routine (Test, Test_Encode_Mpint'Access, "Encode Mpint");
   end Register_Tests;

   procedure Test_Encode_Uint32 (Test : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (Test);
      use Ada.Streams;
      Buffer : Stream_Element_Array (1 .. 4);
      Offset : Stream_Element_Offset := 1;
   begin
      SSH.Types.Encode_Uint32 (16#12345678#, Buffer, Offset);
      Assert (Buffer (1) = 16#12#, "Byte 1 mismatch");
      Assert (Buffer (2) = 16#34#, "Byte 2 mismatch");
      Assert (Buffer (3) = 16#56#, "Byte 3 mismatch");
      Assert (Buffer (4) = 16#78#, "Byte 4 mismatch");
      Assert (Offset = 5, "Wrong offset after encode");
   end Test_Encode_Uint32;

   procedure Test_Encode_String (Test : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (Test);
      use Ada.Streams;
      Buffer : Stream_Element_Array (1 .. 10);
      Offset : Stream_Element_Offset := 1;
   begin
      SSH.Types.Encode_String ("abc", Buffer, Offset);
      Assert (Buffer (4) = 3, "Len byte 4 mismatch");
      Assert (Buffer (5) = Character'Pos ('a'), "Char 1 mismatch");
      Assert (Buffer (6) = Character'Pos ('b'), "Char 2 mismatch");
      Assert (Buffer (7) = Character'Pos ('c'), "Char 3 mismatch");
      Assert (Offset = 8, "Wrong offset after encode");
   end Test_Encode_String;

   procedure Test_Decode_String (Test : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (Test);
      use Ada.Streams;
      Buffer : constant Stream_Element_Array (1 .. 7) :=
        [0, 0, 0, 3, 16#61#, 16#62#, 16#63#];
      Offset : Stream_Element_Offset := Buffer'First;
      S : String (1 .. 10);
      Len : Natural;
   begin
      SSH.Types.Decode_String (S, Len, Buffer, Offset);
      Assert (Len = 3, "Wrong length");
      Assert (S (1 .. 3) = "abc", "Wrong string content");
      Assert (Offset = Buffer'First + 7, "Wrong offset after decode");
   end Test_Decode_String;

   procedure Test_Encode_Blob (Test : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (Test);
      use Ada.Streams;
      Buffer : Stream_Element_Array (1 .. 10);
      Offset : Stream_Element_Offset := 1;
      Data   : constant Stream_Element_Array := [16#01#, 16#02#];
   begin
      SSH.Types.Encode_Blob (Data, Buffer, Offset);
      Assert (Buffer (4) = 2, "Len byte 4 mismatch");
      Assert (Buffer (5) = 16#01#, "Data 1 mismatch");
      Assert (Buffer (6) = 16#02#, "Data 2 mismatch");
      Assert (Offset = 7, "Wrong offset after encode");
   end Test_Encode_Blob;

   procedure Test_Encode_Mpint (Test : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (Test);
      use Ada.Streams;
      Buffer : Stream_Element_Array (1 .. 10);
      Offset : Stream_Element_Offset := 1;
      Data   : constant Stream_Element_Array := [16#01#, 16#02#];
   begin
      SSH.Types.Encode_Mpint (Data, Buffer, Offset);
      Assert (Buffer (4) = 2, "Len byte 4 mismatch");
      Assert (Buffer (5) = 16#01#, "Data 1 mismatch");
      Assert (Buffer (6) = 16#02#, "Data 2 mismatch");
      Assert (Offset = 7, "Wrong offset after encode");
   end Test_Encode_Mpint;

end SSH.Types.Tests;

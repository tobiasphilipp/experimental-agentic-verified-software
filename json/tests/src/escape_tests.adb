with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.JSON.Escape; use SPARK.JSON.Escape;

package body Escape_Tests is

   BS : constant Character := '\';
   Q  : constant Character := '"';

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.JSON.Escape");
   end Name;

   --  Unescape (Escape (S)) = S at the octet level.
   procedure Round (S : String) is
      E : String (1 .. 4096);
      EL : Natural;
      U : String (1 .. 4096);
      UL : Natural;
      Ok : Boolean;
   begin
      Escape (S, E, EL, Ok);
      Assert (Ok, "escape ok");
      Unescape (E (1 .. EL), U, UL, Ok);
      Assert (Ok, "unescape ok");
      Assert (UL = S'Length and then U (1 .. UL) = S, "round-trip identity");
   end Round;

   procedure Test_Roundtrip (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Round ("hello world");
      Round ("");
      Round (Q & BS & "/" & Character'Val (8) & Character'Val (10)
             & Character'Val (9) & Character'Val (13) & Character'Val (12));
      Round (Character'Val (1) & Character'Val (31));   --  other control chars
      Round ("UTF-8: " & Character'Val (16#C3#) & Character'Val (16#A9#)); --  é
   end Test_Roundtrip;

   --  Escaping puts the right control sequences out.
   procedure Test_Escape (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      E : String (1 .. 64);
      EL : Natural;
      Ok : Boolean;
   begin
      Escape (Q & BS & Character'Val (10), E, EL, Ok);
      Assert (E (1 .. EL) = BS & Q & BS & BS & BS & "n",
              "escape quote/backslash/newline");
      Escape ((1 => Character'Val (1)), E, EL, Ok);
      Assert (E (1 .. EL) = BS & "u0001", "control char to u-escape");
   end Test_Escape;

   --  \uXXXX decodes to UTF-8; surrogate pair -> 4 bytes.
   procedure Test_Unicode (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      U : String (1 .. 64);
      UL : Natural;
      Ok : Boolean;
   begin
      Unescape (BS & "u00e9", U, UL, Ok);   --  é = C3 A9
      Assert (Ok and then UL = 2
              and then Character'Pos (U (1)) = 16#C3#
              and then Character'Pos (U (2)) = 16#A9#, "é -> UTF-8 é");
      Unescape (BS & "uD83D" & BS & "uDE00", U, UL, Ok);  --  😀 = F0 9F 98 80
      Assert (Ok and then UL = 4
              and then Character'Pos (U (1)) = 16#F0#
              and then Character'Pos (U (4)) = 16#80#, "surrogate pair -> 4 bytes");
      Unescape (BS & "uD83D", U, UL, Ok);   --  lone high surrogate
      Assert (not Ok, "lone surrogate rejected");
   end Test_Unicode;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Roundtrip'Access, "escape/unescape round-trip");
      Register_Routine (T, Test_Escape'Access, "escape sequences");
      Register_Routine (T, Test_Unicode'Access, "\u decoding + surrogates");
   end Register_Tests;

end Escape_Tests;

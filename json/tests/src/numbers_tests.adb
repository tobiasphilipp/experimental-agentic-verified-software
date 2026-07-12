with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.JSON.Numbers; use SPARK.JSON.Numbers;

package body Numbers_Tests is
   use type Int64;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.JSON.Numbers");
   end Name;

   procedure Round (V : Int64) is
      Buf : String (1 .. Max_Digits);
      Last : Natural;
      W : Int64;
      Ok : Boolean;
   begin
      Format (V, Buf, Last);
      Parse (Buf (1 .. Last), W, Ok);
      Assert (Ok, "parse of formatted");
      Assert (W = V, "round-trip Parse(Format(V)) = V");
   end Round;

   procedure Test_Roundtrip (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Round (0);
      Round (1);
      Round (-1);
      Round (10);
      Round (-99);
      Round (1234567890);
      Round (-1234567890);
      Round (Int64'Last);
      Round (Int64'First);
   end Test_Roundtrip;

   procedure Test_Format (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Buf : String (1 .. Max_Digits);
      Last : Natural;
   begin
      Format (0, Buf, Last);  Assert (Buf (1 .. Last) = "0", "0");
      Format (-7, Buf, Last); Assert (Buf (1 .. Last) = "-7", "-7");
      Format (Int64'First, Buf, Last);
      Assert (Buf (1 .. Last) = "-9223372036854775808", "Int64'First");
   end Test_Format;

   procedure Test_Parse_Errors (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      V : Int64;
      Ok : Boolean;
   begin
      Parse ("1.5", V, Ok);  Assert (not Ok, "float not an integer");
      Parse ("1e3", V, Ok);  Assert (not Ok, "exp not an integer");
      Parse ("", V, Ok);     Assert (not Ok, "empty");
      Parse ("-", V, Ok);    Assert (not Ok, "lone minus");
      Parse ("12x", V, Ok);  Assert (not Ok, "trailing garbage");
      Parse ("9223372036854775808", V, Ok); Assert (not Ok, "overflow +1");
      Parse ("99999999999999999999", V, Ok); Assert (not Ok, "huge overflow");
      Parse ("42", V, Ok);   Assert (Ok and then V = 42, "42 ok");
   end Test_Parse_Errors;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Roundtrip'Access, "Int64 round-trip");
      Register_Routine (T, Test_Format'Access, "format edges");
      Register_Routine (T, Test_Parse_Errors'Access, "parse rejects non-integers");
   end Register_Tests;

end Numbers_Tests;

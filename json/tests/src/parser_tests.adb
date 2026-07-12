--  Parser + Writer: structural checks, round-trip (parse -> write), the builder
--  API, and rejection of malformed input.
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.JSON;           use SPARK.JSON;
with SPARK.JSON.Numbers;   use SPARK.JSON.Numbers;
with SPARK.JSON.Documents; use SPARK.JSON.Documents;
with SPARK.JSON.Parser;
with SPARK.JSON.Writer;

package body Parser_Tests is
   use type Node_Ref;
   use type Node_Kind;
   use type Error_Kind;
   use type Int64;

   BS : constant Character := '\';
   Q  : constant Character := '"';

   --  Parse S then serialize; return the canonical compact text (or a marker).
   function Roundtrip (S : String) return String is
      D    : Document;
      Err  : Error_Kind;
      Outp : String (1 .. 8192);
      Last : Natural;
      Ok   : Boolean;
   begin
      SPARK.JSON.Parser.Parse (S, D, Err);
      if Err /= No_Error then
         return "<err>";
      end if;
      SPARK.JSON.Writer.Write (D, Outp, Last, Ok);
      if not Ok then
         return "<werr>";
      end if;
      return Outp (1 .. Last);
   end Roundtrip;

   function Parses (S : String) return Boolean is
      D : Document;
      Err : Error_Kind;
   begin
      SPARK.JSON.Parser.Parse (S, D, Err);
      return Err = No_Error;
   end Parses;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.JSON.Parser / Writer");
   end Name;

   procedure Test_Roundtrip (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Assert (Roundtrip ("{" & Q & "a" & Q & ":1," & Q & "b" & Q
              & ":[true,null," & Q & "x" & Q & "]}")
              = "{" & Q & "a" & Q & ":1," & Q & "b" & Q & ":[true,null,"
                & Q & "x" & Q & "]}",
              "object/array canonical round-trip");
      Assert (Roundtrip ("  [ 1 , 2 ,3 ]  ") = "[1,2,3]", "whitespace stripped");
      Assert (Roundtrip ("3.14") = "3.14", "float lexeme preserved");
      Assert (Roundtrip ("-12.5e3") = "-12.5e3", "exponent preserved");
      Assert (Roundtrip ("{}") = "{}", "empty object");
      Assert (Roundtrip ("[]") = "[]", "empty array");
      Assert (Roundtrip ("null") = "null", "bare null");
      --  string escapes re-emitted
      Assert (Roundtrip (Q & "a" & BS & Q & "b" & Q) = Q & "a" & BS & Q & "b" & Q,
              "escaped quote round-trip");
   end Test_Roundtrip;

   procedure Test_Idempotent (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Once  : constant String := Roundtrip ("{" & Q & "k" & Q & ":[1,2,{"
                & Q & "n" & Q & ":true}]}");
      Twice : constant String := Roundtrip (Once);
   begin
      Assert (Once = Twice, "writer output is a fixed point");
   end Test_Idempotent;

   procedure Test_Structure (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      D : Document;
      Err : Error_Kind;
   begin
      SPARK.JSON.Parser.Parse ("[10,20,30]", D, Err);
      Assert (Err = No_Error, "parse array");
      declare
         R : constant Node_Ref := Root (D);
      begin
         Assert (R in Valid_Ref and then Get_Kind (D, R) = J_Array, "root is array");
         Assert (Child_Count (D, R) = 3, "three elements");
         declare
            E1 : constant Node_Ref := First_Child (D, R);
            V  : Int64;
            Ok : Boolean;
         begin
            Assert (E1 in Valid_Ref, "first element");
            As_Integer (D, E1, V, Ok);
            Assert (Ok and then V = 10, "first element is 10");
         end;
      end;
   end Test_Structure;

   procedure Test_Builder (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      D : Document;
      Obj, N, S_Node : Node_Ref;
      Ok : Boolean;
      Outp : String (1 .. 1024);
      Last : Natural;
   begin
      Init (D);
      New_Object (D, Obj, Ok);            Assert (Ok, "new object");
      New_Integer (D, 42, N, Ok);         Assert (Ok, "new integer");
      Insert (D, Obj, "answer", N, Ok);   Assert (Ok, "insert answer");
      New_String (D, "hi", S_Node, Ok);   Assert (Ok, "new string");
      Insert (D, Obj, "greeting", S_Node, Ok);
      Set_Root (D, Obj);
      SPARK.JSON.Writer.Write (D, Outp, Last, Ok);
      Assert (Ok, "write built doc");
      Assert (Outp (1 .. Last) = "{" & Q & "answer" & Q & ":42," & Q
              & "greeting" & Q & ":" & Q & "hi" & Q & "}",
              "built document serializes correctly");
   end Test_Builder;

   procedure Test_Malformed (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Assert (not Parses (""), "empty input");
      Assert (not Parses ("{"), "unclosed object");
      Assert (not Parses ("[1,2,]"), "trailing comma array");
      Assert (not Parses ("{" & Q & "a" & Q & "}"), "object missing value");
      Assert (not Parses ("[1 2]"), "missing comma");
      Assert (not Parses ("tru"), "bad literal");
      Assert (not Parses ("[1,2] junk"), "trailing garbage");
      Assert (not Parses ("{" & Q & "a" & Q & ":1,}"), "trailing comma object");
      Assert (Parses ("{" & Q & "a" & Q & ":1}"), "valid object still ok");
   end Test_Malformed;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Roundtrip'Access, "parse -> write round-trip");
      Register_Routine (T, Test_Idempotent'Access, "writer fixed point");
      Register_Routine (T, Test_Structure'Access, "parsed structure queries");
      Register_Routine (T, Test_Builder'Access, "builder API");
      Register_Routine (T, Test_Malformed'Access, "malformed input rejected");
   end Register_Tests;

end Parser_Tests;

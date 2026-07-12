with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.JSON;       use SPARK.JSON;
with SPARK.JSON.Lexer; use SPARK.JSON.Lexer;

package body Lexer_Tests is
   use type Token_Kind;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.JSON.Lexer");
   end Name;

   --  Tokenize a whole object and check the token sequence + a couple spans.
   procedure Test_Object (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      S : constant String := "{ ""key"" : -12.5e3 , ""b"" : true }";
      P : Positive := 1;
      Tk : Token;
   begin
      Next (S, P, Tk); Assert (Tk.Kind = T_Begin_Object, "{");
      Next (S, P, Tk); Assert (Tk.Kind = T_String, "key string");
      Assert (S (Tk.First .. Tk.Last) = "key", "key content");
      Next (S, P, Tk); Assert (Tk.Kind = T_Name_Sep, ":");
      Next (S, P, Tk); Assert (Tk.Kind = T_Number, "number");
      Assert (S (Tk.First .. Tk.Last) = "-12.5e3", "number lexeme");
      Next (S, P, Tk); Assert (Tk.Kind = T_Value_Sep, ",");
      Next (S, P, Tk); Assert (Tk.Kind = T_String, "b string");
      Next (S, P, Tk); Assert (Tk.Kind = T_Name_Sep, ":");
      Next (S, P, Tk); Assert (Tk.Kind = T_True, "true");
      Next (S, P, Tk); Assert (Tk.Kind = T_End_Object, "}");
      Next (S, P, Tk); Assert (Tk.Kind = T_EOF, "eof");
   end Test_Object;

   procedure Test_Array_Literals (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      S : constant String := "[null,false,0,123]";
      P : Positive := 1;
      Tk : Token;
   begin
      Next (S, P, Tk); Assert (Tk.Kind = T_Begin_Array, "[");
      Next (S, P, Tk); Assert (Tk.Kind = T_Null, "null");
      Next (S, P, Tk); Assert (Tk.Kind = T_Value_Sep, ",");
      Next (S, P, Tk); Assert (Tk.Kind = T_False, "false");
      Next (S, P, Tk); Assert (Tk.Kind = T_Value_Sep, ",");
      Next (S, P, Tk); Assert (Tk.Kind = T_Number and then S (Tk.First .. Tk.Last) = "0", "0");
      Next (S, P, Tk); Assert (Tk.Kind = T_Value_Sep, ",");
      Next (S, P, Tk); Assert (Tk.Kind = T_Number and then S (Tk.First .. Tk.Last) = "123", "123");
      Next (S, P, Tk); Assert (Tk.Kind = T_End_Array, "]");
   end Test_Array_Literals;

   Q  : constant Character := '"';
   BS : constant Character := '\';

   procedure Test_String_Escapes (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      --  JSON text:  "a\"b\\cé"  (escaped quote, escaped backslash, \u)
      Content : constant String := "a" & BS & Q & "b" & BS & BS & "c"
                                  & BS & "u00e9";
      S : constant String := "  " & Q & Content & Q & " ";
      P : Positive := 1;
      Tk : Token;
   begin
      Next (S, P, Tk);
      Assert (Tk.Kind = T_String, "escaped string token");
      Assert (S (Tk.First .. Tk.Last) = Content, "raw content preserved");
   end Test_String_Escapes;

   procedure Test_Errors (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      procedure One (S : String; Why : String) is
         P : Positive := 1;
         Tk : Token;
      begin
         Next (S, P, Tk);
         Assert (Tk.Kind = T_Error, Why);
      end One;
   begin
      One (Q & "unterminated", "unterminated string");
      One ("tru", "short literal");
      One ("@", "stray char");
      One ("-", "lone minus");
      One ("1.", "trailing dot");
      One ("1e", "empty exponent");
      One ("""bad\x""", "bad escape");
   end Test_Errors;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Object'Access, "object token stream");
      Register_Routine (T, Test_Array_Literals'Access, "array + literals");
      Register_Routine (T, Test_String_Escapes'Access, "string escapes (raw span)");
      Register_Routine (T, Test_Errors'Access, "malformed tokens");
   end Register_Tests;

end Lexer_Tests;

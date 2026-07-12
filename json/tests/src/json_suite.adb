with Lexer_Tests;
with Numbers_Tests;
with Escape_Tests;
with Parser_Tests;

package body JSON_Suite is

   function Suite return Access_Test_Suite is
      S : constant Access_Test_Suite := New_Suite;
   begin
      S.Add_Test (new Lexer_Tests.Test);
      S.Add_Test (new Numbers_Tests.Test);
      S.Add_Test (new Escape_Tests.Test);
      S.Add_Test (new Parser_Tests.Test);
      return S;
   end Suite;

end JSON_Suite;

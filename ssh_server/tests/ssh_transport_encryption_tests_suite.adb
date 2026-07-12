with AUnit.Test_Suites;
use AUnit.Test_Suites;
with Ssh_Transport_Encryption_Tests;

package body Ssh_Transport_Encryption_Tests_Suite is
   
   function Suite return Access_Test_Suite is
      S : constant Access_Test_Suite := New_Suite;
   begin
      Add_Test (S, new Ssh_Transport_Encryption_Tests.Test_Case);
      return S;
   end Suite;

end Ssh_Transport_Encryption_Tests_Suite;

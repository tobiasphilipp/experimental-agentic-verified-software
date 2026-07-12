with Wire_Tests;
with HKDF_Tests;
with Schedule_Tests;
with Record_Tests;
with Handshake_Tests;
with Groups_Tests;
with Auth_Tests;
with SM_Tests;
with HTTPS_Tests;
with Matrix_Tests;
with Matrix_E2E_Tests;
with Auth_Classical_Tests;
with HTTP_Body_Tests;

package body TLS_Suite is

   function Suite return Access_Test_Suite is
      S : constant Access_Test_Suite := New_Suite;
   begin
      S.Add_Test (new Wire_Tests.Test);
      S.Add_Test (new HKDF_Tests.Test);
      S.Add_Test (new Schedule_Tests.Test);
      S.Add_Test (new Record_Tests.Test);
      S.Add_Test (new Handshake_Tests.Test);
      S.Add_Test (new Groups_Tests.Test);
      S.Add_Test (new Auth_Tests.Test);
      S.Add_Test (new SM_Tests.Test);
      S.Add_Test (new HTTPS_Tests.Test);
      S.Add_Test (new Matrix_Tests.Test);
      S.Add_Test (new Matrix_E2E_Tests.Test);
      S.Add_Test (new Auth_Classical_Tests.Test);
      S.Add_Test (new HTTP_Body_Tests.Test);
      return S;
   end Suite;

end TLS_Suite;

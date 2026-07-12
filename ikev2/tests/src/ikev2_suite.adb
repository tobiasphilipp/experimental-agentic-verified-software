with Wire_Tests;
with Msg_Tests;
with Crypto_Tests;
with Cert_Tests;
with SM_Tests;
with ESP_Tests;

package body IKEv2_Suite is

   function Suite return Access_Test_Suite is
      S : constant Access_Test_Suite := New_Suite;
   begin
      S.Add_Test (new Wire_Tests.Test);
      S.Add_Test (new Msg_Tests.Test);
      S.Add_Test (new Crypto_Tests.Test);
      S.Add_Test (new Cert_Tests.Test);
      S.Add_Test (new SM_Tests.Test);
      S.Add_Test (new ESP_Tests.Test);
      return S;
   end Suite;

end IKEv2_Suite;

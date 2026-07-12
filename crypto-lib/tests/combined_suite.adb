with ML_DSA_Suite;
with ML_KEM_Suite;
with Frodo_Suite;
with SHA3_Tests;
with SHA2_Tests;
with AES_Tests;
with AES_BS_Tests;
with Self_Test_Tests;
with LMS_Tests;
with XMSS_Tests;
with X25519_Tests;
with Ed25519_Tests;
with AES_GCM_Tests;
with RSA_Tests;
with ECDSA_Tests;

package body Combined_Suite is

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (SHA3_Tests.Suite);
      S.Add_Test (SHA2_Tests.Suite);
      S.Add_Test (AES_Tests.Suite);
      S.Add_Test (AES_BS_Tests.Suite);
      S.Add_Test (Self_Test_Tests.Suite);
      S.Add_Test (ML_DSA_Suite.Suite);
      S.Add_Test (ML_KEM_Suite.Suite);
      S.Add_Test (Frodo_Suite.Suite);
      S.Add_Test (LMS_Tests.Suite);
      S.Add_Test (XMSS_Tests.Suite);
      S.Add_Test (X25519_Tests.Suite);
      S.Add_Test (Ed25519_Tests.Suite);
      S.Add_Test (AES_GCM_Tests.Suite);
      S.Add_Test (RSA_Tests.Suite);
      S.Add_Test (ECDSA_Tests.Suite);
      return S;
   end Suite;

end Combined_Suite;

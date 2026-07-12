with DER_Tests;
with X509_Tests;
with Composite_Sig_Tests;
with Chain_Tests;
with Writer_Tests;
with Sign_Tests;
with Issue_Tests;
with Extensions_Tests;
with CSR_Tests;
with ChainN_Tests;
with Mutation_Tests;
with Name_Constraints_Tests;
with Chain_NC_Tests;
with Pure_MLDSA_Tests;
with MLDSA_Issue_Tests;
with EKU_Tests;
with CRL_Tests;
with OCSP_Tests;
with Policy_Tests;
with Policy_Tree_Tests;
with Fuzz_Tests;
with Random_Tests;
with Path_Tests;
with Cert_DB_Tests;
with HTTP_Tests;
with X509_Func_Tests;
with Classical_Chain_Tests;

package body Combined_Suite is

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (DER_Tests.Suite);
      S.Add_Test (X509_Tests.Suite);
      S.Add_Test (Composite_Sig_Tests.Suite);
      S.Add_Test (Chain_Tests.Suite);
      S.Add_Test (Writer_Tests.Suite);
      S.Add_Test (Sign_Tests.Suite);
      S.Add_Test (Issue_Tests.Suite);
      S.Add_Test (Extensions_Tests.Suite);
      S.Add_Test (CSR_Tests.Suite);
      S.Add_Test (ChainN_Tests.Suite);
      S.Add_Test (Mutation_Tests.Suite);
      S.Add_Test (Name_Constraints_Tests.Suite);
      S.Add_Test (Chain_NC_Tests.Suite);
      S.Add_Test (Pure_MLDSA_Tests.Suite);
      S.Add_Test (MLDSA_Issue_Tests.Suite);
      S.Add_Test (EKU_Tests.Suite);
      S.Add_Test (CRL_Tests.Suite);
      S.Add_Test (OCSP_Tests.Suite);
      S.Add_Test (Policy_Tests.Suite);
      S.Add_Test (Policy_Tree_Tests.Suite);
      S.Add_Test (Fuzz_Tests.Suite);
      S.Add_Test (Random_Tests.Suite);
      S.Add_Test (Path_Tests.Suite);
      S.Add_Test (Cert_DB_Tests.Suite);
      S.Add_Test (HTTP_Tests.Suite);
      S.Add_Test (X509_Func_Tests.Suite);
      S.Add_Test (Classical_Chain_Tests.Suite);
      return S;
   end Suite;

end Combined_Suite;

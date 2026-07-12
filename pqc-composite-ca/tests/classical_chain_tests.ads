--  Classical (RSA PKCS#1 v1.5 / ECDSA-P256, SHA-256) X.509 chain verification
--  against OpenSSL-generated fixtures (tests/gen_classical.sh).
with AUnit.Test_Suites;

package Classical_Chain_Tests is
   function Suite return AUnit.Test_Suites.Access_Test_Suite;
end Classical_Chain_Tests;

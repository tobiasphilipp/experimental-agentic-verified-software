with AUnit.Test_Suites;
with AUnit.Test_Cases;
with AUnit;

--  Smoke tests for the pure-Ada SSH.Crypto boundary (backed by SPARK.Crypto):
--  SHA-256, Ed25519 sign/verify, and X25519 ECDH agreement.
package SSH.Crypto.Tests is

   type Crypto_Test is new AUnit.Test_Cases.Test_Case with null record;

   overriding function Name (Test : Crypto_Test) return AUnit.Message_String;
   overriding procedure Register_Tests (Test : in out Crypto_Test);

   procedure Test_SHA256 (Test : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Test_Sign_Verify (Test : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Test_X25519_Agreement (Test : in out AUnit.Test_Cases.Test_Case'Class);

   function Suite return AUnit.Test_Suites.Access_Test_Suite;

end SSH.Crypto.Tests;

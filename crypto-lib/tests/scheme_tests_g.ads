with AUnit.Test_Suites;
with SPARK.Crypto.ML_DSA.Scheme;

--  Generic scheme-level test package: instantiated once per parameter set so
--  the sign/verify/keygen tests are written exactly once (DRY).
generic
   with package S is new SPARK.Crypto.ML_DSA.Scheme (<>);
   Label : Character;   --  '4', '6', '8' tag for test names
package Scheme_Tests_G is
   function Suite return AUnit.Test_Suites.Access_Test_Suite;
end Scheme_Tests_G;

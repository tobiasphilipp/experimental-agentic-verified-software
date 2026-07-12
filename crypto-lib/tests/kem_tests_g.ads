with AUnit.Test_Suites;
with SPARK.Crypto.ML_KEM;

--  Generic KEM-level test package: instantiated once per parameter set so the
--  keygen/encaps/decaps tests are written exactly once (DRY).
generic
   Params : SPARK.Crypto.ML_KEM.Parameter_Set;
   Label  : Character;   --  '2', '7', '0' tag for 512/768/1024
package KEM_Tests_G is
   function Suite return AUnit.Test_Suites.Access_Test_Suite;
end KEM_Tests_G;

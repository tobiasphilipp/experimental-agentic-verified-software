with AUnit.Test_Suites;

--  Empirical validation of SPARK.Crypto.ML_KEM.Lemma_Bit_At_Of_Byte: the one
--  byte-boundary indexing identity gnatprove cannot discharge for the encode
--  round-trip.  See the body for the reference model and the case coverage.
package ML_KEM_Bit_Bridge_Fuzz is
   function Suite return AUnit.Test_Suites.Access_Test_Suite;
end ML_KEM_Bit_Bridge_Fuzz;

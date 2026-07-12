with SPARK.Crypto.ML_DSA.Scheme;

--  Generic ACVP command harness: instantiated once per parameter set so the
--  hex-I/O glue is written exactly once.  Execute reads the remaining CLI
--  arguments (hex strings) and prints "key=value" lines for the Python runner.
generic
   with package S is new SPARK.Crypto.ML_DSA.Scheme (<>);
package ACVP_Harness_G is
   procedure Execute (Mode : String);
end ACVP_Harness_G;

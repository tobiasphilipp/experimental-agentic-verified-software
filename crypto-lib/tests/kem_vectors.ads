--  Embedded ACVP keyGen KAT vectors (2 per parameter set), extracted from
--  tests/vectors/ml-kem-keygen-{prompt,expected}.json.  The exhaustive sweep
--  stays in the Python conformance harness; these are a small in-process check.

with SPARK.Crypto.ML_KEM; use SPARK.Crypto.ML_KEM;

package KEM_Vectors is

   type Vector_Access is access constant Byte_Array;

   type Vector is record
      D, Z, EK, DK : Vector_Access;
   end record;

   type Vector_Array is array (Positive range <>) of Vector;

   --  Two keyGen vectors for the given parameter set.
   function Vectors (Params : Parameter_Set) return Vector_Array;

end KEM_Vectors;

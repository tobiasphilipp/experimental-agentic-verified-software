--  Power-on self-test (POST) for the native SPARK.Crypto primitives.  Runs an
--  embedded known-answer test for each primitive plus consistency checks
--  (determinism and name-dispatch equivalence), all on statically-sized
--  buffers.  Proved free of run-time errors.  Doubles as a worked usage example.

package SPARK.Crypto.Self_Test
  with SPARK_Mode => On
is
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  True iff every embedded KAT and consistency check passes.
   function Run_All return Boolean
     with Global => null;

end SPARK.Crypto.Self_Test;

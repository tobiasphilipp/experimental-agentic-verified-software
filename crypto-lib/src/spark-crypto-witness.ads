--  Precondition-establishability proof artifact.
--
--  Every native primitive carries length preconditions (e.g. Output'Length = 32).
--  Inside a routine's own body those preconditions are *assumed*; if one were
--  unsatisfiable the body would still verify vacuously and the routine could
--  never actually be called.  This unit is the antidote: it calls each public
--  crypto routine with concrete, statically-sized buffers, under SPARK_Mode =>
--  On and in the library's proof scope.  GNATprove therefore has to *discharge*
--  each precondition at the call site — which is possible only if the
--  precondition is genuinely establishable.  A clean proof of this body (under
--  `make proof-check`) is exactly that demonstration; it is the only On-mode
--  call site that exercises the native SHA-2/SHA-3/AES preconditions (elsewhere
--  they are reached through SPARK_Mode => Off adapters).
--
--  `make proof-warnings` (--proof-warnings=on) complements this by showing no
--  precondition in the library is internally contradictory.

with SPARK.Crypto.Random;

package SPARK.Crypto.Witness
  with SPARK_Mode => On
is
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  Calls every public crypto routine with precondition-satisfying arguments.
   --  Its successful proof witnesses that those preconditions are establishable.
   --  The randomized routines (ML-KEM/ML-DSA/Frodo/... encaps/sign) draw from the
   --  OS entropy source, so it reads Random.Entropy.
   procedure Establish_Preconditions
     with Global => (Input => SPARK.Crypto.Random.Entropy), Always_Terminates => True;

end SPARK.Crypto.Witness;

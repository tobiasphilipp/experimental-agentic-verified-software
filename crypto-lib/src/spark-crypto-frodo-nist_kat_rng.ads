
package SPARK.Crypto.Frodo.NIST_KAT_RNG
  with SPARK_Mode => Off
is
   subtype Seed_48 is SPARK.Crypto.Frodo.Byte_Array (0 .. 47);

   procedure Init (Seed : Seed_48);
   procedure Random_Bytes (Output : out SPARK.Crypto.Frodo.Byte_Array);

   RNG_Error : exception;
end SPARK.Crypto.Frodo.NIST_KAT_RNG;

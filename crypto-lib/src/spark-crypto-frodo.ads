--  SPARK.Crypto.Frodo-KEM root package.  Holds the base scalar/array types shared across
--  every parameter set, the gen-A method selector, and the three CDF sampling
--  tables (which depend only on N and are therefore shared between the AES and
--  SHAKE variant of the same dimension).  The per-parameter scheme logic lives
--  in the generic child SPARK.Crypto.Frodo.Scheme, instantiated six times.

with Interfaces;

package SPARK.Crypto.Frodo
  with SPARK_Mode => On
is
   subtype Byte is Interfaces.Unsigned_8;
   --  SPARK.Crypto.Frodo serializations are 0-based throughout; keep that convention.
   type Byte_Array is array (Natural range <>) of Byte;

   subtype U16 is Interfaces.Unsigned_16;
   subtype U32 is Interfaces.Unsigned_32;
   subtype I16 is Integer range -32_768 .. 32_767;

   --  Fixed across all FrodoKEM parameter sets.
   N_Bar : constant := 8;
   Len_A : constant := 16;

   --  Selects how matrix A is expanded from seedA (Section 7.7).
   type Gen_A_Method is (Gen_A_AES128, Gen_A_SHAKE128);

   --  Powers of two as a lookup table (avoids proof-hostile variable "2 ** K"
   --  exponentiation in bounds; covers all D up to 16).
   subtype Pow2_Exp is Natural range 0 .. 16;
   type Pow2_Table is array (Pow2_Exp) of Positive;
   Pow2 : constant Pow2_Table :=
     (1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1_024, 2_048, 4_096,
      8_192, 16_384, 32_768, 65_536);

   --  Inversion-sampling cumulative distribution tables (Table A.4).
   type CDF_Table is array (Natural range <>) of U16;

   CDF_640 : constant CDF_Table (0 .. 12) :=
     (4_643, 13_363, 20_579, 25_843, 29_227, 31_145, 32_103,
      32_525, 32_689, 32_745, 32_762, 32_766, 32_767);

   CDF_976 : constant CDF_Table (0 .. 10) :=
     (5_638, 15_915, 23_689, 28_571, 31_116, 32_217,
      32_613, 32_731, 32_760, 32_766, 32_767);

   CDF_1344 : constant CDF_Table (0 .. 6) :=
     (9_142, 23_462, 30_338, 32_361, 32_725, 32_765, 32_767);

end SPARK.Crypto.Frodo;

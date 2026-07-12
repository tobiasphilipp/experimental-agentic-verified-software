--  Generic FrodoKEM scheme, instantiated once per parameter set
--  (SPARK.Crypto.Frodo.Frodo_640_AES / _976_AES / _976_SHAKE / _1344_AES / _1344_SHAKE,
--  and the 640 SHAKE counterpart).  All parameter-dependent dimensions are
--  generic formals, so each instantiation has statically-sized vectors and
--  matrices -- DRY in source and friendly to gnatprove (no max-size padding).
--
--  The whole algorithm (sampling, packing, encoding, constant-time
--  comparison, the three matrix multiplications, and the KEM orchestration of
--  Sections 8.1-8.3) is folded into the generic body as local subprograms,
--  mirroring ML_DSA.Scheme.

generic
   N        : Positive;   --  lattice dimension (640 / 976 / 1344)
   D        : Positive;   --  packing bit-width per coefficient
   B        : Positive;   --  message bits encoded per coefficient
   Q        : Positive;   --  modulus (2**D)
   Len_Sec  : Positive;   --  shared-secret / s seed byte length
   Len_SE   : Positive;   --  seedSE byte length
   Len_Salt : Positive;   --  salt byte length
   CDF      : SPARK.Crypto.Frodo.CDF_Table;          --  inversion sampling table for N
   A_Method : SPARK.Crypto.Frodo.Gen_A_Method;       --  how matrix A is expanded
package SPARK.Crypto.Frodo.Scheme
  with SPARK_Mode => On
is
   N_Bar : constant := SPARK.Crypto.Frodo.N_Bar;
   Len_A : constant := SPARK.Crypto.Frodo.Len_A;

   --  Byte lengths of the serialized objects (Section 8, Table sizes).
   Public_Key_Bytes  : constant Positive := Len_A + (D * N * N_Bar) / 8;
   Secret_Key_Bytes  : constant Positive :=
     Len_Sec + Public_Key_Bytes + (2 * N * N_Bar) + Len_Sec;
   Ciphertext_Bytes  : constant Positive :=
     (D * N_Bar * N) / 8 + (D * N_Bar * N_Bar) / 8 + Len_Salt;
   Shared_Key_Bytes  : constant Positive := Len_Sec;
   Keygen_Seed_Bytes : constant Positive := Len_Sec + Len_SE + Len_A;
   Encaps_Seed_Bytes : constant Positive := Len_Sec + Len_Salt;

   subtype Public_Key  is Byte_Array (0 .. Public_Key_Bytes - 1);
   subtype Secret_Key  is Byte_Array (0 .. Secret_Key_Bytes - 1);
   subtype Ciphertext  is Byte_Array (0 .. Ciphertext_Bytes - 1);
   subtype Shared_Key  is Byte_Array (0 .. Shared_Key_Bytes - 1);
   subtype Keygen_Seed is Byte_Array (0 .. Keygen_Seed_Bytes - 1);
   subtype Encaps_Seed is Byte_Array (0 .. Encaps_Seed_Bytes - 1);

   procedure Keygen (PK : out Public_Key; SK : out Secret_Key);
   procedure Encaps (PK : Public_Key; CT : out Ciphertext; SS : out Shared_Key);
   procedure Decaps (CT : Ciphertext; SK : Secret_Key; SS : out Shared_Key);

   procedure Keygen_Deterministic
     (Seed : Keygen_Seed; PK : out Public_Key; SK : out Secret_Key);
   procedure Encaps_Deterministic
     (Seed : Encaps_Seed; PK : Public_Key; CT : out Ciphertext; SS : out Shared_Key);

end SPARK.Crypto.Frodo.Scheme;

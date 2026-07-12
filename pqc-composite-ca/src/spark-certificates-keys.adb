with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.MLDSA_65;
with SPARK.Crypto.Ed25519;
with SPARK.Crypto.SHA2;
with SPARK.Crypto.Random;

package body SPARK.Certificates.Keys
  with SPARK_Mode => On
is
   package MD  renames SPARK.Crypto.ML_DSA;
   package M65 renames SPARK.Crypto.ML_DSA.MLDSA_65;
   package ED  renames SPARK.Crypto.Ed25519;
   package SH  renames SPARK.Crypto.SHA2;
   package RND renames SPARK.Crypto.Random;

   procedure Gen
     (Seed         : Byte_Array;
      Composite_PK : out Byte_Array;
      MLDSA_SK     : out Byte_Array;
      Ed_Seed      : out Byte_Array)
   is
      ML_PK : MD.Byte_Array (1 .. Composite_Sig.MLDSA_PK_Len);
      Ed_PK : Byte_Array (1 .. Composite_Sig.Ed_PK_Len);
      H     : Byte_Array (1 .. 64);
   begin
      Composite_PK := (others => 0);
      --  ML-DSA-65 keypair from the seed (deterministic, FIPS 204 KeyGen).
      M65.KeyGen_Internal (MD.Byte_Array (Seed), ML_PK, MD.Byte_Array (MLDSA_SK));

      --  Ed25519 seed = first 32 bytes of SHA-512(Seed) (domain separation).
      SH.SHA512 (Seed, H);
      Ed_Seed := H (1 .. 32);
      ED.Keypair (Ed_Seed, Ed_PK);

      --  Composite public key = ML-DSA pub || Ed25519 pub.
      Composite_PK (1 .. Composite_Sig.MLDSA_PK_Len) := Byte_Array (ML_PK);
      Composite_PK (Composite_Sig.MLDSA_PK_Len + 1 .. Composite_Sig.Composite_PK_Len) := Ed_PK;
   end Gen;

   procedure Gen_Random
     (Composite_PK : out Byte_Array;
      MLDSA_SK     : out Byte_Array;
      Ed_Seed      : out Byte_Array)
   is
      Seed : Byte_Array (1 .. 32);
   begin
      RND.Random_Bytes (Seed);
      Gen (Seed, Composite_PK, MLDSA_SK, Ed_Seed);
   end Gen_Random;

   procedure Random_Serial (Serial : out Byte_Array) is
   begin
      RND.Random_Bytes (Serial);
      --  Shape into a positive DER INTEGER: clear the sign bit; avoid a leading
      --  zero octet (which DER would treat as padding).
      Serial (Serial'First) := Serial (Serial'First) and 16#7F#;
      if Serial (Serial'First) = 0 then
         Serial (Serial'First) := 16#01#;
      end if;
   end Random_Serial;

end SPARK.Certificates.Keys;

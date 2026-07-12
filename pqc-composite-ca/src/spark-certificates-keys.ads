--  Deterministic composite keypair generation from a 32-byte master seed.
--  Pure (no RNG): the ML-DSA-65 keypair is derived via FIPS 204 deterministic
--  KeyGen and the Ed25519 seed via SHA-512 domain separation, so the whole
--  operation is proven AoRTE.

with SPARK.Certificates.Composite_Sig;
with SPARK.Crypto.Random;

package SPARK.Certificates.Keys
  with SPARK_Mode => On
is
   procedure Gen
     (Seed         : Byte_Array;
      Composite_PK : out Byte_Array;
      MLDSA_SK     : out Byte_Array;
      Ed_Seed      : out Byte_Array)
     with Global => null,
          --  The three keys are OUT: constrain bounds only ('Length/'First),
          --  never their value (a predicate call would read uninitialized data).
          Pre => Seed'Length = 32 and then Seed'First = 1
                 and then Composite_PK'Length = Composite_Sig.Composite_PK_Len
                 and then Composite_PK'First = 1
                 and then MLDSA_SK'Length = Composite_Sig.MLDSA_SK_Len
                 and then MLDSA_SK'First = 1
                 and then Ed_Seed'Length = Composite_Sig.Ed_Seed_Len
                 and then Ed_Seed'First = 1;

   --  As Gen, but the 32-byte master seed is drawn from the OS CSPRNG
   --  (SPARK.Crypto.Random / getrandom) rather than supplied -- i.e. a real,
   --  non-deterministic production key.  The seed is not retained: the returned
   --  (MLDSA_SK, Ed_Seed) ARE the private key and must be persisted by the caller.
   procedure Gen_Random
     (Composite_PK : out Byte_Array;
      MLDSA_SK     : out Byte_Array;
      Ed_Seed      : out Byte_Array)
     with Global => (Input => SPARK.Crypto.Random.Entropy),
          --  OUT params: bounds only (see Gen).
          Pre => Composite_PK'Length = Composite_Sig.Composite_PK_Len
                 and then Composite_PK'First = 1
                 and then MLDSA_SK'Length = Composite_Sig.MLDSA_SK_Len
                 and then MLDSA_SK'First = 1
                 and then Ed_Seed'Length = Composite_Sig.Ed_Seed_Len
                 and then Ed_Seed'First = 1;

   --  A fresh CA-grade serial number: value octets drawn from the CSPRNG and
   --  shaped into a positive DER INTEGER (leading octet forced to 0x01..0x7F).
   --  Use >= 8 bytes for the CA/Browser-Forum >= 64-bit-entropy requirement.
   procedure Random_Serial (Serial : out Byte_Array)
     with Global => (Input => SPARK.Crypto.Random.Entropy),
          Pre => Serial'First = 1 and then Serial'Length in 1 .. 32;

end SPARK.Certificates.Keys;

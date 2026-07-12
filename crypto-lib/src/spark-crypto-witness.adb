with SPARK.Crypto.SHA2;
with SPARK.Crypto.SHA3;
with SPARK.Crypto.AES;
with SPARK.Crypto.Random;
with SPARK.Crypto.X25519;
with SPARK.Crypto.Ed25519;
with SPARK.Crypto.AES_GCM;

package body SPARK.Crypto.Witness
  with SPARK_Mode => On
is

   procedure Establish_Preconditions is
      --  Inputs: any content satisfies the (length-only) preconditions.
      M    : constant Byte_Array (1 .. 3)  := (others => 0);
      K16  : constant Byte_Array (1 .. 16) := (others => 0);
      K32  : constant Byte_Array (1 .. 32) := (others => 0);
      In16 : constant Byte_Array (1 .. 16) := (others => 0);

      --  Outputs: exact digest / block sizes; written by the calls below and
      --  not read afterwards (this unit exists for the call-site proofs, not
      --  for the results).
      O28, O28b : Byte_Array (1 .. 28);
      O32, O32b : Byte_Array (1 .. 32);
      O48       : Byte_Array (1 .. 48);
      O64       : Byte_Array (1 .. 64);
      O16       : Byte_Array (1 .. 16);
      Rnd       : Byte_Array (1 .. 16);
      O32x      : Byte_Array (1 .. 32);
      O64s      : Byte_Array (1 .. 64);
      Vok       : Boolean;
      IV12      : constant Byte_Array (1 .. 12) := (others => 0);
      CT16, PT16 : Byte_Array (1 .. 16);
      Tag16     : Byte_Array (1 .. 16);
      AOK       : Boolean;
   begin
      --  SHA-2: Output'Length = digest size is proved establishable here.
      SPARK.Crypto.SHA2.SHA224     (M, O28);
      SPARK.Crypto.SHA2.SHA256     (M, O32);
      SPARK.Crypto.SHA2.SHA384     (M, O48);
      SPARK.Crypto.SHA2.SHA512     (M, O64);
      SPARK.Crypto.SHA2.SHA512_224 (M, O28b);
      SPARK.Crypto.SHA2.SHA512_256 (M, O32b);

      --  SHA-3 / SHAKE.
      SPARK.Crypto.SHA3.SHA3_224 (M, O28);
      SPARK.Crypto.SHA3.SHA3_256 (M, O32);
      SPARK.Crypto.SHA3.SHA3_384 (M, O48);
      SPARK.Crypto.SHA3.SHA3_512 (M, O64);
      SPARK.Crypto.SHA3.SHAKE128 (M, O32);
      SPARK.Crypto.SHA3.SHAKE256 (M, O64);

      --  AES (Key/Input/Output length constraints).
      SPARK.Crypto.AES.AES128_ECB (K16, In16, O16);
      SPARK.Crypto.AES.AES256_ECB (K32, In16, O16);

      --  X25519 (32-byte scalar / u-coordinate / result).
      SPARK.Crypto.X25519.X25519 (K32, K32, O32x);
      SPARK.Crypto.X25519.Public_Key (K32, O32x);

      --  Ed25519 (32-byte seed / public key, 64-byte signature, message).
      SPARK.Crypto.Ed25519.Keypair (K32, O32x);
      SPARK.Crypto.Ed25519.Sign (K32, M, O64s);
      Vok := SPARK.Crypto.Ed25519.Verify (O32x, M, O64s);

      --  AES-GCM (32-byte key, 12-byte IV, 16-byte text, 16-byte tag).
      SPARK.Crypto.AES_GCM.Encrypt (K32, IV12, M, In16, CT16, Tag16);
      SPARK.Crypto.AES_GCM.Decrypt (K32, IV12, M, CT16, Tag16, PT16, AOK);

      --  OS entropy.
      SPARK.Crypto.Random.Random_Bytes (Rnd);

      --  The outputs are intentionally not consumed.
      pragma Unreferenced (O28, O28b, O32, O32b, O48, O64, O16, Rnd, O32x, O64s, Vok,
                           CT16, PT16, Tag16, AOK);

      --  --------------------------------------------------------------------
      --  Negative experiment (KEEP COMMENTED OUT).  Enabling this block makes
      --  `make proof-check` report the precondition Output'Length = 32 as
      --  *unproved* for this call — demonstrating that the precondition really
      --  gates the routine (it is not vacuously true).  Re-disable to keep the
      --  library proof clean.
      --
      --     declare
      --        Bad : Byte_Array (1 .. 31);
      --     begin
      --        SPARK.Crypto.SHA2.SHA256 (M, Bad);  --  precondition NOT provable
      --        pragma Unreferenced (Bad);
      --     end;
      --  --------------------------------------------------------------------
   end Establish_Preconditions;

end SPARK.Crypto.Witness;

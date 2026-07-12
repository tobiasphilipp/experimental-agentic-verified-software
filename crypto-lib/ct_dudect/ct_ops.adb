with SPARK.Crypto.Backend;
with SPARK.Crypto.AES;
with SPARK.Crypto.X25519;
with SPARK.Crypto.Ed25519;
with SPARK.Crypto.AES_CTR;
with SPARK.Crypto.AES_BS;
with SPARK.Crypto.HMAC;
with SPARK.Crypto.SHA2;

package body CT_Ops is

   subtype Byte_Array is SPARK.Crypto.Backend.Byte_Array;

   --  AES-256 of a fixed plaintext under the (secret) 32-byte key.
   procedure AES_Op (In_Ptr, Out_Ptr : System.Address) is
      K  : Byte_Array (1 .. 32) with Import, Address => In_Ptr;
      O  : Byte_Array (1 .. 16) with Import, Address => Out_Ptr;
      PT : constant Byte_Array (1 .. 16) := (others => 0);
   begin
      SPARK.Crypto.AES.AES256_ECB (K, PT, O);
   end AES_Op;

   --  X25519 of the (secret) 32-byte scalar against the base point.
   procedure X25519_Op (In_Ptr, Out_Ptr : System.Address) is
      Sc : Byte_Array (1 .. 32) with Import, Address => In_Ptr;
      O  : Byte_Array (1 .. 32) with Import, Address => Out_Ptr;
      U  : Byte_Array (1 .. 32) := (others => 0);
   begin
      U (1) := 9;
      SPARK.Crypto.X25519.X25519 (Sc, U, O);
   end X25519_Op;

   --  Ed25519 signature of a fixed message under the (secret) 32-byte seed.
   procedure Ed25519_Op (In_Ptr, Out_Ptr : System.Address) is
      Seed : Byte_Array (1 .. 32) with Import, Address => In_Ptr;
      O    : Byte_Array (1 .. 64) with Import, Address => Out_Ptr;
      Msg  : constant Byte_Array (1 .. 3) := (16#61#, 16#62#, 16#63#);
   begin
      SPARK.Crypto.Ed25519.Sign (Seed, Msg, O);
   end Ed25519_Op;

   --  AES-256-CTR of fixed data under the (secret) 32-byte key.
   procedure AES_CTR_Op (In_Ptr, Out_Ptr : System.Address) is
      K  : Byte_Array (1 .. 32) with Import, Address => In_Ptr;
      O  : Byte_Array (1 .. 64) with Import, Address => Out_Ptr;
      IV : constant Byte_Array (1 .. 16) := (others => 0);
      PT : constant Byte_Array (1 .. 64) := (others => 0);
   begin
      SPARK.Crypto.AES_CTR.Crypt_From_IV (K, IV, PT, O);
   end AES_CTR_Op;

   --  Bitsliced AES-256-CTR of fixed data under the (secret) 32-byte key.
   procedure AES_BS_Op (In_Ptr, Out_Ptr : System.Address) is
      K  : Byte_Array (1 .. 32) with Import, Address => In_Ptr;
      O  : Byte_Array (1 .. 64) with Import, Address => Out_Ptr;
      IV : constant Byte_Array (1 .. 16) := (others => 0);
      PT : constant Byte_Array (1 .. 64) := (others => 0);
   begin
      SPARK.Crypto.AES_BS.Crypt_From_IV (K, IV, PT, O);
   end AES_BS_Op;

   --  HMAC-SHA256 of fixed data under the (secret) 32-byte key.
   procedure HMAC_Op (In_Ptr, Out_Ptr : System.Address) is
      K    : Byte_Array (1 .. 32) with Import, Address => In_Ptr;
      O    : Byte_Array (1 .. 32) with Import, Address => Out_Ptr;
      Data : constant Byte_Array (1 .. 32) := (others => 0);
   begin
      SPARK.Crypto.HMAC.HMAC_SHA256 (K, Data, O);
   end HMAC_Op;

   --  SHA-512 of a (secret) 32-byte message.
   procedure SHA512_Op (In_Ptr, Out_Ptr : System.Address) is
      Msg : Byte_Array (1 .. 32) with Import, Address => In_Ptr;
      O   : Byte_Array (1 .. 64) with Import, Address => Out_Ptr;
   begin
      SPARK.Crypto.SHA2.SHA512 (Msg, O);
   end SHA512_Op;

end CT_Ops;

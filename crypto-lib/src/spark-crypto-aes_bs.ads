--  Bitsliced constant-time AES-CTR (Kasper-Schwabe / BearSSL "ct64" layout:
--  8 bit-planes in 64-bit words, four AES blocks per group).  The S-box is the
--  Boyar-Peralta logic circuit (no table scan), so it recovers most of the cost
--  of the table-free constant-time AES in SPARK.Crypto.AES.  This is the SSH
--  "aesNNN-ctr" transport cipher: the same operation encrypts and decrypts and
--  the 128-bit counter runs continuously across packets, byte-for-byte identical
--  to SPARK.Crypto.AES_CTR.

with SPARK.Crypto.AES_CTR_Model;
with Ada.Numerics.Big_Numbers.Big_Integers;

package SPARK.Crypto.AES_BS with SPARK_Mode is

   use type Ada.Numerics.Big_Numbers.Big_Integers.Big_Integer;
   use type SPARK.Crypto.Byte;
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   package Model renames SPARK.Crypto.AES_CTR_Model;

   Block_Size : constant := 16;

   --  Stateful CTR: Counter is the 128-bit big-endian block counter, advanced by
   --  Input'Length / 16 on return.  Encrypt == decrypt.  Proved (like the table
   --  SPARK.Crypto.AES_CTR, and against the same SP 800-38A model) to be exactly
   --  plaintext XOR the AES keystream over the incrementing counter -- which
   --  makes the "byte-for-byte identical to AES_CTR" claim above rigorous.
   procedure Crypt
     (Key     : Byte_Array;
      Counter : in out Byte_Array;
      Input   : Byte_Array;
      Output  : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => (Key'Length = 16 or else Key'Length = 32)
                 and then Counter'Length = Block_Size
                 and then Input'Length mod Block_Size = 0
                 and then Output'Length = Input'Length,
          Post => (for all I in Output'Range =>
                     Output (I)
                     = Model.CTR_Byte (Key, Counter'Old, Input, I - Output'First))
                  and then Model.Ctr_Val (Counter)
                           = Model.Ctr_Val
                               (Model.Ctr_Seq (Counter'Old,
                                               Input'Length / Block_Size));

   --  One-shot: the 16-byte IV is the initial counter.
   procedure Crypt_From_IV
     (Key    : Byte_Array;
      IV     : Byte_Array;
      Input  : Byte_Array;
      Output : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => (Key'Length = 16 or else Key'Length = 32)
                 and then IV'Length = Block_Size
                 and then Input'Length mod Block_Size = 0
                 and then Output'Length = Input'Length;

end SPARK.Crypto.AES_BS;

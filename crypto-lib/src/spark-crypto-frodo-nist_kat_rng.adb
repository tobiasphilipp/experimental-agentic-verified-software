with Interfaces; use Interfaces;
with SPARK.Crypto.AES;

--  NIST KAT CTR_DRBG (AES-256, no derivation function), used only by the
--  FrodoKEM known-answer-test tooling to reproduce the NIST request sequence.
--  Reimplemented natively on the verified SPARK.Crypto.AES block cipher; no
--  foreign code.  Stays SPARK_Mode => Off (test-only stateful helper).
package body SPARK.Crypto.Frodo.NIST_KAT_RNG
  with SPARK_Mode => Off
is
   use type Interfaces.Unsigned_8;

   subtype BA is SPARK.Crypto.Byte_Array;

   Key : BA (1 .. 32) := (others => 0);
   V   : BA (1 .. 16) := (others => 0);
   Reseed_Counter : Integer := 0;

   procedure Increment_V is
   begin
      for J in reverse V'Range loop
         if V (J) = 16#FF# then
            V (J) := 0;
         else
            V (J) := V (J) + 1;
            exit;
         end if;
      end loop;
   end Increment_V;

   --  CTR_DRBG_Update.  Provided is either 48 bytes of seed material or empty.
   procedure DRBG_Update (Provided : BA) is
      Temp : BA (1 .. 48);
      Blk  : BA (1 .. 16);
   begin
      for I in 0 .. 2 loop
         Increment_V;
         SPARK.Crypto.AES.AES256_ECB (Key, V, Blk);
         Temp (1 + 16 * I .. 16 + 16 * I) := Blk;
      end loop;
      if Provided'Length = 48 then
         for I in 0 .. 47 loop
            Temp (1 + I) := Temp (1 + I) xor Provided (Provided'First + I);
         end loop;
      end if;
      Key := Temp (1 .. 32);
      V   := Temp (33 .. 48);
   end DRBG_Update;

   procedure Init (Seed : Seed_48) is
      Seed_BA : BA (1 .. 48);
   begin
      for I in 0 .. 47 loop
         Seed_BA (1 + I) := Seed (Seed'First + I);
      end loop;
      Key := (others => 0);
      V   := (others => 0);
      DRBG_Update (Seed_BA);
      Reseed_Counter := 1;
   end Init;

   procedure Random_Bytes (Output : out SPARK.Crypto.Frodo.Byte_Array) is
      Blk    : BA (1 .. 16);
      Pos    : Natural := 0;
      Remain : Natural := Output'Length;
      Take   : Natural;
      Empty  : constant BA (1 .. 0) := (others => 0);
   begin
      while Remain > 0 loop
         Take := (if Remain > 16 then 16 else Remain);
         Increment_V;
         SPARK.Crypto.AES.AES256_ECB (Key, V, Blk);
         for K in 0 .. Take - 1 loop
            Output (Output'First + Pos + K) := Blk (1 + K);
         end loop;
         Pos := Pos + Take;
         Remain := Remain - Take;
      end loop;
      DRBG_Update (Empty);
      Reseed_Counter := Reseed_Counter + 1;
   end Random_Bytes;

end SPARK.Crypto.Frodo.NIST_KAT_RNG;

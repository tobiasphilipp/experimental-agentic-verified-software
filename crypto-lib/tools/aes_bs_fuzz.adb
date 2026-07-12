--  Differential fuzz: SPARK.Crypto.AES_BS (bitsliced) must agree byte-for-byte
--  with the proven, KAT-tested SPARK.Crypto.AES_CTR for random keys, IVs and
--  inputs, over many block lengths and both key sizes, plus structured edge
--  cases (counter wrap across the 4-block group, all-zero / all-one keys).
--  Usage: aes_bs_fuzz [seed] [iters-per-bucket].  Exit status 1 on any mismatch.

with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use Interfaces;
with SPARK.Crypto.Backend;
with SPARK.Crypto.AES_CTR;
with SPARK.Crypto.AES_BS;

procedure AES_BS_Fuzz is
   subtype Byte is SPARK.Crypto.Backend.Byte;
   subtype Byte_Array is SPARK.Crypto.Backend.Byte_Array;
   use type Byte_Array;

   --  xorshift64 is stuck at 0 if seeded with 0, which would silently make the
   --  whole "fuzz" run on all-zero inputs -- force a non-zero state.
   Seed0 : constant Unsigned_64 :=
     (if Argument_Count >= 1 then Unsigned_64'Value (Argument (1))
      else 16#243F6A8885A308D3#);
   State : Unsigned_64 := (if Seed0 = 0 then 16#9E3779B97F4A7C15# else Seed0);
   Iters : constant Positive :=
     (if Argument_Count >= 2 then Positive'Value (Argument (2)) else 300);

   function Rnd return Byte is
   begin
      State := State xor Shift_Left (State, 13);
      State := State xor Shift_Right (State, 7);
      State := State xor Shift_Left (State, 17);
      return Byte (State and 16#FF#);
   end Rnd;

   procedure Fill (A : out Byte_Array) is
   begin
      for I in A'Range loop
         A (I) := Rnd;
      end loop;
   end Fill;

   Fails : Natural := 0;

   procedure Check (Key, IV, PT : Byte_Array; Label : String) is
      C1, C2 : Byte_Array (PT'Range);
   begin
      SPARK.Crypto.AES_CTR.Crypt_From_IV (Key, IV, PT, C1);
      SPARK.Crypto.AES_BS.Crypt_From_IV  (Key, IV, PT, C2);
      if C1 /= C2 then
         Fails := Fails + 1;
         if Fails <= 5 then
            Put_Line ("not ok - mismatch (" & Label & " len="
              & Natural'Image (PT'Length) & ")");
         end if;
      end if;
   end Check;

begin
   --  Random sweep: both key sizes, 1..20 blocks.
   for Klen in Natural range 1 .. 2 loop
      declare
         KL : constant Natural := (if Klen = 1 then 16 else 32);
      begin
         for Blocks in 1 .. 20 loop
            for Iter in 1 .. Iters loop
               declare
                  Key : Byte_Array (1 .. KL);
                  IV  : Byte_Array (1 .. 16);
                  PT  : Byte_Array (1 .. Blocks * 16);
               begin
                  Fill (Key); Fill (IV); Fill (PT);
                  Check (Key, IV, PT, "random");
               end;
            end loop;
         end loop;
      end;
   end loop;

   --  Edge cases: counter wrap across the 4-block group boundary, extreme keys.
   declare
      Key0 : constant Byte_Array (1 .. 32) := (others => 16#00#);
      KeyF : constant Byte_Array (1 .. 32) := (others => 16#FF#);
      IVw  : constant Byte_Array (1 .. 16) := (others => 16#FF#);  --  wraps
      IV2  : Byte_Array (1 .. 16) := (others => 0);
      PT   : Byte_Array (1 .. 8 * 16) := (others => 16#5A#);
   begin
      IV2 (16) := 16#FE#;  --  +2 then wraps within the group
      Check (Key0, IVw, PT, "zerokey-wrap");
      Check (KeyF, IVw, PT, "onekey-wrap");
      Check (Key0, IV2, PT, "wrap-midgroup");
   end;

   if Fails = 0 then
      Put_Line ("ok - AES_BS == AES_CTR on all fuzz cases");
   else
      Put_Line ("not ok - AES_BS fuzz mismatches:" & Natural'Image (Fails));
      Set_Exit_Status (Failure);
   end if;
end AES_BS_Fuzz;

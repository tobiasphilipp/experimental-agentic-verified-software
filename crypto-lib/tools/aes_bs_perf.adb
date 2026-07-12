pragma Ada_2022;
with Ada.Text_IO; use Ada.Text_IO;
with Ada.Calendar; use Ada.Calendar;
with SPARK.Crypto.Backend;
with SPARK.Crypto.AES_CTR;
with SPARK.Crypto.AES_BS;

procedure AES_BS_Perf is
   subtype Byte_Array is SPARK.Crypto.Backend.Byte_Array;
   N   : constant Natural := 1024 * 256;        --  256 KiB per pass
   Key : Byte_Array (1 .. 32) := (others => 16#2b#);
   IV  : Byte_Array (1 .. 16) := (others => 16#3c#);
   PT  : Byte_Array (1 .. N)  := (others => 0);
   CT  : Byte_Array (1 .. N);
   Passes : constant := 16;
   T0, T1 : Time;
   MB : constant Float := Float (N) * Float (Passes) / 1_000_000.0;
begin
   T0 := Clock;
   for P in 1 .. Passes loop
      SPARK.Crypto.AES_CTR.Crypt_From_IV (Key, IV, PT, CT);
   end loop;
   T1 := Clock;
   Put_Line ("AES_CTR  (table scan):" & Float'Image (MB / Float (T1 - T0)) & " MB/s");

   T0 := Clock;
   for P in 1 .. Passes loop
      SPARK.Crypto.AES_BS.Crypt_From_IV (Key, IV, PT, CT);
   end loop;
   T1 := Clock;
   Put_Line ("AES_BS   (bitsliced) :" & Float'Image (MB / Float (T1 - T0)) & " MB/s");
end AES_BS_Perf;

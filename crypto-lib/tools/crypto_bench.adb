--  Micro-benchmark for the native SPARK.Crypto symmetric primitives.
--
--  Methodology (matched by bench/openssl_bench.c so the numbers compare):
--    * monotonic high-resolution clock (Ada.Real_Time.Clock);
--    * warm-up iterations before timing;
--    * iteration count auto-scaled so each timed batch runs >= ~0.5 s;
--    * K repeated batches, reporting the minimum time (peak throughput) and
--      the median;
--    * a global accumulator fed one output byte per operation and printed at
--      the end, so the optimizer cannot elide the work;
--    * one timed "operation" processes the whole S-byte buffer (a hash digest
--      of S bytes, or AES-ECB over all S/16 blocks).
--
--  Output: one "key=value" line per (algorithm, size) for scripts/crypto_bench_report.py.

with Ada.Real_Time;        use Ada.Real_Time;
with Ada.Text_IO;          use Ada.Text_IO;
with Ada.Long_Float_Text_IO;
with Ada.Strings.Fixed;
with Interfaces;           use type Interfaces.Unsigned_8;
with SPARK.Crypto.Backend;
with SPARK.Crypto.SHA2;
with SPARK.Crypto.SHA3;
with SPARK.Crypto.AES;

procedure Crypto_Bench is

   subtype Byte       is SPARK.Crypto.Backend.Byte;
   subtype Byte_Array is SPARK.Crypto.Backend.Byte_Array;

   type Alg_Kind is
     (SHA256, SHA512, SHA3_256, SHA3_512, SHAKE128, SHAKE256, AES128, AES256);

   function Name (A : Alg_Kind) return String is
     (case A is
        when SHA256   => "SHA256",
        when SHA512   => "SHA512",
        when SHA3_256 => "SHA3-256",
        when SHA3_512 => "SHA3-512",
        when SHAKE128 => "SHAKE128",
        when SHAKE256 => "SHAKE256",
        when AES128   => "AES-128-ECB",
        when AES256   => "AES-256-ECB");

   Sizes : constant array (1 .. 6) of Positive :=
     (64, 256, 1024, 8192, 16384, 1048576);
   Max_Size : constant Positive := 1048576;

   --  Reused, cache-resident input; AES keys.
   Input : Byte_Array (1 .. Max_Size);
   K16   : Byte_Array (1 .. 16);
   K32   : Byte_Array (1 .. 32);
   Acc   : Byte := 0;

   procedure One_Op (A : Alg_Kind; S : Positive) is
   begin
      case A is
         when SHA256 =>
            declare O : Byte_Array (1 .. 32); begin
               SPARK.Crypto.SHA2.SHA256 (Input (1 .. S), O); Acc := Acc xor O (1);
            end;
         when SHA512 =>
            declare O : Byte_Array (1 .. 64); begin
               SPARK.Crypto.SHA2.SHA512 (Input (1 .. S), O); Acc := Acc xor O (1);
            end;
         when SHA3_256 =>
            declare O : Byte_Array (1 .. 32); begin
               SPARK.Crypto.SHA3.SHA3_256 (Input (1 .. S), O); Acc := Acc xor O (1);
            end;
         when SHA3_512 =>
            declare O : Byte_Array (1 .. 64); begin
               SPARK.Crypto.SHA3.SHA3_512 (Input (1 .. S), O); Acc := Acc xor O (1);
            end;
         when SHAKE128 =>
            declare O : Byte_Array (1 .. 32); begin
               SPARK.Crypto.SHA3.SHAKE128 (Input (1 .. S), O); Acc := Acc xor O (1);
            end;
         when SHAKE256 =>
            declare O : Byte_Array (1 .. 32); begin
               SPARK.Crypto.SHA3.SHAKE256 (Input (1 .. S), O); Acc := Acc xor O (1);
            end;
         when AES128 =>
            declare
               O : Byte_Array (1 .. 16);
               P : Positive := 1;
            begin
               while P + 15 <= S loop
                  SPARK.Crypto.AES.AES128_ECB (K16, Input (P .. P + 15), O);
                  Acc := Acc xor O (1);
                  P := P + 16;
               end loop;
            end;
         when AES256 =>
            declare
               O : Byte_Array (1 .. 16);
               P : Positive := 1;
            begin
               while P + 15 <= S loop
                  SPARK.Crypto.AES.AES256_ECB (K32, Input (P .. P + 15), O);
                  Acc := Acc xor O (1);
                  P := P + 16;
               end loop;
            end;
      end case;
   end One_Op;

   function Fmt (X : Long_Float; Aft : Natural := 2) return String is
      Buf : String (1 .. 48);
   begin
      Ada.Long_Float_Text_IO.Put (Buf, X, Aft => Aft, Exp => 0);
      return Ada.Strings.Fixed.Trim (Buf, Ada.Strings.Both);
   end Fmt;

   function Img (N : Long_Long_Integer) return String is
     (Ada.Strings.Fixed.Trim (N'Image, Ada.Strings.Both));

   procedure Bench (A : Alg_Kind; S : Positive) is
      Warm  : constant := 3;
      Reps  : constant := 5;
      Iters : Long_Long_Integer := 1;
      T0, T1 : Time;
      Elapsed : Long_Float;
      Times : array (1 .. Reps) of Long_Float := (others => 0.0);
   begin
      for I in 1 .. Warm loop
         One_Op (A, S);
      end loop;

      --  Calibrate: grow Iters until a batch takes at least 0.1 s.
      loop
         T0 := Clock;
         for I in 1 .. Iters loop
            One_Op (A, S);
         end loop;
         T1 := Clock;
         Elapsed := Long_Float (To_Duration (T1 - T0));
         exit when Elapsed >= 0.1 or else Iters > 2 ** 34;
         Iters := Iters * 2;
      end loop;
      if Elapsed > 0.0 then
         Iters := Long_Long_Integer'Max
           (1, Long_Long_Integer (Long_Float (Iters) * (0.5 / Elapsed)));
      end if;

      --  Measured repeats.
      for R in 1 .. Reps loop
         T0 := Clock;
         for I in 1 .. Iters loop
            One_Op (A, S);
         end loop;
         T1 := Clock;
         Times (R) := Long_Float (To_Duration (T1 - T0));
      end loop;

      --  Insertion sort the Reps timings.
      for I in 2 .. Reps loop
         declare
            V : constant Long_Float := Times (I);
            J : Integer := I - 1;
         begin
            while J >= 1 and then Times (J) > V loop
               Times (J + 1) := Times (J);
               J := J - 1;
            end loop;
            Times (J + 1) := V;
         end;
      end loop;

      declare
         Min_S   : constant Long_Float := Long_Float'Max (Times (1), 1.0e-12);
         Med_S   : constant Long_Float := Times ((Reps + 1) / 2);
         Bytes   : constant Long_Float := Long_Float (S) * Long_Float (Iters);
         Ns_Op   : constant Long_Float := Min_S / Long_Float (Iters) * 1.0e9;
         MBps    : constant Long_Float := Bytes / Min_S / 1.0e6;
         MBps_Md : constant Long_Float :=
           Bytes / Long_Float'Max (Med_S, 1.0e-12) / 1.0e6;
      begin
         Put_Line
           ("impl=spark alg=" & Name (A)
            & " size=" & Img (Long_Long_Integer (S))
            & " iters=" & Img (Iters)
            & " ns_per_op=" & Fmt (Ns_Op)
            & " mbps=" & Fmt (MBps)
            & " mbps_median=" & Fmt (MBps_Md));
      end;
   end Bench;

begin
   for I in Input'Range loop
      Input (I) := Byte (((I - 1) * 7 + 1) mod 256);
   end loop;
   for I in K16'Range loop
      K16 (I) := Byte (((I - 1) * 5 + 3) mod 256);
   end loop;
   for I in K32'Range loop
      K32 (I) := Byte (((I - 1) * 5 + 3) mod 256);
   end loop;

   for A in Alg_Kind loop
      for SI in Sizes'Range loop
         Bench (A, Sizes (SI));
      end loop;
   end loop;

   Put_Line ("acc=" & Ada.Strings.Fixed.Trim (Acc'Image, Ada.Strings.Both));
end Crypto_Bench;

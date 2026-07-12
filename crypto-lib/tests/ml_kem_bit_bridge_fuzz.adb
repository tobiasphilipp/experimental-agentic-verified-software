with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with AUnit.Test_Suites;
with Interfaces;
with Ada.Numerics.Discrete_Random;

--  Validates SPARK.Crypto.ML_KEM.Lemma_Bit_At_Of_Byte:
--
--     Bit_At (Data, (B - Data'First) * 8 + KK) = (Data(B) / 2**KK) mod 2
--
--  gnatprove will not instantiate Bit_At's value characterisation for that
--  nested div/mod-indexed expression under --no-inlining, so the lemma is left
--  unproven and validated here instead.  Bit_At is body-private, so we check
--  the underlying identity against Ref_Bit_At, a byte-for-byte copy of Bit_At's
--  body, exhaustively over every byte value and bit index (plus offset arrays
--  and random arrays where the (B - Data'First)*8 cross-byte term is non-zero).
package body ML_KEM_Bit_Bridge_Fuzz is

   subtype Byte is Interfaces.Unsigned_8;
   type Byte_Array is array (Positive range <>) of Byte;

   --  Mirrors the library's Pow2 table.
   Pow2 : constant array (0 .. 12) of Positive :=
     (1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1_024, 2_048, 4_096);

   --  Faithful copy of ML_KEM.Bit_At's body
   --  ( (Value / Pow2 (Bit_Pos mod 8)) mod 2, Value = byte holding Bit_Pos ).
   function Ref_Bit_At (Data : Byte_Array; Bit_Pos : Natural) return Natural is
     ((Natural (Data (Data'First + Bit_Pos / 8)) / Pow2 (Bit_Pos mod 8)) mod 2);

   --  The lemma property under test.
   function Bridge_Holds (Data : Byte_Array; B : Positive; KK : Natural)
     return Boolean
   is (Ref_Bit_At (Data, (B - Data'First) * 8 + KK)
       = (Natural (Data (B)) / Pow2 (KK)) mod 2);

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  Exhaustive: every byte value x every bit index, single-byte arrays at a
   --  few 'First offsets, and a 7-byte array of distinctive patterns at several
   --  'First offsets covering every byte position and bit index.
   procedure Test_Exhaustive (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      for First in Positive range 1 .. 4 loop
         declare
            D : Byte_Array (First .. First);
         begin
            for V in Natural range 0 .. 255 loop
               D (First) := Byte (V);
               for KK in Natural range 0 .. 7 loop
                  Assert
                    (Bridge_Holds (D, First, KK),
                     "1-byte First=" & First'Image
                     & " V=" & V'Image & " KK=" & KK'Image);
               end loop;
            end loop;
         end;
      end loop;

      for First in Positive range 1 .. 3 loop
         declare
            D : constant Byte_Array (First .. First + 6) :=
              (16#00#, 16#FF#, 16#01#, 16#80#, 16#AA#, 16#55#, 16#3C#);
         begin
            for B in D'Range loop
               for KK in Natural range 0 .. 7 loop
                  Assert
                    (Bridge_Holds (D, B, KK),
                     "multi First=" & First'Image
                     & " B=" & B'Image & " KK=" & KK'Image);
               end loop;
            end loop;
         end;
      end loop;
   end Test_Exhaustive;

   --  Random arrays: random length, random 'First, random content; check every
   --  (byte, bit) pair.  Seeded for reproducibility.
   procedure Test_Random (T : in out Fixture) is
      pragma Unreferenced (T);
      subtype Len_R   is Positive range 1 .. 60;
      subtype First_R is Positive range 1 .. 500;
      package Byte_Rng  is new Ada.Numerics.Discrete_Random (Byte);
      package Len_Rng   is new Ada.Numerics.Discrete_Random (Len_R);
      package First_Rng is new Ada.Numerics.Discrete_Random (First_R);
      BG : Byte_Rng.Generator;
      LG : Len_Rng.Generator;
      FG : First_Rng.Generator;
   begin
      Byte_Rng.Reset (BG, 20_240_611);
      Len_Rng.Reset (LG, 977);
      First_Rng.Reset (FG, 31_337);
      for Iter in 1 .. 5_000 loop
         declare
            First : constant Positive := First_Rng.Random (FG);
            Len   : constant Positive := Len_Rng.Random (LG);
            D     : Byte_Array (First .. First + Len - 1);
         begin
            for I in D'Range loop
               D (I) := Byte_Rng.Random (BG);
            end loop;
            for B in D'Range loop
               for KK in Natural range 0 .. 7 loop
                  Assert
                    (Bridge_Holds (D, B, KK),
                     "random iter=" & Iter'Image
                     & " First=" & First'Image & " Len=" & Len'Image
                     & " B=" & B'Image & " KK=" & KK'Image);
               end loop;
            end loop;
         end;
      end loop;
   end Test_Random;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test
        (Caller.Create ("ML-KEM bit-bridge: exhaustive (byte x bit)",
                        Test_Exhaustive'Access));
      S.Add_Test
        (Caller.Create ("ML-KEM bit-bridge: random fuzz (5000 arrays)",
                        Test_Random'Access));
      return S;
   end Suite;

end ML_KEM_Bit_Bridge_Fuzz;

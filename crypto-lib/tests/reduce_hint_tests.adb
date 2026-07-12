with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Crypto.ML_DSA;              use SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.Internal;     use SPARK.Crypto.ML_DSA.Internal;
with Interfaces;          use type Interfaces.Integer_64;

package body Reduce_Hint_Tests is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  A spread of representative coefficients, including boundaries.
   type Sample_List is array (Positive range <>) of Coeff;
   Samples : constant Sample_List :=
     (0, 1, 2, 4095, 4096, 4097, 8191, 8192, 8193,
      95_231, 95_232, 95_233, 190_463, 190_464,
      261_887, 261_888, 261_889, 523_775, 523_776,
      1_000_000, 4_190_208, 8_380_415, 8_380_416);

   Gammas : constant array (1 .. 2) of Positive := (95_232, 261_888);

   procedure Test_Power2Round (T : in out Fixture) is
      pragma Unreferenced (T);
      R1 : T1_Range;
      R0 : T0_Range;
   begin
      for R of Samples loop
         Power2Round (R, R1, R0);
         Assert (I64 (R) = I64 (R1) * 8192 + I64 (R0),
                 "Power2Round reconstruction at" & R'Image);
      end loop;
      --  Specific known values.
      Power2Round (0, R1, R0);
      Assert (R1 = 0 and R0 = 0, "P2R(0)");
      Power2Round (8192, R1, R0);
      Assert (R1 = 1 and R0 = 0, "P2R(8192)");
      Power2Round (8191, R1, R0);
      Assert (R1 = 1 and R0 = -1, "P2R(8191)");
      Power2Round (Q - 1, R1, R0);
      Assert (R1 = 1023 and R0 = 0, "P2R(Q-1)");
   end Test_Power2Round;

   procedure Test_Decompose (T : in out Fixture) is
      pragma Unreferenced (T);
      R1 : Natural;
      R0 : Integer;
   begin
      for G of Gammas loop
         declare
            G2x2 : constant Positive := 2 * G;
            M    : constant Positive := (Q - 1) / G2x2;
         begin
            for R of Samples loop
               Decompose (G, R, R1, R0);
               --  Reconstruction modulo q.
               Assert
                 (Mod_Q (I64 (R1) * I64 (G2x2) + I64 (R0)) = R,
                  "Decompose reconstruction g=" & G'Image & " r=" & R'Image);
               Assert (R0 in -G .. G, "Decompose r0 range");
               Assert (R1 <= M - 1, "Decompose r1 range");
               Assert (HighBits (G, R) = R1, "HighBits matches");
               Assert (LowBits (G, R) = R0, "LowBits matches");
            end loop;
         end;
      end loop;
   end Test_Decompose;

   procedure Test_Hints (T : in out Fixture) is
      pragma Unreferenced (T);
      Small : constant array (1 .. 5) of Coeff := (0, 1, 2, Q - 1, Q - 2);
   begin
      for G of Gammas loop
         --  Adding zero never changes the high bits.
         for R of Samples loop
            Assert (not MakeHint (G, 0, R), "MakeHint(0) false g=" & G'Image);
            Assert (UseHint (G, False, R) = HighBits (G, R),
                    "UseHint(false)=HighBits");
         end loop;
         --  Core identity: UseHint(MakeHint(z,r), r) = HighBits(r+z).
         for R of Samples loop
            for Z of Small loop
               Assert
                 (UseHint (G, MakeHint (G, Z, R), R)
                    = HighBits (G, Add_Q (R, Z)),
                  "UseHint(MakeHint) identity g=" & G'Image
                  & " r=" & R'Image & " z=" & Z'Image);
            end loop;
         end loop;
      end loop;
   end Test_Hints;

   procedure Test_HB_Modulus (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (HB_Modulus (95_232) = 44, "m for ML-DSA-44");
      Assert (HB_Modulus (261_888) = 16, "m for ML-DSA-65/87");
   end Test_HB_Modulus;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Reduce: Power2Round", Test_Power2Round'Access));
      S.Add_Test (Caller.Create ("Reduce: Decompose/Hi/Lo", Test_Decompose'Access));
      S.Add_Test (Caller.Create ("Reduce: Make/UseHint", Test_Hints'Access));
      S.Add_Test (Caller.Create ("Reduce: HB_Modulus", Test_HB_Modulus'Access));
      return S;
   end Suite;

end Reduce_Hint_Tests;

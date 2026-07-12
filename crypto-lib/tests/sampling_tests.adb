with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Crypto.ML_DSA;              use SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.Internal;     use SPARK.Crypto.ML_DSA.Internal;
with ML_DSA_Test_Support;        use ML_DSA_Test_Support;

package body Sampling_Tests is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   function Equal (A, B : Poly) return Boolean is
     (for all I in Poly_Index => A (I) = B (I));

   function Equal (A, B : Int_Poly) return Boolean is
     (for all I in Poly_Index => A (I) = B (I));

   function Count_Nonzero (P : Poly) return Natural is
      N_NZ : Natural := 0;
   begin
      for I in Poly_Index loop
         if P (I) /= 0 then
            N_NZ := N_NZ + 1;
         end if;
      end loop;
      return N_NZ;
   end Count_Nonzero;

   procedure Test_RejNTTPoly (T : in out Fixture) is
      pragma Unreferenced (T);
      Seed_A : constant Byte_Array := Pattern (34, 1);
      Seed_B : constant Byte_Array := Pattern (34, 200);
      P1 : constant Poly := RejNTTPoly (Seed_A);
      P2 : constant Poly := RejNTTPoly (Seed_A);
      P3 : constant Poly := RejNTTPoly (Seed_B);
   begin
      Assert (Equal (P1, P2), "RejNTTPoly deterministic");
      Assert (not Equal (P1, P3), "RejNTTPoly seed-sensitive");
      Assert (Count_Nonzero (P1) > 200, "RejNTTPoly produced data");
      --  Coefficients are of type Coeff so always < Q; assert explicitly.
      Assert ((for all I in Poly_Index => P1 (I) < Q), "RejNTTPoly < Q");
   end Test_RejNTTPoly;

   procedure Test_RejBoundedPoly (T : in out Fixture) is
      pragma Unreferenced (T);
      Seed : constant Byte_Array := Pattern (66, 5);
   begin
      for Eta in Positive range 2 .. 4 loop
         if Eta = 2 or else Eta = 4 then
            declare
               P1 : constant Int_Poly := RejBoundedPoly (Eta, Seed);
               P2 : constant Int_Poly := RejBoundedPoly (Eta, Seed);
            begin
               Assert (Equal (P1, P2), "RejBoundedPoly deterministic");
               Assert ((for all I in Poly_Index => P1 (I) in -Eta .. Eta),
                       "RejBoundedPoly in [-eta,eta]");
            end;
         end if;
      end loop;
   end Test_RejBoundedPoly;

   procedure Test_SampleInBall (T : in out Fixture) is
      pragma Unreferenced (T);
      Taus : constant array (1 .. 3) of Positive := (39, 49, 60);
      Seed : constant Byte_Array := Pattern (64, 7);
   begin
      for Tau of Taus loop
         declare
            C1 : constant Poly := SampleInBall (Tau, Seed);
            C2 : constant Poly := SampleInBall (Tau, Seed);
         begin
            Assert (Equal (C1, C2), "SampleInBall deterministic tau" & Tau'Image);
            Assert (Count_Nonzero (C1) = Tau,
                    "SampleInBall has exactly tau nonzero" & Tau'Image);
            Assert
              ((for all I in Poly_Index => C1 (I) = 0 or C1 (I) = 1 or C1 (I) = Q - 1),
               "SampleInBall coeffs in {-1,0,1}");
         end;
      end loop;
   end Test_SampleInBall;

   procedure Test_ExpandMask (T : in out Fixture) is
      pragma Unreferenced (T);
      Seed : constant Byte_Array := Pattern (66, 9);
      type Case_T is record G : Positive; W : Width_Range; end record;
      Cases : constant array (1 .. 2) of Case_T :=
        ((131_072, 18), (524_288, 20));
   begin
      for C of Cases loop
         declare
            P1 : constant Int_Poly := ExpandMask_Poly (C.G, C.W, Seed);
            P2 : constant Int_Poly := ExpandMask_Poly (C.G, C.W, Seed);
         begin
            Assert (Equal (P1, P2), "ExpandMask deterministic");
            Assert ((for all I in Poly_Index => P1 (I) in -C.G + 1 .. C.G),
                    "ExpandMask in (-g1, g1]");
         end;
      end loop;
   end Test_ExpandMask;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Sample: RejNTTPoly", Test_RejNTTPoly'Access));
      S.Add_Test (Caller.Create ("Sample: RejBoundedPoly", Test_RejBoundedPoly'Access));
      S.Add_Test (Caller.Create ("Sample: SampleInBall", Test_SampleInBall'Access));
      S.Add_Test (Caller.Create ("Sample: ExpandMask", Test_ExpandMask'Access));
      return S;
   end Suite;

end Sampling_Tests;

with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Crypto.ML_DSA;              use SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.Internal;     use SPARK.Crypto.ML_DSA.Internal;
with Interfaces;          use type Interfaces.Integer_64;

package body NTT_Tests is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  Deterministic test polynomial: coefficient i = (Base + i*Step) mod Q.
   function Make_Poly (Base, Step : Natural) return Poly is
      P : Poly;
   begin
      for I in Poly_Index loop
         P (I) := Mod_Q (I64 (Base) + I64 (I) * I64 (Step));
      end loop;
      return P;
   end Make_Poly;

   function Equal (A, B : Poly) return Boolean is
   begin
      return (for all I in Poly_Index => A (I) = B (I));
   end Equal;

   --  Reference negacyclic (schoolbook) product in R_q = Z_q[x]/(x^256+1).
   function School_Mul (A, B : Poly) return Poly is
      Acc : array (0 .. 510) of I64 := (others => 0);
      R   : Poly;
   begin
      for I in Poly_Index loop
         for J in Poly_Index loop
            Acc (I + J) := (Acc (I + J) + I64 (A (I)) * I64 (B (J))) mod Q;
         end loop;
      end loop;
      for K in Poly_Index loop
         if K + 256 <= 510 then
            R (K) := Mod_Q (Acc (K) - Acc (K + 256));
         else
            R (K) := Mod_Q (Acc (K));
         end if;
      end loop;
      return R;
   end School_Mul;

   procedure Test_Roundtrip (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Equal (NTT (Zero_Poly), Zero_Poly), "NTT(0)=0");
      Assert (Equal (Inv_NTT (Zero_Poly), Zero_Poly), "Inv(0)=0");
      for K in 1 .. 8 loop
         declare
            P : constant Poly := Make_Poly (K * 7, K * 13 + 1);
         begin
            Assert (Equal (Inv_NTT (NTT (P)), P),
                    "Inv(NTT(p))=p case" & K'Image);
         end;
      end loop;
   end Test_Roundtrip;

   procedure Test_Linearity (T : in out Fixture) is
      pragma Unreferenced (T);
      A : constant Poly := Make_Poly (3, 5);
      B : constant Poly := Make_Poly (100, 9);
   begin
      Assert (Equal (NTT (Add_Poly (A, B)), Add_Poly (NTT (A), NTT (B))),
              "NTT linear over +");
      Assert (Equal (Inv_NTT (Add_Poly (NTT (A), NTT (B))), Add_Poly (A, B)),
              "Inv linear over +");
   end Test_Linearity;

   procedure Test_Convolution (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      --  Convolution theorem: Inv(NTT(a) . NTT(b)) = a * b in R_q.
      for K in 1 .. 5 loop
         declare
            A : constant Poly := Make_Poly (K, 2 * K + 1);
            B : constant Poly := Make_Poly (50 * K, K + 3);
            Prod_NTT : constant Poly := Inv_NTT (Mul_NTT (NTT (A), NTT (B)));
            Prod_Ref : constant Poly := School_Mul (A, B);
         begin
            Assert (Equal (Prod_NTT, Prod_Ref),
                    "convolution matches schoolbook case" & K'Image);
         end;
      end loop;
   end Test_Convolution;

   procedure Test_Poly_Ops (T : in out Fixture) is
      pragma Unreferenced (T);
      A : constant Poly := Make_Poly (11, 3);
      B : constant Poly := Make_Poly (7, 5);
   begin
      Assert (Equal (Sub_Poly (Add_Poly (A, B), B), A), "(a+b)-b = a");
      Assert (Equal (Add_Poly (A, Zero_Poly), A), "a+0 = a");
      Assert (Equal (Mul_NTT (A, Zero_Poly), Zero_Poly), "a.0 = 0");
   end Test_Poly_Ops;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("NTT: roundtrip", Test_Roundtrip'Access));
      S.Add_Test (Caller.Create ("NTT: linearity", Test_Linearity'Access));
      S.Add_Test (Caller.Create ("NTT: convolution", Test_Convolution'Access));
      S.Add_Test (Caller.Create ("NTT: poly ops", Test_Poly_Ops'Access));
      return S;
   end Suite;

end NTT_Tests;

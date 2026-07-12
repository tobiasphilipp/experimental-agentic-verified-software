with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Crypto.ML_DSA;              use SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.Internal;     use SPARK.Crypto.ML_DSA.Internal;
with Interfaces;          use type Interfaces.Integer_64;

package body Arithmetic_Tests is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   Inv256 : constant := 8_347_681;   --  256^-1 mod Q

   procedure Test_Mod_Q (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Mod_Q (0) = 0, "Mod_Q(0)");
      Assert (Mod_Q (Q) = 0, "Mod_Q(Q)");
      Assert (Mod_Q (Q - 1) = Q - 1, "Mod_Q(Q-1)");
      Assert (Mod_Q (-1) = Q - 1, "Mod_Q(-1)");
      Assert (Mod_Q (I64 (Q) + 5) = 5, "Mod_Q(Q+5)");
      Assert (Mod_Q (-(I64 (Q) + 5)) = Q - 5, "Mod_Q(-(Q+5))");
      --  Largest product magnitude must reduce correctly.
      Assert (Mod_Q (I64 (Q - 1) * I64 (Q - 1)) = 1, "Mod_Q((Q-1)^2)");
   end Test_Mod_Q;

   procedure Test_Add_Sub (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Add_Q (0, 0) = 0, "Add 0+0");
      Assert (Add_Q (Q - 1, 1) = 0, "Add wraps to 0");
      Assert (Add_Q (Q - 1, Q - 1) = Q - 2, "Add max+max");
      Assert (Add_Q (123_456, 654_321) = 777_777, "Add no wrap");
      Assert (Sub_Q (0, 1) = Q - 1, "Sub underflow");
      Assert (Sub_Q (5, 10) = Q - 5, "Sub 5-10");
      Assert (Sub_Q (Q - 1, Q - 1) = 0, "Sub equal");
      Assert (Sub_Q (1000, 1) = 999, "Sub no wrap");
   end Test_Add_Sub;

   procedure Test_Mul (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Mul_Q (0, 12345) = 0, "Mul by 0");
      Assert (Mul_Q (1, Q - 1) = Q - 1, "Mul by 1");
      Assert (Mul_Q (Q - 1, Q - 1) = 1, "(-1)*(-1)=1");
      --  256 and its modular inverse multiply to 1.
      Assert (Mul_Q (256, Inv256) = 1, "256 * 256^-1 = 1");
      Assert (Mul_Q (2, Q - 1) = Q - 2, "2*(-1) = -2");
   end Test_Mul;

   procedure Test_Pow_Mod (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Pow_Mod (Zeta, 0) = 1, "zeta^0 = 1");
      Assert (Pow_Mod (Zeta, 1) = Zeta, "zeta^1 = zeta");
      --  zeta = 1753 is a primitive 512th root of unity mod Q.
      Assert (Pow_Mod (Zeta, 256) = Q - 1, "zeta^256 = -1");
      Assert (Pow_Mod (Zeta, 512) = 1, "zeta^512 = 1");
      Assert (Pow_Mod (3, 1) = 3, "3^1");
      Assert (Pow_Mod (2, 10) = 1024, "2^10");
   end Test_Pow_Mod;

   procedure Test_BitRev8 (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (BitRev8 (0) = 0, "brv8(0)");
      Assert (BitRev8 (1) = 128, "brv8(1)=128");
      Assert (BitRev8 (128) = 1, "brv8(128)=1");
      Assert (BitRev8 (255) = 255, "brv8(255)");
      Assert (BitRev8 (2) = 64, "brv8(2)=64");
      Assert (BitRev8 (3) = 192, "brv8(3)=192");
      Assert (Zeta_Power (0) = 1, "zeta_power(0)=1");
      Assert (Zeta_Power (1) = Pow_Mod (Zeta, 128), "zeta_power(1)");
   end Test_BitRev8;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Arith: Mod_Q", Test_Mod_Q'Access));
      S.Add_Test (Caller.Create ("Arith: Add/Sub", Test_Add_Sub'Access));
      S.Add_Test (Caller.Create ("Arith: Mul", Test_Mul'Access));
      S.Add_Test (Caller.Create ("Arith: Pow_Mod", Test_Pow_Mod'Access));
      S.Add_Test (Caller.Create ("Arith: BitRev8/Zeta", Test_BitRev8'Access));
      return S;
   end Suite;

end Arithmetic_Tests;

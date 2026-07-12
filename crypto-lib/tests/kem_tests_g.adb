with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;          use type Interfaces.Unsigned_8;
with SPARK.Crypto.ML_KEM;              use SPARK.Crypto.ML_KEM;
with ML_KEM_Test_Support;        use ML_KEM_Test_Support;
with KEM_Vectors;

package body KEM_Tests_G is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   Tag : constant String := (1 => Label);

   EK_Len : constant Positive := Encapsulation_Key_Length (Params);
   DK_Len : constant Positive := Decapsulation_Key_Length (Params);
   CT_Len : constant Positive := Ciphertext_Length (Params);

   subtype EK_T is Byte_Array (1 .. EK_Len);
   subtype DK_T is Byte_Array (1 .. DK_Len);
   subtype CT_T is Byte_Array (1 .. CT_Len);

   function Seed_From (Start : Natural) return Seed is
      S : Seed;
   begin
      for I in S'Range loop
         S (I) := Byte ((Start + I - S'First) mod 256);
      end loop;
      return S;
   end Seed_From;

   --  Per-parameter-set expected sizes, mirroring ml_kem_tests.adb.
   procedure Test_Sizes (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      case Params is
         when ML_KEM_512 =>
            Assert (K (Params) = 2, Tag & " k");
            Assert (EK_Len = 800, Tag & " ek length");
            Assert (DK_Len = 1_632, Tag & " dk length");
            Assert (CT_Len = 768, Tag & " ct length");
         when ML_KEM_768 =>
            Assert (K (Params) = 3, Tag & " k");
            Assert (EK_Len = 1_184, Tag & " ek length");
            Assert (DK_Len = 2_400, Tag & " dk length");
            Assert (CT_Len = 1_088, Tag & " ct length");
         when ML_KEM_1024 =>
            Assert (K (Params) = 4, Tag & " k");
            Assert (EK_Len = 1_568, Tag & " ek length");
            Assert (DK_Len = 3_168, Tag & " dk length");
            Assert (CT_Len = 1_568, Tag & " ct length");
      end case;
   end Test_Sizes;

   procedure Test_Deterministic (T : in out Fixture) is
      pragma Unreferenced (T);
      EK : EK_T;
      DK : DK_T;
      CT : CT_T;
      K1 : Shared_Secret;
      K2 : Shared_Secret;
      D  : constant Seed := Seed_From (3 + K (Params));
      Z  : constant Seed := Seed_From (91 + K (Params));
      M  : constant Seed := Seed_From (177 + K (Params));
   begin
      KeyGen_Internal (Params, D, Z, EK, DK);
      Assert (Encapsulation_Key_Valid (Params, EK), Tag & " ek validity");
      Encaps_Internal (Params, EK, M, K1, CT);
      Decaps_Internal (Params, DK, CT, K2);
      Assert_Equal (K1, K2, Tag & " deterministic encaps/decaps");
   end Test_Deterministic;

   procedure Test_Randomized (T : in out Fixture) is
      pragma Unreferenced (T);
      EK : EK_T;
      DK : DK_T;
      CT : CT_T;
      K1 : Shared_Secret;
      K2 : Shared_Secret;
   begin
      KeyGen (Params, EK, DK);
      Encaps (Params, EK, K1, CT);
      Decaps (Params, DK, CT, K2);
      Assert_Equal (K1, K2, Tag & " randomized encaps/decaps");
   end Test_Randomized;

   procedure Test_Implicit_Rejection (T : in out Fixture) is
      pragma Unreferenced (T);
      EK : EK_T;
      DK : DK_T;
      CT : CT_T;
      K1 : Shared_Secret;
      K2 : Shared_Secret;
      D  : constant Seed := Seed_From (7);
      Z  : constant Seed := Seed_From (127);
      M  : constant Seed := Seed_From (201);
   begin
      KeyGen_Internal (Params, D, Z, EK, DK);
      Encaps_Internal (Params, EK, M, K1, CT);
      CT (CT'First) := CT (CT'First) xor 1;
      Decaps_Internal (Params, DK, CT, K2);
      Assert (K1 /= K2, Tag & " implicit rejection on tampered ciphertext");
   end Test_Implicit_Rejection;

   procedure Test_KAT (T : in out Fixture) is
      pragma Unreferenced (T);
      Vecs : constant KEM_Vectors.Vector_Array := KEM_Vectors.Vectors (Params);
   begin
      for V of Vecs loop
         declare
            D  : Seed renames V.D.all;
            Z  : Seed renames V.Z.all;
            EK : EK_T;
            DK : DK_T;
         begin
            KeyGen_Internal (Params, D, Z, EK, DK);
            Assert_Equal (EK, V.EK.all, Tag & " KAT ek");
            Assert_Equal (DK, V.DK.all, Tag & " KAT dk");
         end;
      end loop;
   end Test_KAT;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      Ste : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      Ste.Add_Test (Caller.Create (Tag & " sizes", Test_Sizes'Access));
      Ste.Add_Test (Caller.Create (Tag & " deterministic roundtrip", Test_Deterministic'Access));
      Ste.Add_Test (Caller.Create (Tag & " randomized roundtrip", Test_Randomized'Access));
      Ste.Add_Test (Caller.Create (Tag & " implicit rejection", Test_Implicit_Rejection'Access));
      Ste.Add_Test (Caller.Create (Tag & " keygen KAT", Test_KAT'Access));
      return Ste;
   end Suite;

end KEM_Tests_G;

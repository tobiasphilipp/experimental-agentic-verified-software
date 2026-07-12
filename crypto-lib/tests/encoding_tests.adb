with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Crypto.ML_DSA;              use SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.Internal;     use SPARK.Crypto.ML_DSA.Internal;
with ML_DSA_Test_Support;        use ML_DSA_Test_Support;
with Interfaces;          use type Interfaces.Unsigned_8;

package body Encoding_Tests is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   Widths : constant array (1 .. 7) of Width_Range := (3, 4, 6, 10, 13, 18, 20);

   function Equal (A, B : Poly) return Boolean is
     (for all I in Poly_Index => A (I) = B (I));

   function Equal (A, B : Int_Poly) return Boolean is
     (for all I in Poly_Index => A (I) = B (I));

   procedure Test_Simple_Roundtrip (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      for W of Widths loop
         declare
            Modulus : constant Positive := Pow2 (W);
            P       : Poly;
            Buf     : Byte_Array (1 .. 32 * W);
            Back    : Poly;
         begin
            for I in Poly_Index loop
               P (I) := Coeff ((I * 7 + 1) mod Modulus);
            end loop;
            SimpleBitPack (W, P, Buf);
            SimpleBitUnpack (W, Buf, Back);
            Assert (Equal (P, Back),
                    "SimpleBitPack roundtrip width" & W'Image);
         end;
      end loop;
   end Test_Simple_Roundtrip;

   procedure Test_Bit_Roundtrip (T : in out Fixture) is
      pragma Unreferenced (T);
      type Case_T is record W : Width_Range; B_Off : Natural; end record;
      Cases : constant array (1 .. 5) of Case_T :=
        ((3, 2),         --  s1/s2, eta = 2  (values -2 .. 2)
         (4, 4),         --  s1/s2, eta = 4  (values -4 .. 4)
         (13, 4096),     --  t0              (values -4095 .. 4096)
         (18, 131_072),  --  z, gamma1 = 2^17
         (20, 524_288)); --  z, gamma1 = 2^19
   begin
      for C of Cases loop
         declare
            Span : constant Positive := Pow2 (C.W);
            P    : Int_Poly;
            Buf  : Byte_Array (1 .. 32 * C.W);
            Back : Int_Poly;
         begin
            for I in Poly_Index loop
               --  range [B_Off-(2^W-1) .. B_Off]
               P (I) := C.B_Off - ((I * 5 + 3) mod Span);
            end loop;
            BitPack (C.W, C.B_Off, P, Buf);
            BitUnpack (C.W, C.B_Off, Buf, Back);
            Assert (Equal (P, Back),
                    "BitPack roundtrip width" & C.W'Image);
         end;
      end loop;
   end Test_Bit_Roundtrip;

   procedure Test_Byte_Order (T : in out Fixture) is
      pragma Unreferenced (T);
      P   : Poly := Zero_Poly;
      Buf8 : Byte_Array (1 .. 256);     --  width 8 -> one byte per coeff
      Buf10 : Byte_Array (1 .. 320);
   begin
      --  Width 8: coefficient i becomes output byte i (little-endian stream).
      for I in Poly_Index loop
         P (I) := Coeff (I);
      end loop;
      SimpleBitPack (8, P, Buf8);
      Assert_Equal (Buf8, Pattern (256, 0), "width-8 byte order");

      --  Width 10, single coefficient set: pin the bit position.
      P := Zero_Poly;
      P (1) := 1;   --  value 1 at coeff 1 -> bit 10 -> byte 2 (1-based), bit 2
      SimpleBitPack (10, P, Buf10);
      Assert (Buf10 (1) = 0 and Buf10 (2) = 4, "width-10 bit position");
   end Test_Byte_Order;

   procedure Test_Lengths (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Pow2 (10) = 1024 and Pow2 (13) = 8192 and Pow2 (20) = 1_048_576,
              "Pow2 table sanity");
   end Test_Lengths;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Encode: SimpleBitPack roundtrip", Test_Simple_Roundtrip'Access));
      S.Add_Test (Caller.Create ("Encode: BitPack roundtrip", Test_Bit_Roundtrip'Access));
      S.Add_Test (Caller.Create ("Encode: byte order KAT", Test_Byte_Order'Access));
      S.Add_Test (Caller.Create ("Encode: Pow2 sanity", Test_Lengths'Access));
      return S;
   end Suite;

end Encoding_Tests;

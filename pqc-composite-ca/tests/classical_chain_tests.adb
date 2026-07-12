with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Ada.Streams.Stream_IO;
with Interfaces;                use type Interfaces.Unsigned_8;
with SPARK.Certificates;        use SPARK.Certificates;
with SPARK.Certificates.Chain;

package body Classical_Chain_Tests is

   package CH renames SPARK.Certificates.Chain;

   Dir : constant String := "tests/vectors/";

   function Load (Path : String) return Byte_Array is
      use Ada.Streams;
      use Ada.Streams.Stream_IO;
      F : File_Type;
   begin
      Open (F, In_File, Path);
      declare
         Len  : constant Natural := Natural (Size (F));
         SEA  : Stream_Element_Array (1 .. Stream_Element_Offset (Len));
         Last : Stream_Element_Offset;
         R    : Byte_Array (1 .. Len);
      begin
         Read (F, SEA, Last);
         Close (F);
         for I in 1 .. Len loop
            R (I) := Byte (SEA (Stream_Element_Offset (I)));
         end loop;
         return R;
      end;
   end Load;

   --  Inside the fixtures' 10-year validity window (issued ~2026).
   Now_OK : constant CH.Time_String := "300101000000Z";

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_RSA (T : in out Fixture) is
      pragma Unreferenced (T);
      CA   : constant Byte_Array := Load (Dir & "rsa_ca.der");
      Leaf : constant Byte_Array := Load (Dir & "rsa_leaf.der");
   begin
      Assert (CH.Verify_Self_Signed (CA, Now_OK) = Valid,
              "self-signed RSA CA verifies");
      Assert (CH.Verify_Link (Leaf, CA, Now_OK) = Valid,
              "RSA leaf verifies under its CA");
      declare
         Bad : Byte_Array := Leaf;
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;       --  corrupt signature
         Assert (CH.Verify_Link (Bad, CA, Now_OK) /= Valid,
                 "tampered RSA leaf rejected");
      end;
   end Test_RSA;

   procedure Test_ECDSA (T : in out Fixture) is
      pragma Unreferenced (T);
      CA   : constant Byte_Array := Load (Dir & "ec_ca.der");
      Leaf : constant Byte_Array := Load (Dir & "ec_leaf.der");
   begin
      Assert (CH.Verify_Self_Signed (CA, Now_OK) = Valid,
              "self-signed ECDSA-P256 CA verifies");
      Assert (CH.Verify_Link (Leaf, CA, Now_OK) = Valid,
              "ECDSA-P256 leaf verifies under its CA");
      declare
         Bad : Byte_Array := Leaf;
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;
         Assert (CH.Verify_Link (Bad, CA, Now_OK) /= Valid,
                 "tampered ECDSA leaf rejected");
      end;
   end Test_ECDSA;

   procedure Test_Cross (T : in out Fixture) is
      pragma Unreferenced (T);
      RSA_CA  : constant Byte_Array := Load (Dir & "rsa_ca.der");
      EC_Leaf : constant Byte_Array := Load (Dir & "ec_leaf.der");
   begin
      --  An ECDSA leaf is not issued by the RSA CA (naming + algorithm).
      Assert (CH.Verify_Link (EC_Leaf, RSA_CA, Now_OK) /= Valid,
              "ECDSA leaf under RSA CA rejected");
   end Test_Cross;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create
        ("Classical: RSA PKCS#1 v1.5 chain", Test_RSA'Access));
      S.Add_Test (Caller.Create
        ("Classical: ECDSA-P256 chain", Test_ECDSA'Access));
      S.Add_Test (Caller.Create
        ("Classical: mismatched CA rejected", Test_Cross'Access));
      return S;
   end Suite;

end Classical_Chain_Tests;

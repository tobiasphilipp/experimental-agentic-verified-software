--  Full-chain verification against the real composite-signed fixtures emitted
--  by tools/gen_chain (root <- intermediate <- leaf).  Exercises the happy path
--  plus expiry, not-yet-valid, tamper, and broken-linkage rejection.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Ada.Streams.Stream_IO;
with Interfaces;                use type Interfaces.Unsigned_8;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Chain;

package body Chain_Tests is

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

   Now_OK     : constant CH.Time_String := "300101000000Z";  --  inside 2025..2035
   Now_Future : constant CH.Time_String := "360101000000Z";  --  after notAfter
   Now_Past   : constant CH.Time_String := "240101000000Z";  --  before notBefore

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Valid_Chain (T : in out Fixture) is
      pragma Unreferenced (T);
      Leaf  : constant Byte_Array := Load (Dir & "leaf.der");
      Inter : constant Byte_Array := Load (Dir & "intermediate.der");
      Root  : constant Byte_Array := Load (Dir & "root.der");
   begin
      Assert (CH.Verify_Chain3 (Leaf, Inter, Root, Now_OK) = Valid,
              "valid composite chain verifies");
   end Test_Valid_Chain;

   procedure Test_Time (T : in out Fixture) is
      pragma Unreferenced (T);
      Leaf  : constant Byte_Array := Load (Dir & "leaf.der");
      Inter : constant Byte_Array := Load (Dir & "intermediate.der");
      Root  : constant Byte_Array := Load (Dir & "root.der");
   begin
      Assert (CH.Verify_Chain3 (Leaf, Inter, Root, Now_Future) = Expired,
              "expired chain rejected");
      Assert (CH.Verify_Chain3 (Leaf, Inter, Root, Now_Past) = Not_Yet_Valid,
              "not-yet-valid chain rejected");
   end Test_Time;

   procedure Test_Tamper (T : in out Fixture) is
      pragma Unreferenced (T);
      Inter : constant Byte_Array := Load (Dir & "intermediate.der");
      Root  : constant Byte_Array := Load (Dir & "root.der");
      Leaf  : Byte_Array := Load (Dir & "leaf.der");
   begin
      --  Flip a byte deep in the signature value.
      Leaf (Leaf'Last - 20) := Leaf (Leaf'Last - 20) xor 16#FF#;
      Assert (CH.Verify_Chain3 (Leaf, Inter, Root, Now_OK) /= Valid,
              "tampered leaf rejected");
   end Test_Tamper;

   procedure Test_Broken_Linkage (T : in out Fixture) is
      pragma Unreferenced (T);
      Leaf  : constant Byte_Array := Load (Dir & "leaf.der");
      Inter : constant Byte_Array := Load (Dir & "intermediate.der");
      Root  : constant Byte_Array := Load (Dir & "root.der");
   begin
      --  Leaf is issued by the intermediate, not the root.
      Assert (CH.Verify_Link (Leaf, Root, Now_OK) = Broken_Chain,
              "leaf verified directly against root is a broken chain");
      --  Swapping intermediate/root in the chain breaks it.
      Assert (CH.Verify_Chain3 (Leaf, Root, Inter, Now_OK) /= Valid,
              "mis-ordered chain rejected");
   end Test_Broken_Linkage;

   procedure Test_Self_Signed (T : in out Fixture) is
      pragma Unreferenced (T);
      Root : constant Byte_Array := Load (Dir & "root.der");
   begin
      Assert (CH.Verify_Self_Signed (Root, Now_OK) = Valid,
              "self-signed root verifies");
   end Test_Self_Signed;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Chain: valid composite chain", Test_Valid_Chain'Access));
      S.Add_Test (Caller.Create ("Chain: self-signed root", Test_Self_Signed'Access));
      S.Add_Test (Caller.Create ("Chain: expiry / not-yet-valid", Test_Time'Access));
      S.Add_Test (Caller.Create ("Chain: tampered leaf rejected", Test_Tamper'Access));
      S.Add_Test (Caller.Create ("Chain: broken linkage rejected", Test_Broken_Linkage'Access));
      return S;
   end Suite;

end Chain_Tests;

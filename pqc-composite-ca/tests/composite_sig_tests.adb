--  Byte-exact conformance of the composite combiner against the official
--  draft-ietf-lamps-pq-composite-sigs-19 test vectors (Appendix E,
--  id-MLDSA65-Ed25519-SHA512), loaded from tests/vectors/.  This is the
--  cross-implementation oracle for the ML-DSA half (our verifier accepts the
--  reference signature) and exercises context handling and tamper rejection.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Ada.Text_IO;
with Interfaces;                 use type Interfaces.Unsigned_8;
with SPARK.Certificates;               use SPARK.Certificates;
with SPARK.Certificates.Composite_Sig;
with Certificates_Test_Support;  use Certificates_Test_Support;

package body Composite_Sig_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;

   Vectors : constant String := "tests/vectors/composite_mldsa65_ed25519.txt";
   Empty   : constant Byte_Array (1 .. 0) := (others => 0);

   function Read_Field (Key : String) return Byte_Array is
      F    : Ada.Text_IO.File_Type;
      Line : String (1 .. 20000);
      Last : Natural;
   begin
      Ada.Text_IO.Open (F, Ada.Text_IO.In_File, Vectors);
      while not Ada.Text_IO.End_Of_File (F) loop
         Ada.Text_IO.Get_Line (F, Line, Last);
         if Last > Key'Length
           and then Line (1 .. Key'Length) = Key
           and then Line (Key'Length + 1) = '='
         then
            declare
               R : constant Byte_Array := From_Hex (Line (Key'Length + 2 .. Last));
            begin
               Ada.Text_IO.Close (F);
               return R;
            end;
         end if;
      end loop;
      Ada.Text_IO.Close (F);
      raise Program_Error with "vector field not found: " & Key;
   end Read_Field;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  Reference signature over m with the empty context.
   procedure Test_Vector_Empty_Ctx (T : in out Fixture) is
      pragma Unreferenced (T);
      PK : constant Byte_Array := Read_Field ("pk");
      M  : constant Byte_Array := Read_Field ("m");
      S  : constant Byte_Array := Read_Field ("s");
   begin
      Assert (PK'Length = CS.Composite_PK_Len, "composite PK is 1984 bytes");
      Assert (S'Length = CS.Composite_Sig_Len, "composite signature is 3373 bytes");
      Assert (CS.Verify (PK, M, S, Empty),
              "official empty-context vector verifies");
   end Test_Vector_Empty_Ctx;

   --  Reference signature over m with the given non-empty context.
   procedure Test_Vector_With_Ctx (T : in out Fixture) is
      pragma Unreferenced (T);
      PK  : constant Byte_Array := Read_Field ("pk");
      M   : constant Byte_Array := Read_Field ("m");
      Ctx : constant Byte_Array := Read_Field ("ctx");
      S   : constant Byte_Array := Read_Field ("sig_ctx");
   begin
      Assert (CS.Verify (PK, M, S, Ctx),
              "official with-context vector verifies");
   end Test_Vector_With_Ctx;

   --  Negative cases: tamper, wrong context, wrong length.
   procedure Test_Negative (T : in out Fixture) is
      pragma Unreferenced (T);
      PK  : constant Byte_Array := Read_Field ("pk");
      M   : constant Byte_Array := Read_Field ("m");
      Ctx : constant Byte_Array := Read_Field ("ctx");
      S   : constant Byte_Array := Read_Field ("s");
      Bad : Byte_Array := S;
   begin
      --  Verifying an empty-context signature under the wrong context fails.
      Assert (not CS.Verify (PK, M, S, Ctx), "wrong context rejected");

      --  Flip a byte in the ML-DSA half.
      Bad (1) := Bad (1) xor 1;
      Assert (not CS.Verify (PK, M, Bad, Empty), "tampered ML-DSA half rejected");

      --  Flip a byte in the Ed25519 half (last byte).
      Bad := S;
      Bad (Bad'Last) := Bad (Bad'Last) xor 1;
      Assert (not CS.Verify (PK, M, Bad, Empty), "tampered Ed25519 half rejected");

      --  Wrong-length inputs are rejected, not crashed.
      Assert (not CS.Verify (PK (1 .. 100), M, S, Empty), "short PK rejected");
      Assert (not CS.Verify (PK, M, S (1 .. 100), Empty), "short signature rejected");
   end Test_Negative;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Composite: official vector (empty ctx)", Test_Vector_Empty_Ctx'Access));
      S.Add_Test (Caller.Create ("Composite: official vector (with ctx)", Test_Vector_With_Ctx'Access));
      S.Add_Test (Caller.Create ("Composite: tamper/ctx/length negatives", Test_Negative'Access));
      return S;
   end Suite;

end Composite_Sig_Tests;

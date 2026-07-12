with AUnit.Assertions;      use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;             use type Interfaces.Unsigned_8;
with SPARK.Certificates;           use SPARK.Certificates;
with SPARK.Certificates.DER;       use SPARK.Certificates.DER;
with Certificates_Test_Support; use Certificates_Test_Support;

package body DER_Tests is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  SEQUENCE { INTEGER 5 } = 30 03 02 01 05.  Short-form lengths, nesting.
   procedure Test_Short_Form (T : in out Fixture) is
      pragma Unreferenced (T);
      Buf : constant Byte_Array := From_Hex ("3003020105");
      Seq : constant Element := Read (Buf, 1);
      Int : Element;
   begin
      Assert (Is_OK (Seq), "outer SEQUENCE parses");
      Assert (Seq.Tag = Tag_Sequence, "outer tag is SEQUENCE");
      Assert (Seq.Length = 3, "outer length = 3");
      Assert (Seq.Content_First = 3, "outer content starts at 3");
      Assert (Seq.Next = 6, "outer next = 6 (one past buffer)");

      Int := Read (Buf, Seq.Content_First);
      Assert (Is_OK (Int), "inner INTEGER parses");
      Assert (Int.Tag = Tag_Integer, "inner tag is INTEGER");
      Assert (Int.Length = 1, "inner length = 1");
      Assert (Int.Content_First = 5, "inner content at 5");
      Assert (Buf (Int.Content_First) = 5, "inner value = 5");
      Assert (Int.Next = 6, "inner next = 6");
   end Test_Short_Form;

   --  Long-form length: OCTET STRING of 256 bytes = 04 82 01 00 || 256 bytes.
   procedure Test_Long_Form (T : in out Fixture) is
      pragma Unreferenced (T);
      Buf : Byte_Array (1 .. 260) := (others => 0);
      E   : Element;
   begin
      Buf (1) := Tag_Octet_String;
      Buf (2) := 16#82#;            --  long form, 2 length octets
      Buf (3) := 16#01#;            --  0x0100 = 256
      Buf (4) := 16#00#;
      E := Read (Buf, 1);
      Assert (Is_OK (E), "long-form OCTET STRING parses");
      Assert (E.Length = 256, "length decoded as 256");
      Assert (E.Content_First = 5, "content starts after 4-byte header");
      Assert (E.Next = 261, "next is one past the 260-byte buffer");
   end Test_Long_Form;

   --  Content length exceeds the available bytes -> Truncated.
   procedure Test_Truncated (T : in out Fixture) is
      pragma Unreferenced (T);
      Buf : constant Byte_Array := From_Hex ("30050201");  --  claims 5, has 2
      E   : constant Element := Read (Buf, 1);
   begin
      Assert (E.Status = Truncated, "over-long content is Truncated");
      Assert (not Is_OK (E), "not OK");
   end Test_Truncated;

   --  Indefinite length (0x80) is forbidden in DER -> Bad_Length.
   procedure Test_Indefinite (T : in out Fixture) is
      pragma Unreferenced (T);
      Buf : constant Byte_Array := From_Hex ("3080020105");
      E   : constant Element := Read (Buf, 1);
   begin
      Assert (E.Status = Bad_Length, "indefinite length rejected");
   end Test_Indefinite;

   --  High-tag-number form (low 5 bits all 1) -> Bad_Tag.
   procedure Test_High_Tag (T : in out Fixture) is
      pragma Unreferenced (T);
      Buf : constant Byte_Array := From_Hex ("1f8107ff");
      E   : constant Element := Read (Buf, 1);
   begin
      Assert (E.Status = Bad_Tag, "multi-byte tag rejected");
   end Test_High_Tag;

   --  Length that overflows Max_Object -> Bad_Length (no exception).
   procedure Test_Length_Overflow (T : in out Fixture) is
      pragma Unreferenced (T);
      Buf : constant Byte_Array := From_Hex ("0484ffffffff");  --  ~4 GiB
      E   : constant Element := Read (Buf, 1);
   begin
      Assert (E.Status = Bad_Length, "oversized length rejected");
   end Test_Length_Overflow;

   --  Empty content: NULL = 05 00.
   procedure Test_Empty (T : in out Fixture) is
      pragma Unreferenced (T);
      Buf : constant Byte_Array := From_Hex ("0500");
      E   : constant Element := Read (Buf, 1);
   begin
      Assert (Is_OK (E), "NULL parses");
      Assert (E.Tag = Tag_Null, "tag is NULL");
      Assert (E.Length = 0, "length 0");
      Assert (E.Next = 3, "next past the 2-byte buffer");
   end Test_Empty;

   --  Iterate the children of a SEQUENCE { INTEGER 1, INTEGER 2 }.
   procedure Test_Iterate (T : in out Fixture) is
      pragma Unreferenced (T);
      Buf : constant Byte_Array := From_Hex ("3006020101020102");
      Seq : constant Element := Read (Buf, 1);
      A, B : Element;
   begin
      Assert (Is_OK (Seq) and then Seq.Length = 6, "SEQUENCE len 6");
      A := Read (Buf, Seq.Content_First);
      Assert (Is_OK (A) and then Buf (A.Content_First) = 1, "first INTEGER = 1");
      B := Read (Buf, A.Next);
      Assert (Is_OK (B) and then Buf (B.Content_First) = 2, "second INTEGER = 2");
      Assert (B.Next = Seq.Next, "iteration consumes the whole SEQUENCE");
   end Test_Iterate;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("DER: short-form + nesting", Test_Short_Form'Access));
      S.Add_Test (Caller.Create ("DER: long-form length", Test_Long_Form'Access));
      S.Add_Test (Caller.Create ("DER: truncated content", Test_Truncated'Access));
      S.Add_Test (Caller.Create ("DER: indefinite length rejected", Test_Indefinite'Access));
      S.Add_Test (Caller.Create ("DER: high-tag rejected", Test_High_Tag'Access));
      S.Add_Test (Caller.Create ("DER: oversized length rejected", Test_Length_Overflow'Access));
      S.Add_Test (Caller.Create ("DER: empty content (NULL)", Test_Empty'Access));
      S.Add_Test (Caller.Create ("DER: iterate SEQUENCE children", Test_Iterate'Access));
      return S;
   end Suite;

end DER_Tests;

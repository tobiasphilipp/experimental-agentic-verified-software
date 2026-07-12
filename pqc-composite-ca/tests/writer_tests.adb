with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;                 use type Interfaces.Unsigned_8;
with SPARK.Certificates;               use SPARK.Certificates;
with SPARK.Certificates.Writer;        use SPARK.Certificates.Writer;
with SPARK.Certificates.DER;
with Certificates_Test_Support;  use Certificates_Test_Support;

package body Writer_Tests is

   package D renames SPARK.Certificates.DER;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  SEQUENCE { INTEGER 5 } encodes to 30 03 02 01 05.
   procedure Test_Short (T : in out Fixture) is
      pragma Unreferenced (T);
      B : constant Builder := Seq (Int_V ((1 => 5)));
   begin
      Assert (Ok (B), "builder did not overflow");
      Assert (To_Hex (To_Bytes (B)) = "3003020105", "short-form SEQUENCE{INTEGER 5}");
   end Test_Short;

   --  Long-form length: OCTET STRING of 200 zero bytes -> 04 81 C8 <200 bytes>.
   procedure Test_Long_Form (T : in out Fixture) is
      pragma Unreferenced (T);
      Payload : constant Byte_Array (1 .. 200) := (others => 0);
      B       : constant Builder := Oct (Raw (Payload));
      Bytes   : constant Byte_Array := To_Bytes (B);
      E       : D.Element;
   begin
      Assert (Ok (B), "no overflow");
      Assert (Bytes (1) = 16#04# and then Bytes (2) = 16#81# and then Bytes (3) = 16#C8#,
              "long-form length 0x81C8 = 200");
      E := D.Read (Bytes, 1);
      Assert (D.Is_OK (E) and then E.Length = 200, "reader agrees: length 200");
   end Test_Long_Form;

   --  Round-trip a nested structure through the proven reader.
   procedure Test_Roundtrip (T : in out Fixture) is
      pragma Unreferenced (T);
      OID   : constant Byte_Array := (16#2B#, 16#06#, 16#01#);
      B     : constant Builder :=
        Seq (Seq (OID_V (OID)) & Bits ((1 .. 4 => 16#AA#)));
      Bytes : constant Byte_Array := To_Bytes (B);
      Outer, Inner, O, Bit : D.Element;
   begin
      Assert (Ok (B), "no overflow");
      Outer := D.Read (Bytes, 1);
      Assert (D.Is_OK (Outer) and then Outer.Tag = D.Tag_Sequence, "outer SEQUENCE");
      Inner := D.Read (Bytes, Outer.Content_First);
      Assert (D.Is_OK (Inner) and then Inner.Tag = D.Tag_Sequence, "inner SEQUENCE");
      O := D.Read (Bytes, Inner.Content_First);
      Assert (D.Is_OK (O) and then O.Tag = D.Tag_OID and then O.Length = 3, "OID len 3");
      Bit := D.Read (Bytes, Inner.Next);
      Assert (D.Is_OK (Bit) and then Bit.Tag = D.Tag_Bit_String
              and then Bit.Length = 5, "BIT STRING (1 unused-bits octet + 4)");
   end Test_Roundtrip;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Writer: short-form encoding", Test_Short'Access));
      S.Add_Test (Caller.Create ("Writer: long-form length", Test_Long_Form'Access));
      S.Add_Test (Caller.Create ("Writer: round-trip via reader", Test_Roundtrip'Access));
      return S;
   end Suite;

end Writer_Tests;

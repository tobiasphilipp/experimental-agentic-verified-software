with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Wire;  use SPARK.Network.TLS.Wire;

package body Wire_Tests is
   use type Octet;
   use type U16;
   use type U32;
   use type Byte_Buffer;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.Network.TLS.Wire codec");
   end Name;

   --  Write u8/u16/u24/u32/bytes, then read them back and check equality and
   --  the number of octets consumed (network byte order round-trip).
   procedure Test_Roundtrip (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Buf : Byte_Buffer (1 .. 64) := (others => 0);
      W   : Cursor;
      R   : Cursor;
      Payload : constant Byte_Buffer (1 .. 5) := (1, 2, 3, 4, 5);

      V8  : Octet;
      V16 : U16;
      V24 : U24;
      V32 : U32;
      Got : Byte_Buffer (1 .. 5) := (others => 0);
   begin
      Put_U8  (Buf, W, 16#AB#);
      Put_U16 (Buf, W, 16#1234#);
      Put_U24 (Buf, W, 16#AABBCC#);
      Put_U32 (Buf, W, 16#DEADBEEF#);
      Put_Bytes (Buf, W, Payload);
      Assert (W.Ok, "writes should succeed");
      Assert (Consumed (W) = 1 + 2 + 3 + 4 + 5, "consumed octet count");

      Get_U8  (Buf, R, V8);
      Get_U16 (Buf, R, V16);
      Get_U24 (Buf, R, V24);
      Get_U32 (Buf, R, V32);
      Get_Bytes (Buf, R, Got);
      Assert (R.Ok, "reads should succeed");
      Assert (V8 = 16#AB#, "u8 round-trip");
      Assert (V16 = 16#1234#, "u16 round-trip (big-endian)");
      Assert (V24 = 16#AABBCC#, "u24 round-trip (big-endian)");
      Assert (V32 = 16#DEADBEEF#, "u32 round-trip (big-endian)");
      Assert (Got = Payload, "bytes round-trip");
      Assert (Consumed (R) = Consumed (W), "read and write consume equally");
   end Test_Roundtrip;

   --  Each field is most-significant byte first on the wire (RFC 8446 §3).
   procedure Test_Big_Endian_Layout
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      Buf : Byte_Buffer (1 .. 8) := (others => 0);
      W   : Cursor;
   begin
      Put_U24 (Buf, W, 16#010203#);
      Assert (Buf (1) = 1 and Buf (2) = 2 and Buf (3) = 3,
              "u24 serialised most-significant byte first");
      Put_U32 (Buf, W, 16#04050607#);
      Assert (Buf (4) = 4 and Buf (5) = 5 and Buf (6) = 6 and Buf (7) = 7,
              "u32 serialised most-significant byte first");
   end Test_Big_Endian_Layout;

   --  Reading past the end clears Ok and does not raise.
   procedure Test_Truncation (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Buf : constant Byte_Buffer (1 .. 3) := (1, 2, 3);
      R   : Cursor;
      V32 : U32;
   begin
      Get_U32 (Buf, R, V32);  --  only 3 bytes available, needs 4
      Assert (not R.Ok, "u32 read past end must fail");
      Assert (R.Pos = 1, "failed read leaves cursor unmoved");
   end Test_Truncation;

   --  A span past the end fails; a valid span reports the right offset.
   procedure Test_Span (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Buf : constant Byte_Buffer (1 .. 10) := (others => 7);
      R   : Cursor;
      First : Cursor_Pos;
   begin
      Get_Span (Buf, R, 4, First);
      Assert (R.Ok and First = 1, "span 1 starts at offset 1");
      Get_Span (Buf, R, 6, First);
      Assert (R.Ok and First = 5, "span 2 starts at offset 5");
      Get_Span (Buf, R, 1, First);
      Assert (not R.Ok, "span past end fails");
   end Test_Span;

   --  Once a cursor has failed, subsequent operations stay no-ops.
   procedure Test_Sticky_Failure
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      Buf : constant Byte_Buffer (1 .. 2) := (16#FF#, 16#FF#);
      R   : Cursor;
      A, B : Octet;
      V16  : U16;
   begin
      Get_U16 (Buf, R, V16);          --  consumes both bytes, Ok
      Get_U8  (Buf, R, A);            --  nothing left -> fails
      Get_U8  (Buf, R, B);            --  stays failed
      Assert (V16 = 16#FFFF#, "first read fine");
      Assert (not R.Ok, "exhausted cursor fails");
      Assert (A = 0 and B = 0, "failed reads yield zero");
   end Test_Sticky_Failure;

   --  Back-patch a length field after the fact (used for handshake/record
   --  length prefixes, RFC 8446 §4).
   procedure Test_Poke (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Buf : Byte_Buffer (1 .. 8) := (others => 0);
      W   : Cursor;
      Ok  : Boolean := True;
      R   : Cursor;
      V24 : U24;
   begin
      Put_U24 (Buf, W, 0);             --  placeholder length
      Put_Bytes (Buf, W, (1, 2, 3));
      Poke_U24 (Buf, 1, 3, Ok);        --  back-patch length = 3 body octets
      Assert (Ok, "poke in range succeeds");
      Get_U24 (Buf, R, V24);
      Assert (V24 = 3, "back-patched length reads back");
   end Test_Poke;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Roundtrip'Access, "round-trip u8/16/24/32/bytes");
      Register_Routine (T, Test_Big_Endian_Layout'Access, "big-endian layout");
      Register_Routine (T, Test_Truncation'Access, "truncation fails safely");
      Register_Routine (T, Test_Span'Access, "span offsets and bounds");
      Register_Routine (T, Test_Sticky_Failure'Access, "sticky failure");
      Register_Routine (T, Test_Poke'Access, "back-patch length field");
   end Register_Tests;

end Wire_Tests;

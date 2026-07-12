--  Tiny DER encoder, shared by the AUnit tests (synthetic certificates) and the
--  tools/ fixture generator (real composite-signed certificates).  NOT part of
--  the proven library and never analysed by gnatprove; correctness is exercised
--  by round-tripping through the proven SPARK.Certificates.DER reader in the tests.

with SPARK.Certificates;

package Der_Writer is

   use type SPARK.Certificates.Byte;

   Max_Buffer : constant := 70_000;

   type Buffer is private;

   function Empty return Buffer;

   --  Append raw bytes.
   procedure Append (B : in out Buffer; Data : SPARK.Certificates.Byte_Array);

   --  Append a complete TLV: Tag || DER-length(Content) || Content.
   procedure TLV
     (B : in out Buffer; Tag : SPARK.Certificates.Byte; Content : SPARK.Certificates.Byte_Array);

   --  Frequently-used primitives.
   function Integer_TLV  (Value : SPARK.Certificates.Byte_Array) return SPARK.Certificates.Byte_Array;
   function OID_TLV      (Value : SPARK.Certificates.Byte_Array) return SPARK.Certificates.Byte_Array;
   function Bit_String_TLV (Payload : SPARK.Certificates.Byte_Array)
     return SPARK.Certificates.Byte_Array;  --  prepends the 00 unused-bits octet
   function Octet_String_TLV (Content : SPARK.Certificates.Byte_Array) return SPARK.Certificates.Byte_Array;
   function Sequence_TLV (Content : SPARK.Certificates.Byte_Array) return SPARK.Certificates.Byte_Array;
   function Set_TLV      (Content : SPARK.Certificates.Byte_Array) return SPARK.Certificates.Byte_Array;
   function Explicit_TLV (Tag : SPARK.Certificates.Byte; Content : SPARK.Certificates.Byte_Array)
     return SPARK.Certificates.Byte_Array;
   function Boolean_TLV  (Value : Boolean) return SPARK.Certificates.Byte_Array;
   function Utctime_TLV  (Yymmddhhmmssz : String) return SPARK.Certificates.Byte_Array;

   --  Bare DER length octets for N.
   function Encode_Length (N : Natural) return SPARK.Certificates.Byte_Array;

   function To_Array (B : Buffer) return SPARK.Certificates.Byte_Array;

private

   type Buffer is record
      Data : SPARK.Certificates.Byte_Array (1 .. Max_Buffer);
      Len  : Natural := 0;
   end record;

end Der_Writer;

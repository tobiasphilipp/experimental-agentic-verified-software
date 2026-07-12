--  Shared helpers for the AUnit suites (test code, not part of the proven
--  library): hex decoding and byte-buffer equality reporting.
with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

package Test_Support is

   use type Octet;

   --  Decode a hex string (no separators, even length) into a 1-based buffer.
   --  An empty string yields an empty (1 .. 0) buffer.
   function From_Hex (S : String) return Byte_Buffer;

   --  Hex-encode for failure messages.
   function To_Hex (B : Byte_Buffer) return String;

   --  Read a whole file into a 1-based buffer (test fixtures, e.g. cert DER).
   function Load_File (Path : String) return Byte_Buffer;

end Test_Support;

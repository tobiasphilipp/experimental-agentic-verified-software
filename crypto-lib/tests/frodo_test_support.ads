--  Shared helpers for the AUnit test suites: hex <-> Byte_Array conversion,
--  byte-array equality assertions, and deterministic pattern builders.
--  SPARK.Crypto.Frodo's Byte_Array is 0-based.

with AUnit;
with SPARK.Crypto.Frodo; use SPARK.Crypto.Frodo;

package Frodo_Test_Support is

   --  Convert a hex string (even length) into a Byte_Array (0-based).
   function From_Hex (Hex : String) return Byte_Array
     with Pre => Hex'Length mod 2 = 0;

   --  Lowercase hex encoding of a byte array.
   function To_Hex (Data : Byte_Array) return String;

   --  AUnit assertion that two byte arrays are equal, with a diagnostic message
   --  on mismatch (shows the first differing position).
   procedure Assert_Equal
     (Actual, Expected : Byte_Array; Label : String);

   --  Deterministic pseudo-data for roundtrip tests (not cryptographic).
   function Pattern (Length : Natural; Start : Natural := 0) return Byte_Array;

   --  Format helper re-export.
   function Msg (S : String) return AUnit.Message_String;

end Frodo_Test_Support;

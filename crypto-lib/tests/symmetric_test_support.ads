--  Shared helpers for the symmetric-primitive AUnit fixtures (SHA-2, SHA-3,
--  AES).  Consolidates the hex/compare/pattern utilities that were duplicated
--  across sha2_tests, sha3_tests and aes_tests, and adds the negative-test
--  primitives Neq and Flip_Bit.

with SPARK.Crypto.Backend;

package Symmetric_Test_Support is

   subtype Byte       is SPARK.Crypto.Backend.Byte;
   subtype Byte_Array is SPARK.Crypto.Backend.Byte_Array;

   --  Decode a hex string ("616263") to bytes.
   function From_Hex (Hex : String) return Byte_Array;

   --  Encode bytes to lowercase hex.
   function To_Hex (Data : Byte_Array) return String;

   --  Deterministic pseudo-data: byte i (1-based) = ((i-1)*7 + 1) mod 256.
   function Pattern (N : Natural) return Byte_Array;

   --  Positive assertion: To_Hex (Actual) = Expected.
   procedure Eq (Actual : Byte_Array; Expected : String; Label : String);

   --  Negative assertion: To_Hex (Actual) /= Bad_Expected.  Used to show that
   --  a corrupted expected value is genuinely rejected by the comparison.
   procedure Neq (Actual : Byte_Array; Bad_Expected : String; Label : String);

   --  Copy of Data with bit Bit (0-based, over the whole array) toggled.
   function Flip_Bit (Data : Byte_Array; Bit : Natural) return Byte_Array
     with Pre => Data'Length > 0 and then Bit < Data'Length * 8;

end Symmetric_Test_Support;

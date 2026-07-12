--  Shared helpers for the AUnit suites: hex <-> Byte_Array conversion.
--  (Test code is compiled with assertions on but is not part of the proven
--  library, so no SPARK_Mode here.)

with SPARK.Certificates;
with SPARK.Certificates.Writer;

package Certificates_Test_Support is

   function From_Hex (Hex : String) return SPARK.Certificates.Byte_Array
     with Pre => Hex'Length mod 2 = 0;

   function To_Hex (Data : SPARK.Certificates.Byte_Array) return String;

   --  Test-only convenience: materialize a Builder as a fresh Byte_Array.
   --  (The library's Writer.To_Bytes is an out-parameter procedure, kept
   --  secondary-stack-free; tests are not part of the restricted-runtime core.)
   function To_Bytes (B : SPARK.Certificates.Writer.Builder)
     return SPARK.Certificates.Byte_Array
     with Pre => SPARK.Certificates.Writer.Ok (B);

end Certificates_Test_Support;

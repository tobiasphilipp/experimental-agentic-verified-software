pragma SPARK_Mode (On);
with SPARK.Crypto.Frodo.Scheme;

package SPARK.Crypto.Frodo.Frodo_976_SHAKE is new SPARK.Crypto.Frodo.Scheme
  (N        => 976,
   D        => 16,
   B        => 3,
   Q        => 65_536,
   Len_Sec  => 24,
   Len_SE   => 48,
   Len_Salt => 48,
   CDF      => SPARK.Crypto.Frodo.CDF_976,
   A_Method => SPARK.Crypto.Frodo.Gen_A_SHAKE128);

pragma SPARK_Mode (On);
with SPARK.Crypto.Frodo.Scheme;

package SPARK.Crypto.Frodo.Frodo_1344_SHAKE is new SPARK.Crypto.Frodo.Scheme
  (N        => 1_344,
   D        => 16,
   B        => 4,
   Q        => 65_536,
   Len_Sec  => 32,
   Len_SE   => 64,
   Len_Salt => 64,
   CDF      => SPARK.Crypto.Frodo.CDF_1344,
   A_Method => SPARK.Crypto.Frodo.Gen_A_SHAKE128);

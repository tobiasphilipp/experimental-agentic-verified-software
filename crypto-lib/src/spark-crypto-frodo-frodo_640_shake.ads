pragma SPARK_Mode (On);
with SPARK.Crypto.Frodo.Scheme;

package SPARK.Crypto.Frodo.Frodo_640_SHAKE is new SPARK.Crypto.Frodo.Scheme
  (N        => 640,
   D        => 15,
   B        => 2,
   Q        => 32_768,
   Len_Sec  => 16,
   Len_SE   => 32,
   Len_Salt => 32,
   CDF      => SPARK.Crypto.Frodo.CDF_640,
   A_Method => SPARK.Crypto.Frodo.Gen_A_SHAKE128);

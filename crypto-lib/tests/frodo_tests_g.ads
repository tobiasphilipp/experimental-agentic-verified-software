with AUnit.Test_Suites;
with SPARK.Crypto.Frodo.Scheme;

--  Generic scheme-level test package: instantiated once per SPARK.Crypto.Frodo parameter set
--  so the keygen/encaps/decaps tests are written exactly once (DRY).  The KAT
--  test reproduces a small number of records from the matching .rsp file via the
--  NIST KAT CTR_DRBG and checks pk/sk/ct/ss byte-for-byte.
generic
   with package S is new SPARK.Crypto.Frodo.Scheme (<>);
   Label    : String;
   KAT_Path : String;        --  path to the matching PQCkemKAT_*.rsp file
   PK_Bytes : Positive;      --  known Public_Key_Bytes for this variant
   SK_Bytes : Positive;      --  known Secret_Key_Bytes
   CT_Bytes : Positive;      --  known Ciphertext_Bytes
   SS_Bytes : Positive;      --  known Shared_Key_Bytes
package Frodo_Tests_G is
   function Suite return AUnit.Test_Suites.Access_Test_Suite;
end Frodo_Tests_G;

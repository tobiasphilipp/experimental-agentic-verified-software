with SPARK.Crypto.Frodo.Scheme;

--  Generic NIST .rsp known-answer-test driver, instantiated once per SPARK.Crypto.Frodo
--  parameter set.  Reproduces each record from its 48-byte seed via the NIST
--  KAT CTR_DRBG and checks pk/sk/ct/ss byte-for-byte, plus a decaps roundtrip
--  and tamper rejection.  Returns the number of records checked (raises on any
--  mismatch).
generic
   with package S is new SPARK.Crypto.Frodo.Scheme (<>);
package RSP_Harness_G is
   function Run (Path : String; Limit : Natural) return Natural;
end RSP_Harness_G;

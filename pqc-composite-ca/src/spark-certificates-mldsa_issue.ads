--  Issuance of pure ML-DSA (FIPS 204) certificates, variants 44/65/87, reusing
--  the shared Issue.Build_TBS / Wrap_Cert and the AoRTE-proven SPARK.Crypto
--  ML-DSA primitives.  Deterministic signing (zero hedging randomness).

with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;

package SPARK.Certificates.MLDSA_Issue
  with SPARK_Mode => On
is
   type Variant is (V44, V65, V87);

   function Pub_Key_Length (V : Variant) return Positive is
     (case V is when V44 => 1312, when V65 => 1952, when V87 => 2592);

   function Secret_Key_Length (V : Variant) return Positive is
     (case V is when V44 => 2560, when V65 => 4032, when V87 => 4896);

   function Sig_Length (V : Variant) return Positive is
     (case V is when V44 => 2420, when V65 => 3309, when V87 => 4627);

   --  Deterministic ML-DSA keypair from a 32-byte seed.
   procedure Gen
     (V : Variant; Seed : Byte_Array; PK : out Byte_Array; SK : out Byte_Array)
     with Global => null,
          Pre => Seed'Length = 32 and then Seed'First = 1
                 and then PK'Length = Pub_Key_Length (V) and then PK'First = 1
                 and then SK'Length = Secret_Key_Length (V) and then SK'First = 1;

   --  Issue a pure ML-DSA certificate (Subject_PK is the subject's ML-DSA key).
   procedure Issue
     (V            : Variant;
      Issuer_SK    : Byte_Array;
      Issuer_CN    : String;
      Subject_Name : Writer.Builder;
      Subject_PK   : Byte_Array;
      Serial       : Byte_Array;
      Not_Before   : String;
      Not_After    : String;
      Spec         : SPARK.Certificates.Issue.Cert_Spec;
      SAN_DNS      : String;
      NC_Permit    : String := "";
      NC_Exclude   : String := "";
      Cert         : out Writer.Builder;
      Ok           : out Boolean)
     with Global => null,
          Pre => Issuer_SK'Length = Secret_Key_Length (V) and then Issuer_SK'First = 1
                 and then Subject_PK'Length = Pub_Key_Length (V)
                 and then Issuer_CN'Length in 1 .. SPARK.Certificates.Issue.Max_Name
                 and then Serial'Length in 1 .. 32
                 and then SAN_DNS'Length <= SPARK.Certificates.Issue.Max_DNS
                 and then NC_Permit'Length <= SPARK.Certificates.Issue.Max_DNS
                 and then NC_Exclude'Length <= SPARK.Certificates.Issue.Max_DNS
                 and then Not_Before'Length = 13 and then Not_After'Length = 13
                 and then Spec.Path_Len <= 255;

end SPARK.Certificates.MLDSA_Issue;

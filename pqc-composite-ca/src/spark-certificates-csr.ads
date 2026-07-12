--  PKCS#10 (RFC 2986) certificate requests with composite signatures.
--  Create signs the CertificationRequestInfo with the subject's own composite
--  key (proof of possession).  Parse_And_Verify checks that PoP signature and
--  extracts the subject Name and public key.  Issue_From_CSR runs the full CA
--  step: verify the request, then issue a certificate for it.  All total/AoRTE.

with SPARK.Certificates.DER;
with SPARK.Certificates.X509;
with SPARK.Certificates.Writer;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Composite_Sig;

package SPARK.Certificates.CSR
  with SPARK_Mode => On
is
   package X renames SPARK.Certificates.X509;

   type Request is record
      Status    : Parse_Status := Unexpected;
      CRI       : X.Span;       --  CertificationRequestInfo DER (the signed bytes)
      Subject   : X.Span;       --  subject Name DER
      Pub_Key   : X.Span;       --  composite public key (SPKI BIT STRING payload)
      Sig_Value : X.Span;       --  composite signature (BIT STRING payload)
      Valid_PoP : Boolean := False;
   end record;

   function Valid_Req (R : Request; Buf : Byte_Array) return Boolean is
     (X.In_Buf (R.CRI, Buf) and then X.In_Buf (R.Subject, Buf)
      and then X.In_Buf (R.Pub_Key, Buf) and then X.In_Buf (R.Sig_Value, Buf))
     with Ghost;

   --  Build a composite-signed CSR for the subject identified by CN.
   procedure Create
     (SK      : Byte_Array;
      Ed_Seed : Byte_Array;
      CN      : String;
      PK      : Byte_Array;
      CSR     : out Writer.Builder;
      Ok      : out Boolean)
     with Global => null,
          Pre => Composite_Sig.Is_SK (SK)
                 and then Composite_Sig.Is_Ed_Seed (Ed_Seed)
                 and then Composite_Sig.Is_PK (PK)
                 and then CN'Length in 1 .. Issue.Max_Name;

   --  Parse a CSR and verify its proof-of-possession composite signature.
   procedure Parse_And_Verify (Buf : Byte_Array; R : out Request)
     with Global => null,
          Pre  => Valid_Buffer (Buf),
          Post => (if R.Status = Parse_OK then Valid_Req (R, Buf));

   --  Full CA step: verify the request, then issue a certificate from it.
   procedure Issue_From_CSR
     (Buf            : Byte_Array;
      Issuer_SK      : Byte_Array;
      Issuer_Ed_Seed : Byte_Array;
      Issuer_CN      : String;
      Not_Before     : String;
      Not_After      : String;
      Spec           : Issue.Cert_Spec;
      Cert           : out Writer.Builder;
      Ok             : out Boolean)
     with Global => null,
          Pre => Valid_Buffer (Buf)
                 and then Composite_Sig.Is_SK (Issuer_SK)
                 and then Composite_Sig.Is_Ed_Seed (Issuer_Ed_Seed)
                 and then Issuer_CN'Length in 1 .. Issue.Max_Name
                 and then Not_Before'Length = 13 and then Not_After'Length = 13
                 and then Spec.Path_Len <= 255;

end SPARK.Certificates.CSR;

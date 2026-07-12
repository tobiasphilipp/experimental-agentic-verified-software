--  Certificate issuance: assemble a TBSCertificate (with the requested
--  extensions) via the proven Writer, composite-sign it (ML-DSA-65 + Ed25519),
--  and wrap it into a Certificate.  Total and AoRTE-proven; the only failure
--  mode is buffer overflow (Ok = False), never an exception.

with SPARK.Certificates.Writer;
with SPARK.Certificates.Composite_Sig;

package SPARK.Certificates.Issue
  with SPARK_Mode => On
is
   Max_Name : constant := 64;
   Max_DNS  : constant := 253;
   Max_URL  : constant := 253;   --  cRLDistributionPoints / AIA-OCSP URI length

   type Key_Usage_Flags is record
      Digital_Signature : Boolean := False;
      Key_Cert_Sign     : Boolean := False;
      CRL_Sign          : Boolean := False;
   end record;

   type EKU_Flags is record
      Server_Auth  : Boolean := False;
      Client_Auth  : Boolean := False;
      Code_Signing : Boolean := False;
   end record;

   type Cert_Spec is record
      Is_CA            : Boolean := False;
      Path_Len_Present : Boolean := False;
      Path_Len         : Natural := 0;
      Has_Key_Usage    : Boolean := False;
      Usage            : Key_Usage_Flags;
      Has_EKU          : Boolean := False;
      EKU              : EKU_Flags;
   end record;

   --  Build a Distinguished Name from common RDN attributes (commonName,
   --  organization, organizationalUnit, country, locality, state).  Empty
   --  strings are omitted; RDNs are encoded most-significant first
   --  (C, ST, L, O, OU, CN).  A CN-only name is byte-identical to the legacy
   --  single-commonName encoding, so chains built either way still link.
   function Build_Name
     (CN : String := ""; O  : String := ""; OU : String := "";
      C  : String := ""; L  : String := ""; ST : String := "")
      return Writer.Builder
     with Global => null,
          Pre => CN'Length <= Max_Name and then O'Length <= Max_Name
                 and then OU'Length <= Max_Name and then C'Length <= Max_Name
                 and then L'Length <= Max_Name and then ST'Length <= Max_Name;

   --  Issue Subject (whose composite public key is Subject_PK) under Issuer's
   --  composite secret key.  SAN_DNS = "" means no subjectAltName.  Not_Before /
   --  Not_After are 13-char UTCTime "YYMMDDHHMMSSZ".  Result in Cert; check Ok.
   procedure Issue
     (Issuer_SK      : Byte_Array;
      Issuer_Ed_Seed : Byte_Array;
      Issuer_CN      : String;
      Subject_CN     : String;
      Subject_PK     : Byte_Array;
      Not_Before     : String;
      Not_After      : String;
      Spec           : Cert_Spec;
      SAN_DNS        : String;
      Cert           : out Writer.Builder;
      Ok             : out Boolean)
     with Global => null,
          Pre => Composite_Sig.Is_SK (Issuer_SK)
                 and then Composite_Sig.Is_Ed_Seed (Issuer_Ed_Seed)
                 and then Composite_Sig.Is_PK (Subject_PK)
                 and then Issuer_CN'Length in 1 .. Max_Name
                 and then Subject_CN'Length in 1 .. Max_Name
                 and then SAN_DNS'Length <= Max_DNS
                 and then Not_Before'Length = 13 and then Not_After'Length = 13
                 and then Spec.Path_Len <= 255;

   --  Issue using a pre-encoded subject Name (e.g. taken verbatim from a CSR).
   --  Subject_Name must be a complete Name SEQUENCE builder.
   procedure Issue_With_Subject
     (Issuer_SK      : Byte_Array;
      Issuer_Ed_Seed : Byte_Array;
      Issuer_CN      : String;
      Subject_Name   : Writer.Builder;
      Subject_PK     : Byte_Array;
      Serial         : Byte_Array;
      Not_Before     : String;
      Not_After      : String;
      Spec           : Cert_Spec;
      SAN_DNS        : String;
      NC_Permit      : String := "";
      NC_Exclude     : String := "";
      Cert           : out Writer.Builder;
      Ok             : out Boolean)
     with Global => null,
          Pre => Composite_Sig.Is_SK (Issuer_SK)
                 and then Composite_Sig.Is_Ed_Seed (Issuer_Ed_Seed)
                 and then Composite_Sig.Is_PK (Subject_PK)
                 and then Serial'Length in 1 .. 32
                 and then Issuer_CN'Length in 1 .. Max_Name
                 and then SAN_DNS'Length <= Max_DNS
                 and then NC_Permit'Length <= Max_DNS
                 and then NC_Exclude'Length <= Max_DNS
                 and then Not_Before'Length = 13 and then Not_After'Length = 13
                 and then Spec.Path_Len <= 255;

   --  Issue with pre-encoded issuer AND subject Name builders (full multi-RDN
   --  DNs from Build_Name).  The issuer Name must byte-match the issuing CA's
   --  subject Name for the chain to link.
   procedure Issue_With_Names
     (Issuer_SK      : Byte_Array;
      Issuer_Ed_Seed : Byte_Array;
      Issuer_Name    : Writer.Builder;
      Subject_Name   : Writer.Builder;
      Subject_PK     : Byte_Array;
      Serial         : Byte_Array;
      Not_Before     : String;
      Not_After      : String;
      Spec           : Cert_Spec;
      SAN_DNS        : String;
      NC_Permit      : String := "";
      NC_Exclude     : String := "";
      CRL_URL        : String := "";
      OCSP_URL       : String := "";
      Cert           : out Writer.Builder;
      Ok             : out Boolean)
     with Global => null,
          Pre => Composite_Sig.Is_SK (Issuer_SK)
                 and then Composite_Sig.Is_Ed_Seed (Issuer_Ed_Seed)
                 and then Composite_Sig.Is_PK (Subject_PK)
                 and then Serial'Length in 1 .. 32
                 and then SAN_DNS'Length <= Max_DNS
                 and then NC_Permit'Length <= Max_DNS
                 and then NC_Exclude'Length <= Max_DNS
                 and then CRL_URL'Length <= Max_URL
                 and then OCSP_URL'Length <= Max_URL
                 and then Not_Before'Length = 13 and then Not_After'Length = 13
                 and then Spec.Path_Len <= 255;

   --  Self-signed certificate (issuer = subject = own key).
   procedure Self_Sign
     (SK         : Byte_Array;
      Ed_Seed    : Byte_Array;
      CN         : String;
      PK         : Byte_Array;
      Not_Before : String;
      Not_After  : String;
      Spec       : Cert_Spec;
      Cert       : out Writer.Builder;
      Ok         : out Boolean)
     with Global => null,
          Pre => Composite_Sig.Is_SK (SK)
                 and then Composite_Sig.Is_Ed_Seed (Ed_Seed)
                 and then Composite_Sig.Is_PK (PK)
                 and then CN'Length in 1 .. Max_Name
                 and then Not_Before'Length = 13 and then Not_After'Length = 13
                 and then Spec.Path_Len <= 255;

   --  Lower-level building blocks shared by composite and pure issuance.
   --  Build a TBSCertificate using Alg_OID for both the SPKI and the
   --  tbsCertificate.signature AlgorithmIdentifiers, and the requested
   --  extensions.  Subject_PK may be any length (composite or pure key).
   function Build_TBS
     (Alg_OID      : Byte_Array;
      Issuer_CN    : String;
      Subject_Name : Writer.Builder;
      Subject_PK   : Byte_Array;
      Serial       : Byte_Array;
      Not_Before   : String;
      Not_After    : String;
      Spec         : Cert_Spec;
      SAN_DNS      : String;
      NC_Permit    : String := "";
      NC_Exclude   : String := "") return Writer.Builder
     with Global => null,
          Pre => Alg_OID'Length in 1 .. 16
                 and then Serial'Length in 1 .. 32
                 and then Issuer_CN'Length in 1 .. Max_Name
                 and then SAN_DNS'Length <= Max_DNS
                 and then NC_Permit'Length <= Max_DNS
                 and then NC_Exclude'Length <= Max_DNS
                 and then Not_Before'Length = 13 and then Not_After'Length = 13
                 and then Spec.Path_Len <= 255;

   --  As Build_TBS above, but with a pre-encoded issuer Name builder (multi-RDN)
   --  and optional cRLDistributionPoints / AIA-OCSP URIs.
   function Build_TBS
     (Alg_OID      : Byte_Array;
      Issuer_Name  : Writer.Builder;
      Subject_Name : Writer.Builder;
      Subject_PK   : Byte_Array;
      Serial       : Byte_Array;
      Not_Before   : String;
      Not_After    : String;
      Spec         : Cert_Spec;
      SAN_DNS      : String;
      NC_Permit    : String := "";
      NC_Exclude   : String := "";
      CRL_URL      : String := "";
      OCSP_URL     : String := "") return Writer.Builder
     with Global => null,
          Pre => Alg_OID'Length in 1 .. 16
                 and then Serial'Length in 1 .. 32
                 and then SAN_DNS'Length <= Max_DNS
                 and then NC_Permit'Length <= Max_DNS
                 and then NC_Exclude'Length <= Max_DNS
                 and then CRL_URL'Length <= Max_URL
                 and then OCSP_URL'Length <= Max_URL
                 and then Not_Before'Length = 13 and then Not_After'Length = 13
                 and then Spec.Path_Len <= 255;

   --  Wrap a signed TBSCertificate into a Certificate with signatureAlgorithm
   --  Alg_OID and the given signature value.
   function Wrap_Cert
     (TBS : Byte_Array; Alg_OID : Byte_Array; Signature : Byte_Array)
      return Writer.Builder
     with Global => null,
          Pre => Alg_OID'Length in 1 .. 16;

end SPARK.Certificates.Issue;

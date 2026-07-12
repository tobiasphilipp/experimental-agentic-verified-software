--  Minimal CMS / PKCS#7 (RFC 5652) SignedData builders, used by the EST server
--  (certs-only responses, RFC 7030) and the RFC 3161 timestamp authority.  Two
--  shapes are produced, both via the proven SPARK.Certificates.Writer so the encoding
--  is total and AoRTE:
--    * Certs_Only  -- a degenerate SignedData carrying only certificates and no
--                     signers (the EST cacerts / enrollment transport format);
--    * Sign_Encap  -- a full SignedData with one SignerInfo whose signature is a
--                     composite ML-DSA-65+Ed25519 signature over the standard CMS
--                     signedAttrs (contentType, messageDigest, signingTime).
--  Verification of a Sign_Encap token is Verify_Encap.

with SPARK.Certificates.Writer;
with SPARK.Certificates.Composite_Sig;

package SPARK.Certificates.CMS
  with SPARK_Mode => On
is
   package CS renames SPARK.Certificates.Composite_Sig;

   --  Degenerate certs-only SignedData wrapping the concatenation of one or more
   --  Certificate DERs (each a full SEQUENCE).  No signers, no eContent.
   function Certs_Only (Cert_DERs : Byte_Array) return Writer.Builder
     with Global => null,
          Pre => Cert_DERs'First = 1 and then Cert_DERs'Last <= Max_Object;

   --  A full SignedData over EContent (eContentType = EContent_Type OID value
   --  octets), signed by the composite key (Signer_SK, Signer_Ed) whose
   --  certificate is identified by (Issuer_DN, Serial) and optionally embedded.
   --  The CMS signature covers the DER of the signedAttrs SET {contentType,
   --  messageDigest = SHA-512(EContent), signingTime}.  Ok = False on overflow.
   procedure Sign_Encap
     (EContent_Type : Byte_Array;
      EContent      : Byte_Array;
      Issuer_DN     : Byte_Array;
      Serial        : Byte_Array;
      Signer_SK     : Byte_Array;
      Signer_Ed     : Byte_Array;
      Signing_Time  : String;
      Cert_DER      : Byte_Array;
      Include_Cert  : Boolean;
      Resp          : out Writer.Builder;
      Ok            : out Boolean)
     with Global => null,
          Pre => EContent_Type'First = 1 and then EContent_Type'Last <= Max_Object
                 and then EContent'First = 1 and then EContent'Last <= Max_Object
                 and then Issuer_DN'First = 1 and then Issuer_DN'Last <= Max_Object
                 and then Serial'First = 1 and then Serial'Last <= Max_Object
                 and then CS.Is_SK (Signer_SK)
                 and then CS.Is_Ed_Seed (Signer_Ed)
                 and then Signing_Time'Length = 15
                 and then Cert_DER'First = 1 and then Cert_DER'Last <= Max_Object;

end SPARK.Certificates.CMS;

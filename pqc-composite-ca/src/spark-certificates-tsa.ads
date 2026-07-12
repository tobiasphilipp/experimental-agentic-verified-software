--  RFC 3161 Time-Stamp Authority.  Request_Imprint extracts the messageImprint
--  (hash algorithm OID + hashed message) and optional nonce from an UNTRUSTED
--  DER TimeStampReq (TOTAL, AoRTE-proven).  Build_Response assembles a
--  TimeStampResp (status "granted") whose timeStampToken is a CMS SignedData
--  (SPARK.Certificates.CMS) over a TSTInfo, composite-signed by the TSA key.  The
--  network exchange and the wall clock live in the SPARK_Mode=>Off shell.

with SPARK.Certificates.DER;
with SPARK.Certificates.Writer;
with SPARK.Certificates.Composite_Sig;

package SPARK.Certificates.TSA
  with SPARK_Mode => On
is
   package CS renames SPARK.Certificates.Composite_Sig;

   --  Extract the messageImprint hash-algorithm OID, the hashed message, and the
   --  optional nonce from a DER TimeStampReq.  Ok = False if it does not parse.
   procedure Request_Imprint
     (Buf         : Byte_Array;
      Hash_OID    : out Byte_Array;
      Hash_Len    : out Natural;
      Imprint     : out Byte_Array;
      Imprint_Len : out Natural;
      Nonce       : out Byte_Array;
      Nonce_Len   : out Natural;
      Has_Nonce   : out Boolean;
      Ok          : out Boolean)
     with Global => null,
          Pre  => Valid_Buffer (Buf)
                  and then Hash_OID'First = 1 and then Hash_OID'Length in 1 .. 32
                  and then Imprint'First = 1 and then Imprint'Length in 1 .. 64
                  and then Nonce'First = 1 and then Nonce'Length in 1 .. 32,
          Post => Hash_Len <= Hash_OID'Length
                  and then Imprint_Len <= Imprint'Length
                  and then Nonce_Len <= Nonce'Length;

   --  Build a composite-signed TimeStampResp.  Hash_OID / Imprint echo the
   --  request's messageImprint; Token_Serial is the token serialNumber and
   --  Gen_Time the 15-char GeneralizedTime; the signer cert is (Issuer_DN,
   --  Signer_Serial), embedded when Include_Cert.  Ok = False on overflow.
   procedure Build_Response
     (Responder_SK  : Byte_Array;
      Responder_Ed  : Byte_Array;
      Issuer_DN     : Byte_Array;
      Signer_Serial : Byte_Array;
      Cert_DER      : Byte_Array;
      Include_Cert  : Boolean;
      Hash_OID      : Byte_Array;
      Imprint       : Byte_Array;
      Token_Serial  : Byte_Array;
      Gen_Time      : String;
      Nonce         : Byte_Array;
      Has_Nonce     : Boolean;
      Resp          : out Writer.Builder;
      Ok            : out Boolean)
     with Global => null,
          Pre => CS.Is_SK (Responder_SK)
                 and then CS.Is_Ed_Seed (Responder_Ed)
                 and then Issuer_DN'First = 1 and then Issuer_DN'Last <= Max_Object
                 and then Signer_Serial'First = 1 and then Signer_Serial'Last <= Max_Object
                 and then Cert_DER'First = 1 and then Cert_DER'Last <= Max_Object
                 and then Hash_OID'First = 1 and then Hash_OID'Last <= Max_Object
                 and then Imprint'First = 1 and then Imprint'Last <= Max_Object
                 and then Token_Serial'First = 1 and then Token_Serial'Last <= Max_Object
                 and then Gen_Time'Length = 15
                 and then Nonce'First = 1 and then Nonce'Last <= Max_Object;

end SPARK.Certificates.TSA;

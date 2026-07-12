--  IKEv2.Cert — Ed25519 authentication helpers: the RFC 7427 / RFC 8420
--  AUTH "Digital Signature" wrapper, and certificate handling that reuses the
--  proven pqc-composite-ca X.509 parser to pull the peer's Ed25519 public key
--  and to check the certificate's own signature against a trusted CA key.
--
--  Only one signature scheme is supported: pure Ed25519 (RFC 8420), whose
--  AlgorithmIdentifier DER is the fixed 7-octet object { 1.3.101.112 }.

with IKEv2.Types;   use IKEv2.Types;
with IKEv2.Wire;    use IKEv2.Wire;
with IKEv2.Message; use IKEv2.Message;
with IKEv2.Crypto;

package IKEv2.Cert
  with SPARK_Mode => On
is
   --  AUTH Authentication Data = ASN.1 length (1) | AlgId DER (7) | sig (64).
   Auth_Prefix_Len : constant := 8;
   Auth_Data_Len   : constant := Auth_Prefix_Len + Crypto.Sig_Len;   --  72
   Pub_Key_Len     : constant := Crypto.Pub_Len;                     --  32

   --  Build the AUTH payload data for an Ed25519 signature (RFC 7427 §3).
   procedure Build_Auth_Data
     (Sig : Byte_Buffer; Out_Data : out Byte_Buffer;
      Len : out Message_Length; Ok : out Boolean)
     with Pre => Sig'Length = Crypto.Sig_Len
                 and then Out_Data'First = 1
                 and then Out_Data'Last in Auth_Data_Len .. Max_Message;

   --  Validate a received AUTH payload's data span (method 14): it must be the
   --  72-octet Ed25519 structure.  On success Sig_First locates the 64-octet
   --  signature, whose span is then inside Buf.
   procedure Parse_Auth_Data
     (Buf : Byte_Buffer; Data_First : Cursor_Pos; Data_Len : Message_Length;
      Sig_First : out Cursor_Pos; Ok : out Boolean)
     with Pre  => Valid_Message_Buffer (Buf)
                  and then Span_In_Buf (Data_First, Data_Len, Buf),
          Post => (if Ok then Span_In_Buf (Sig_First, Crypto.Sig_Len, Buf));

   --  Extract the Ed25519 public key (32 octets) from a DER certificate.
   procedure Cert_Pubkey
     (Cert : Byte_Buffer; Pub : out Byte_Buffer; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (Cert) and then Pub'Length = Pub_Key_Len;

   --  Verify the certificate's Ed25519 signature against a trusted CA public
   --  key (a single issuer→subject link, RFC 5280 §4.1.1.3).
   function Cert_Verify (Cert : Byte_Buffer; CA_Pub : Byte_Buffer) return Boolean
     with Pre => Valid_Message_Buffer (Cert) and then CA_Pub'Length = Pub_Key_Len;

end IKEv2.Cert;

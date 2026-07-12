--  SPARK.Network.TLS.Auth — authentication glue for TLS 1.3 (RFC 8446 §4.4):
--  the CertificateVerify signature context (§4.4.3), the Finished MAC (§4.4.4),
--  Ed25519 public-key extraction from an X.509 certificate, and a one-link
--  Ed25519 certificate-signature check against a trust anchor.
--
--  Certificates are Ed25519 (signature scheme ed25519 = 0x0807, RFC 8422); the
--  X.509 structure is parsed by the reused SPARK.Certificates.X509.  All crypto
--  is the verified SPARK.Crypto.Ed25519 / .HMAC; nothing here raises.

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

package SPARK.Network.TLS.Auth
  with SPARK_Mode => On
is
   subtype Ed_Public is Byte_Buffer (1 .. 32);
   subtype Ed_Seed   is Byte_Buffer (1 .. 32);
   subtype Ed_Sig    is Byte_Buffer (1 .. 64);

   --  Largest certificate DER we will parse (matches the X.509 reader bound).
   Max_Cert : constant := 65_535;

   --  ---- A peer public key of any supported kind -------------------------
   --  Used for the server (and optional client) leaf key and for the trust
   --  anchor, so the handshake can authenticate Ed25519, RSA, or ECDSA-P256
   --  certificates.  Flat (no discriminant) to stay simple for proof.
   Max_RSA_Mod : constant := 512;   --  4096-bit modulus
   Max_RSA_Exp : constant := 8;

   type Key_Kind is (K_None, K_Ed25519, K_RSA, K_ECDSA_P256);

   type Public_Key is record
      Kind  : Key_Kind := K_None;
      Ed    : Byte_Buffer (1 .. 32) := (others => 0);    --  K_Ed25519
      Point : Byte_Buffer (1 .. 65) := (others => 0);    --  K_ECDSA_P256 (04|X|Y)
      N_Len : Natural range 0 .. Max_RSA_Mod := 0;       --  K_RSA modulus
      N     : Byte_Buffer (1 .. Max_RSA_Mod) := (others => 0);
      E_Len : Natural range 0 .. Max_RSA_Exp := 0;       --  K_RSA exponent
      E     : Byte_Buffer (1 .. Max_RSA_Exp) := (others => 0);
   end record;

   No_Key : constant Public_Key :=
     (Kind => K_None, Ed => (others => 0), Point => (others => 0),
      N_Len => 0, N => (others => 0), E_Len => 0, E => (others => 0));

   --  Extract the 32-octet Ed25519 public key from an X.509 certificate.
   --  Ok = False if the certificate does not parse or is not an Ed25519 SPKI.
   procedure Extract_Ed25519_Key
     (Cert_DER : Byte_Buffer; Key : out Ed_Public; Ok : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre => Cert_DER'First = 1 and then Cert_DER'Last in 1 .. Max_Cert;

   --  Extract the peer public key of any supported kind (Ed25519 / RSA /
   --  ECDSA-P256) from an X.509 certificate's SubjectPublicKeyInfo.
   procedure Extract_Public_Key
     (Cert_DER : Byte_Buffer; Key : out Public_Key; Ok : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre => Cert_DER'First = 1 and then Cert_DER'Last in 1 .. Max_Cert;

   --  Verify that Cert_DER's TBSCertificate signature was produced by the
   --  Ed25519 key Issuer_Pub (a single chain link / trust-anchor check).
   procedure Verify_Cert_Signature
     (Cert_DER : Byte_Buffer; Issuer_Pub : Ed_Public; Valid : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre => Cert_DER'First = 1 and then Cert_DER'Last in 1 .. Max_Cert;

   --  As above but with an issuer key of any supported kind; dispatches on the
   --  certificate's signatureAlgorithm (ed25519 / sha256WithRSA / ecdsa-SHA256).
   procedure Verify_Issuer_Sig
     (Cert_DER : Byte_Buffer; Issuer : Public_Key; Valid : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre => Cert_DER'First = 1 and then Cert_DER'Last in 1 .. Max_Cert;

   --  ---- certificate chain ------------------------------------------------
   Max_Chain_Cert : constant := 4096;   --  largest single cert in a chain
   Max_Cert_Chain : constant := 6;      --  leaf + up to 5 intermediates

   type Cert_Holder is record
      Len  : Natural range 0 .. Max_Chain_Cert := 0;
      Data : Byte_Buffer (1 .. Max_Chain_Cert) := (others => 0);
   end record;
   type Cert_Array is array (1 .. Max_Cert_Chain) of Cert_Holder;

   --  Verify a certificate chain Certs (1) = leaf .. Certs (Count) = topmost
   --  received cert: every link's signature verifies under the next cert's key,
   --  and the topmost is signed by the trust Anchor.  Returns the leaf's public
   --  key (for CertificateVerify) and Valid = True only if every link checks.
   --  This validates the signature chain to the anchor; RFC 5280 naming /
   --  validity / basicConstraints are not (yet) enforced here.
   procedure Verify_Chain
     (Certs    : Cert_Array;
      Count    : Natural;
      Anchor   : Public_Key;
      Leaf_Key : out Public_Key;
      Valid    : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre => Count in 1 .. Max_Cert_Chain;

   --  CertificateVerify (§4.4.3).  Server_Context selects the context string
   --  ("TLS 1.3, server CertificateVerify" vs "...client...").  The signed
   --  content is 64 octets of 0x20 || context || 0x00 || Transcript-Hash.
   procedure Sign_Cert_Verify
     (Server_Context  : Boolean;
      Seed            : Ed_Seed;
      Transcript_Hash : Hash_Output;
      Sig             : out Ed_Sig)
     with Global => null, Always_Terminates => True;

   function Verify_Cert_Verify
     (Server_Context  : Boolean;
      Pub             : Ed_Public;
      Transcript_Hash : Hash_Output;
      Sig             : Ed_Sig) return Boolean
     with Global => null;

   --  Generalized CertificateVerify check: verify the peer's handshake
   --  signature (raw bytes Sig, length scheme-dependent) over the §4.4.3
   --  content under Key, dispatching on the negotiated Scheme (ed25519 /
   --  ecdsa_secp256r1_sha256 / rsa_pss_rsae_sha256).  Returns False on any
   --  scheme/key-kind mismatch or wrong-length input.
   function Verify_Handshake_Sig
     (Server_Context  : Boolean;
      Key             : Public_Key;
      Scheme          : U16;
      Transcript_Hash : Hash_Output;
      Sig             : Byte_Buffer) return Boolean
     with Global => null,
          Pre => Sig'First = 1 and then Sig'Last in 0 .. 1024;

   --  Finished verify_data (§4.4.4) = HMAC(finished_key, Transcript-Hash).
   procedure Compute_Finished
     (Finished_Key    : Hash_Output;
      Transcript_Hash : Hash_Output;
      Verify_Data     : out Hash_Output)
     with Global => null, Always_Terminates => True;

end SPARK.Network.TLS.Auth;

--  IKEv2.Crypto — the IKE key schedule and the AEAD/DH/signature operations,
--  implemented as a thin SPARK layer over the (independently proven) crypto
--  library.  No protocol framing here; that is the state machine's job.
--
--  Suite: PRF = HMAC-SHA-256 (RFC 4868), ENCR = AES-256-GCM-16 (RFC 5282),
--  DH = X25519 / group 31 (RFC 8031), AUTH signatures = Ed25519 (RFC 8420).
--
--  References: RFC 7296 §2.13 (prf+), §2.14 (SKEYSEED, SK_*), §2.15 (AUTH
--  signed octets); RFC 5282 §4–§7 (GCM nonce, AAD, SK_e salt).

with IKEv2.Types; use IKEv2.Types;

package IKEv2.Crypto
  with SPARK_Mode => On
is
   PRF_Len       : constant := 32;   --  HMAC-SHA-256 output / preferred key
   Enc_Key_Len   : constant := 32;   --  AES-256 key
   Salt_Len      : constant := 4;    --  GCM implicit salt (RFC 5282 §7.1)
   SK_E_Len      : constant := Enc_Key_Len + Salt_Len;   --  36
   GCM_IV_Len    : constant := 8;    --  explicit IV in the Encrypted payload
   GCM_Nonce_Len : constant := 12;   --  salt(4) | IV(8)
   ICV_Len       : constant := 16;   --  AES-GCM-16 tag
   DH_Len        : constant := 32;   --  X25519 public value / shared secret
   --  ML-KEM-768 (FIPS 203) sizes, used as the post-quantum additional KE.
   ML_KEM_EK_Len : constant := 1184; --  encapsulation (public) key
   ML_KEM_DK_Len : constant := 2400; --  decapsulation (secret) key
   ML_KEM_CT_Len : constant := 1088; --  ciphertext
   KEM_SS_Len    : constant := 32;   --  KEM shared secret
   Sig_Len       : constant := 64;   --  Ed25519 signature
   Seed_Len      : constant := 32;   --  Ed25519 private seed
   Pub_Len       : constant := 32;   --  Ed25519 public key

   --  IKE SA keys (no SK_ai/SK_ar: AES-GCM is an AEAD, RFC 5282).
   type Key_Schedule is record
      SK_d  : Byte_Buffer (1 .. PRF_Len)  := (others => 0);
      SK_ei : Byte_Buffer (1 .. SK_E_Len) := (others => 0);
      SK_er : Byte_Buffer (1 .. SK_E_Len) := (others => 0);
      SK_pi : Byte_Buffer (1 .. PRF_Len)  := (others => 0);
      SK_pr : Byte_Buffer (1 .. PRF_Len)  := (others => 0);
   end record;

   --  Upper bounds keep prf/prf+ inputs provably within the crypto-lib
   --  preconditions.  Nonces are 16..256 octets (RFC 7296 §3.9).
   Max_Nonce : constant := 256;
   Max_Seed  : constant := 2 * Max_Nonce + 2 * SPI_Size;   --  Ni|Nr|SPIi|SPIr

   ----------------------------------------------------------------------------
   --  PRF and key derivation
   ----------------------------------------------------------------------------

   --  PRF = HMAC-SHA-256 (RFC 4868).  Mac is the 32-octet output.  Data is
   --  bounded generously (RFC 9242 IntAuth folds a message header prefix and
   --  the intermediate plaintext together).
   procedure PRF (Key, Data : Byte_Buffer; Mac : out Byte_Buffer)
     with Pre => Key'Length in 1 .. 4096
                 and then Data'Length in 1 .. 2 ** 16
                 and then Mac'Length = PRF_Len;

   --  prf+ key expansion (RFC 7296 §2.13): fills Out_Bytes with as many octets
   --  as requested (at most 255 PRF blocks).
   procedure PRF_Plus (Key, Seed : Byte_Buffer; Out_Bytes : out Byte_Buffer)
     with Pre => Key'Length in 1 .. 4096
                 and then Seed'Length in 1 .. Max_Seed
                 and then Out_Bytes'Length in 1 .. 255 * PRF_Len
                 and then Out_Bytes'First = 1;

   --  SKEYSEED and the IKE SA keys (RFC 7296 §2.14).
   procedure Derive_Keys
     (Ni, Nr, Shared : Byte_Buffer; SPIi, SPIr : SPI; KS : out Key_Schedule)
     with Pre => Ni'Length in 16 .. Max_Nonce
                 and then Nr'Length in 16 .. Max_Nonce
                 and then Shared'Length = DH_Len;

   --  Re-key after an additional (post-quantum) key exchange (RFC 9370 §2.2.2):
   --     SKEYSEED(n) = prf(SK_d(n-1), SK(n) | Ni | Nr)
   --     {SK_d | SK_ei | SK_er | SK_pi | SK_pr} = prf+(SKEYSEED(n), Ni|Nr|SPIi|SPIr)
   procedure Update_Keys
     (Old_SK_d, SK_New, Ni, Nr : Byte_Buffer; SPIi, SPIr : SPI;
      KS : out Key_Schedule)
     with Pre => Old_SK_d'Length = PRF_Len
                 and then SK_New'Length = KEM_SS_Len
                 and then Ni'Length in 16 .. Max_Nonce
                 and then Nr'Length in 16 .. Max_Nonce;

   --  CHILD SA keying material for AES-GCM ESP (RFC 7296 §2.17):
   --     KEYMAT = prf+(SK_d, Ni | Nr)
   --  taken as the initiator's then the responder's 36-octet AES-256-GCM
   --  key-plus-salt (no separate integrity key for an AEAD cipher).
   procedure Derive_Child_Keys
     (SK_d, Ni, Nr : Byte_Buffer; ESP_SK_I, ESP_SK_R : out Byte_Buffer)
     with Pre => SK_d'Length = PRF_Len
                 and then Ni'Length in 16 .. Max_Nonce
                 and then Nr'Length in 16 .. Max_Nonce
                 and then ESP_SK_I'Length = SK_E_Len
                 and then ESP_SK_R'Length = SK_E_Len;

   ----------------------------------------------------------------------------
   --  AEAD (AES-256-GCM-16, RFC 5282)
   ----------------------------------------------------------------------------

   --  SK_E is the 36-octet keying material (32 key | 4 salt).  The 8-octet IV
   --  is explicit in the packet; the GCM nonce is salt | IV.
   procedure AEAD_Encrypt
     (SK_E, IV, AAD, Plain : Byte_Buffer;
      Cipher : out Byte_Buffer; Tag : out Byte_Buffer)
     with Pre => SK_E'Length = SK_E_Len
                 and then IV'Length = GCM_IV_Len
                 and then AAD'Length <= 2 ** 16
                 and then Plain'Length in 1 .. 2 ** 16
                 and then Cipher'Length = Plain'Length
                 and then Tag'Length = ICV_Len;

   procedure AEAD_Decrypt
     (SK_E, IV, AAD, Cipher, Tag : Byte_Buffer;
      Plain : out Byte_Buffer; Valid : out Boolean)
     with Pre => SK_E'Length = SK_E_Len
                 and then IV'Length = GCM_IV_Len
                 and then AAD'Length <= 2 ** 16
                 and then Cipher'Length in 1 .. 2 ** 16
                 and then Tag'Length = ICV_Len
                 and then Plain'Length = Cipher'Length;

   ----------------------------------------------------------------------------
   --  Diffie-Hellman (X25519, RFC 8031) and randomness
   ----------------------------------------------------------------------------

   procedure DH_Keypair (Priv : out Byte_Buffer; Pub : out Byte_Buffer)
     with Pre => Priv'Length = DH_Len and then Pub'Length = DH_Len;

   procedure DH_Shared (Priv, Peer_Pub : Byte_Buffer; Shared : out Byte_Buffer)
     with Pre => Priv'Length = DH_Len and then Peer_Pub'Length = DH_Len
                 and then Shared'Length = DH_Len;

   procedure Gen_Random (Out_Bytes : out Byte_Buffer);

   ----------------------------------------------------------------------------
   --  ML-KEM-768 post-quantum KEM (FIPS 203), used as an additional KE
   --  (RFC 9370): initiator sends EK, responder Encaps -> CT + shared secret,
   --  initiator Decaps (DK, CT) -> the same shared secret.
   ----------------------------------------------------------------------------

   --  Ok is False only if the linked ML-KEM library's sizes ever disagree with
   --  our constants (impossible for ML-KEM-768, but checked so the buffer
   --  conversions are provable without a pragma Assume).
   procedure KEM_Keypair
     (EK : out Byte_Buffer; DK : out Byte_Buffer; Ok : out Boolean)
     with Pre => EK'Length = ML_KEM_EK_Len and then DK'Length = ML_KEM_DK_Len;

   procedure KEM_Encaps
     (EK : Byte_Buffer; SS : out Byte_Buffer; CT : out Byte_Buffer;
      Ok : out Boolean)
     with Pre => EK'Length = ML_KEM_EK_Len
                 and then SS'Length = KEM_SS_Len
                 and then CT'Length = ML_KEM_CT_Len;

   procedure KEM_Decaps
     (DK, CT : Byte_Buffer; SS : out Byte_Buffer; Ok : out Boolean)
     with Pre => DK'Length = ML_KEM_DK_Len
                 and then CT'Length = ML_KEM_CT_Len
                 and then SS'Length = KEM_SS_Len;

   ----------------------------------------------------------------------------
   --  Ed25519 signatures (RFC 8420)
   ----------------------------------------------------------------------------

   procedure Sign (Seed, Msg : Byte_Buffer; Sig : out Byte_Buffer)
     with Pre => Seed'Length = Seed_Len
                 and then Msg'Length <= 2 ** 16
                 and then Sig'Length = Sig_Len;

   function Verify (Pub, Msg, Sig : Byte_Buffer) return Boolean
     with Pre => Pub'Length = Pub_Len
                 and then Msg'Length <= 2 ** 16
                 and then Sig'Length = Sig_Len;

   --  Derive an Ed25519 public key from its seed (for self-test / config).
   procedure Public_From_Seed (Seed : Byte_Buffer; Pub : out Byte_Buffer)
     with Pre => Seed'Length = Seed_Len and then Pub'Length = Pub_Len;

end IKEv2.Crypto;

--  XMSS stateful hash-based signatures (RFC 8391), SHA-256 (n = 32, w = 16)
--  single-tree parameter sets — the SHA-256 subset NIST SP 800-208 approves.
--  Built on the verified SPARK.Crypto.SHA2.SHA256; proved free of run-time
--  errors.  Key generation uses the SP 800-208 approved PRF_keygen.
--
--  Statefulness (the advancing leaf index) is held in memory; the SP 800-208
--  hardware-state-maintenance recommendation is intentionally out of scope.
--
--  Validation: RFC 8391 publishes no embedded KATs, and XMSS verification is
--  independent of the (SP 800-208) key-generation PRF, so this implementation
--  is checked by keygen->sign->verify round-trips, tamper / wrong-message
--  rejection, and determinism (a fixed seed yields a fixed root), following the
--  RFC 8391 / SP 800-208 hash inputs and ADRS layout exactly.

with Interfaces;

package SPARK.Crypto.XMSS
  with SPARK_Mode => On
is
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   N    : constant := 32;     --  SHA-256 output
   W    : constant := 16;     --  Winternitz parameter
   Len1 : constant := 64;     --  ceil(8n / lg w)
   Len2 : constant := 3;      --  checksum digits
   Len  : constant := Len1 + Len2;   --  67

   --  Approved SHA-256 single-tree parameter sets (RFC 8391 §B.1: OIDs 1/2/3).
   type Parameter_Set is
     (XMSS_SHA2_10_256, XMSS_SHA2_16_256, XMSS_SHA2_20_256);

   function Tree_Height (P : Parameter_Set) return Positive is
     (case P is when XMSS_SHA2_10_256 => 10,
                when XMSS_SHA2_16_256 => 16,
                when XMSS_SHA2_20_256 => 20);

   --  Public key = OID(4) || root(n) || SEED(n).
   XMSS_Public_Key_Length : constant := 4 + N + N;   --  68

   --  Signature = idx(4) || r(n) || WOTS+ sig(len*n) || auth(h*n).
   function XMSS_Signature_Length (P : Parameter_Set) return Positive is
     (4 + N + Len * N + Tree_Height (P) * N);

   Max_Message : constant := 2 ** 16;

   --  In-memory private key: the three seeds, the public root, the parameter
   --  set and the next unused leaf index.
   type Private_Key is record
      Param   : Parameter_Set;
      SK_Seed : Byte_Array (1 .. N);   --  secret, derives the WOTS+ keys
      SK_PRF  : Byte_Array (1 .. N);   --  secret, randomizes the message hash
      Pub_Seed: Byte_Array (1 .. N);   --  public bitmask/key seed
      Root    : Byte_Array (1 .. N);   --  public Merkle root
      Idx     : Interfaces.Unsigned_32;
   end record;

   --  Deterministic key generation from the three n-byte seeds (caller supplies
   --  entropy).  Builds the Merkle root; the key starts at leaf index 0.
   procedure KeyGen
     (P : Parameter_Set; SK_Seed, SK_PRF, Pub_Seed : Byte_Array;
      SK : out Private_Key; Public_Key : out Byte_Array)
     with Global => null,
          Pre => SK_Seed'Length = N and then SK_PRF'Length = N
                 and then Pub_Seed'Length = N
                 and then Public_Key'Length = XMSS_Public_Key_Length;

   --  Sign Message, advancing the leaf index.  Ok is False when the key is
   --  exhausted (idx = 2**h); Signature must be sized XMSS_Signature_Length.
   procedure Sign
     (SK : in out Private_Key; Message : Byte_Array;
      Signature : out Byte_Array; Ok : out Boolean)
     with Global => null,
          Pre => Message'Length <= Max_Message
                 and then Signature'Length = XMSS_Signature_Length (SK.Param);

   --  Verify a signature against an XMSS public key.  Malformed or non-matching
   --  data yields False (never an exception).
   function Verify
     (Public_Key : Byte_Array; Message : Byte_Array; Signature : Byte_Array)
      return Boolean
     with Global => null,
          Pre => Public_Key'Length = XMSS_Public_Key_Length
                 and then Message'Length <= Max_Message
                 and then Signature'Length <= 2 ** 20;

   --------------------------------------------------------------------------
   --  XMSS^MT (multi-tree, RFC 8391 §4.2): a d-layer hypertree of total height
   --  h; each layer is an XMSS tree of height h/d.  SHA-256 approved sets.
   --------------------------------------------------------------------------

   type MT_Parameter_Set is
     (XMSSMT_SHA2_20_2_256, XMSSMT_SHA2_20_4_256,
      XMSSMT_SHA2_40_2_256, XMSSMT_SHA2_40_4_256, XMSSMT_SHA2_40_8_256,
      XMSSMT_SHA2_60_3_256, XMSSMT_SHA2_60_6_256, XMSSMT_SHA2_60_12_256);

   function MT_Total_Height (P : MT_Parameter_Set) return Positive is
     (case P is
        when XMSSMT_SHA2_20_2_256 | XMSSMT_SHA2_20_4_256 => 20,
        when XMSSMT_SHA2_40_2_256 | XMSSMT_SHA2_40_4_256
           | XMSSMT_SHA2_40_8_256 => 40,
        when others => 60);

   function MT_Layers (P : MT_Parameter_Set) return Positive is
     (case P is
        when XMSSMT_SHA2_20_2_256 | XMSSMT_SHA2_40_2_256 => 2,
        when XMSSMT_SHA2_20_4_256 | XMSSMT_SHA2_40_4_256 => 4,
        when XMSSMT_SHA2_40_8_256 => 8,
        when XMSSMT_SHA2_60_3_256 => 3,
        when XMSSMT_SHA2_60_6_256 => 6,
        when XMSSMT_SHA2_60_12_256 => 12);

   function MT_Sub_Height (P : MT_Parameter_Set) return Positive is
     (MT_Total_Height (P) / MT_Layers (P));

   function MT_Idx_Bytes (P : MT_Parameter_Set) return Positive is
     ((MT_Total_Height (P) + 7) / 8);

   MT_Public_Key_Length : constant := 4 + N + N;   --  68

   function MT_Signature_Length (P : MT_Parameter_Set) return Positive is
     (MT_Idx_Bytes (P) + N + MT_Layers (P) * (Len * N + MT_Sub_Height (P) * N));

   type MT_Private_Key is record
      Param    : MT_Parameter_Set;
      SK_Seed  : Byte_Array (1 .. N);
      SK_PRF   : Byte_Array (1 .. N);
      Pub_Seed : Byte_Array (1 .. N);
      Root     : Byte_Array (1 .. N);
      Idx      : Interfaces.Unsigned_64;
   end record;

   procedure MT_KeyGen
     (P : MT_Parameter_Set; SK_Seed, SK_PRF, Pub_Seed : Byte_Array;
      SK : out MT_Private_Key; Public_Key : out Byte_Array)
     with Global => null,
          Pre => SK_Seed'Length = N and then SK_PRF'Length = N
                 and then Pub_Seed'Length = N
                 and then Public_Key'Length = MT_Public_Key_Length;

   procedure MT_Sign
     (SK : in out MT_Private_Key; Message : Byte_Array;
      Signature : out Byte_Array; Ok : out Boolean)
     with Global => null,
          Pre => Message'Length <= Max_Message
                 and then Signature'Length = MT_Signature_Length (SK.Param);

   function MT_Verify
     (Public_Key : Byte_Array; Message : Byte_Array; Signature : Byte_Array)
      return Boolean
     with Global => null,
          Pre => Public_Key'Length = MT_Public_Key_Length
                 and then Message'Length <= Max_Message
                 and then Signature'Length <= 2 ** 20;

end SPARK.Crypto.XMSS;

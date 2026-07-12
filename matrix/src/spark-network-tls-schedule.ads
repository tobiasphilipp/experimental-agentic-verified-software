--  SPARK.Network.TLS.Schedule — the TLS 1.3 key schedule (RFC 8446 §7).
--
--  The procedures below mirror the §7.1 "key schedule" diagram node for node,
--  so a reviewer can read the RFC box and find the corresponding routine.  All
--  derivations are built on SPARK.Network.TLS.HKDF (RFC 5869); byte-exact
--  correctness is pinned by the RFC 8448 known-answer tests.
--
--      RFC 8446 §7.1 ladder, with no PSK and no early-data (our scope):
--
--        0 -> HKDF-Extract = Early Secret                  Early_Secret
--             Derive-Secret(., "derived", "")
--        (EC)DHE -> HKDF-Extract = Handshake Secret        Handshake_Secret
--             Derive-Secret(., "c hs traffic", CH..SH)     Client_HS_Traffic
--             Derive-Secret(., "s hs traffic", CH..SH)     Server_HS_Traffic
--             Derive-Secret(., "derived", "")
--        0 -> HKDF-Extract = Master Secret                 Master_Secret
--             Derive-Secret(., "c ap traffic", CH..SF)     Client_AP_Traffic
--             Derive-Secret(., "s ap traffic", CH..SF)     Server_AP_Traffic
--
--      §7.3 traffic-key calculation, §4.4.4 finished key, §7.2 key update.

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

package SPARK.Network.TLS.Schedule
  with SPARK_Mode => On
is
   --  Longest Label we form ("tls13 " is prepended; total must be <= 255).
   Max_Label : constant := 249;

   --  HKDF-Expand-Label (RFC 8446 §7.1):
   --    HKDF-Expand(Secret, HkdfLabel, Length) where HkdfLabel is
   --      struct { uint16 length; opaque label<7..255> = "tls13 "+Label;
   --               opaque context<0..255> = Context; }
   procedure Expand_Label
     (Secret  : Hash_Output;
      Label   : String;
      Context : Byte_Buffer;
      OKM     : out Byte_Buffer)
     with Global => null, Always_Terminates => True,
          Pre => Label'Length in 1 .. Max_Label
                 and then Context'Length <= 255
                 and then OKM'First = 1
                 and then OKM'Length in 1 .. 255 * Hash_Len;

   --  Derive-Secret(Secret, Label, Messages) (RFC 8446 §7.1) =
   --    HKDF-Expand-Label(Secret, Label, Transcript-Hash(Messages), Hash.length).
   --  Messages_Hash is the already-computed Transcript-Hash.
   procedure Derive_Secret
     (Secret        : Hash_Output;
      Label         : String;
      Messages_Hash : Hash_Output;
      Out_Secret    : out Hash_Output)
     with Global => null, Always_Terminates => True,
          Pre => Label'Length in 1 .. Max_Label;

   --  Transcript-Hash of the empty message sequence = SHA-256("") — the
   --  Context used by the two Derive-Secret(., "derived", "") steps.
   procedure Empty_Hash (Digest : out Hash_Output)
     with Global => null, Always_Terminates => True;

   ---------------------------------------------------------------------------
   --  §7.1 secret ladder
   ---------------------------------------------------------------------------

   --  Early Secret = HKDF-Extract(0, 0)  (no PSK).
   procedure Early_Secret (Secret : out Hash_Output)
     with Global => null, Always_Terminates => True;

   --  Handshake Secret = HKDF-Extract(Derive-Secret(Early,"derived",""), ECDHE).
   procedure Handshake_Secret
     (Early : Hash_Output; ECDHE : Byte_Buffer; Secret : out Hash_Output)
     with Global => null, Always_Terminates => True,
          Pre => ECDHE'Length in 1 .. 256;

   --  Master Secret = HKDF-Extract(Derive-Secret(HS,"derived",""), 0).
   procedure Master_Secret
     (Handshake : Hash_Output; Secret : out Hash_Output)
     with Global => null, Always_Terminates => True;

   --  Traffic secrets (§7.1).  TH is the relevant transcript hash:
   --    *_hs_traffic: Transcript-Hash(ClientHello..ServerHello)
   --    *_ap_traffic: Transcript-Hash(ClientHello..server Finished)
   procedure Client_HS_Traffic
     (Handshake : Hash_Output; TH : Hash_Output; Secret : out Hash_Output)
     with Global => null, Always_Terminates => True;
   procedure Server_HS_Traffic
     (Handshake : Hash_Output; TH : Hash_Output; Secret : out Hash_Output)
     with Global => null, Always_Terminates => True;
   procedure Client_AP_Traffic
     (Master : Hash_Output; TH : Hash_Output; Secret : out Hash_Output)
     with Global => null, Always_Terminates => True;
   procedure Server_AP_Traffic
     (Master : Hash_Output; TH : Hash_Output; Secret : out Hash_Output)
     with Global => null, Always_Terminates => True;

   ---------------------------------------------------------------------------
   --  §7.3 traffic keys, §4.4.4 finished key, §7.2 key update
   ---------------------------------------------------------------------------

   --  write_key = Expand-Label(Secret,"key","",16);
   --  write_iv  = Expand-Label(Secret,"iv","",12).
   procedure Traffic_Key_IV
     (Secret : Hash_Output; Key : out AEAD_Key; IV : out AEAD_IV)
     with Global => null, Always_Terminates => True;

   --  finished_key = Expand-Label(BaseKey,"finished","",Hash.length) (§4.4.4).
   procedure Finished_Key (Base : Hash_Output; FK : out Hash_Output)
     with Global => null, Always_Terminates => True;

   --  application_traffic_secret_(N+1) =
   --    Expand-Label(secret_N,"traffic upd","",Hash.length) (§7.2).
   procedure Next_Traffic_Secret
     (Secret : Hash_Output; Next : out Hash_Output)
     with Global => null, Always_Terminates => True;

end SPARK.Network.TLS.Schedule;

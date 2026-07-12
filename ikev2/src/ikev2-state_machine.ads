--  IKEv2.State_Machine — the complete IKE_SA_INIT + IKE_AUTH handshake, for
--  both the initiator and responder roles, with Ed25519 signature auth.
--
--  This is the pure-SPARK core the IO shell drives: every entry point takes an
--  inbound datagram (where applicable) and a caller-supplied scratch output
--  buffer, and reports a new outbound datagram plus Success / Done flags.  It
--  performs no IO and never raises.  Randomness comes from the crypto library
--  (Global => null), so even nonce and key generation stay inside SPARK.
--
--  Handshake only: the negotiated CHILD SA is agreed but not installed.
--  References: RFC 7296 §1.2 (the two exchanges), §2.14–§2.15 (keys, AUTH).

with IKEv2.Types;  use IKEv2.Types;
with IKEv2.Crypto;

package IKEv2.State_Machine
  with SPARK_Mode => On
is
   type Role_Type is (Initiator, Responder);

   Max_Cert       : constant := 1024;   --  our certificate (Ed25519 X.509)
   Max_ID         : constant := 256;    --  our identification data
   Max_Stored_Msg : constant := 4096;   --  a saved IKE_SA_INIT message

   subtype Cert_Length is Natural range 0 .. Max_Cert;
   subtype ID_Length   is Natural range 0 .. Max_ID;
   subtype Stored_Len  is Natural range 0 .. Max_Stored_Msg;

   --  Static per-peer configuration (loaded by the IO shell from files).
   type Config is record
      Role        : Role_Type := Initiator;
      Seed        : Byte_Buffer (1 .. Crypto.Seed_Len) := (others => 0);
      Cert        : Byte_Buffer (1 .. Max_Cert) := (others => 0);
      Cert_Len    : Cert_Length := 0;
      CA_Pub      : Byte_Buffer (1 .. Crypto.Pub_Len) := (others => 0);
      ID_Kind     : Octet := ID_FQDN;
      ID_Data     : Byte_Buffer (1 .. Max_ID) := (others => 0);
      ID_Len      : ID_Length := 0;
      --  Request a post-quantum additional key exchange (ML-KEM-768) via an
      --  IKE_INTERMEDIATE exchange (RFC 9370 / RFC 9242).  Used only if the
      --  peer also supports it.
      Use_PQ      : Boolean := False;
      --  Gateway policy: the subnets this node (TS_Local) and the peer
      --  (TS_Remote) protect.  Defaults to "any" (0.0.0.0/0).
      TS_Local    : Traffic_Selector := TS_Any;
      TS_Remote   : Traffic_Selector := TS_Any;
   end record;

   type Phase_Type is
     (Start_State,        --  fresh
      Init_Sent,          --  initiator: IKE_SA_INIT request sent
      Inter_Sent,         --  initiator: IKE_INTERMEDIATE request sent (PQ)
      Init_Received,      --  responder: IKE_SA_INIT handled, awaiting IKE_AUTH
      Inter_Wait,         --  responder: awaiting IKE_INTERMEDIATE request (PQ)
      Auth_Sent,          --  initiator: IKE_AUTH request sent
      Established,         --  handshake complete
      Failed);

   type Stored_Msg is record
      Data : Byte_Buffer (1 .. Max_Stored_Msg) := (others => 0);
      Len  : Stored_Len := 0;
   end record;

   --  The full session state retained between messages.
   type Session is record
      Cfg        : Config;
      Phase      : Phase_Type := Start_State;
      SPIi       : SPI := (others => 0);
      SPIr       : SPI := (others => 0);
      DH_Priv    : Byte_Buffer (1 .. Crypto.DH_Len) := (others => 0);
      DH_Pub     : Byte_Buffer (1 .. Crypto.DH_Len) := (others => 0);
      Peer_DH    : Byte_Buffer (1 .. Crypto.DH_Len) := (others => 0);
      My_Nonce   : Byte_Buffer (1 .. 32) := (others => 0);
      Peer_Nonce : Byte_Buffer (1 .. Crypto.Max_Nonce) := (others => 0);
      Peer_Nonce_Len : Natural range 0 .. Crypto.Max_Nonce := 0;
      Keys       : Crypto.Key_Schedule;
      My_Msg     : Stored_Msg;   --  the IKE_SA_INIT message we sent
      Peer_Msg   : Stored_Msg;   --  the IKE_SA_INIT message we received
      IV_Counter : U32 := 0;
      --  Post-quantum (RFC 9370 / RFC 9242) state.
      PQ_Active        : Boolean := False;   --  ML-KEM additional KE negotiated
      Peer_Supports_Inter : Boolean := False;
      KEM_DK           : Byte_Buffer (1 .. Crypto.ML_KEM_DK_Len) := (others => 0);
      Have_Inter       : Boolean := False;   --  an IKE_INTERMEDIATE took place
      IntAuth_I        : Byte_Buffer (1 .. 32) := (others => 0);  --  RFC 9242
      IntAuth_R        : Byte_Buffer (1 .. 32) := (others => 0);
      --  Negotiated CHILD SA traffic selectors (after narrowing).
      Neg_TSi          : Traffic_Selector := TS_Any;
      Neg_TSr          : Traffic_Selector := TS_Any;
      --  Installed CHILD SA (RFC 7296 §2.17): our inbound ESP SPI, the peer's
      --  inbound (our outbound) ESP SPI, and the two directional AES-GCM keys
      --  (initiator->responder = ESP_SK_I, responder->initiator = ESP_SK_R).
      Child_SPI_In  : Byte_Buffer (1 .. 4) := (others => 0);
      Child_SPI_Out : Byte_Buffer (1 .. 4) := (others => 0);
      ESP_SK_I      : Byte_Buffer (1 .. Crypto.SK_E_Len) := (others => 0);
      ESP_SK_R      : Byte_Buffer (1 .. Crypto.SK_E_Len) := (others => 0);
      Child_Ready   : Boolean := False;
      --  Post-handshake lifecycle (INFORMATIONAL exchange, RFC 7296 §1.4):
      --  Next_MID is the Message ID for the next request we originate; once a
      --  peer (or we) sends a DELETE the SA is torn down (Peer_Closed).
      Next_MID    : U32 := 0;
      Peer_Closed : Boolean := False;
      --  In-flight CHILD-SA rekey (CREATE_CHILD_SA, RFC 7296 §2.8): the new
      --  inbound SPI and nonce we proposed, awaiting the peer's response.
      Rekey_Active : Boolean := False;
      Rekey_Ni     : Byte_Buffer (1 .. 32) := (others => 0);
      Rekey_SPI_In : Byte_Buffer (1 .. 4)  := (others => 0);
   end record;

   --  CHILD SA parameters the IO data plane needs, oriented for *this* node:
   --  Send_SPI/Send_Key protect outbound packets, Recv_SPI/Recv_Key the inbound
   --  ones; TSi/TSr are the negotiated selectors.
   type Child_SA_Params is record
      Ready    : Boolean := False;
      Send_SPI : Byte_Buffer (1 .. 4) := (others => 0);
      Recv_SPI : Byte_Buffer (1 .. 4) := (others => 0);
      Send_Key : Byte_Buffer (1 .. Crypto.SK_E_Len) := (others => 0);
      Recv_Key : Byte_Buffer (1 .. Crypto.SK_E_Len) := (others => 0);
      TSi      : Traffic_Selector := TS_Any;
      TSr      : Traffic_Selector := TS_Any;
   end record;

   function Child_SA (S : Session) return Child_SA_Params;

   ----------------------------------------------------------------------------
   --  Post-handshake lifecycle: the INFORMATIONAL exchange (RFC 7296 §1.4).
   --  Only valid once Is_Established (S).
   ----------------------------------------------------------------------------

   --  Build an empty INFORMATIONAL request: a dead-peer-detection liveness
   --  probe (RFC 7296 §2.4).  The peer answers with an empty response.
   procedure Build_DPD
     (S : in out Session; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message;

   --  Build an INFORMATIONAL request carrying a DELETE payload for the IKE SA
   --  (RFC 7296 §3.11): tells the peer to tear the SA down.
   procedure Build_Delete
     (S : in out Session; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message;

   --  Handle an inbound INFORMATIONAL request and build its response.  When the
   --  request carried a DELETE, Got_Delete is set and the session is marked
   --  closed (Is_Closing); the response is still produced so the peer sees the
   --  acknowledgement before teardown.
   procedure Handle_Informational
     (S : in out Session; In_Buf : Byte_Buffer;
      Out_Buf : in out Byte_Buffer; Out_Len : out Message_Length;
      Got_Delete : out Boolean; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (In_Buf)
                 and then Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message;

   function Is_Closing (S : Session) return Boolean is (S.Peer_Closed);

   ----------------------------------------------------------------------------
   --  CHILD-SA rekey: CREATE_CHILD_SA without PFS (RFC 7296 §2.8 / §2.17).
   --  Fresh nonces and SPIs replace the CHILD SA keys (KEYMAT is re-derived
   --  from the unchanged SK_d).  Rekey is driven by the original IKE initiator.
   ----------------------------------------------------------------------------

   --  Initiator: build a CREATE_CHILD_SA request for a new CHILD SA.
   procedure Build_Rekey_Child
     (S : in out Session; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message;

   --  Responder: handle a CREATE_CHILD_SA request, install the new CHILD SA,
   --  and build the response.
   procedure Handle_Rekey_Child
     (S : in out Session; In_Buf : Byte_Buffer;
      Out_Buf : in out Byte_Buffer; Out_Len : out Message_Length;
      Ok : out Boolean)
     with Pre => Valid_Message_Buffer (In_Buf)
                 and then Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message;

   --  Initiator: handle the CREATE_CHILD_SA response and install the new
   --  CHILD SA, completing the rekey.
   procedure Recv_Rekey_Child_Resp
     (S : in out Session; In_Buf : Byte_Buffer; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (In_Buf);

   --  Initialise a session from configuration.
   procedure Init (S : out Session; Cfg : Config);

   --  Initiator only: produce the IKE_SA_INIT request.  For a responder this
   --  is a no-op (Out_Len = 0); the responder waits for the first message.
   procedure Start
     (S : in out Session; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Success : out Boolean)
     with Pre => Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message;

   --  Handle one inbound datagram, possibly producing a reply.  Done is set
   --  once this side considers the handshake complete; Success is False on any
   --  protocol or cryptographic failure (the session moves to Failed).
   procedure Process
     (S : in out Session; In_Buf : Byte_Buffer;
      Out_Buf : in out Byte_Buffer; Out_Len : out Message_Length;
      Success : out Boolean; Done : out Boolean)
     with Pre => Valid_Message_Buffer (In_Buf)
                 and then Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message;

   function Is_Established (S : Session) return Boolean is
     (S.Phase = Established);

end IKEv2.State_Machine;

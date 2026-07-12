--  IKEv2.Payloads — encoders for the payload *bodies* (everything after the
--  4-octet generic header) this implementation sends, and extractors that read
--  fields from a received payload body span.
--
--  Builders write a body into a caller buffer from index 1 and report its
--  length; the state machine then hands the slice to Message.Add_Payload.
--  Extractors operate in place on the message buffer, addressed by a
--  Message.Payload_Desc whose body span is already known to lie inside the
--  buffer (Message.Body_In_Buf), so no copy and no re-validation is needed.
--
--  Only the single negotiated suite is encoded (RFC 8247 / RFC 5282 / RFC
--  8031): ENCR_AES_GCM_16 keylen 256, PRF_HMAC_SHA2_256, DH group 31 for the
--  IKE SA; ENCR_AES_GCM_16 keylen 256 + ESN=none for the ESP CHILD SA.

with IKEv2.Types;   use IKEv2.Types;
with IKEv2.Wire;    use IKEv2.Wire;
with IKEv2.Message;  use IKEv2.Message;

package IKEv2.Payloads
  with SPARK_Mode => On
is
   --  The DH public value and nonce sizes we use.
   X25519_Len : constant := 32;

   ----------------------------------------------------------------------------
   --  Body builders  (Out_Body filled from index 1; Len = octets written)
   ----------------------------------------------------------------------------

   --  Security Association proposal for the IKE SA (SPI size 0, one proposal).
   --  With_PQ adds an ADDKE1 transform (ML-KEM-768) for a post-quantum
   --  additional key exchange (RFC 9370).
   procedure Build_SA_IKE
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Proposal_Num : Octet; With_PQ : Boolean := False)
     with Pre  => Out_Body'First = 1 and then Out_Body'Last in 1 .. Max_Message,
          Post => Len <= Out_Body'Length;

   --  Security Association proposal for the ESP CHILD SA (SPI size 4).
   procedure Build_SA_ESP
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Proposal_Num : Octet; Child_SPI : Byte_Buffer)
     with Pre  => Out_Body'First = 1 and then Out_Body'Last in 1 .. Max_Message
                  and then Child_SPI'Length = 4,
          Post => Len <= Out_Body'Length;

   --  Key Exchange: group number + reserved + the DH public value.
   procedure Build_KE
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Group : U16; Key_Data : Byte_Buffer)
     with Pre  => Out_Body'First = 1 and then Out_Body'Last in 1 .. Max_Message
                  and then Key_Data'Length <= Max_Message - 4,
          Post => Len <= Out_Body'Length;

   --  Nonce: the random nonce octets verbatim.
   procedure Build_Nonce
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Nonce_Data : Byte_Buffer)
     with Pre  => Out_Body'First = 1 and then Out_Body'Last in 1 .. Max_Message
                  and then Nonce_Data'Length <= Max_Message,
          Post => Len <= Out_Body'Length;

   --  Identification: ID type + 3 reserved octets + identification data.
   procedure Build_ID
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      ID_Type : Octet; ID_Data : Byte_Buffer)
     with Pre  => Out_Body'First = 1 and then Out_Body'Last in 1 .. Max_Message
                  and then ID_Data'Length <= Max_Message - 4,
          Post => Len <= Out_Body'Length;

   --  Certificate: encoding + certificate data.
   procedure Build_Cert
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Encoding : Octet; Cert_Data : Byte_Buffer)
     with Pre  => Out_Body'First = 1 and then Out_Body'Last in 1 .. Max_Message
                  and then Cert_Data'Length <= Max_Message - 1,
          Post => Len <= Out_Body'Length;

   --  Certificate Request: encoding + certification-authority data.
   procedure Build_CertReq
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Encoding : Octet; CA_Data : Byte_Buffer)
     with Pre  => Out_Body'First = 1 and then Out_Body'Last in 1 .. Max_Message
                  and then CA_Data'Length <= Max_Message - 1,
          Post => Len <= Out_Body'Length;

   --  Authentication: method + 3 reserved octets + authentication data.
   procedure Build_Auth
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Method : Octet; Auth_Data : Byte_Buffer)
     with Pre  => Out_Body'First = 1 and then Out_Body'Last in 1 .. Max_Message
                  and then Auth_Data'Length <= Max_Message - 4,
          Post => Len <= Out_Body'Length;

   --  Notify: protocol id + spi size + message type + (no SPI) + data.
   procedure Build_Notify
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Protocol : Octet; Notify_Type : U16; Notify_Data : Byte_Buffer)
     with Pre  => Out_Body'First = 1 and then Out_Body'Last in 1 .. Max_Message
                  and then Notify_Data'Length <= Max_Message - 4,
          Post => Len <= Out_Body'Length;

   --  Traffic Selector payload carrying one IPv4 selector (RFC 7296 §3.13).
   procedure Build_TS
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      TS : Traffic_Selector)
     with Pre  => Out_Body'First = 1 and then Out_Body'Last in 1 .. Max_Message,
          Post => Len <= Out_Body'Length;

   ----------------------------------------------------------------------------
   --  Field extractors  (Buf is the whole message; D locates the body)
   ----------------------------------------------------------------------------

   procedure Get_KE
     (Buf : Byte_Buffer; D : Payload_Desc;
      Group : out U16; Data_First : out Cursor_Pos; Data_Len : out Message_Length;
      Err : out Error_Kind)
     with Pre  => Valid_Message_Buffer (Buf) and then Body_In_Buf (D, Buf),
          Post => (if Err = No_Error then Span_In_Buf (Data_First, Data_Len, Buf));

   procedure Get_Nonce
     (Buf : Byte_Buffer; D : Payload_Desc;
      Data_First : out Cursor_Pos; Data_Len : out Message_Length;
      Err : out Error_Kind)
     with Pre  => Valid_Message_Buffer (Buf) and then Body_In_Buf (D, Buf),
          Post => (if Err = No_Error then Span_In_Buf (Data_First, Data_Len, Buf));

   procedure Get_ID
     (Buf : Byte_Buffer; D : Payload_Desc;
      ID_Type : out Octet; Data_First : out Cursor_Pos;
      Data_Len : out Message_Length; Err : out Error_Kind)
     with Pre  => Valid_Message_Buffer (Buf) and then Body_In_Buf (D, Buf),
          Post => (if Err = No_Error then Span_In_Buf (Data_First, Data_Len, Buf));

   procedure Get_Auth
     (Buf : Byte_Buffer; D : Payload_Desc;
      Method : out Octet; Data_First : out Cursor_Pos;
      Data_Len : out Message_Length; Err : out Error_Kind)
     with Pre  => Valid_Message_Buffer (Buf) and then Body_In_Buf (D, Buf),
          Post => (if Err = No_Error then Span_In_Buf (Data_First, Data_Len, Buf));

   procedure Get_Cert
     (Buf : Byte_Buffer; D : Payload_Desc;
      Encoding : out Octet; Data_First : out Cursor_Pos;
      Data_Len : out Message_Length; Err : out Error_Kind)
     with Pre  => Valid_Message_Buffer (Buf) and then Body_In_Buf (D, Buf),
          Post => (if Err = No_Error then Span_In_Buf (Data_First, Data_Len, Buf));

   --  Parse the first IPv4 traffic selector from a TSi/TSr payload body.
   procedure Get_TS
     (Buf : Byte_Buffer; D : Payload_Desc; TS : out Traffic_Selector;
      Err : out Error_Kind)
     with Pre => Valid_Message_Buffer (Buf) and then Body_In_Buf (D, Buf);

   --  Intersect two selectors (gateway TS narrowing, RFC 7296 §2.9): address
   --  and port ranges overlap; protocol must match or one be "any".  Found is
   --  False if the selectors are disjoint.
   procedure TS_Intersect
     (A, B : Traffic_Selector; Result : out Traffic_Selector;
      Found : out Boolean);

   --  Find a proposal of protocol Want_Proto whose transform set matches our
   --  negotiated suite.  Want_Proto is Proto_IKE or Proto_ESP (the ESP variant
   --  also requires ESN=none).  On success Found is True and Prop_Num holds the
   --  accepted proposal's number.
   --  Has_ADDKE reports whether the accepted proposal also offered an ADDKE1
   --  ML-KEM-768 transform (post-quantum additional key exchange, RFC 9370).
   --  Peer_SPI receives the proposal's 4-octet SPI (ESP CHILD SA); it is left
   --  zero for the IKE proposal (SPI size 0).
   procedure SA_Select
     (Buf : Byte_Buffer; D : Payload_Desc; Want_Proto : Octet;
      Found : out Boolean; Prop_Num : out Octet; Has_ADDKE : out Boolean;
      Peer_SPI : out Byte_Buffer)
     with Pre => Valid_Message_Buffer (Buf) and then Body_In_Buf (D, Buf)
                 and then Peer_SPI'Length = 4 and then Peer_SPI'First = 1;

end IKEv2.Payloads;

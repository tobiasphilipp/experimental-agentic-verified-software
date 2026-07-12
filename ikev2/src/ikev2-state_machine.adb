with IKEv2.Wire;     use IKEv2.Wire;
with IKEv2.Message;  use IKEv2.Message;
with IKEv2.Payloads; use IKEv2.Payloads;
with IKEv2.Cert;
with Interfaces;     use Interfaces;

package body IKEv2.State_Machine
  with SPARK_Mode => On
is
   use type Octet;
   use type U16;
   use type U32;

   Max_Inner : constant := 4096;   --  bound on a plaintext payload chain

   --  Hash list advertised in SIGNATURE_HASH_ALGORITHMS (RFC 7427 §4).  The
   --  "Identity" hash (RFC 8420) is REQUIRED so the peer knows we can verify
   --  its Ed25519 signature; without it strongSwan reports "no common hash
   --  algorithm found to create signature with ED25519 key".
   Sig_Hashes : constant Byte_Buffer (1 .. 8) :=
     (0, Octet (Hash_SHA2_256), 0, Octet (Hash_SHA2_384),
      0, Octet (Hash_SHA2_512), 0, Octet (Hash_Identity));

   ----------------------------------------------------------------------------
   --  Small helpers
   ----------------------------------------------------------------------------

   procedure Save_Msg
     (M : out Stored_Msg; Buf : Byte_Buffer; Len : Message_Length;
      Ok : out Boolean)
     with Pre => Buf'First = 1 and then Len <= Buf'Last
   is
   begin
      M := (Data => (others => 0), Len => 0);
      if Len > Max_Stored_Msg then
         Ok := False;
         return;
      end if;
      if Len >= 1 then
         M.Data (1 .. Len) := Buf (1 .. Len);
      end if;
      M.Len := Len;
      Ok := True;
   end Save_Msg;

   --  Constrained key-accessor result subtypes: a constrained return is built in
   --  the caller's frame, so no secondary stack is used (No_Secondary_Stack /
   --  Muen) -- unlike the unconstrained Byte_Buffer these helpers used to return.
   subtype SK_E_Bytes is Byte_Buffer (1 .. Crypto.SK_E_Len);
   subtype PRF_Bytes  is Byte_Buffer (1 .. Crypto.PRF_Len);

   --  Send-direction AEAD key (RFC 7296 §2.14: initiator uses SK_ei).
   function Send_Key (S : Session) return SK_E_Bytes is
     (if S.Cfg.Role = Initiator then S.Keys.SK_ei else S.Keys.SK_er);

   function Recv_Key (S : Session) return SK_E_Bytes is
     (if S.Cfg.Role = Initiator then S.Keys.SK_er else S.Keys.SK_ei);

   --  prf key for our own AUTH (SK_pi for the initiator) and the peer's.
   function My_SK_p (S : Session) return PRF_Bytes is
     (if S.Cfg.Role = Initiator then S.Keys.SK_pi else S.Keys.SK_pr);

   function Peer_SK_p (S : Session) return PRF_Bytes is
     (if S.Cfg.Role = Initiator then S.Keys.SK_pr else S.Keys.SK_pi);

   ----------------------------------------------------------------------------
   --  Signed octets (RFC 7296 §2.15)
   ----------------------------------------------------------------------------

   --  IKE_AUTH request Message ID: 1 normally, 2 after one IKE_INTERMEDIATE.
   function Auth_MID (S : Session) return Octet is
     (if S.Have_Inter then 2 else 1);

   --  Extra octets folded into the signed blob when an IKE_INTERMEDIATE took
   --  place (RFC 9242 §3.3):  IntAuth_iN | IntAuth_rN | IKE_AUTH_MID(4 octets).
   IntAuth_Extra : constant := 32 + 32 + 4;

   procedure Append_IntAuth
     (S : Session; SO : in out Byte_Buffer; At_Off : Positive)
     with Pre => S.Have_Inter
                 and then At_Off - 1 <= SO'Last
                 and then IntAuth_Extra <= SO'Last - At_Off + 1
                 and then SO'First = 1
   is
   begin
      SO (At_Off .. At_Off + 31)      := S.IntAuth_I;
      SO (At_Off + 32 .. At_Off + 63) := S.IntAuth_R;
      SO (At_Off + 64 .. At_Off + 66) := (others => 0);
      SO (At_Off + 67)                := Auth_MID (S);
   end Append_IntAuth;

   --  Sign our own identity: RealMessage(mine) | Nonce(peer) | prf(SK_p, IDbody)
   --  [ | IntAuth ]  (RFC 7296 §2.15, extended by RFC 9242 §3.3).
   procedure Make_My_Auth
     (S : Session; ID_Body : Byte_Buffer; Sig : out Byte_Buffer)
     with Pre => ID_Body'Length in 1 .. 4096
                 and then ID_Body'First = 1
                 and then S.Peer_Nonce_Len in 16 .. Crypto.Max_Nonce
                 and then Sig'Length = Crypto.Sig_Len
   is
      Mac    : Byte_Buffer (1 .. 32);
      Base   : constant Positive := S.My_Msg.Len + S.Peer_Nonce_Len + 32;
      SO_Len : constant Positive :=
        Base + (if S.Have_Inter then IntAuth_Extra else 0);
      SO     : Byte_Buffer (1 .. SO_Len) := (others => 0);
   begin
      Crypto.PRF (My_SK_p (S), ID_Body, Mac);
      if S.My_Msg.Len >= 1 then
         SO (1 .. S.My_Msg.Len) := S.My_Msg.Data (1 .. S.My_Msg.Len);
      end if;
      SO (S.My_Msg.Len + 1 .. S.My_Msg.Len + S.Peer_Nonce_Len) :=
        S.Peer_Nonce (1 .. S.Peer_Nonce_Len);
      SO (S.My_Msg.Len + S.Peer_Nonce_Len + 1 .. Base) := Mac;
      if S.Have_Inter then
         Append_IntAuth (S, SO, Base + 1);
      end if;
      Crypto.Sign (S.Cfg.Seed, SO, Sig);
   end Make_My_Auth;

   --  Verify the peer's identity signature.
   function Check_Peer_Auth
     (S : Session; ID_Body, Peer_Pub, Sig : Byte_Buffer) return Boolean
     with Pre => ID_Body'Length in 1 .. 4096
                 and then ID_Body'First = 1
                 and then Peer_Pub'Length = Crypto.Pub_Len
                 and then Sig'Length = Crypto.Sig_Len
   is
      Mac    : Byte_Buffer (1 .. 32);
      Base   : constant Positive := S.Peer_Msg.Len + 32 + 32;
      SO_Len : constant Positive :=
        Base + (if S.Have_Inter then IntAuth_Extra else 0);
      SO     : Byte_Buffer (1 .. SO_Len) := (others => 0);
   begin
      Crypto.PRF (Peer_SK_p (S), ID_Body, Mac);
      if S.Peer_Msg.Len >= 1 then
         SO (1 .. S.Peer_Msg.Len) := S.Peer_Msg.Data (1 .. S.Peer_Msg.Len);
      end if;
      SO (S.Peer_Msg.Len + 1 .. S.Peer_Msg.Len + 32) := S.My_Nonce;
      SO (S.Peer_Msg.Len + 32 + 1 .. Base) := Mac;
      if S.Have_Inter then
         Append_IntAuth (S, SO, Base + 1);
      end if;
      return Crypto.Verify (Peer_Pub, SO, Sig);
   end Check_Peer_Auth;

   --  Fold one IKE_INTERMEDIATE message into the IntAuth accumulator
   --  (RFC 9242 §3.3):  IntAuth_[i/r] = prf(SK_p[i/r], A | P), where A is the
   --  message's header+SK-generic-header prefix and P is the inner plaintext.
   --  Is_Request selects the initiator (i / SK_pi) vs responder (r / SK_pr) slot.
   procedure Set_IntAuth
     (S : in out Session; Is_Request : Boolean; A, P : Byte_Buffer)
     with Pre => A'Length = 32 and then A'First = 1
                 and then P'Length in 1 .. Max_Inner and then P'First = 1
   is
      Buf : Byte_Buffer (1 .. A'Length + P'Length) := (others => 0);
      Mac : Byte_Buffer (1 .. 32);
      --  RFC 9242 §3.3.2: for the prf, the IKE Header Length and the SK Payload
      --  Length are "adjusted" to exclude IV/ICV/Padding/Pad-Length, i.e. set to
      --  len(A)+len(P) and len(P)+4 respectively.
      Adj_IKE : constant U32 := U32 (A'Length + P'Length);
      Adj_SK  : constant U16 := U16 (P'Length + Gen_Payload_Hdr);
   begin
      Buf (1 .. A'Length)                       := A;
      Buf (A'Length + 1 .. A'Length + P'Length) := P;
      --  IKE Header Length field (octets 25..28).
      Buf (25) := Octet (Shift_Right (Adj_IKE, 24) and 16#FF#);
      Buf (26) := Octet (Shift_Right (Adj_IKE, 16) and 16#FF#);
      Buf (27) := Octet (Shift_Right (Adj_IKE,  8) and 16#FF#);
      Buf (28) := Octet (Adj_IKE and 16#FF#);
      --  Encrypted (SK) payload Length field (octets 31..32).
      Buf (31) := Octet (Shift_Right (Adj_SK, 8));
      Buf (32) := Octet (Adj_SK and 16#FF#);
      if Is_Request then
         Crypto.PRF (S.Keys.SK_pi, Buf, Mac);
         S.IntAuth_I := Mac;
      else
         Crypto.PRF (S.Keys.SK_pr, Buf, Mac);
         S.IntAuth_R := Mac;
      end if;
   end Set_IntAuth;

   --  True iff a Notify payload of type Want is present (e.g. to detect
   --  INTERMEDIATE_EXCHANGE_SUPPORTED).  Notify body: protocol(1), SPI size(1),
   --  type(2), ...  (RFC 7296 §3.10).
   function Has_Notify
     (Buf : Byte_Buffer; List : Payload_Array; Count : Payload_Count;
      Want : U16) return Boolean
     with Pre => Valid_Message_Buffer (Buf)
                 and then (for all I in 1 .. Count => Body_In_Buf (List (I), Buf))
   is
   begin
      for I in 1 .. Count loop
         if List (I).PType = PL_Notify and then List (I).Body_Len >= 4 then
            declare
               F : constant Cursor_Pos := List (I).Body_First;
               T : constant U16 :=
                 Shift_Left (U16 (Buf (F + 2)), 8) or U16 (Buf (F + 3));
            begin
               if T = Want then
                  return True;
               end if;
            end;
         end if;
      end loop;
      return False;
   end Has_Notify;

   ----------------------------------------------------------------------------
   --  IKE_SA_INIT message construction / parsing
   ----------------------------------------------------------------------------

   procedure Build_SA_Init
     (S : Session; Prop_Num : Octet; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message
   is
      Body_Buf : Byte_Buffer (1 .. 512);
      BL    : Message_Length;
      BOk   : Boolean;
      B     : Builder;
      Flags : constant Octet :=
        (if S.Cfg.Role = Initiator then Flag_Initiator else Flag_Response);
      --  Offer the PQ additional key exchange when we want it (initiator) or
      --  when it was negotiated (responder echoing the choice).
      With_PQ : constant Boolean :=
        (S.Cfg.Role = Initiator and then S.Cfg.Use_PQ)
        or else (S.Cfg.Role = Responder and then S.PQ_Active);
      All_Ok : Boolean := True;
   begin
      Out_Len := 0;
      Ok := False;
      Start_Message (Out_Buf, B, S.SPIi, S.SPIr, Exch_IKE_SA_INIT, Flags, 0);

      Build_SA_IKE (Body_Buf, BL, BOk, Prop_Num, With_PQ);
      All_Ok := All_Ok and BOk;
      Add_Payload (Out_Buf, B, PL_SA, Body_Buf (1 .. BL));

      Build_KE (Body_Buf, BL, BOk, DH_Curve25519, S.DH_Pub);
      All_Ok := All_Ok and BOk;
      Add_Payload (Out_Buf, B, PL_KE, Body_Buf (1 .. BL));

      Build_Nonce (Body_Buf, BL, BOk, S.My_Nonce);
      All_Ok := All_Ok and BOk;
      Add_Payload (Out_Buf, B, PL_Nonce, Body_Buf (1 .. BL));

      Build_Notify (Body_Buf, BL, BOk, 0, N_SIGNATURE_HASH_ALGORITHMS, Sig_Hashes);
      All_Ok := All_Ok and BOk;
      Add_Payload (Out_Buf, B, PL_Notify, Body_Buf (1 .. BL));

      if With_PQ then
         declare
            No_Data : constant Byte_Buffer (1 .. 0) := (others => 0);
         begin
            Build_Notify (Body_Buf, BL, BOk, 0,
                          N_INTERMEDIATE_EXCHANGE_SUPPORTED, No_Data);
         end;
         All_Ok := All_Ok and BOk;
         Add_Payload (Out_Buf, B, PL_Notify, Body_Buf (1 .. BL));
      end if;

      --  Responder sends CERTREQ in the (cleartext) IKE_SA_INIT response
      --  (RFC 7296 §3.7); the initiator instead puts CERTREQ in the encrypted
      --  IKE_AUTH request (see Build_Auth) — it must NOT appear unencrypted.
      if S.Cfg.Role = Responder then
         declare
            No_CA : constant Byte_Buffer (1 .. 0) := (others => 0);
         begin
            Build_CertReq (Body_Buf, BL, BOk, Cert_X509_Sig, No_CA);
         end;
         All_Ok := All_Ok and BOk;
         Add_Payload (Out_Buf, B, PL_CERTREQ, Body_Buf (1 .. BL));
      end if;

      if not All_Ok then
         Out_Len := 0;
         Ok := False;
         return;
      end if;
      Finish_Message (Out_Buf, B, Out_Len, Ok);
   end Build_SA_Init;

   --  Parse a received IKE_SA_INIT: validate the suite, capture peer SPI, DH
   --  public value and nonce.  Prop_Num returns the matched proposal number.
   procedure Parse_SA_Init
     (S : in out Session; In_Buf : Byte_Buffer; Prop_Num : out Octet;
      Peer_ADDKE : out Boolean; Ok : out Boolean)
     with Pre  => Valid_Message_Buffer (In_Buf),
          Post => (if Ok then S.Peer_Nonce_Len in 16 .. Crypto.Max_Nonce)
   is
      H     : Header;
      List  : Payload_Array;
      Count : Payload_Count;
      Err   : Error_Kind;
      Idx   : Payload_Count;
      Found : Boolean;
      Dummy_SPI : Byte_Buffer (1 .. 4);
   begin
      Prop_Num := 0;
      Peer_ADDKE := False;
      Ok := False;

      Parse_Header (In_Buf, H, Err);
      if Err /= No_Error or else H.Exchange /= Exch_IKE_SA_INIT then
         return;
      end if;
      if In_Buf'Last < Header_Size then
         return;
      end if;

      Parse_Payloads (In_Buf, H.Next_Payload, 1 + Header_Size, List, Count, Err);
      if Err /= No_Error then
         return;
      end if;

      --  SA: must contain our suite.
      Idx := Find (List, Count, PL_SA);
      if Idx = 0 then
         return;
      end if;
      SA_Select (In_Buf, List (Idx), Proto_IKE, Found, Prop_Num, Peer_ADDKE,
                 Dummy_SPI);
      if not Found then
         return;
      end if;
      --  Note whether the peer supports the IKE_INTERMEDIATE exchange.
      S.Peer_Supports_Inter :=
        Has_Notify (In_Buf, List, Count, N_INTERMEDIATE_EXCHANGE_SUPPORTED);

      --  KE: group 31, 32-octet value.
      Idx := Find (List, Count, PL_KE);
      if Idx = 0 then
         return;
      end if;
      declare
         Grp : U16;
         DF  : Cursor_Pos;
         DL  : Message_Length;
         E   : Error_Kind;
      begin
         Get_KE (In_Buf, List (Idx), Grp, DF, DL, E);
         if E /= No_Error or else Grp /= DH_Curve25519
           or else DL /= Crypto.DH_Len
         then
            return;
         end if;
         S.Peer_DH := In_Buf (DF .. DF + Crypto.DH_Len - 1);
      end;

      --  Nonce.
      Idx := Find (List, Count, PL_Nonce);
      if Idx = 0 then
         return;
      end if;
      declare
         DF : Cursor_Pos;
         DL : Message_Length;
         E  : Error_Kind;
      begin
         Get_Nonce (In_Buf, List (Idx), DF, DL, E);
         if E /= No_Error or else DL < 16 or else DL > Crypto.Max_Nonce then
            return;
         end if;
         S.Peer_Nonce := (others => 0);
         S.Peer_Nonce (1 .. DL) := In_Buf (DF .. DF + DL - 1);
         S.Peer_Nonce_Len := DL;
      end;

      --  Capture peer SPI from the header (initiator's or responder's).
      if S.Cfg.Role = Responder then
         S.SPIi := H.SPIi;
      else
         S.SPIr := H.SPIr;
      end if;

      Ok := True;
   end Parse_SA_Init;

   ----------------------------------------------------------------------------
   --  Encrypted (SK) message: build and open  (RFC 5282)
   ----------------------------------------------------------------------------

   procedure Send_Encrypted
     (S : in out Session; Inner : Byte_Buffer; First_Type : Octet;
      Exchange, Flags : Octet; MID : U32;
      Out_Buf : in out Byte_Buffer; Out_Len : out Message_Length;
      Ok : out Boolean)
     with Pre => Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message
                 and then Inner'First = 1
                 and then Inner'Length in 0 .. Max_Inner
   is
      PL_Len  : constant Positive := Inner'Length + 1;   --  + pad-length octet
      SK_Len  : constant Positive := Gen_Payload_Hdr + 8 + PL_Len + 16;
      Total   : constant Positive := Header_Size + SK_Len;
      Plain   : Byte_Buffer (1 .. PL_Len) := (others => 0);
      Cipher  : Byte_Buffer (1 .. PL_Len);
      Tag     : Byte_Buffer (1 .. 16);
      IV      : Byte_Buffer (1 .. 8) := (others => 0);
      C       : Cursor;
      AAD_End : Message_Length;
   begin
      Out_Len := 0;
      Ok := False;

      Plain (1 .. Inner'Length) := Inner;
      Plain (PL_Len) := 0;   --  pad length = 0 (AEAD needs no block padding)

      --  IKE header (Next Payload = SK) and SK generic header.  The total
      --  length is known in advance and written now, because it is covered by
      --  the AEAD associated data (RFC 5282 §5.1) and so must be final before
      --  encryption.
      Put_Bytes (Out_Buf, C, S.SPIi);
      Put_Bytes (Out_Buf, C, S.SPIr);
      Put_U8  (Out_Buf, C, PL_SK);
      Put_U8  (Out_Buf, C, Shift_Left (IKE_Major_Version, 4));
      Put_U8  (Out_Buf, C, Exchange);
      Put_U8  (Out_Buf, C, Flags);
      Put_U32 (Out_Buf, C, MID);
      Put_U32 (Out_Buf, C, U32 (Total));             --  final length
      Put_U8  (Out_Buf, C, First_Type);              --  SK Next Payload
      Put_U8  (Out_Buf, C, 0);
      Put_U16 (Out_Buf, C, U16 (SK_Len));

      AAD_End := Consumed (C);                        --  header + SK gen header
      --  Unique IV from a per-SA counter (RFC 5282 needs uniqueness only).
      IV (5) := Octet (Shift_Right (S.IV_Counter, 24) and 16#FF#);
      IV (6) := Octet (Shift_Right (S.IV_Counter, 16) and 16#FF#);
      IV (7) := Octet (Shift_Right (S.IV_Counter,  8) and 16#FF#);
      IV (8) := Octet (S.IV_Counter and 16#FF#);
      S.IV_Counter := S.IV_Counter + 1;
      Put_Bytes (Out_Buf, C, IV);
      if not C.Ok then
         return;
      end if;

      Crypto.AEAD_Encrypt
        (Send_Key (S), IV, Out_Buf (1 .. AAD_End), Plain, Cipher, Tag);

      Put_Bytes (Out_Buf, C, Cipher);
      Put_Bytes (Out_Buf, C, Tag);
      Out_Len := Consumed (C);
      Ok := C.Ok;
   end Send_Encrypted;

   --  Decrypt an SK payload into Plain (1 .. Plain_Len); First_Type is the
   --  type of the first contained payload.
   procedure Recv_Encrypted
     (S : Session; In_Buf : Byte_Buffer; Plain : out Byte_Buffer;
      Plain_Len : out Message_Length; First_Type : out Octet; Ok : out Boolean)
     with Pre  => Valid_Message_Buffer (In_Buf)
                  and then Plain'First = 1 and then Plain'Last = Max_Inner,
          Post => Plain_Len <= Max_Inner
   is
      C    : Cursor := (Pos => 1 + Header_Size, Ok => True);
      NP   : Octet;
      PLen : U16;
      CLen : Natural;
      IV_F, C_F, T_F : Cursor_Pos;
      Local : Byte_Buffer (1 .. Max_Inner) := (others => 0);
      Valid : Boolean;
      Pad   : Natural;
   begin
      Plain := (others => 0);
      Plain_Len := 0;
      First_Type := PL_None;
      Ok := False;

      if In_Buf'Last < Header_Size + Gen_Payload_Hdr then
         return;
      end if;

      Get_U8  (In_Buf, C, NP);
      Skip    (In_Buf, C, 1);
      Get_U16 (In_Buf, C, PLen);
      if not C.Ok then
         return;
      end if;
      --  SK body = IV(8) | ciphertext | ICV(16); ciphertext >= 1.
      if Natural (PLen) < Gen_Payload_Hdr + 8 + 1 + 16 then
         return;
      end if;
      CLen := Natural (PLen) - Gen_Payload_Hdr - 8 - 16;
      if CLen < 1 or else CLen > Max_Inner then
         return;
      end if;

      Get_Span (In_Buf, C, 8,    IV_F);
      Get_Span (In_Buf, C, CLen, C_F);
      Get_Span (In_Buf, C, 16,   T_F);
      if not C.Ok then
         return;
      end if;

      Crypto.AEAD_Decrypt
        (Recv_Key (S),
         In_Buf (IV_F .. IV_F + 7),
         In_Buf (1 .. Header_Size + Gen_Payload_Hdr),
         In_Buf (C_F .. C_F + CLen - 1),
         In_Buf (T_F .. T_F + 15),
         Local (1 .. CLen), Valid);
      if not Valid then
         return;
      end if;

      --  Strip the trailing pad-length octet and its padding.
      Pad := Natural (Local (CLen));
      if Pad + 1 > CLen then
         return;
      end if;
      Plain_Len := CLen - 1 - Pad;
      if Plain_Len >= 1 then
         Plain (1 .. Plain_Len) := Local (1 .. Plain_Len);
      end if;
      First_Type := NP;
      Ok := True;
   end Recv_Encrypted;

   ----------------------------------------------------------------------------
   --  IKE_INTERMEDIATE: post-quantum additional key exchange (RFC 9370 §2.2.2)
   ----------------------------------------------------------------------------

   --  Build and send an encrypted IKE_INTERMEDIATE message carrying one KE
   --  payload (ML-KEM method) with KE_Data (the initiator's EK or the
   --  responder's CT), and fold it into the IntAuth accumulator.
   procedure Send_Intermediate
     (S : in out Session; KE_Data : Byte_Buffer; Flags : Octet;
      Is_Request : Boolean; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message
                 and then KE_Data'Length in 1 .. Crypto.ML_KEM_EK_Len
   is
      KE_Body : Byte_Buffer (1 .. 4 + Crypto.ML_KEM_EK_Len) := (others => 0);
      Inner   : Byte_Buffer (1 .. Max_Inner) := (others => 0);
      Ch      : Chain;
      BL, IL  : Message_Length;
      BOk     : Boolean;
      First_T : Octet;
   begin
      Out_Len := 0;
      Ok := False;
      Build_KE (KE_Body, BL, BOk, KE_ML_KEM_768, KE_Data);
      if not BOk or else BL < 1 or else BL > Max_Inner then
         return;
      end if;
      Chain_Init (Ch);
      Chain_Add (Inner, Ch, PL_KE, KE_Body (1 .. BL));
      Chain_Done (Ch, First_T, IL, BOk);
      if not BOk or else IL < 1 or else IL > Max_Inner then
         return;
      end if;
      Send_Encrypted (S, Inner (1 .. IL), First_T, Exch_IKE_INTERMEDIATE,
                      Flags, 1, Out_Buf, Out_Len, Ok);
      if Ok then
         Set_IntAuth (S, Is_Request, Out_Buf (1 .. 32), Inner (1 .. IL));
      end if;
   end Send_Intermediate;

   --  Receive an encrypted IKE_INTERMEDIATE message, extract the ML-KEM KE
   --  data into KE_Out (1 .. KE_Len), and fold it into IntAuth.
   procedure Recv_Intermediate
     (S : in out Session; In_Buf : Byte_Buffer; Is_Request : Boolean;
      KE_Out : out Byte_Buffer; KE_Len : out Message_Length; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (In_Buf)
                 and then KE_Out'First = 1
                 and then KE_Out'Last = Crypto.ML_KEM_EK_Len
   is
      Plain   : Byte_Buffer (1 .. Max_Inner);
      PLen    : Message_Length;
      First_T : Octet;
      DOk     : Boolean;
      List    : Payload_Array;
      Count   : Payload_Count;
      Err     : Error_Kind;
      KE_Idx  : Payload_Count;
   begin
      KE_Out := (others => 0);
      KE_Len := 0;
      Ok := False;
      if In_Buf'Last < Header_Size + Gen_Payload_Hdr then
         return;
      end if;

      Recv_Encrypted (S, In_Buf, Plain, PLen, First_T, DOk);
      if not DOk or else PLen < 1 then
         return;
      end if;
      Parse_Payloads (Plain (1 .. PLen), First_T, 1, List, Count, Err);
      if Err /= No_Error then
         return;
      end if;
      KE_Idx := Find (List, Count, PL_KE);
      if KE_Idx = 0 then
         return;
      end if;

      declare
         Grp : U16;
         DF  : Cursor_Pos;
         DL  : Message_Length;
         E   : Error_Kind;
      begin
         Get_KE (Plain (1 .. PLen), List (KE_Idx), Grp, DF, DL, E);
         if E /= No_Error or else Grp /= KE_ML_KEM_768
           or else DL < 1 or else DL > Crypto.ML_KEM_EK_Len
         then
            return;
         end if;
         KE_Out (1 .. DL) := Plain (DF .. DF + DL - 1);
         KE_Len := DL;
      end;

      Set_IntAuth (S, Is_Request, In_Buf (1 .. 32), Plain (1 .. PLen));
      Ok := True;
   end Recv_Intermediate;

   --  Re-key with an additional shared secret (RFC 9370 §2.2.2) and mark that
   --  an IKE_INTERMEDIATE took place (so AUTH includes IntAuth).
   procedure Do_Update (S : in out Session; SS : Byte_Buffer; Ok : out Boolean)
     with Pre => SS'Length = Crypto.KEM_SS_Len
   is
      KS : Crypto.Key_Schedule;
   begin
      Ok := False;
      if S.Peer_Nonce_Len < 16 or else S.Peer_Nonce_Len > Crypto.Max_Nonce then
         return;
      end if;
      if S.Cfg.Role = Initiator then
         Crypto.Update_Keys (S.Keys.SK_d, SS, S.My_Nonce,
                             S.Peer_Nonce (1 .. S.Peer_Nonce_Len),
                             S.SPIi, S.SPIr, KS);
      else
         Crypto.Update_Keys (S.Keys.SK_d, SS,
                             S.Peer_Nonce (1 .. S.Peer_Nonce_Len), S.My_Nonce,
                             S.SPIi, S.SPIr, KS);
      end if;
      S.Keys := KS;
      S.Have_Inter := True;
      Ok := True;
   end Do_Update;

   --  Initiator: generate the ML-KEM keypair and send KEi in IKE_INTERMEDIATE.
   procedure Initiator_Send_Inter
     (S : in out Session; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (Out_Buf) and then Out_Buf'Last = Max_Message
   is
      EK  : Byte_Buffer (1 .. Crypto.ML_KEM_EK_Len);
      KOk : Boolean;
   begin
      Out_Len := 0;
      Ok := False;
      Crypto.KEM_Keypair (EK, S.KEM_DK, KOk);
      if not KOk then
         return;
      end if;
      Send_Intermediate (S, EK, Flag_Initiator, True, Out_Buf, Out_Len, Ok);
   end Initiator_Send_Inter;

   --  Initiator: receive KEr (ciphertext), decapsulate, re-key.
   procedure Initiator_Recv_Inter
     (S : in out Session; In_Buf : Byte_Buffer; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (In_Buf)
   is
      CT     : Byte_Buffer (1 .. Crypto.ML_KEM_EK_Len);
      CT_Len : Message_Length;
      SS     : Byte_Buffer (1 .. Crypto.KEM_SS_Len);
      ROk, DOk, UOk : Boolean;
   begin
      Ok := False;
      Recv_Intermediate (S, In_Buf, False, CT, CT_Len, ROk);
      if not ROk or else CT_Len /= Crypto.ML_KEM_CT_Len then
         return;
      end if;
      Crypto.KEM_Decaps (S.KEM_DK, CT (1 .. CT_Len), SS, DOk);
      if not DOk then
         return;
      end if;
      Do_Update (S, SS, UOk);
      Ok := UOk;
   end Initiator_Recv_Inter;

   --  Responder: receive KEi (EK), encapsulate, send KEr (ciphertext), re-key.
   procedure Responder_Handle_Inter
     (S : in out Session; In_Buf : Byte_Buffer; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (In_Buf)
                 and then Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message
   is
      EK     : Byte_Buffer (1 .. Crypto.ML_KEM_EK_Len);
      EK_Len : Message_Length;
      SS     : Byte_Buffer (1 .. Crypto.KEM_SS_Len);
      CT     : Byte_Buffer (1 .. Crypto.ML_KEM_CT_Len);
      ROk, EOk, SOk, UOk : Boolean;
   begin
      Out_Len := 0;
      Ok := False;
      Recv_Intermediate (S, In_Buf, True, EK, EK_Len, ROk);
      if not ROk or else EK_Len /= Crypto.ML_KEM_EK_Len then
         return;
      end if;
      Crypto.KEM_Encaps (EK (1 .. EK_Len), SS, CT, EOk);
      if not EOk then
         return;
      end if;
      Send_Intermediate (S, CT, Flag_Response, False, Out_Buf, Out_Len, SOk);
      if not SOk then
         return;
      end if;
      Do_Update (S, SS, UOk);
      Ok := UOk;
   end Responder_Handle_Inter;

   ----------------------------------------------------------------------------
   --  IKE_AUTH construction / verification
   ----------------------------------------------------------------------------

   procedure Build_Auth
     (S : in out Session; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (Out_Buf)
                 and then Out_Buf'Last = Max_Message
   is
      Inner     : Byte_Buffer (1 .. Max_Inner) := (others => 0);
      ID_Body   : Byte_Buffer (1 .. 4 + Max_ID);
      Cert_Body : Byte_Buffer (1 .. 1 + Max_Cert);
      CBL       : Message_Length;
      SA_Body   : Byte_Buffer (1 .. 64);
      AP        : Byte_Buffer (1 .. 4 + Cert.Auth_Data_Len) := (others => 0);
      Auth_Data : Byte_Buffer (1 .. Cert.Auth_Data_Len);
      Sig       : Byte_Buffer (1 .. Crypto.Sig_Len);
      Ch        : Chain;
      BL, IL    : Message_Length;
      ADL       : Message_Length;
      BOk       : Boolean;
      First_T   : Octet;
      ID_Kind   : constant Octet :=
        (if S.Cfg.Role = Initiator then PL_IDi else PL_IDr);
   begin
      Out_Len := 0;
      Ok := False;

      --  Configuration must be complete and keys ready.
      if S.Cfg.ID_Len < 1 or else S.Cfg.ID_Len > Max_ID
        or else S.Cfg.Cert_Len < 1 or else S.Cfg.Cert_Len > Max_Cert
        or else S.Peer_Nonce_Len < 16 or else S.Peer_Nonce_Len > Crypto.Max_Nonce
      then
         return;
      end if;

      --  ID body is both a payload and the prf input for our AUTH signature.
      Build_ID (ID_Body, BL, BOk, S.Cfg.ID_Kind,
                S.Cfg.ID_Data (1 .. S.Cfg.ID_Len));
      if not BOk or else BL < 1 or else BL > 4096 then
         return;
      end if;

      Make_My_Auth (S, ID_Body (1 .. BL), Sig);
      Cert.Build_Auth_Data (Sig, Auth_Data, ADL, BOk);
      if not BOk or else ADL /= Cert.Auth_Data_Len then
         return;
      end if;

      --  AUTH payload body: method 14 | RESERVED(3) | RFC 7427 data.
      AP (1) := Auth_Digital_Sig;
      AP (5 .. 4 + Cert.Auth_Data_Len) := Auth_Data;

      --  Our inbound ESP SPI: generated once here and advertised in our ESP
      --  SA proposal, so the peer addresses packets it sends us with it.
      Crypto.Gen_Random (S.Child_SPI_In);

      --  CERT payload body = Cert Encoding (1) | certificate data (§3.6).
      Build_Cert (Cert_Body, CBL, BOk, Cert_X509_Sig,
                  S.Cfg.Cert (1 .. S.Cfg.Cert_Len));
      if not BOk then
         return;
      end if;

      Chain_Init (Ch);
      Chain_Add (Inner, Ch, ID_Kind, ID_Body (1 .. BL));
      Chain_Add (Inner, Ch, PL_CERT, Cert_Body (1 .. CBL));
      --  Initiator requests the responder's certificate (encrypted CERTREQ), so
      --  the peer returns its CERT and we can verify its AUTH (RFC 7296 §3.7).
      if S.Cfg.Role = Initiator then
         declare
            CR    : Byte_Buffer (1 .. 1);
            CRL   : Message_Length;
            CROk  : Boolean;
            No_CA : constant Byte_Buffer (1 .. 0) := (others => 0);
         begin
            Build_CertReq (CR, CRL, CROk, Cert_X509_Sig, No_CA);
            if not CROk then
               return;
            end if;
            Chain_Add (Inner, Ch, PL_CERTREQ, CR (1 .. CRL));
         end;
      end if;
      Chain_Add (Inner, Ch, PL_AUTH, AP);

      Build_SA_ESP (SA_Body, BL, BOk, 1, S.Child_SPI_In);
      if not BOk then
         return;
      end if;
      Chain_Add (Inner, Ch, PL_SA, SA_Body (1 .. BL));
      --  TSi/TSr: the initiator proposes its policy; the responder echoes the
      --  selectors narrowed during Verify_Auth.
      declare
         TSi_Sel : constant Traffic_Selector :=
           (if S.Cfg.Role = Initiator then S.Cfg.TS_Local else S.Neg_TSi);
         TSr_Sel : constant Traffic_Selector :=
           (if S.Cfg.Role = Initiator then S.Cfg.TS_Remote else S.Neg_TSr);
      begin
         Build_TS (SA_Body, BL, BOk, TSi_Sel);
         if not BOk then
            return;
         end if;
         Chain_Add (Inner, Ch, PL_TSi, SA_Body (1 .. BL));
         Build_TS (SA_Body, BL, BOk, TSr_Sel);
         if not BOk then
            return;
         end if;
         Chain_Add (Inner, Ch, PL_TSr, SA_Body (1 .. BL));
      end;

      Chain_Done (Ch, First_T, IL, BOk);
      if not BOk or else IL < 1 or else IL > Max_Inner then
         return;
      end if;

      Send_Encrypted (S, Inner (1 .. IL), First_T, Exch_IKE_AUTH,
                      (if S.Cfg.Role = Initiator then Flag_Initiator
                       else Flag_Response),
                      U32 (Auth_MID (S)), Out_Buf, Out_Len, Ok);
   end Build_Auth;

   --  Decrypt and authenticate a received IKE_AUTH message.
   procedure Verify_Auth
     (S : in out Session; In_Buf : Byte_Buffer; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (In_Buf)
   is
      Plain  : Byte_Buffer (1 .. Max_Inner);
      PLen   : Message_Length;
      First_T : Octet;
      DOk    : Boolean;
      List   : Payload_Array;
      Count  : Payload_Count;
      Err    : Error_Kind;
      ID_Idx, Cert_Idx, Auth_Idx : Payload_Count;
      Peer_Pub : Byte_Buffer (1 .. Crypto.Pub_Len);
      CertOk : Boolean;
   begin
      Ok := False;
      Recv_Encrypted (S, In_Buf, Plain, PLen, First_T, DOk);
      if not DOk or else PLen < 1 then
         return;
      end if;

      Parse_Payloads (Plain (1 .. PLen), First_T, 1, List, Count, Err);
      if Err /= No_Error then
         return;
      end if;

      ID_Idx   := (if S.Cfg.Role = Initiator
                   then Find (List, Count, PL_IDr)
                   else Find (List, Count, PL_IDi));
      Cert_Idx := Find (List, Count, PL_CERT);
      Auth_Idx := Find (List, Count, PL_AUTH);
      if ID_Idx = 0 or else Cert_Idx = 0 or else Auth_Idx = 0 then
         return;
      end if;

      --  Peer certificate -> trusted under CA -> Ed25519 public key.  The DER
      --  is copied into a 1-based buffer for the (Valid_Buffer) parser.
      declare
         Enc : Octet;
         DF  : Cursor_Pos;
         DL  : Message_Length;
         E   : Error_Kind;
         CB  : Byte_Buffer (1 .. Max_Inner) := (others => 0);
      begin
         Get_Cert (Plain (1 .. PLen), List (Cert_Idx), Enc, DF, DL, E);
         if E /= No_Error or else Enc /= Cert_X509_Sig
           or else DL < 1 or else DL > Max_Inner
         then
            return;
         end if;
         CB (1 .. DL) := Plain (DF .. DF + DL - 1);
         if not Cert.Cert_Verify (CB (1 .. DL), S.Cfg.CA_Pub) then
            return;
         end if;
         Cert.Cert_Pubkey (CB (1 .. DL), Peer_Pub, CertOk);
         if not CertOk then
            return;
         end if;
      end;

      --  AUTH signature over the peer's signed octets (RFC 7296 §2.15).
      declare
         Method : Octet;
         ADF    : Cursor_Pos;
         ADL    : Message_Length;
         E      : Error_Kind;
         Sig_F  : Cursor_Pos;
         SigOk  : Boolean;
         ID_D   : constant Payload_Desc := List (ID_Idx);
      begin
         Get_Auth (Plain (1 .. PLen), List (Auth_Idx), Method, ADF, ADL, E);
         if E /= No_Error or else Method /= Auth_Digital_Sig then
            return;
         end if;
         Cert.Parse_Auth_Data (Plain (1 .. PLen), ADF, ADL, Sig_F, SigOk);
         if not SigOk or else ID_D.Body_Len < 1 or else ID_D.Body_Len > 4096
         then
            return;
         end if;
         --  Copy the peer ID body (1-based) for the prf, then verify.
         declare
            IDB : Byte_Buffer (1 .. ID_D.Body_Len) :=
              Plain (ID_D.Body_First .. ID_D.Body_First + ID_D.Body_Len - 1);
         begin
            if Check_Peer_Auth
                 (S, IDB, Peer_Pub,
                  Plain (Sig_F .. Sig_F + Crypto.Sig_Len - 1))
            then
               Ok := True;
            end if;
         end;
      end;

      --  Negotiate CHILD SA traffic selectors: the responder narrows the
      --  initiator's proposed TSi/TSr to its policy; the initiator adopts the
      --  responder's (already narrowed) selectors (RFC 7296 §2.9).
      if Ok then
         declare
            TSi_Idx : constant Payload_Count := Find (List, Count, PL_TSi);
            TSr_Idx : constant Payload_Count := Find (List, Count, PL_TSr);
            Recv_I, Recv_R : Traffic_Selector;
            Ei, Er  : Error_Kind;
            Fi, Fr  : Boolean;
         begin
            if TSi_Idx = 0 or else TSr_Idx = 0 then
               Ok := False;
               return;
            end if;
            Get_TS (Plain (1 .. PLen), List (TSi_Idx), Recv_I, Ei);
            Get_TS (Plain (1 .. PLen), List (TSr_Idx), Recv_R, Er);
            if Ei /= No_Error or else Er /= No_Error then
               Ok := False;
               return;
            end if;
            if S.Cfg.Role = Responder then
               TS_Intersect (Recv_I, S.Cfg.TS_Remote, S.Neg_TSi, Fi);
               TS_Intersect (Recv_R, S.Cfg.TS_Local,  S.Neg_TSr, Fr);
               if not (Fi and then Fr) then
                  Ok := False;   --  no overlap with policy: TS unacceptable
               end if;
            else
               S.Neg_TSi := Recv_I;
               S.Neg_TSr := Recv_R;
            end if;
         end;
      end if;

      --  Install the CHILD SA (RFC 7296 §2.17): take the peer's ESP SPI from
      --  its SA proposal (= our outbound SPI) and derive KEYMAT from SK_d.
      if Ok then
         declare
            SA_Idx : constant Payload_Count := Find (List, Count, PL_SA);
            Found  : Boolean;
            PN     : Octet;       --  unused: ESP CHILD SA needs only the SPI
            Addke  : Boolean;
         begin
            if SA_Idx = 0 then
               Ok := False;
               return;
            end if;
            SA_Select (Plain (1 .. PLen), List (SA_Idx), Proto_ESP,
                       Found, PN, Addke, S.Child_SPI_Out);
            if not Found then
               Ok := False;
               return;
            end if;
            if S.Peer_Nonce_Len < 16 then   --  set during IKE_SA_INIT
               Ok := False;
               return;
            end if;
            --  KEYMAT = prf+(SK_d, Ni | Nr); Ni is the initiator's nonce.
            if S.Cfg.Role = Initiator then
               Crypto.Derive_Child_Keys
                 (S.Keys.SK_d, S.My_Nonce,
                  S.Peer_Nonce (1 .. S.Peer_Nonce_Len), S.ESP_SK_I, S.ESP_SK_R);
            else
               Crypto.Derive_Child_Keys
                 (S.Keys.SK_d, S.Peer_Nonce (1 .. S.Peer_Nonce_Len),
                  S.My_Nonce, S.ESP_SK_I, S.ESP_SK_R);
            end if;
            S.Child_Ready := True;
         end;
      end if;
   end Verify_Auth;

   ----------------------------------------------------------------------------
   --  Public entry points
   ----------------------------------------------------------------------------

   --  Compute the shared secret and the IKE SA key schedule (RFC 7296 §2.14).
   procedure Derive (S : in out Session)
     with Pre => S.Peer_Nonce_Len in 16 .. Crypto.Max_Nonce
   is
      Shared : Byte_Buffer (1 .. Crypto.DH_Len);
   begin
      Crypto.DH_Shared (S.DH_Priv, S.Peer_DH, Shared);
      if S.Cfg.Role = Initiator then
         Crypto.Derive_Keys
           (S.My_Nonce, S.Peer_Nonce (1 .. S.Peer_Nonce_Len), Shared,
            S.SPIi, S.SPIr, S.Keys);
      else
         Crypto.Derive_Keys
           (S.Peer_Nonce (1 .. S.Peer_Nonce_Len), S.My_Nonce, Shared,
            S.SPIi, S.SPIr, S.Keys);
      end if;
   end Derive;

   procedure Init (S : out Session; Cfg : Config) is
   begin
      S := (Cfg => Cfg, Phase => Start_State, others => <>);
   end Init;

   procedure Start
     (S : in out Session; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Success : out Boolean)
   is
   begin
      Out_Len := 0;
      if S.Cfg.Role /= Initiator or else S.Phase /= Start_State then
         Success := True;     --  responder waits; nothing to send
         return;
      end if;

      Crypto.Gen_Random (S.SPIi);
      S.SPIr := (others => 0);
      Crypto.Gen_Random (S.My_Nonce);
      Crypto.DH_Keypair (S.DH_Priv, S.DH_Pub);

      Build_SA_Init (S, 1, Out_Buf, Out_Len, Success);
      if not Success then
         S.Phase := Failed;
         return;
      end if;
      Save_Msg (S.My_Msg, Out_Buf, Out_Len, Success);
      if not Success then
         S.Phase := Failed;
         return;
      end if;
      S.Phase := Init_Sent;
   end Start;

   procedure Process
     (S : in out Session; In_Buf : Byte_Buffer;
      Out_Buf : in out Byte_Buffer; Out_Len : out Message_Length;
      Success : out Boolean; Done : out Boolean)
   is
      Prop_Num   : Octet;
      Peer_ADDKE : Boolean;
      Ok         : Boolean;
      SOk        : Boolean;
   begin
      Out_Len := 0;
      Success := False;
      Done := False;

      case S.Phase is
         when Start_State =>
            --  Responder receives IKE_SA_INIT request.
            if S.Cfg.Role /= Responder then
               S.Phase := Failed;
               return;
            end if;
            Parse_SA_Init (S, In_Buf, Prop_Num, Peer_ADDKE, Ok);
            if not Ok then
               S.Phase := Failed;
               return;
            end if;
            --  Agree to PQ only if we want it and the peer offered both the
            --  intermediate exchange and an ADDKE ML-KEM transform.
            S.PQ_Active :=
              S.Cfg.Use_PQ and then S.Peer_Supports_Inter and then Peer_ADDKE;
            Crypto.Gen_Random (S.SPIr);
            Crypto.Gen_Random (S.My_Nonce);
            Crypto.DH_Keypair (S.DH_Priv, S.DH_Pub);
            Save_Msg (S.Peer_Msg, In_Buf, In_Buf'Length, Ok);
            if not Ok then
               S.Phase := Failed;
               return;
            end if;
            Derive (S);
            Build_SA_Init (S, Prop_Num, Out_Buf, Out_Len, SOk);
            if not SOk then
               S.Phase := Failed;
               return;
            end if;
            Save_Msg (S.My_Msg, Out_Buf, Out_Len, SOk);
            if not SOk then
               S.Phase := Failed;
               return;
            end if;
            S.Phase := (if S.PQ_Active then Inter_Wait else Init_Received);
            Success := True;

         when Init_Sent =>
            --  Initiator receives IKE_SA_INIT response.
            if S.Cfg.Role /= Initiator then
               S.Phase := Failed;
               return;
            end if;
            Parse_SA_Init (S, In_Buf, Prop_Num, Peer_ADDKE, Ok);
            if not Ok then
               S.Phase := Failed;
               return;
            end if;
            S.PQ_Active :=
              S.Cfg.Use_PQ and then S.Peer_Supports_Inter and then Peer_ADDKE;
            Save_Msg (S.Peer_Msg, In_Buf, In_Buf'Length, Ok);
            if not Ok then
               S.Phase := Failed;
               return;
            end if;
            Derive (S);
            if S.PQ_Active then
               --  Run the post-quantum IKE_INTERMEDIATE exchange first.
               Initiator_Send_Inter (S, Out_Buf, Out_Len, SOk);
               if not SOk then
                  S.Phase := Failed;
                  return;
               end if;
               S.Phase := Inter_Sent;
            else
               Build_Auth (S, Out_Buf, Out_Len, SOk);
               if not SOk then
                  S.Phase := Failed;
                  return;
               end if;
               S.Phase := Auth_Sent;
            end if;
            Success := True;

         when Inter_Sent =>
            --  Initiator receives IKE_INTERMEDIATE response (KEr), re-keys,
            --  then sends IKE_AUTH.
            if S.Cfg.Role /= Initiator then
               S.Phase := Failed;
               return;
            end if;
            Initiator_Recv_Inter (S, In_Buf, Ok);
            if not Ok then
               S.Phase := Failed;
               return;
            end if;
            Build_Auth (S, Out_Buf, Out_Len, SOk);
            if not SOk then
               S.Phase := Failed;
               return;
            end if;
            S.Phase := Auth_Sent;
            Success := True;

         when Inter_Wait =>
            --  Responder receives IKE_INTERMEDIATE request (KEi), encapsulates,
            --  replies with KEr, and re-keys.
            if S.Cfg.Role /= Responder then
               S.Phase := Failed;
               return;
            end if;
            Responder_Handle_Inter (S, In_Buf, Out_Buf, Out_Len, Ok);
            if not Ok then
               S.Phase := Failed;
               return;
            end if;
            S.Phase := Init_Received;
            Success := True;

         when Init_Received =>
            --  Responder receives IKE_AUTH request, replies, established.
            Verify_Auth (S, In_Buf, Ok);
            if not Ok then
               S.Phase := Failed;
               return;
            end if;
            Build_Auth (S, Out_Buf, Out_Len, SOk);
            if not SOk then
               S.Phase := Failed;
               return;
            end if;
            S.Phase := Established;
            S.Next_MID := U32 (Auth_MID (S)) + 1;
            Success := True;
            Done := True;

         when Auth_Sent =>
            --  Initiator receives IKE_AUTH response: handshake complete.
            Verify_Auth (S, In_Buf, Ok);
            if not Ok then
               S.Phase := Failed;
               return;
            end if;
            S.Phase := Established;
            S.Next_MID := U32 (Auth_MID (S)) + 1;
            Success := True;
            Done := True;

         when others =>
            S.Phase := Failed;
      end case;
   end Process;

   ----------------------------------------------------------------------------
   --  Post-handshake INFORMATIONAL exchange (RFC 7296 §1.4).
   ----------------------------------------------------------------------------

   --  Initiator flag for messages we originate (set iff we are the original
   --  IKE SA initiator), independent of who initiated the exchange (§3.1).
   function Base_Flags (S : Session) return Octet is
     (if S.Cfg.Role = Initiator then Flag_Initiator else 0);

   procedure Build_DPD
     (S : in out Session; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Ok : out Boolean)
   is
      Empty : constant Byte_Buffer (1 .. 0) := (others => 0);
   begin
      Out_Len := 0;
      Ok := False;
      if S.Phase /= Established then
         return;
      end if;
      Send_Encrypted (S, Empty, PL_None, Exch_INFORMATIONAL, Base_Flags (S),
                      S.Next_MID, Out_Buf, Out_Len, Ok);
      if Ok then
         S.Next_MID := S.Next_MID + 1;
      end if;
   end Build_DPD;

   procedure Build_Delete
     (S : in out Session; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Ok : out Boolean)
   is
      Inner   : Byte_Buffer (1 .. Max_Inner) := (others => 0);
      --  DELETE for the IKE SA: protocol IKE, SPI size 0, 0 SPIs (§3.11).
      Del     : constant Byte_Buffer (1 .. 4) := (Proto_IKE, 0, 0, 0);
      Ch      : Chain;
      First_T : Octet;
      IL      : Message_Length;
      BOk     : Boolean;
   begin
      Out_Len := 0;
      Ok := False;
      if S.Phase /= Established then
         return;
      end if;
      Chain_Init (Ch);
      Chain_Add (Inner, Ch, PL_Delete, Del);
      Chain_Done (Ch, First_T, IL, BOk);
      if not BOk or else IL < 1 or else IL > Max_Inner then
         return;
      end if;
      Send_Encrypted (S, Inner (1 .. IL), First_T, Exch_INFORMATIONAL,
                      Base_Flags (S), S.Next_MID, Out_Buf, Out_Len, Ok);
      if Ok then
         S.Next_MID := S.Next_MID + 1;
         S.Peer_Closed := True;   --  we initiated teardown
      end if;
   end Build_Delete;

   procedure Handle_Informational
     (S : in out Session; In_Buf : Byte_Buffer;
      Out_Buf : in out Byte_Buffer; Out_Len : out Message_Length;
      Got_Delete : out Boolean; Ok : out Boolean)
   is
      Empty   : constant Byte_Buffer (1 .. 0) := (others => 0);
      Plain   : Byte_Buffer (1 .. Max_Inner);
      PLen    : Message_Length;
      First_T : Octet;
      DOk     : Boolean;
      List    : Payload_Array;
      Count   : Payload_Count;
      Err     : Error_Kind;
      MID     : U32;
   begin
      Out_Len := 0;
      Got_Delete := False;
      Ok := False;
      if S.Phase /= Established or else In_Buf'Last < Header_Size then
         return;
      end if;
      if In_Buf (19) /= Exch_INFORMATIONAL then
         return;
      end if;
      MID := Shift_Left (U32 (In_Buf (21)), 24)
             or Shift_Left (U32 (In_Buf (22)), 16)
             or Shift_Left (U32 (In_Buf (23)), 8)
             or U32 (In_Buf (24));

      Recv_Encrypted (S, In_Buf, Plain, PLen, First_T, DOk);
      if not DOk then
         return;
      end if;
      if PLen >= 1 then
         Parse_Payloads (Plain (1 .. PLen), First_T, 1, List, Count, Err);
         if Err = No_Error and then Find (List, Count, PL_Delete) /= 0 then
            Got_Delete := True;
            S.Peer_Closed := True;
         end if;
      end if;
      --  Acknowledge with an empty INFORMATIONAL response echoing the MID.
      Send_Encrypted (S, Empty, PL_None, Exch_INFORMATIONAL,
                      Base_Flags (S) or Flag_Response, MID,
                      Out_Buf, Out_Len, Ok);
   end Handle_Informational;

   ----------------------------------------------------------------------------
   --  CHILD-SA rekey: CREATE_CHILD_SA without PFS (RFC 7296 §2.8 / §2.17).
   ----------------------------------------------------------------------------

   --  Append SA(SPI) | Nonce | TSi | TSr to an SK-payload chain.
   procedure Add_Child_Payloads
     (Inner : in out Byte_Buffer; Ch : in out Chain;
      SPI, Nonce_Data : Byte_Buffer; TSi, TSr : Traffic_Selector; Ok : out Boolean)
     with Pre => Valid_Message_Buffer (Inner)
                 and then SPI'Length = 4
                 and then Nonce_Data'Length in 16 .. 32
   is
      Body64 : Byte_Buffer (1 .. 64);
      BL     : Message_Length;
      BOk    : Boolean;
   begin
      Ok := False;
      Build_SA_ESP (Body64, BL, BOk, 1, SPI);
      if not BOk then
         return;
      end if;
      Chain_Add (Inner, Ch, PL_SA, Body64 (1 .. BL));
      Build_Nonce (Body64, BL, BOk, Nonce_Data);
      if not BOk then
         return;
      end if;
      Chain_Add (Inner, Ch, PL_Nonce, Body64 (1 .. BL));
      Build_TS (Body64, BL, BOk, TSi);
      if not BOk then
         return;
      end if;
      Chain_Add (Inner, Ch, PL_TSi, Body64 (1 .. BL));
      Build_TS (Body64, BL, BOk, TSr);
      if not BOk then
         return;
      end if;
      Chain_Add (Inner, Ch, PL_TSr, Body64 (1 .. BL));
      Ok := True;
   end Add_Child_Payloads;

   procedure Build_Rekey_Child
     (S : in out Session; Out_Buf : in out Byte_Buffer;
      Out_Len : out Message_Length; Ok : out Boolean)
   is
      Inner   : Byte_Buffer (1 .. Max_Inner) := (others => 0);
      Ch      : Chain;
      First_T : Octet;
      IL      : Message_Length;
      BOk     : Boolean;
   begin
      Out_Len := 0;
      Ok := False;
      if S.Cfg.Role /= Initiator or else S.Phase /= Established then
         return;
      end if;
      Crypto.Gen_Random (S.Rekey_SPI_In);
      Crypto.Gen_Random (S.Rekey_Ni);
      Chain_Init (Ch);
      Add_Child_Payloads (Inner, Ch, S.Rekey_SPI_In, S.Rekey_Ni,
                          S.Neg_TSi, S.Neg_TSr, BOk);
      if not BOk then
         return;
      end if;
      Chain_Done (Ch, First_T, IL, BOk);
      if not BOk or else IL < 1 or else IL > Max_Inner then
         return;
      end if;
      Send_Encrypted (S, Inner (1 .. IL), First_T, Exch_CREATE_CHILD_SA,
                      Flag_Initiator, S.Next_MID, Out_Buf, Out_Len, Ok);
      if Ok then
         S.Next_MID := S.Next_MID + 1;
         S.Rekey_Active := True;
      end if;
   end Build_Rekey_Child;

   procedure Handle_Rekey_Child
     (S : in out Session; In_Buf : Byte_Buffer;
      Out_Buf : in out Byte_Buffer; Out_Len : out Message_Length;
      Ok : out Boolean)
   is
      Plain   : Byte_Buffer (1 .. Max_Inner);
      PLen    : Message_Length;
      First_T : Octet;
      DOk     : Boolean;
      List    : Payload_Array;
      Count   : Payload_Count;
      Err     : Error_Kind;
      MID     : U32;
      SA_Idx, N_Idx : Payload_Count;
      Found   : Boolean;
      PN      : Octet;        --  unused
      Addke   : Boolean;
      Peer_SPI : Byte_Buffer (1 .. 4);   --  peer's new inbound = our outbound
      Our_SPI : Byte_Buffer (1 .. 4);
      Our_Nr  : Byte_Buffer (1 .. 32);
      New_I, New_R : Byte_Buffer (1 .. Crypto.SK_E_Len);
   begin
      Out_Len := 0;
      Ok := False;
      if S.Phase /= Established or else In_Buf'Last < Header_Size then
         return;
      end if;
      if In_Buf (19) /= Exch_CREATE_CHILD_SA then
         return;
      end if;
      MID := Shift_Left (U32 (In_Buf (21)), 24)
             or Shift_Left (U32 (In_Buf (22)), 16)
             or Shift_Left (U32 (In_Buf (23)), 8)
             or U32 (In_Buf (24));

      Recv_Encrypted (S, In_Buf, Plain, PLen, First_T, DOk);
      if not DOk or else PLen < 1 then
         return;
      end if;
      Parse_Payloads (Plain (1 .. PLen), First_T, 1, List, Count, Err);
      if Err /= No_Error then
         return;
      end if;
      SA_Idx := Find (List, Count, PL_SA);
      N_Idx  := Find (List, Count, PL_Nonce);
      if SA_Idx = 0 or else N_Idx = 0 then
         return;
      end if;
      SA_Select (Plain (1 .. PLen), List (SA_Idx), Proto_ESP, Found, PN, Addke,
                 Peer_SPI);
      if not Found then
         return;
      end if;
      declare
         DF : Cursor_Pos;
         DL : Message_Length;
         E  : Error_Kind;
      begin
         Get_Nonce (Plain (1 .. PLen), List (N_Idx), DF, DL, E);
         if E /= No_Error or else DL < 16 or else DL > Crypto.Max_Nonce then
            return;
         end if;
         Crypto.Gen_Random (Our_SPI);
         Crypto.Gen_Random (Our_Nr);
         --  KEYMAT = prf+(SK_d, Ni | Nr); the rekey initiator (the peer) is Ni.
         Crypto.Derive_Child_Keys (S.Keys.SK_d, Plain (DF .. DF + DL - 1),
                                   Our_Nr, New_I, New_R);
      end;
      --  Install the new CHILD SA, replacing the old keys and SPIs.
      S.Child_SPI_In  := Our_SPI;
      S.Child_SPI_Out := Peer_SPI;
      S.ESP_SK_I := New_I;
      S.ESP_SK_R := New_R;

      declare
         Inner   : Byte_Buffer (1 .. Max_Inner) := (others => 0);
         Ch      : Chain;
         First_O : Octet;
         IL      : Message_Length;
         BOk     : Boolean;
      begin
         Chain_Init (Ch);
         Add_Child_Payloads (Inner, Ch, Our_SPI, Our_Nr,
                             S.Neg_TSi, S.Neg_TSr, BOk);
         if not BOk then
            return;
         end if;
         Chain_Done (Ch, First_O, IL, BOk);
         if not BOk or else IL < 1 or else IL > Max_Inner then
            return;
         end if;
         Send_Encrypted (S, Inner (1 .. IL), First_O, Exch_CREATE_CHILD_SA,
                         Base_Flags (S) or Flag_Response, MID,
                         Out_Buf, Out_Len, Ok);
      end;
   end Handle_Rekey_Child;

   procedure Recv_Rekey_Child_Resp
     (S : in out Session; In_Buf : Byte_Buffer; Ok : out Boolean)
   is
      Plain   : Byte_Buffer (1 .. Max_Inner);
      PLen    : Message_Length;
      First_T : Octet;
      DOk     : Boolean;
      List    : Payload_Array;
      Count   : Payload_Count;
      Err     : Error_Kind;
      SA_Idx, N_Idx : Payload_Count;
      Found   : Boolean;
      PN      : Octet;        --  unused
      Addke   : Boolean;
      Peer_SPI : Byte_Buffer (1 .. 4);
      New_I, New_R : Byte_Buffer (1 .. Crypto.SK_E_Len);
   begin
      Ok := False;
      if not S.Rekey_Active or else In_Buf'Last < Header_Size then
         return;
      end if;
      if In_Buf (19) /= Exch_CREATE_CHILD_SA then
         return;
      end if;
      Recv_Encrypted (S, In_Buf, Plain, PLen, First_T, DOk);
      if not DOk or else PLen < 1 then
         return;
      end if;
      Parse_Payloads (Plain (1 .. PLen), First_T, 1, List, Count, Err);
      if Err /= No_Error then
         return;
      end if;
      SA_Idx := Find (List, Count, PL_SA);
      N_Idx  := Find (List, Count, PL_Nonce);
      if SA_Idx = 0 or else N_Idx = 0 then
         return;
      end if;
      SA_Select (Plain (1 .. PLen), List (SA_Idx), Proto_ESP, Found, PN, Addke,
                 Peer_SPI);
      if not Found then
         return;
      end if;
      declare
         DF : Cursor_Pos;
         DL : Message_Length;
         E  : Error_Kind;
      begin
         Get_Nonce (Plain (1 .. PLen), List (N_Idx), DF, DL, E);
         if E /= No_Error or else DL < 16 or else DL > Crypto.Max_Nonce then
            return;
         end if;
         --  We are the rekey initiator: our stored nonce is Ni, the peer's Nr.
         Crypto.Derive_Child_Keys (S.Keys.SK_d, S.Rekey_Ni,
                                   Plain (DF .. DF + DL - 1), New_I, New_R);
      end;
      S.Child_SPI_In  := S.Rekey_SPI_In;
      S.Child_SPI_Out := Peer_SPI;
      S.ESP_SK_I := New_I;
      S.ESP_SK_R := New_R;
      S.Rekey_Active := False;
      Ok := True;
   end Recv_Rekey_Child_Resp;

   function Child_SA (S : Session) return Child_SA_Params is
   begin
      return
        (Ready    => S.Child_Ready,
         Send_SPI => S.Child_SPI_Out,
         Recv_SPI => S.Child_SPI_In,
         Send_Key => (if S.Cfg.Role = Initiator then S.ESP_SK_I else S.ESP_SK_R),
         Recv_Key => (if S.Cfg.Role = Initiator then S.ESP_SK_R else S.ESP_SK_I),
         TSi      => S.Neg_TSi,
         TSr      => S.Neg_TSr);
   end Child_SA;

end IKEv2.State_Machine;

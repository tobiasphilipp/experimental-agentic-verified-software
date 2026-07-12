--  Body of SPARK.Network.TLS.Session.Process — the per-flight handshake driver
--  for both roles (RFC 8446 §4).  Process consumes the inbound record stream
--  (one peer flight) and produces this side's response flight.  Transcript
--  snapshots are taken at exactly the points §4.4.3/§4.4.4/§7.1 require.
--
--  Note: HelloRetryRequest is parsed by the codec and tested there, but the
--  driver does not negotiate a retry — the client always offers an x25519
--  key_share, so a conformant peer never needs to send one.  An HRR is treated
--  as a fatal handshake_failure here.

separate (SPARK.Network.TLS.Session)
procedure Process
  (S : in out Session; In_Buf : Byte_Buffer;
   Out_Buf : out Byte_Buffer; Out_Len : out Record_Length;
   Success : out Boolean; Done : out Boolean)
is
   Off : Natural := 0;          --  bytes written to Out_Buf so far
   Ok  : Boolean := True;

   --  Read a big-endian uint24 at Buf (P + 1 .. P + 3).
   function U24_At (Buf : Byte_Buffer; P : Natural) return Natural
     with Pre  => Buf'First = 1 and then P >= 1
                  and then P <= Buf'Last and then Buf'Last - P >= 3,
          Post => U24_At'Result <= 16#FF_FFFF#
   is
   begin
      return Natural (Buf (P + 1)) * 65_536
           + Natural (Buf (P + 2)) * 256
           + Natural (Buf (P + 3));
   end U24_At;

   --  Handle a Certificate message (client- or server-side leaf): extract the
   --  peer's Ed25519 key and check it chains to the configured trust anchor.
   procedure On_Cert
     (Msg : Byte_Buffer; MLen : Natural; Fatal : out Octet; Bad : out Boolean)
     with Pre => Msg'First = 1 and then MLen in 1 .. Msg'Last
                 and then Msg'Last <= Max_Handshake
   is
      Spans : HS.Cert_Span_Array;
      Count : Natural;
      Err   : Error_Kind;
      A_Ok  : Boolean;
   begin
      Bad := False;
      Fatal := AD_Bad_Certificate;
      HS.Parse_Certificate_Chain (Msg (1 .. MLen), Spans, Count, Err);
      if Err /= No_Error then
         Bad := True; return;
      end if;
      if Count > 0 then
         declare
            Chain    : AU.Cert_Array;
            Leaf_Key : AU.Public_Key;
            Valid    : Boolean;
         begin
            --  Copy each received cert into a 1-based chain holder.
            for I in 1 .. Count loop
               pragma Loop_Invariant (Count <= AU.Max_Cert_Chain);
               if Spans (I).Len not in 1 .. AU.Max_Chain_Cert
                 or else Spans (I).First > MLen
                 or else Spans (I).Len > MLen - Spans (I).First + 1
               then
                  Bad := True; return;
               end if;
               Chain (I).Len := Spans (I).Len;
               Chain (I).Data (1 .. Spans (I).Len) :=
                 Msg (Spans (I).First .. Spans (I).First + Spans (I).Len - 1);
            end loop;
            if Chain (1).Len not in 1 .. AU.Max_Chain_Cert then
               Bad := True; return;
            end if;
            AU.Extract_Public_Key
              (Chain (1).Data (1 .. Chain (1).Len), S.Peer_Key, S.Peer_Key_OK);
            if not S.Peer_Key_OK then
               Bad := True; return;
            end if;
            --  Trust: either the leaf is directly signed by the pinned anchor
            --  (issuer / CA pinning -- e.g. a pinned intermediate whose chain to
            --  a root uses algorithms we do not implement), or the full received
            --  chain validates to the anchor.
            AU.Verify_Issuer_Sig
              (Chain (1).Data (1 .. Chain (1).Len), S.Anchor, Valid);
            if not Valid then
               AU.Verify_Chain (Chain, Count, S.Anchor, Leaf_Key, Valid);
            end if;
            if not Valid then
               Bad := True; Fatal := AD_Unknown_CA; return;
            end if;
         end;
      end if;
      Absorb (S, Msg, MLen, A_Ok);
      if not A_Ok then Bad := True; Fatal := AD_Internal_Error; return; end if;
      if S.State = G.C_Wait_Cert_CR or else S.State = G.C_Wait_Cert then
         S.State := G.C_Wait_CV;
      end if;
   end On_Cert;

   --  Process one inbound handshake message Msg (1 .. MLen) (a complete,
   --  1-based handshake message) according to the current state, updating S and
   --  building any immediate response into Out_Buf.
   procedure On_HS_Message
     (Msg : Byte_Buffer; MLen : Natural; Fatal : out Octet; Bad : out Boolean)
     with Pre => Msg'First = 1 and then MLen in 1 .. Msg'Last
                 and then Msg'Last <= Max_Handshake
   is
      A_Ok : Boolean;
      Snap : Hash_Output;
      MType : constant Octet := Msg (1);
   begin
      Bad := False;
      Fatal := AD_Handshake_Failure;

      case S.State is
         ------------------------------------------------------------------
         --  Client receiving the server's first flight
         ------------------------------------------------------------------
         when G.C_Wait_EE =>
            if MType /= HT_Encrypted_Extensions then
               Bad := True; Fatal := AD_Unexpected_Message; return;
            end if;
            Absorb (S, Msg, MLen, A_Ok);
            if not A_Ok then Bad := True; Fatal := AD_Internal_Error; return; end if;
            S.State := G.C_Wait_Cert_CR;

         when G.C_Wait_Cert_CR =>
            if MType = HT_Certificate_Request then
               Absorb (S, Msg, MLen, A_Ok);
               S.Client_Auth := True;
               S.State := G.C_Wait_Cert;
            elsif MType = HT_Certificate then
               --  fall through to certificate handling
               S.State := G.C_Wait_Cert;
               On_Cert (Msg, MLen, Fatal, Bad);
            else
               Bad := True; Fatal := AD_Unexpected_Message;
            end if;

         when G.C_Wait_Cert =>
            On_Cert (Msg, MLen, Fatal, Bad);

         when G.C_Wait_CV =>
            if MType /= HT_Certificate_Verify then
               Bad := True; Fatal := AD_Unexpected_Message; return;
            end if;
            TH (S, Snap);    --  Transcript-Hash(.. server Certificate)
            declare
               Scheme : U16;
               Sig    : HS.Span;
               Err    : Error_Kind;
            begin
               HS.Parse_Certificate_Verify (Msg (1 .. MLen), Scheme, Sig, Err);
               if Err /= No_Error or else not S.Peer_Key_OK
                 or else Sig.Len not in 1 .. 1024
               then
                  Bad := True; Fatal := AD_Decrypt_Error; return;
               end if;
               declare
                  Raw : Byte_Buffer (1 .. 1024) := (others => 0);
               begin
                  Raw (1 .. Sig.Len) := Msg (Sig.First .. Sig.First + Sig.Len - 1);
                  if not AU.Verify_Handshake_Sig
                           (True, S.Peer_Key, Scheme, Snap, Raw (1 .. Sig.Len))
                  then
                     Bad := True; Fatal := AD_Decrypt_Error; return;
                  end if;
               end;
            end;
            Absorb (S, Msg, MLen, A_Ok);
            S.State := G.C_Wait_Finished;

         when G.C_Wait_Finished =>
            if MType /= HT_Finished then
               Bad := True; Fatal := AD_Unexpected_Message; return;
            end if;
            TH (S, Snap);    --  Transcript-Hash(.. server CertificateVerify)
            declare
               FK, Expect, Got : Hash_Output;
               VErr : Error_Kind;
            begin
               SCH.Finished_Key (S.S_HS_Sec, FK);
               AU.Compute_Finished (FK, Snap, Expect);
               HS.Parse_Finished (Msg (1 .. MLen), Got, VErr);
               if VErr /= No_Error
                 or else Byte_Buffer (Got) /= Byte_Buffer (Expect)
               then
                  Bad := True; Fatal := AD_Decrypt_Error; return;
               end if;
            end;
            Absorb (S, Msg, MLen, A_Ok);
            S.Peer_Fin_OK := True;
            Derive_Master (S);   --  now safe: transcript includes server Finished

         ------------------------------------------------------------------
         --  Server receiving the client's authentication flight
         ------------------------------------------------------------------
         when G.Sv_Wait_Cert =>
            if MType /= HT_Certificate then
               Bad := True; Fatal := AD_Unexpected_Message; return;
            end if;
            On_Cert (Msg, MLen, Fatal, Bad);
            --  On_Cert advances to C_Wait_CV; remap to the server CV wait.
            if not Bad then
               if S.Peer_Key_OK then
                  S.State := G.Sv_Wait_CV;
               else
                  S.State := G.Sv_Wait_Finished;   --  empty cert: no client auth
               end if;
            end if;

         when G.Sv_Wait_CV =>
            if MType /= HT_Certificate_Verify then
               Bad := True; Fatal := AD_Unexpected_Message; return;
            end if;
            TH (S, Snap);
            declare
               Scheme : U16;
               Sig    : HS.Span;
               Err    : Error_Kind;
            begin
               HS.Parse_Certificate_Verify (Msg (1 .. MLen), Scheme, Sig, Err);
               if Err /= No_Error or else not S.Peer_Key_OK
                 or else Sig.Len not in 1 .. 1024
               then
                  Bad := True; Fatal := AD_Decrypt_Error; return;
               end if;
               declare
                  Raw : Byte_Buffer (1 .. 1024) := (others => 0);
               begin
                  Raw (1 .. Sig.Len) := Msg (Sig.First .. Sig.First + Sig.Len - 1);
                  if not AU.Verify_Handshake_Sig
                           (False, S.Peer_Key, Scheme, Snap, Raw (1 .. Sig.Len))
                  then
                     Bad := True; Fatal := AD_Decrypt_Error; return;
                  end if;
               end;
            end;
            Absorb (S, Msg, MLen, A_Ok);
            S.State := G.Sv_Wait_Finished;

         when G.Sv_Wait_Flight2 | G.Sv_Wait_Finished =>
            if MType /= HT_Finished then
               Bad := True; Fatal := AD_Unexpected_Message; return;
            end if;
            TH (S, Snap);
            declare
               FK, Expect, Got : Hash_Output;
               VErr : Error_Kind;
            begin
               SCH.Finished_Key (S.C_HS_Sec, FK);
               AU.Compute_Finished (FK, Snap, Expect);
               HS.Parse_Finished (Msg (1 .. MLen), Got, VErr);
               if VErr /= No_Error
                 or else Byte_Buffer (Got) /= Byte_Buffer (Expect)
               then
                  Bad := True; Fatal := AD_Decrypt_Error; return;
               end if;
            end;
            S.Peer_Fin_OK := True;
            --  Install application keys (§7.3): server reads client app data.
            Set_Ctx (S.Wr, S.S_AP_Sec);
            Set_Ctx (S.Rd, S.C_AP_Sec);
            S.Have_AP_Keys := True;
            S.State := G.S_Connected;

         when others =>
            Bad := True; Fatal := AD_Unexpected_Message;
      end case;
   end On_HS_Message;

   --  Iterate the concatenated handshake messages in Content (1 .. CLen).
   procedure Process_HS_Content
     (Content : Byte_Buffer; CLen : Natural; Fatal : out Octet; Bad : out Boolean)
     with Pre => Content'First = 1 and then CLen <= Content'Last
                 and then Content'Last <= Max_Handshake
   is
      P : Natural := 1;
      MBuf : Big;
   begin
      Bad := False;
      Fatal := AD_Decode_Error;
      while P <= CLen and then CLen - P >= 3 loop
         pragma Loop_Invariant (P >= 1 and then P <= CLen + 1);
         pragma Loop_Variant (Increases => P);
         declare
            Body_Len : constant Natural := U24_At (Content, P);
            MLen     : constant Natural := 4 + Body_Len;
         begin
            if MLen > Max_Handshake or else P + MLen - 1 > CLen then
               Bad := True; Fatal := AD_Decode_Error; return;
            end if;
            MBuf := (others => 0);
            MBuf (1 .. MLen) := Content (P .. P + MLen - 1);
            On_HS_Message (MBuf, MLen, Fatal, Bad);
            if Bad then return; end if;
            P := P + MLen;
         end;
      end loop;
   end Process_HS_Content;

   --  Build the server's first flight after a valid ClientHello.
   procedure Send_Server_Flight
     (Shared : Byte_Buffer; Out_Buf : in out Byte_Buffer; Off : in out Natural;
      Fail_Desc : out Octet; Bad : out Boolean)
     with Pre => Shared'Length in 1 .. 256
                 and then Out_Buf'First = 1 and then Out_Buf'Last = Max_Record
                 and then Off <= Max_Record
   is
      Msg  : Big;
      MLen : Natural;
      B_Ok : Boolean;
      Snap : Hash_Output;
   begin
      Bad := False;
      Fail_Desc := AD_Internal_Error;
      Derive_Handshake_Keys (S, Shared);

      --  EncryptedExtensions
      HS.Build_Encrypted_Extensions (Msg, MLen, B_Ok);
      if B_Ok and then MLen <= Max_Fragment then
         Emit_HS (S, Msg, MLen, Out_Buf, Off, Ok);
      else Bad := True; return; end if;

      --  CertificateRequest (mutual auth)
      if S.Request_Auth then
         HS.Build_Certificate_Request (Msg, MLen, B_Ok);
         if B_Ok and then MLen <= Max_Fragment then
            Emit_HS (S, Msg, MLen, Out_Buf, Off, Ok);
            S.Client_Auth := True;
         else Bad := True; return; end if;
      end if;

      --  Certificate (our leaf)
      if S.Cert_Len in 1 .. Max_Cert then
         HS.Build_Certificate (S.Cert (1 .. S.Cert_Len), Msg, MLen, B_Ok);
         if B_Ok and then MLen <= Max_Fragment then
            Emit_HS (S, Msg, MLen, Out_Buf, Off, Ok);
         else Bad := True; return; end if;
      else Bad := True; return; end if;

      --  CertificateVerify (sign Transcript-Hash(.. our Certificate))
      TH (S, Snap);
      declare
         Sig : AU.Ed_Sig;
      begin
         AU.Sign_Cert_Verify (True, S.Seed, Snap, Sig);
         HS.Build_Certificate_Verify (Sig, Msg, MLen, B_Ok);
      end;
      if B_Ok and then MLen <= Max_Fragment then
         Emit_HS (S, Msg, MLen, Out_Buf, Off, Ok);
      else Bad := True; return; end if;

      --  Finished
      declare
         FK, VD : Hash_Output;
      begin
         TH (S, Snap);
         SCH.Finished_Key (S.S_HS_Sec, FK);
         AU.Compute_Finished (FK, Snap, VD);
         HS.Build_Finished (VD, Msg, MLen, B_Ok);
      end;
      if B_Ok and then MLen <= Max_Fragment then
         Emit_HS (S, Msg, MLen, Out_Buf, Off, Ok);
      else Bad := True; return; end if;

      Derive_Master (S);   --  transcript now CH..server Finished
      if not Ok then Bad := True; return; end if;
      S.State := (if S.Client_Auth then G.Sv_Wait_Cert else G.Sv_Wait_Flight2);
   end Send_Server_Flight;

   --  Build the client's flight (optional Certificate/CertificateVerify then
   --  Finished) and install application keys.
   procedure Send_Client_Flight
     (Out_Buf : in out Byte_Buffer; Off : in out Natural;
      Fail_Desc : out Octet; Bad : out Boolean)
     with Pre => Out_Buf'First = 1 and then Out_Buf'Last = Max_Record
                 and then Off <= Max_Record
   is
      Msg  : Big;
      MLen : Natural;
      B_Ok : Boolean;
      Snap : Hash_Output;
   begin
      Bad := False;
      Fail_Desc := AD_Internal_Error;

      if S.Client_Auth then
         if S.Cert_Len in 1 .. Max_Cert then
            HS.Build_Certificate (S.Cert (1 .. S.Cert_Len), Msg, MLen, B_Ok);
         else
            HS.Build_Empty_Certificate (Msg, MLen, B_Ok);
         end if;
         if B_Ok and then MLen <= Max_Fragment then
            Emit_HS (S, Msg, MLen, Out_Buf, Off, Ok);
         else Bad := True; return; end if;

         if S.Cert_Len in 1 .. Max_Cert then
            TH (S, Snap);
            declare
               Sig : AU.Ed_Sig;
            begin
               AU.Sign_Cert_Verify (False, S.Seed, Snap, Sig);
               HS.Build_Certificate_Verify (Sig, Msg, MLen, B_Ok);
            end;
            if B_Ok and then MLen <= Max_Fragment then
               Emit_HS (S, Msg, MLen, Out_Buf, Off, Ok);
            else Bad := True; return; end if;
         end if;
      end if;

      --  Client Finished
      declare
         FK, VD : Hash_Output;
      begin
         TH (S, Snap);
         SCH.Finished_Key (S.C_HS_Sec, FK);
         AU.Compute_Finished (FK, Snap, VD);
         HS.Build_Finished (VD, Msg, MLen, B_Ok);
      end;
      if B_Ok and then MLen <= Max_Fragment then
         Emit_HS (S, Msg, MLen, Out_Buf, Off, Ok);
      else Bad := True; return; end if;

      if not Ok then Bad := True; return; end if;
      --  Application keys (§7.3): client writes/reads app data.
      Set_Ctx (S.Wr, S.C_AP_Sec);
      Set_Ctx (S.Rd, S.S_AP_Sec);
      S.Have_AP_Keys := True;
      S.State := G.S_Connected;
   end Send_Client_Flight;

   --  Iterate inbound records.
   RP : Natural := 1;
   Fatal : Octet;
   Bad   : Boolean := False;
begin
   Out_Buf := (others => 0);
   Out_Len := 0;
   Success := True;
   Done := False;

   if G.Terminal (S.State) then
      Fail (S, AD_Unexpected_Message, Out_Buf, Out_Len, Success);
      return;
   end if;

   ---------------------------------------------------------------------------
   --  Server: a fresh ClientHello arrives as a single plaintext record.
   ---------------------------------------------------------------------------
   if S.Role = G.Server and then S.State = G.Sv_Start then
      if In_Buf'Last < Record_Header + 1
        or else In_Buf (1) /= CT_Handshake
      then
         Fail (S, AD_Unexpected_Message, Out_Buf, Out_Len, Success);
         return;
      end if;
      declare
         RLen : constant Natural :=
           Natural (In_Buf (4)) * 256 + Natural (In_Buf (5));
         CH   : HS.Client_Hello;
         MBuf : Big;
      begin
         if RLen = 0 or else Record_Header + RLen > In_Buf'Last
           or else RLen > Max_Handshake
         then
            Fail (S, AD_Decode_Error, Out_Buf, Out_Len, Success);
            return;
         end if;
         MBuf := (others => 0);
         MBuf (1 .. RLen) := In_Buf (Record_Header + 1 .. Record_Header + RLen);
         HS.Parse_Client_Hello (MBuf (1 .. RLen), CH);
         if CH.Status /= No_Error or else not CH.Has_AES128GCM
           or else not CH.Has_TLS13 or else not CH.Has_Ed25519
         then
            Fail (S, AD_Handshake_Failure, Out_Buf, Out_Len, Success);
            return;
         end if;
         --  Pick a mutually supported group, preferring the hybrid.
         declare
            Pick : U16 := 0;
            CShare : Big := (others => 0);
            CS_Len : Natural := 0;
            Sid_Len : Natural := 0;
         begin
            if S.Offer_Hybrid and then CH.Offer_Hybrid and then CH.Has_H_Share
              and then CH.Hybrid_Share.Len in 1 .. GR.Max_Share
              and then CH.Hybrid_Share.First <= RLen
              and then CH.Hybrid_Share.Len <= RLen - CH.Hybrid_Share.First + 1
            then
               Pick := Group_X25519MLKEM768;
               CS_Len := CH.Hybrid_Share.Len;
               CShare (1 .. CS_Len) :=
                 MBuf (CH.Hybrid_Share.First
                       .. CH.Hybrid_Share.First + CS_Len - 1);
            elsif CH.Offer_X25519 and then CH.Has_X_Share
              and then CH.X25519_Share.Len in 1 .. GR.Max_Share
              and then CH.X25519_Share.First <= RLen
              and then CH.X25519_Share.Len <= RLen - CH.X25519_Share.First + 1
            then
               Pick := Group_X25519;
               CS_Len := CH.X25519_Share.Len;
               CShare (1 .. CS_Len) :=
                 MBuf (CH.X25519_Share.First
                       .. CH.X25519_Share.First + CS_Len - 1);
            else
               Fail (S, AD_Handshake_Failure, Out_Buf, Out_Len, Success);
               return;
            end if;
            S.Group := Pick;
            --  Echo the client's legacy_session_id (RFC 8446 §4.1.3): OpenSSL
            --  requires the ServerHello to mirror it for middlebox compat.
            S.Legacy_Sid := (others => 0);
            if CH.Legacy_Sid.Len in 1 .. 32
              and then CH.Legacy_Sid.First <= RLen
              and then CH.Legacy_Sid.Len <= RLen - CH.Legacy_Sid.First + 1
            then
               Sid_Len := CH.Legacy_Sid.Len;
               S.Legacy_Sid (1 .. Sid_Len) :=
                 MBuf (CH.Legacy_Sid.First
                       .. CH.Legacy_Sid.First + Sid_Len - 1);
            end if;

            Absorb (S, MBuf, RLen, Ok);
            if not Ok then
               Fail (S, AD_Internal_Error, Out_Buf, Out_Len, Success);
               return;
            end if;

            --  Key exchange and ServerHello.
            declare
               SShare : Byte_Buffer (1 .. GR.Max_Share);
               SS_Len : Natural;
               Secret : Byte_Buffer (1 .. GR.Max_Shared);
               Sec_Len : Natural;
               Err : Error_Kind;
               SHM : Big;
               SHLen : Natural;
               B_Ok : Boolean;
               Rec : Byte_Buffer (1 .. Max_Record);
               RecLen : Natural;
               Rnd : Hello_Random;
            begin
               if CS_Len not in 1 .. GR.Max_Share then
                  Fail (S, AD_Internal_Error, Out_Buf, Out_Len, Success);
                  return;
               end if;
               GR.Server_Exchange (Pick, CShare (1 .. CS_Len),
                                   SShare, SS_Len, Secret, Sec_Len, Err);
               if Err /= No_Error or else Sec_Len not in 1 .. 256
                 or else SS_Len not in 1 .. GR.Max_Share
               then
                  Fail (S, AD_Handshake_Failure, Out_Buf, Out_Len, Success);
                  return;
               end if;
               SPARK.Crypto.Random.Random_Bytes (Rnd);
               HS.Build_Server_Hello (Rnd, S.Legacy_Sid (1 .. Sid_Len), Pick,
                                      SShare (1 .. SS_Len), SHM, SHLen, B_Ok);
               if not B_Ok or else SHLen > Max_Fragment then
                  Fail (S, AD_Internal_Error, Out_Buf, Out_Len, Success);
                  return;
               end if;
               Absorb (S, SHM, SHLen, Ok);
               Plain_HS (SHM, SHLen, Rec, RecLen, B_Ok);
               if Ok and then B_Ok then
                  Put_Rec (Out_Buf, Off, Rec, RecLen, Ok);
               else
                  Ok := False;
               end if;
               if not Ok then
                  Fail (S, AD_Internal_Error, Out_Buf, Out_Len, Success);
                  return;
               end if;
               Send_Server_Flight (Secret (1 .. Sec_Len), Out_Buf, Off, Fatal, Bad);
               if Bad or else not Ok then
                  Fail (S, Fatal, Out_Buf, Out_Len, Success);
                  return;
               end if;
            end;
         end;
      end;
      Out_Len := (if Off <= Max_Record then Off else Max_Record);
      Success := True;
      Done := False;
      return;
   end if;

   ---------------------------------------------------------------------------
   --  Client first flight, or either side's later flights: walk records.
   ---------------------------------------------------------------------------
   while RP <= In_Buf'Last and then In_Buf'Last - RP >= Record_Header - 1 loop
      pragma Loop_Invariant (RP >= 1 and then RP <= In_Buf'Last + 1);
      pragma Loop_Variant (Increases => RP);
      declare
         RType : constant Octet := In_Buf (RP);
         RLen  : constant Natural :=
           Natural (In_Buf (RP + 3)) * 256 + Natural (In_Buf (RP + 4));
         Rec_Total : constant Natural := Record_Header + RLen;
      begin
         exit when RLen = 0 or else RP + Rec_Total - 1 > In_Buf'Last;

         if RType = CT_Change_Cipher_Spec then
            null;   --  middlebox-compatibility CCS, ignored (§5)

         elsif RType = CT_Handshake and then S.State = G.C_Wait_SH then
            --  Plaintext ServerHello.
            declare
               MBuf : Big;
               SH   : HS.Server_Hello;
            begin
               if RLen > Max_Handshake then
                  Fail (S, AD_Decode_Error, Out_Buf, Out_Len, Success); return;
               end if;
               MBuf := (others => 0);
               MBuf (1 .. RLen) :=
                 In_Buf (RP + Record_Header .. RP + Record_Header + RLen - 1);
               HS.Parse_Server_Hello (MBuf (1 .. RLen), SH);
               if SH.Status /= No_Error or else SH.Is_HRR or else SH.Downgrade
                 or else not SH.Has_TLS13
                 or else SH.Cipher_Suite /= TLS_AES_128_GCM_SHA256
                 or else not SH.Has_Key_Share
                 or else SH.Key_Share.Len not in 1 .. GR.Max_Share
                 or else SH.Key_Share.First > RLen
                 or else SH.Key_Share.Len > RLen - SH.Key_Share.First + 1
               then
                  Fail (S, AD_Illegal_Parameter, Out_Buf, Out_Len, Success);
                  return;
               end if;
               Absorb (S, MBuf, RLen, Ok);
               S.Group := SH.Selected_Group;
               declare
                  Sv_Share : Byte_Buffer (1 .. GR.Max_Share) := (others => 0);
                  Secret   : Byte_Buffer (1 .. GR.Max_Shared);
                  Sec_Len  : Natural;
                  Err      : Error_Kind;
               begin
                  Sv_Share (1 .. SH.Key_Share.Len) :=
                    MBuf (SH.Key_Share.First
                          .. SH.Key_Share.First + SH.Key_Share.Len - 1);
                  GR.Client_Complete (S.KX, Sv_Share (1 .. SH.Key_Share.Len),
                                      Secret, Sec_Len, Err);
                  if Err /= No_Error or else Sec_Len not in 1 .. 256 then
                     Fail (S, AD_Illegal_Parameter, Out_Buf, Out_Len, Success);
                     return;
                  end if;
                  Derive_Handshake_Keys (S, Secret (1 .. Sec_Len));
               end;
               S.State := G.C_Wait_EE;
            end;

         elsif RType = CT_Application_Data and then S.Have_HS_Keys then
            --  Encrypted handshake records.
            declare
               Content : Byte_Buffer (1 .. Max_Record) := (others => 0);
               Rec_Buf : Byte_Buffer (1 .. Max_Record) := (others => 0);
               CLen    : Natural;
               CType   : Octet;
               Err     : Error_Kind;
            begin
               Rec_Buf (1 .. Rec_Total) := In_Buf (RP .. RP + Rec_Total - 1);
               Recs.Unprotect (S.Rd, Rec_Buf (1 .. Rec_Total),
                              Content, CLen, CType, Err);
               if Err /= No_Error then
                  Fail (S, AD_Bad_Record_MAC, Out_Buf, Out_Len, Success); return;
               end if;
               if CType = CT_Handshake and then CLen <= Max_Handshake then
                  Process_HS_Content (Content, CLen, Fatal, Bad);
                  if Bad then
                     Fail (S, Fatal, Out_Buf, Out_Len, Success); return;
                  end if;
               elsif CType = CT_Alert then
                  S.State := G.S_Error;
                  Success := False;
                  return;
               end if;
            end;
         end if;

         RP := RP + Rec_Total;
      end;
   end loop;

   ---------------------------------------------------------------------------
   --  If the client has just verified the server's Finished, send its flight.
   ---------------------------------------------------------------------------
   if S.Role = G.Client and then S.State = G.C_Wait_Finished
     and then S.Peer_Fin_OK
   then
      Send_Client_Flight (Out_Buf, Off, Fatal, Bad);
      if Bad or else not Ok then
         Fail (S, Fatal, Out_Buf, Out_Len, Success);
         return;
      end if;
      Done := True;
   elsif S.State = G.S_Connected then
      Done := True;
   end if;

   Out_Len := (if Off <= Max_Record then Off else Max_Record);
   Success := S.State /= G.S_Error;
end Process;

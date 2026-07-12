with Interfaces; use Interfaces;
with SPARK.Network.TLS.Handshake;
with SPARK.Network.TLS.Schedule;
with SPARK.Crypto.Random;

package body SPARK.Network.TLS.Session
  with SPARK_Mode => On
is
   package HS   renames SPARK.Network.TLS.Handshake;
   package SCH  renames SPARK.Network.TLS.Schedule;
   package Recs renames SPARK.Network.TLS.Records;
   package TRN  renames SPARK.Network.TLS.Transcript;
   package GR   renames SPARK.Network.TLS.Groups;
   package AU   renames SPARK.Network.TLS.Auth;

   use type Octet;
   use type U16;
   use type Byte_Buffer;
   use type G.Role_Type;
   use type G.Protocol_State;

   subtype Big is Byte_Buffer (1 .. Max_Handshake);

   ---------------------------------------------------------------------------
   --  Small helpers
   ---------------------------------------------------------------------------

   --  Append RLen octets of Rec to Out_Buf after Off bytes; advance Off.
   procedure Put_Rec
     (Out_Buf : in out Byte_Buffer; Off : in out Natural;
      Rec : Byte_Buffer; RLen : Natural; Ok : in out Boolean)
     with Pre => Out_Buf'First = 1 and then Out_Buf'Last <= Max_Record
                 and then Rec'First = 1 and then RLen <= Rec'Last
                 and then Off <= Max_Record,
          Post => Off <= Max_Record
   is
   begin
      if Ok and then Off <= Out_Buf'Last and then RLen <= Out_Buf'Last - Off then
         if RLen > 0 then
            Out_Buf (Off + 1 .. Off + RLen) := Rec (1 .. RLen);
         end if;
         Off := Off + RLen;
      else
         Ok := False;
      end if;
   end Put_Rec;

   --  Wrap a handshake message as a plaintext TLSPlaintext record (§5.1).
   procedure Plain_HS
     (Msg : Byte_Buffer; MLen : Natural;
      Rec : out Byte_Buffer; RLen : out Natural; Ok : out Boolean)
     with Pre => Msg'First = 1 and then MLen <= Msg'Last
                 and then Rec'First = 1 and then Rec'Last = Max_Record,
          Post => RLen <= Rec'Last
   is
   begin
      Rec := (others => 0);
      RLen := 0;
      Ok := False;
      if MLen <= Max_Fragment and then MLen <= Rec'Last - Record_Header then
         Rec (1) := CT_Handshake;
         Rec (2) := Octet (Shift_Right (TLS12_Version, 8));
         Rec (3) := Octet (TLS12_Version and 16#FF#);
         Rec (4) := Octet (Shift_Right (U16 (MLen), 8));
         Rec (5) := Octet (U16 (MLen) and 16#FF#);
         if MLen > 0 then
            Rec (Record_Header + 1 .. Record_Header + MLen) := Msg (1 .. MLen);
         end if;
         RLen := Record_Header + MLen;
         Ok := True;
      end if;
   end Plain_HS;

   --  Derive traffic key/iv from Secret and install them into Ctx.  Taking the
   --  context directly (rather than the whole Session) avoids the SPARK 6.4.2
   --  aliasing that arises from passing S together with one of its components.
   procedure Set_Ctx (Ctx : out Recs.Rec_Context; Secret : Hash_Output)
     with Global => null
   is
      K  : AEAD_Key;
      IV : AEAD_IV;
   begin
      SCH.Traffic_Key_IV (Secret, K, IV);
      Recs.Set_Keys (Ctx, K, IV);
   end Set_Ctx;

   --  Snapshot the current transcript hash.
   procedure TH (S : Session; Digest : out Hash_Output) is
   begin
      TRN.Hash (S.TR, Digest);
   end TH;

   --  Append a handshake message to the running transcript (§4.4.1).
   procedure Absorb
     (S : in out Session; Msg : Byte_Buffer; MLen : Natural; Ok : out Boolean)
     with Pre => Msg'First = 1 and then MLen <= Msg'Last
   is
   begin
      if MLen <= Max_Handshake then
         TRN.Append (S.TR, Msg (1 .. MLen), Ok);
      else
         Ok := False;
      end if;
   end Absorb;

   --  Protect a handshake message and append the resulting record to Out_Buf,
   --  also absorbing it into the transcript.
   procedure Emit_HS
     (S : in out Session; Msg : Byte_Buffer; MLen : Natural;
      Out_Buf : in out Byte_Buffer; Off : in out Natural; Ok : in out Boolean)
     with Pre  => Msg'First = 1 and then MLen <= Msg'Last
                  and then Out_Buf'First = 1 and then Out_Buf'Last = Max_Record
                  and then Off <= Max_Record,
          Post => Off <= Max_Record
   is
      Rec  : Byte_Buffer (1 .. Max_Record);
      RLen : Record_Length;
      P_Ok : Boolean;
      A_Ok : Boolean;
   begin
      if not Ok or else MLen > Max_Fragment then
         Ok := False;
         return;
      end if;
      Absorb (S, Msg, MLen, A_Ok);
      Recs.Protect (S.Wr, Msg (1 .. MLen), CT_Handshake, Rec, RLen, P_Ok);
      if A_Ok and then P_Ok then
         Put_Rec (Out_Buf, Off, Rec, RLen, Ok);
      else
         Ok := False;
      end if;
   end Emit_HS;

   --  Move to the error state and emit a fatal alert (§6.2).
   procedure Fail
     (S : in out Session; Desc : Octet;
      Out_Buf : out Byte_Buffer; Out_Len : out Record_Length;
      Success : out Boolean)
     with Pre => Out_Buf'First = 1 and then Out_Buf'Last = Max_Record,
          Post => Out_Len <= Out_Buf'Last
   is
   begin
      S.State := G.S_Error;
      Out_Buf := (others => 0);
      Out_Buf (1) := CT_Alert;
      Out_Buf (2) := Octet (Shift_Right (TLS12_Version, 8));
      Out_Buf (3) := Octet (TLS12_Version and 16#FF#);
      Out_Buf (4) := 0;
      Out_Buf (5) := 2;
      Out_Buf (6) := Alert_Level_Fatal;
      Out_Buf (7) := Desc;
      Out_Len := 7;
      Success := False;
   end Fail;

   ---------------------------------------------------------------------------
   --  Key schedule derivation steps (§7.1) tied to transcript snapshots.
   ---------------------------------------------------------------------------

   --  After ServerHello: derive Handshake Secret and the handshake traffic
   --  secrets, and install the handshake-level read/write keys.
   procedure Derive_Handshake_Keys
     (S : in out Session; Shared : Byte_Buffer)
     with Pre => Shared'Length in 1 .. 256
   is
      Early : Hash_Output;
      Snap  : Hash_Output;
   begin
      SCH.Early_Secret (Early);
      SCH.Handshake_Secret (Early, Shared, S.HS_Secret);
      TH (S, Snap);   --  Transcript-Hash(ClientHello..ServerHello)
      SCH.Client_HS_Traffic (S.HS_Secret, Snap, S.C_HS_Sec);
      SCH.Server_HS_Traffic (S.HS_Secret, Snap, S.S_HS_Sec);
      if S.Role = G.Server then
         Set_Ctx (S.Wr, S.S_HS_Sec);
         Set_Ctx (S.Rd, S.C_HS_Sec);
      else
         Set_Ctx (S.Wr, S.C_HS_Sec);
         Set_Ctx (S.Rd, S.S_HS_Sec);
      end if;
      S.Have_HS_Keys := True;
   end Derive_Handshake_Keys;

   --  After the server's Finished: derive the Master Secret and application
   --  traffic secrets (kept until the side installs them).
   procedure Derive_Master
     (S : in out Session)
   is
      Snap : Hash_Output;
   begin
      SCH.Master_Secret (S.HS_Secret, S.Master);
      TH (S, Snap);   --  Transcript-Hash(ClientHello..server Finished)
      SCH.Client_AP_Traffic (S.Master, Snap, S.C_AP_Sec);
      SCH.Server_AP_Traffic (S.Master, Snap, S.S_AP_Sec);
   end Derive_Master;

   ---------------------------------------------------------------------------
   --  Init / Start
   ---------------------------------------------------------------------------

   procedure Init (S : out Session; Cfg : Config) is
   begin
      S.Role         := Cfg.Role;
      S.State        := (if Cfg.Role = G.Client then G.C_Wait_SH else G.Sv_Start);
      S.Saw_HRR      := False;
      S.Client_Auth  := False;
      S.Have_HS_Keys := False;
      S.Have_AP_Keys := False;
      S.Peer_Fin_OK  := False;
      S.Offer_Hybrid := Cfg.Offer_Hybrid;
      S.Request_Auth := Cfg.Request_Auth;
      S.Cert_Len     := Cfg.Cert_Len;
      S.Cert         := Cfg.Cert;
      S.Seed         := Cfg.Seed;
      S.Anchor       := Cfg.Anchor;
      S.Group        := 0;
      S.Legacy_Sid   := (others => 0);
      TRN.Reset (S.TR);
      S.HS_Secret    := (others => 0);
      S.Master       := (others => 0);
      S.C_HS_Sec     := (others => 0);
      S.S_HS_Sec     := (others => 0);
      S.C_AP_Sec     := (others => 0);
      S.S_AP_Sec     := (others => 0);
      Recs.Set_Keys (S.Rd, (others => 0), (others => 0));
      Recs.Set_Keys (S.Wr, (others => 0), (others => 0));
      S.Peer_Key     := AU.No_Key;
      S.Peer_Key_OK  := False;
      S.SNI_Len      := Cfg.SNI_Len;
      S.SNI          := Cfg.SNI;
      GR.Reset (S.KX);
   end Init;

   procedure Start
     (S : in out Session; Out_Buf : out Byte_Buffer;
      Out_Len : out Record_Length; Success : out Boolean)
   is
      Share   : Byte_Buffer (1 .. GR.Max_Share);
      Sh_Len  : Natural;
      Gen_Ok  : Boolean;
      Msg     : Big;
      Msg_Len : Natural;
      Rec     : Byte_Buffer (1 .. Max_Record);
      RLen    : Natural;
      Ok      : Boolean;
      No_Cookie : constant Byte_Buffer (1 .. 0) := (others => 0);
      Hybrid_Dummy : Byte_Buffer (1 .. HS.Hybrid_Share_CH) := (others => 0);
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      Success := False;

      SPARK.Crypto.Random.Random_Bytes (S.Legacy_Sid);
      --  Offer a single group: the X25519MLKEM768 hybrid when configured (our
      --  server prefers it), otherwise x25519.  Offering one group keeps a
      --  single retained private key (Client_KX); a conformant peer that does
      --  not support the offered group would send an HRR, which we do not
      --  negotiate (documented limitation).
      S.Group := (if S.Offer_Hybrid then Group_X25519MLKEM768 else Group_X25519);
      GR.Client_Generate (S.Group, S.KX, Share, Sh_Len, Gen_Ok);
      if not Gen_Ok or else Sh_Len not in 1 .. GR.Max_Share then
         return;
      end if;

      declare
         Rnd : Hello_Random;
         X_Dummy : constant Byte_Buffer (1 .. HS.X25519_Share_Len) := (others => 0);
      begin
         SPARK.Crypto.Random.Random_Bytes (Rnd);
         if S.Offer_Hybrid then
            HS.Build_Client_Hello
              (Random       => Rnd,
               Legacy_Sid   => S.Legacy_Sid,
               Offer_X25519 => False,
               X25519_Share => X_Dummy,
               Offer_Hybrid => True,
               Hybrid_Share => Share (1 .. Sh_Len),
               Cookie       => No_Cookie,
               Server_Name  => S.SNI (1 .. S.SNI_Len),
               Out_Buf      => Msg,
               Out_Len      => Msg_Len,
               Success      => Ok);
         else
            HS.Build_Client_Hello
              (Random       => Rnd,
               Legacy_Sid   => S.Legacy_Sid,
               Offer_X25519 => True,
               X25519_Share => Share (1 .. HS.X25519_Share_Len),
               Offer_Hybrid => False,
               Hybrid_Share => Hybrid_Dummy,
               Cookie       => No_Cookie,
               Server_Name  => S.SNI (1 .. S.SNI_Len),
               Out_Buf      => Msg,
               Out_Len      => Msg_Len,
               Success      => Ok);
         end if;
      end;
      if not Ok or else Msg_Len > Max_Fragment then
         return;
      end if;

      Absorb (S, Msg, Msg_Len, Ok);
      if not Ok then
         return;
      end if;
      Plain_HS (Msg, Msg_Len, Rec, RLen, Ok);
      if not Ok then
         return;
      end if;
      declare
         Off : Natural := 0;
         P_Ok : Boolean := True;
      begin
         Put_Rec (Out_Buf, Off, Rec, RLen, P_Ok);
         Out_Len := Off;
         Success := P_Ok;
      end;
      S.State := G.C_Wait_SH;
   end Start;

   ---------------------------------------------------------------------------
   --  The remaining handshake logic (Process) and the connected-phase
   --  operations are implemented in the private child below.
   ---------------------------------------------------------------------------

   procedure Process
     (S : in out Session; In_Buf : Byte_Buffer;
      Out_Buf : out Byte_Buffer; Out_Len : out Record_Length;
      Success : out Boolean; Done : out Boolean)
   is separate;

   procedure Send_App_Data
     (S : in out Session; Plain : Byte_Buffer;
      Out_Buf : out Byte_Buffer; Out_Len : out Record_Length;
      Success : out Boolean)
   is
      Rec  : Byte_Buffer (1 .. Max_Record);
      RLen : Record_Length;
      Ok   : Boolean;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      Success := False;
      if S.State /= G.S_Connected then
         return;
      end if;
      Recs.Protect (S.Wr, Plain, CT_Application_Data, Rec, RLen, Ok);
      if Ok and then RLen <= Out_Buf'Last then
         Out_Buf (1 .. RLen) := Rec (1 .. RLen);
         Out_Len := RLen;
         Success := True;
      end if;
   end Send_App_Data;

   procedure Recv_App_Data
     (S : in out Session; In_Buf : Byte_Buffer;
      Plain : out Byte_Buffer; Plain_Len : out Natural;
      Got_App : out Boolean; Err : out Error_Kind)
   is
      CType : Octet;
   begin
      Plain := (others => 0);
      Plain_Len := 0;
      Got_App := False;
      Err := No_Error;
      if S.State /= G.S_Connected then
         Err := Unexpected_Message;
         return;
      end if;
      Recs.Unprotect (S.Rd, In_Buf, Plain, Plain_Len, CType, Err);
      if Err /= No_Error then
         return;
      end if;
      if CType = CT_Application_Data then
         Got_App := True;
      elsif CType = CT_Alert then
         S.State := G.S_Closed;     --  close_notify or alert
         Plain_Len := 0;
      end if;
      --  (a post-handshake KeyUpdate would be handled here in a fuller build)
   end Recv_App_Data;

   procedure Request_Key_Update
     (S : in out Session; Out_Buf : out Byte_Buffer;
      Out_Len : out Record_Length; Success : out Boolean)
   is
      Msg  : Big;
      MLen : Natural;
      Rec  : Byte_Buffer (1 .. Max_Record);
      RLen : Record_Length;
      Ok   : Boolean;
      Next : Hash_Output;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      Success := False;
      if S.State /= G.S_Connected then
         return;
      end if;
      HS.Build_Key_Update (False, Msg, MLen, Ok);
      if not Ok or else MLen > Max_Fragment then
         return;
      end if;
      Recs.Protect (S.Wr, Msg (1 .. MLen), CT_Handshake, Rec, RLen, Ok);
      if not Ok or else RLen > Out_Buf'Last then
         return;
      end if;
      Out_Buf (1 .. RLen) := Rec (1 .. RLen);
      Out_Len := RLen;
      --  Rekey our send direction (§7.2).
      if S.Role = G.Server then
         SCH.Next_Traffic_Secret (S.S_AP_Sec, Next);
         S.S_AP_Sec := Next;
      else
         SCH.Next_Traffic_Secret (S.C_AP_Sec, Next);
         S.C_AP_Sec := Next;
      end if;
      Set_Ctx (S.Wr, Next);
      Success := True;
   end Request_Key_Update;

   procedure Close
     (S : in out Session; Out_Buf : out Byte_Buffer;
      Out_Len : out Record_Length; Success : out Boolean)
   is
      CN   : constant Byte_Buffer (1 .. 2) := (Alert_Level_Warning, AD_Close_Notify);
      Rec  : Byte_Buffer (1 .. Max_Record);
      RLen : Record_Length;
      Ok   : Boolean;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      Success := False;
      if S.State = G.S_Connected then
         Recs.Protect (S.Wr, CN, CT_Alert, Rec, RLen, Ok);
         if Ok and then RLen <= Out_Buf'Last then
            Out_Buf (1 .. RLen) := Rec (1 .. RLen);
            Out_Len := RLen;
            Success := True;
         end if;
      end if;
      S.State := G.S_Closed;
   end Close;

end SPARK.Network.TLS.Session;

with SSH.Crypto;
with SSH.Transport.Channels.Exec;
with SSH.Messages;
with SSH.Transport.Channels.PTY;
with SSH.Session_Vault;
with SSH.Transport.Message_Logic;
with SSH.Transport.IO;
with SSH.Transport.Kex_Driver;
with SSH.Transport.Key_Derivation;
with SSH.Transport.Wire;
with SSH.Types;

package body SSH.Transport.Connection.Core with SPARK_Mode => On is

   use Ada.Streams;
   use Interfaces;
   use SSH.Messages;
   use type Ada.Streams.Stream_Element_Offset;
   use type Ada.Streams.Stream_Element_Count;
   use type Interfaces.Unsigned_32;

   Local_Version : constant String :=
     "SSH-2.0-AdaSSH_0.1" & ASCII.CR & ASCII.LF;


   Authorized_Key : constant SSH.Crypto.Key_32 :=
     [16#97#, 16#b5#, 16#4d#, 16#f2#, 16#68#, 16#b8#, 16#e5#, 16#a8#,
      16#af#, 16#f2#, 16#d8#, 16#c8#, 16#54#, 16#ea#, 16#9f#, 16#84#,
      16#d0#, 16#2e#, 16#2d#, 16#e7#, 16#79#, 16#d0#, 16#fc#, 16#dc#,
      16#15#, 16#6c#, 16#31#, 16#15#, 16#47#, 16#1c#, 16#4d#, 16#01#];

   procedure Initialize (Ctx : out Connection_Context) is
   begin
      Ctx.State := Identification;
      Ctx.Handshake := SSH.Transport.Handshake.Empty_Handshake;
      Ctx.Vault_H := SSH.Session_Vault.Null_Handle;
      Ctx.Send_Seq := 0;
      Ctx.Recv_Seq := 0;
      Ctx.Sock_FD := -1;
      Ctx.Pty_Rows := 24;
      Ctx.Pty_Cols := 80;
   end Initialize;

   procedure Set_Socket_FD (Ctx : in out Connection_Context; FD : Integer) is
   begin
      Ctx.Sock_FD := FD;
   end Set_Socket_FD;

   procedure Exchange_Identification
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class)
   is
      CR     : constant Stream_Element := Stream_Element (Character'Pos (ASCII.CR));
      LF     : constant Stream_Element := Stream_Element (Character'Pos (ASCII.LF));
      Ver    : Stream_Element_Array (1 .. Local_Version'Length) := (others => 0);
      Buffer : Stream_Element_Array (1 .. 255) := (others => 0);
      Length : Stream_Element_Offset := 0;
      Byte   : Stream_Element;
      Got    : Boolean;
   begin
      --  Build and send our identification string.
      for I in Local_Version'Range loop
         Ver (Stream_Element_Offset (I)) :=
           Stream_Element (Character'Pos (Local_Version (I)));
      end loop;
      SSH.Transport.Wire.Write_Bytes (Stream, Ver);

      --  Record V_S without the trailing CR LF.
      Ctx.Handshake.V_S (1 .. Local_Version'Length - 2) :=
        Ver (1 .. Local_Version'Length - 2);
      Ctx.Handshake.V_S_Len := Stream_Element_Count (Local_Version'Length - 2);

      --  Read the client's identification line (CR/LF terminated, bounded).
      for Count in 1 .. 8192 loop
         SSH.Transport.Wire.Read_Byte (Stream, Byte, Got);
         exit when not Got;
         exit when Byte = LF;
         if Byte /= CR and then Length < Buffer'Last then
            Length := Length + 1;
            Buffer (Length) := Byte;
         end if;
         pragma Loop_Invariant (Length in 0 .. Buffer'Last);
      end loop;

      if Length > 0 then
         Ctx.Handshake.V_C (1 .. Length) := Buffer (1 .. Length);
         Ctx.Handshake.V_C_Len := Stream_Element_Count (Length);
      else
         Ctx.Handshake.V_C_Len := 0;
      end if;

      Ctx.State := Key_Exchange;
   end Exchange_Identification;

   procedure Run_Key_Exchange
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class)
   is
      Success : Boolean;
   begin
      SSH.Transport.Kex_Driver.Run_Key_Exchange
        (Stream, Ctx.Handshake, Ctx.Vault_H, Ctx.Send_Seq, Ctx.Recv_Seq, Success);
      Ctx.State := (if Success then Session else Closed);
   end Run_Key_Exchange;

   procedure Send_Service_Accept
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class;
      Name   : String)
   with
     Pre => Name'First = 1 and then Name'Length <= 200
   is
      P : constant SSH.Transport.Message_Logic.Reply_Packet :=
            SSH.Transport.Message_Logic.Build_Service_Accept (Name);
   begin
      SSH.Transport.IO.Send_Encrypted_Packet
        (Stream, P.Data (1 .. P.Len), Ctx.Vault_H, Ctx.Send_Seq);
   end Send_Service_Accept;

   procedure Send_Userauth_Failure
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class)
   is
      P : constant SSH.Transport.Message_Logic.Reply_Packet :=
            SSH.Transport.Message_Logic.Build_Userauth_Failure;
   begin
      SSH.Transport.IO.Send_Encrypted_Packet
        (Stream, P.Data (1 .. P.Len), Ctx.Vault_H, Ctx.Send_Seq);
   end Send_Userauth_Failure;

   procedure Send_Channel_Open_Confirmation
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class;
      Recipient_Channel : Unsigned_32)
   is
      P : constant SSH.Transport.Message_Logic.Reply_Packet :=
            SSH.Transport.Message_Logic.Build_Channel_Open_Confirm (Recipient_Channel);
   begin
      SSH.Transport.IO.Send_Encrypted_Packet
        (Stream, P.Data (1 .. P.Len), Ctx.Vault_H, Ctx.Send_Seq);
      Ctx.State := Channel_Open;
   end Send_Channel_Open_Confirmation;

   procedure Send_Channel_Success
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class;
      Recipient_Channel : Unsigned_32)
   is
      P : constant SSH.Transport.Message_Logic.Reply_Packet :=
            SSH.Transport.Message_Logic.Build_Channel_Success (Recipient_Channel);
   begin
      SSH.Transport.IO.Send_Encrypted_Packet
        (Stream, P.Data (1 .. P.Len), Ctx.Vault_H, Ctx.Send_Seq);
   end Send_Channel_Success;

   --  Execute an "exec" command and stream the result back to the client:
   --  CHANNEL_DATA (output) || exit-status request || CHANNEL_EOF || CHANNEL_CLOSE.
   procedure Send_Exec_Result
     (Ctx     : in out Connection_Context;
      Stream  : not null access Root_Stream_Type'Class;
      Channel : Unsigned_32;
      Command : String)
   with
     Pre => Command'First = 1 and then Command'Length <= 256
   is
      Cmd_Out   : Stream_Element_Array (1 .. 2048) := (others => 0);
      Cmd_Last  : Stream_Element_Offset := 0;
      Status    : Integer := 0;
      Exit_Code : Unsigned_32;
   begin
      SSH.Transport.Channels.Exec.Run_Command (Command, Cmd_Out, Cmd_Last, Status);

      --  CHANNEL_DATA: byte || uint32 recipient || string output
      declare
         Pkt : Stream_Element_Array (1 .. 2070) := (others => 0);
         Off : Stream_Element_Offset := 2;
      begin
         Pkt (1) := Msg_CHANNEL_DATA;
         SSH.Types.Encode_Uint32 (Channel, Pkt, Off);
         if Cmd_Last >= 1 then
            SSH.Types.Encode_Blob (Cmd_Out (1 .. Cmd_Last), Pkt, Off);
         else
            SSH.Types.Encode_Uint32 (0, Pkt, Off);
         end if;
         SSH.Transport.IO.Send_Encrypted_Packet
           (Stream, Pkt (1 .. Off - 1), Ctx.Vault_H, Ctx.Send_Seq);
      end;

      --  exit-status: byte || uint32 recipient || "exit-status" || bool 0 || uint32 code
      if Status < 0 then
         Exit_Code := 1;
      else
         Exit_Code := Unsigned_32 (Status mod 256);
      end if;
      declare
         P : constant SSH.Transport.Message_Logic.Reply_Packet :=
               SSH.Transport.Message_Logic.Build_Exit_Status (Channel, Exit_Code);
      begin
         SSH.Transport.IO.Send_Encrypted_Packet
           (Stream, P.Data (1 .. P.Len), Ctx.Vault_H, Ctx.Send_Seq);
      end;

      --  CHANNEL_EOF then CHANNEL_CLOSE
      declare
         Pkt : Stream_Element_Array (1 .. 8) := (others => 0);
         Off : Stream_Element_Offset := 2;
      begin
         Pkt (1) := Msg_CHANNEL_EOF;
         SSH.Types.Encode_Uint32 (Channel, Pkt, Off);
         SSH.Transport.IO.Send_Encrypted_Packet
           (Stream, Pkt (1 .. Off - 1), Ctx.Vault_H, Ctx.Send_Seq);
      end;
      declare
         Pkt : Stream_Element_Array (1 .. 8) := (others => 0);
         Off : Stream_Element_Offset := 2;
      begin
         Pkt (1) := Msg_CHANNEL_CLOSE;
         SSH.Types.Encode_Uint32 (Channel, Pkt, Off);
         SSH.Transport.IO.Send_Encrypted_Packet
           (Stream, Pkt (1 .. Off - 1), Ctx.Vault_H, Ctx.Send_Seq);
      end;
   end Send_Exec_Result;

   procedure Handle_Service_Request
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class;
      Payload : Stream_Element_Array;
      Last   : Stream_Element_Offset)
   with
     Pre => Payload'First = 1 and then Payload'Length >= 8 and then
            Payload'Last <= 100_000
   is
      D : constant SSH.Transport.Message_Logic.Service_Decision :=
            SSH.Transport.Message_Logic.Decide_Service_Request (Payload);
      pragma Unreferenced (Last);
   begin
      if D.Len >= 1 then
         Send_Service_Accept (Ctx, Stream, D.Name (1 .. D.Len));
      end if;
   end Handle_Service_Request;

   --  "publickey" authentication, probe form (no signature): if the offered
   --  key is the authorized one, reply USERAUTH_PK_OK; otherwise fail.
   procedure Handle_Pubkey_Probe
     (Ctx         : in out Connection_Context;
      Stream      : not null access Root_Stream_Type'Class;
      Algo_Name   : String;
      Algo_Len    : Natural;
      Pubkey_Blob : Stream_Element_Array;
      Pubkey_Len  : Stream_Element_Count)
   with
     Pre => Algo_Name'First = 1 and then Algo_Name'Last = 64 and then Algo_Len <= 64
            and then Pubkey_Blob'First = 1 and then Pubkey_Blob'Last = 512
            and then Pubkey_Len <= 512
   is
   begin
      if SSH.Transport.Message_Logic.Pubkey_Probe_Ok
           (Algo_Name, Algo_Len, Pubkey_Blob, Pubkey_Len, Authorized_Key)
      then
         declare
            P : constant SSH.Transport.Message_Logic.Reply_Packet :=
                  SSH.Transport.Message_Logic.Build_Pk_Ok
                    (Algo_Name, Algo_Len, Pubkey_Blob, Pubkey_Len);
         begin
            SSH.Transport.IO.Send_Encrypted_Packet
              (Stream, P.Data (1 .. P.Len), Ctx.Vault_H, Ctx.Send_Seq);
         end;
      else
         Send_Userauth_Failure (Ctx, Stream);
      end if;
   end Handle_Pubkey_Probe;

   --  "publickey" authentication, signed form: rebuild the signed blob
   --  (RFC 4252 s7) and verify the client's signature; authenticate on match.
   procedure Handle_Pubkey_Verify
     (Ctx         : in out Connection_Context;
      Stream      : not null access Root_Stream_Type'Class;
      User_Name   : String;
      User_Len    : Natural;
      Service     : String;
      Service_Len : Natural;
      Algo_Name   : String;
      Algo_Len    : Natural;
      Pubkey_Blob : Stream_Element_Array;
      Pubkey_Len  : Stream_Element_Count;
      Sig_Blob    : Stream_Element_Array)
   with
     Pre => User_Name'First = 1 and then User_Name'Last = 128 and then User_Len <= 128
            and then Service'First = 1 and then Service'Last = 128 and then Service_Len <= 128
            and then Algo_Name'First = 1 and then Algo_Name'Last = 64 and then Algo_Len <= 64
            and then Pubkey_Blob'First = 1 and then Pubkey_Blob'Last = 512
            and then Pubkey_Len <= 512
            and then Sig_Blob'First = 1 and then Sig_Blob'Last = 512
   is
      Session_ID : Ada.Streams.Stream_Element_Array (1 .. 32);
   begin
      --  the session id is the exchange hash; Message_Logic reconstructs + verifies
      SSH.Transport.Key_Derivation.Compute_Exchange_Hash (Ctx.Handshake, Session_ID);
      if SSH.Transport.Message_Logic.Verify_Pubkey
           (Session_ID, User_Name, User_Len, Service, Service_Len,
            Algo_Name, Algo_Len, Pubkey_Blob, Pubkey_Len, Sig_Blob, Authorized_Key)
      then
         declare
            P : constant SSH.Transport.Message_Logic.Reply_Packet :=
                  SSH.Transport.Message_Logic.Build_Userauth_Success;
         begin
            SSH.Transport.IO.Send_Encrypted_Packet
              (Stream, P.Data (1 .. P.Len), Ctx.Vault_H, Ctx.Send_Seq);
            Ctx.State := Authenticated;
         end;
      else
         Send_Userauth_Failure (Ctx, Stream);
      end if;
   end Handle_Pubkey_Verify;

   procedure Handle_Userauth_Request
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class;
      Payload : Stream_Element_Array;
      Last   : Stream_Element_Offset)
   with
     Pre => Payload'First = 1 and then Payload'Length >= 8 and then
            Payload'Last <= 100_000
   is
      --  Message_Logic parses + classifies; the shell dispatches the crypto check.
      R : constant SSH.Transport.Message_Logic.Userauth_Request :=
            SSH.Transport.Message_Logic.Parse_Userauth (Payload);
      use all type SSH.Transport.Message_Logic.Auth_Kind;
      pragma Unreferenced (Last);
   begin
      case R.Kind is
         when Auth_Unsupported =>
            Send_Userauth_Failure (Ctx, Stream);
         when Auth_Probe =>
            Handle_Pubkey_Probe
              (Ctx, Stream, R.Algo_Name, R.Algo_Len, R.Pubkey, R.Pubkey_Len);
         when Auth_Signed =>
            Handle_Pubkey_Verify
              (Ctx, Stream, R.User_Name, R.User_Len, R.Service, R.Service_Len,
               R.Algo_Name, R.Algo_Len, R.Pubkey, R.Pubkey_Len, R.Sig);
      end case;
   end Handle_Userauth_Request;

   procedure Handle_Channel_Open
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class;
      Payload : Stream_Element_Array;
      Last   : Stream_Element_Offset)
   with
     Pre => Payload'First = 1 and then Payload'Length >= 8 and then
            Payload'Last <= 100_000
   is
      Sender_Channel : constant Unsigned_32 :=
                         SSH.Transport.Message_Logic.Decide_Channel_Open (Payload);
      pragma Unreferenced (Last);
   begin
      Send_Channel_Open_Confirmation (Ctx, Stream, Sender_Channel);
   end Handle_Channel_Open;

   procedure Handle_Channel_Request
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class;
      Payload : Stream_Element_Array;
      Last   : Stream_Element_Offset)
   with
     Pre => Payload'First = 1 and then Payload'Length >= 8 and then
            Payload'Last <= 100_000
   is
      --  Message_Logic decides WHAT to do (parsing + policy,
      --  all proven in SSH.Transport.Message_Logic); this shell only EXECUTES the effect
      --  it returns.  No protocol logic lives here anymore.
      D : constant SSH.Transport.Message_Logic.Channel_Decision :=
            SSH.Transport.Message_Logic.Decide_Channel_Request (Payload);
      use all type SSH.Transport.Message_Logic.Channel_Action;
      pragma Unreferenced (Last);
   begin
      if D.Want_Reply then
         Send_Channel_Success (Ctx, Stream, D.Channel);
      end if;
      case D.Action is
         when Run_Exec =>
            Send_Exec_Result (Ctx, Stream, D.Channel, D.Command (1 .. D.Cmd_Len));
            Ctx.State := Closed;
         when Set_Pty =>
            Ctx.Pty_Cols := D.Cols;   --  already clamped to 1 .. 1000 by the core
            Ctx.Pty_Rows := D.Rows;
         when Start_Shell =>
            SSH.Transport.Channels.PTY.Run_Interactive
              (Stream, Ctx.Sock_FD, Ctx.Vault_H, Ctx.Send_Seq, Ctx.Recv_Seq,
               D.Channel, Ctx.Pty_Rows, Ctx.Pty_Cols);
            Ctx.State := Closed;
         when Ignore =>
            null;
      end case;
   end Handle_Channel_Request;

   procedure Handle_Channel_Close
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class;
      Payload : Stream_Element_Array;
      Last   : Stream_Element_Offset)
   with
     Post => Ctx.State = Closed
   is
      P : constant SSH.Transport.Message_Logic.Reply_Packet :=
            SSH.Transport.Message_Logic.Build_Channel_Close;
      pragma Unreferenced (Payload, Last);
   begin
      SSH.Transport.IO.Send_Encrypted_Packet
        (Stream, P.Data (1 .. P.Len), Ctx.Vault_H, Ctx.Send_Seq);
      Ctx.State := Closed;
   end Handle_Channel_Close;

   procedure Run_Session
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class)
   is
      Payload : Stream_Element_Array (1 .. 4096);
      Last    : Stream_Element_Offset;
   begin
      if Ctx.State /= Closed then
         Ctx.State := Session;

         loop
            declare
               Success : Boolean;
            begin
               SSH.Transport.IO.Receive_Encrypted_Packet
                 (Stream, Payload, Last, Ctx.Vault_H, Ctx.Recv_Seq, Success);

               if not Success then
                 Ctx.State := Closed;
                 return;
               end if;
            end;

            if Last >= 1 then
               case Payload (Payload'First) is
               when Msg_SERVICE_REQUEST =>
                  if Last >= 8 then
                     Handle_Service_Request (Ctx, Stream, Payload, Last);
                  end if;
               when Msg_USERAUTH_REQUEST =>
                  if Last >= 8 then
                     Handle_Userauth_Request (Ctx, Stream, Payload, Last);
                  end if;
               when Msg_CHANNEL_OPEN =>
                  if Last >= 8 then
                     Handle_Channel_Open (Ctx, Stream, Payload, Last);
                  end if;
               when Msg_CHANNEL_REQUEST =>
                  if Last >= 8 then
                     Handle_Channel_Request (Ctx, Stream, Payload, Last);
                  end if;
               when Msg_CHANNEL_DATA =>
                  if Last <= Payload'Last then
                     SSH.Transport.IO.Send_Encrypted_Packet
                       (Stream, Payload (1 .. Last), Ctx.Vault_H, Ctx.Send_Seq);
                  end if;
               when Msg_CHANNEL_EOF | Msg_CHANNEL_CLOSE =>
                  Handle_Channel_Close (Ctx, Stream, Payload, Last);
                  return;
               when 1 =>
                  Ctx.State := Closed;
                  return;
               when others =>
                  null;
               end case;
            end if;
         end loop;
      end if;
      --  Session over: the certified vault WIPES the session keys it holds (DSE-surviving).
      declare
         VH : SSH.Session_Vault.Key_Handle;
      begin
         SSH.Session_Vault.Destroy (VH);
      end;
   end Run_Session;

   procedure Run
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class)
   is
   begin
      if Ctx.State = Key_Exchange then
         Run_Key_Exchange (Ctx, Stream);
      end if;
      if Ctx.State = Session then
         Run_Session (Ctx, Stream);
      end if;
      if Ctx.State /= Closed then
         Ctx.State := Closed;
      end if;
   end Run;

end SSH.Transport.Connection.Core;

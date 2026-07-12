with Ada.Streams; use Ada.Streams;
with Interfaces; use Interfaces;
with Interfaces.C;
with System;
with SSH.Types;
with SSH.Messages; use SSH.Messages;
with SSH.Transport.IO;
with SSH.Transport.Message_Logic;

package body SSH.Transport.Channels.PTY with SPARK_Mode => Off is

   use type Interfaces.C.int;

   --  C shim (ssh_pty.c) ------------------------------------------------------
   function C_Spawn (Pid : access Interfaces.C.int; Rows, Cols : Interfaces.C.int)
                     return Interfaces.C.int
     with Import, Convention => C, External_Name => "ssh_pty_spawn_shell";
   function C_Set_Winsize (Fd, Rows, Cols : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "ssh_pty_set_winsize";
   function C_Poll2 (F1, F2, T : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "ssh_pty_poll2";
   function C_Read (Fd : Interfaces.C.int; Buf : System.Address; N : Interfaces.C.int)
                    return Interfaces.C.int
     with Import, Convention => C, External_Name => "ssh_pty_read";
   function C_Write (Fd : Interfaces.C.int; Buf : System.Address; N : Interfaces.C.int)
                     return Interfaces.C.int
     with Import, Convention => C, External_Name => "ssh_pty_write";
   function C_Reap (Pid : Interfaces.C.int; Status : access Interfaces.C.int)
                    return Interfaces.C.int
     with Import, Convention => C, External_Name => "ssh_pty_reap";
   procedure C_Close (Fd : Interfaces.C.int)
     with Import, Convention => C, External_Name => "ssh_pty_close";

   --  SSH framing helpers -----------------------------------------------------
   procedure Send_Channel_Data
     (Stream   : not null access Ada.Streams.Root_Stream_Type'Class;
      H     : SSH.Session_Vault.Key_Handle;
      Send_Seq : in out Interfaces.Unsigned_32;
      Channel  : Interfaces.Unsigned_32;
      Data     : Stream_Element_Array)
   is
      Payload : Stream_Element_Array (1 .. 4096) := (others => 0);
      Off     : Stream_Element_Offset := 2;
   begin
      Payload (1) := Msg_CHANNEL_DATA;
      SSH.Types.Encode_Uint32 (Channel, Payload, Off);
      SSH.Types.Encode_Blob (Data, Payload, Off);
      SSH.Transport.IO.Send_Encrypted_Packet
        (Stream, Payload (1 .. Off - 1), H, Send_Seq);
   end Send_Channel_Data;

   procedure Send_Simple
     (Stream   : not null access Ada.Streams.Root_Stream_Type'Class;
      H     : SSH.Session_Vault.Key_Handle;
      Send_Seq : in out Interfaces.Unsigned_32;
      Kind     : Stream_Element;
      Channel  : Interfaces.Unsigned_32)
   is
      Payload : Stream_Element_Array (1 .. 8) := (others => 0);
      Off     : Stream_Element_Offset := 2;
   begin
      Payload (1) := Kind;
      SSH.Types.Encode_Uint32 (Channel, Payload, Off);
      SSH.Transport.IO.Send_Encrypted_Packet
        (Stream, Payload (1 .. Off - 1), H, Send_Seq);
   end Send_Simple;

   procedure Send_Exit_Status
     (Stream   : not null access Ada.Streams.Root_Stream_Type'Class;
      H     : SSH.Session_Vault.Key_Handle;
      Send_Seq : in out Interfaces.Unsigned_32;
      Channel  : Interfaces.Unsigned_32;
      Status   : Interfaces.Unsigned_32)
   is
      P : constant SSH.Transport.Message_Logic.Reply_Packet :=
            SSH.Transport.Message_Logic.Build_Exit_Status (Channel, Status);
   begin
      SSH.Transport.IO.Send_Encrypted_Packet
        (Stream, P.Data (1 .. P.Len), H, Send_Seq);
   end Send_Exit_Status;

   procedure Run_Interactive
     (Stream   : not null access Ada.Streams.Root_Stream_Type'Class;
      Sock_FD  : Integer;
      H     : SSH.Session_Vault.Key_Handle;
      Send_Seq : in out Interfaces.Unsigned_32;
      Recv_Seq : in out Interfaces.Unsigned_32;
      Channel  : Interfaces.Unsigned_32;
      Rows     : Natural;
      Cols     : Natural)
   is
      Pid      : aliased Interfaces.C.int := 0;
      Status   : aliased Interfaces.C.int := 0;
      Master   : Interfaces.C.int;
      Sock     : constant Interfaces.C.int := Interfaces.C.int (Sock_FD);
      Exit_Code : Interfaces.Unsigned_32 := 0;
      Done     : Boolean := False;
   begin
      Master := C_Spawn (Pid'Access,
                         Interfaces.C.int (Rows), Interfaces.C.int (Cols));
      if Master < 0 then
         Send_Simple (Stream, H, Send_Seq, Msg_CHANNEL_CLOSE, Channel);
         return;
      end if;

      while not Done loop
         declare
            Ev : constant Interfaces.C.int := C_Poll2 (Sock, Master, 200);
         begin
            if Ev < 0 then
               Done := True;

            else
               --  Shell output -> client.
               if (Ev mod 4) >= 2 then
                  declare
                     Buf : Stream_Element_Array (1 .. 2048);
                     N   : constant Interfaces.C.int :=
                       C_Read (Master, Buf (Buf'First)'Address, Buf'Length);
                  begin
                     if N <= 0 then
                        Done := True;       --  shell closed the PTY
                     else
                        Send_Channel_Data
                          (Stream, H, Send_Seq, Channel,
                           Buf (1 .. Stream_Element_Offset (N)));
                     end if;
                  end;
               end if;

               --  Client input / control -> shell.
               if not Done and then (Ev mod 2) = 1 then
                  declare
                     Payload : Stream_Element_Array (1 .. 4096) := (others => 0);
                     Last    : Stream_Element_Offset;
                     Ok      : Boolean;
                  begin
                     SSH.Transport.IO.Receive_Encrypted_Packet
                       (Stream, Payload, Last, H, Recv_Seq, Ok);
                     if not Ok or else Last < 1 then
                        Done := True;
                     elsif Payload (1) = Msg_CHANNEL_DATA then
                        declare
                           Off  : Stream_Element_Offset := 2;
                           Chan : Interfaces.Unsigned_32;
                           DLen : Interfaces.Unsigned_32;
                           Junk : Interfaces.C.int;
                        begin
                           if Last >= 9 then
                              SSH.Types.Decode_Uint32 (Chan, Payload, Off);
                              SSH.Types.Decode_Uint32 (DLen, Payload, Off);
                              if DLen > 0
                                and then Off - 1 + Stream_Element_Offset (DLen) <= Last
                              then
                                 Junk := C_Write
                                   (Master, Payload (Off)'Address,
                                    Interfaces.C.int (DLen));
                                 pragma Unreferenced (Junk);
                              end if;
                           end if;
                        end;
                     elsif Payload (1) = Msg_CHANNEL_REQUEST then
                        --  window-change: channel, "window-change", bool, cols, rows.
                        declare
                           Off   : Stream_Element_Offset := 2;
                           Chan  : Interfaces.Unsigned_32;
                           RName : String (1 .. 32) := (others => ' ');
                           RLen  : Natural := 0;
                           New_Cols, New_Rows : Interfaces.Unsigned_32 := 0;
                           Junk  : Interfaces.C.int;
                        begin
                           if Last >= 9 then
                              SSH.Types.Decode_Uint32 (Chan, Payload, Off);
                              SSH.Types.Decode_String (RName, RLen, Payload, Off);
                              if RLen = 13
                                and then RName (1 .. 13) = "window-change"
                                and then Off + 8 <= Last
                              then
                                 Off := Off + 1;   --  skip want_reply boolean
                                 SSH.Types.Decode_Uint32 (New_Cols, Payload, Off);
                                 SSH.Types.Decode_Uint32 (New_Rows, Payload, Off);
                                 Junk := C_Set_Winsize
                                   (Master, Interfaces.C.int (New_Rows),
                                    Interfaces.C.int (New_Cols));
                                 pragma Unreferenced (Junk);
                              end if;
                           end if;
                        end;
                     elsif Payload (1) = Msg_CHANNEL_EOF
                       or else Payload (1) = Msg_CHANNEL_CLOSE
                       or else Payload (1) = Msg_DISCONNECT
                     then
                        Done := True;
                     end if;
                  end;
               end if;

               --  Has the shell exited?
               if not Done and then C_Reap (Pid, Status'Access) = 1 then
                  Exit_Code := Interfaces.Unsigned_32 (Integer'Max (0, Integer (Status)));
                  Done := True;
               end if;
            end if;
         end;
      end loop;

      --  Drain any final shell output before closing.
      loop
         declare
            Buf : Stream_Element_Array (1 .. 2048);
            N   : constant Interfaces.C.int :=
              (if C_Poll2 (Master, Master, 0) >= 1
               then C_Read (Master, Buf (Buf'First)'Address, Buf'Length)
               else 0);
         begin
            exit when N <= 0;
            Send_Channel_Data
              (Stream, H, Send_Seq, Channel, Buf (1 .. Stream_Element_Offset (N)));
         end;
      end loop;

      Send_Exit_Status (Stream, H, Send_Seq, Channel, Exit_Code);
      Send_Simple (Stream, H, Send_Seq, Msg_CHANNEL_EOF, Channel);
      Send_Simple (Stream, H, Send_Seq, Msg_CHANNEL_CLOSE, Channel);
      C_Close (Master);
   end Run_Interactive;

end SSH.Transport.Channels.PTY;

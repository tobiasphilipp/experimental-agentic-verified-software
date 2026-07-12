with Ada.Streams;
with Interfaces;
with SSH.Session_Vault;

--  Interactive pseudo-terminal shell channel (RFC 4254 pty-req / shell).  The
--  spec is SPARK-visible so the proven transport core can call it; the body is
--  SPARK_Mode Off (forkpty + poll relay via the ssh_pty.c shim).  No crypto.
package SSH.Transport.Channels.PTY with SPARK_Mode => On is

   --  Spawn an interactive shell on a PTY and relay bytes between the SSH
   --  channel (encrypted, over Stream, using H + sequence numbers) and the
   --  terminal until the shell exits or the client closes the channel.  On
   --  return the channel has been torn down (exit-status, EOF, CLOSE sent).
   procedure Run_Interactive
     (Stream   : not null access Ada.Streams.Root_Stream_Type'Class;
      Sock_FD  : Integer;
      H     : SSH.Session_Vault.Key_Handle;
      Send_Seq : in out Interfaces.Unsigned_32;
      Recv_Seq : in out Interfaces.Unsigned_32;
      Channel  : Interfaces.Unsigned_32;
      Rows     : Natural;
      Cols     : Natural)
     with Global => null;

end SSH.Transport.Channels.PTY;

with Ada.Streams;
with Interfaces;
with SSH.Session_Vault;
with SSH.Transport.Handshake;

package SSH.Transport.Connection.Core with SPARK_Mode => On is
   use Ada.Streams;
   use type Ada.Streams.Stream_Element_Offset;
   use type Interfaces.Unsigned_32;

   type Connection_State is
     (Identification,
      Key_Exchange,
      Session,
      Authenticated,
      Channel_Open,
      Closed);

   type Connection_Context is record
      State     : Connection_State := Identification;
      Handshake : SSH.Transport.Handshake.Handshake_Data;
      --  Opaque handle to the session key held in the certified vault (the key itself
      --  is never in this context, or anywhere in the transport).
      Vault_H   : SSH.Session_Vault.Key_Handle;
      Send_Seq  : Interfaces.Unsigned_32 := 0;
      Recv_Seq  : Interfaces.Unsigned_32 := 0;
      --  Underlying socket fd (for the interactive-shell poll relay) and the
      --  last pty-req terminal dimensions.
      Sock_FD   : Integer := -1;
      Pty_Rows  : Natural := 24;
      Pty_Cols  : Natural := 80;
   end record;

   --  Record the underlying socket file descriptor so the connection layer can
   --  multiplex it with a PTY during an interactive shell.
   procedure Set_Socket_FD (Ctx : in out Connection_Context; FD : Integer)
     with Global => null, Post => Ctx.State = Ctx.State'Old;

   procedure Initialize (Ctx : out Connection_Context)
   with
     Global => null,
     Post => Ctx.State = Identification and then
             Ctx.Send_Seq = 0 and then
             Ctx.Recv_Seq = 0;

   procedure Exchange_Identification
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class)
   with
     Pre  => Ctx.State = Identification,
     Post => Ctx.State = Key_Exchange;

   procedure Run_Key_Exchange
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class)
   with
     Pre => Ctx.State = Key_Exchange,
     Post => Ctx.State = Session or else Ctx.State = Closed;

   procedure Run_Session
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class)
   with
     Pre => Ctx.State = Session,
     Post => Ctx.State = Closed;

   procedure Run
     (Ctx    : in out Connection_Context;
      Stream : not null access Root_Stream_Type'Class)
   with
     Post => Ctx.State = Closed;

end SSH.Transport.Connection.Core;

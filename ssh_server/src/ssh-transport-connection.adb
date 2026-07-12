with Ada.Exceptions;
with Ada.Text_IO;
with GNAT.Sockets;
with SSH.Transport.Connection.Core;

package body SSH.Transport.Connection with SPARK_Mode => Off is

   procedure Handle (Socket : GNAT.Sockets.Socket_Type) is
      use GNAT.Sockets;

      Stream : constant Stream_Access := GNAT.Sockets.Stream (Socket);
      Context : SSH.Transport.Connection.Core.Connection_Context;
   begin
      SSH.Transport.Connection.Core.Initialize (Context);
      SSH.Transport.Connection.Core.Set_Socket_FD
        (Context, Integer (GNAT.Sockets.To_C (Socket)));
      SSH.Transport.Connection.Core.Exchange_Identification (Context, Stream);
      SSH.Transport.Connection.Core.Run (Context, Stream);
   exception
      when E : others =>
         Ada.Text_IO.Put_Line
           ("Error: " & Ada.Exceptions.Exception_Information (E));
   end Handle;

end SSH.Transport.Connection;

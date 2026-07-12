with GNAT.Sockets;
with SSH.Transport.Connection;
with Ada.Text_IO;

procedure SSH_Server is
   use GNAT.Sockets;
   Receiver   : Socket_Type;
   Connection : Socket_Type;
   Address    : Sock_Addr_Type;
   Port       : constant Port_Type := 2222;
begin
   Initialize;
   Create_Socket (Receiver);
   Set_Socket_Option (Receiver, Socket_Level, (Reuse_Address, True));
   
   Address.Addr := Any_Inet_Addr;
   Address.Port := Port;
   
   Bind_Socket (Receiver, Address);
   Listen_Socket (Receiver);
   
   Ada.Text_IO.Put_Line ("SSH Server listening on port" & Port'Image);
   
   loop
      Accept_Socket (Receiver, Connection, Address);
      Ada.Text_IO.Put_Line ("Accepted connection from " & Image (Address));
      SSH.Transport.Connection.Handle (Connection);
      Close_Socket (Connection);
      --  Serve connections one at a time, indefinitely.
   end loop;
end SSH_Server;

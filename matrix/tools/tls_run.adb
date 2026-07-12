--  tls_run — the single IO shell for SPARK.Network.TLS (SPARK_Mode Off).
--
--  Everything protocol/crypto/state related lives in the proven SPARK core
--  (SPARK.Network.TLS.*); this program only does TCP sockets and file loading,
--  then hands record bytes to SPARK.Network.TLS.Session.  It speaks TLS 1.3
--  (TLS_AES_128_GCM_SHA256, x25519) well enough to interoperate with
--  `openssl s_server` / `openssl s_client`.
--
--  Usage:
--    tls_run client <host> <port> <ca.der> [<cert.der> <seed>]
--    tls_run server <port> <cert.der> <seed> <ca.der> [require-auth]
--
--  A client sends one line of application data and prints the server's reply;
--  a server echoes one application-data record back.

with Ada.Command_Line;        use Ada.Command_Line;
with Ada.Text_IO;             use Ada.Text_IO;
with Ada.Streams;             use Ada.Streams;
with Ada.Streams.Stream_IO;
with GNAT.Sockets;            use GNAT.Sockets;
with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Ghost;
with SPARK.Network.TLS.Auth;
with SPARK.Network.TLS.Session; use SPARK.Network.TLS.Session;

procedure TLS_Run
  with SPARK_Mode => Off
is
   package G renames SPARK.Network.TLS.Ghost;

   --  Load a whole file into a 1-based Byte_Buffer.
   function Load (Path : String) return Byte_Buffer is
      package SIO renames Ada.Streams.Stream_IO;
      F : SIO.File_Type;
   begin
      SIO.Open (F, SIO.In_File, Path);
      declare
         Len  : constant Natural := Natural (SIO.Size (F));
         SEA  : Stream_Element_Array (1 .. Stream_Element_Offset (Len));
         Last : Stream_Element_Offset;
         R    : Byte_Buffer (1 .. Len);
      begin
         SIO.Read (F, SEA, Last);
         SIO.Close (F);
         for I in 1 .. Len loop
            R (I) := Octet (SEA (Stream_Element_Offset (I)));
         end loop;
         return R;
      end;
   end Load;

   function To_SEA (B : Byte_Buffer; Len : Natural) return Stream_Element_Array is
      R : Stream_Element_Array (1 .. Stream_Element_Offset (Len));
   begin
      for I in 1 .. Len loop
         R (Stream_Element_Offset (I)) := Stream_Element (B (I));
      end loop;
      return R;
   end To_SEA;

   --  Number of leading octets of Acc (1 .. Len) that form complete TLS records.
   function Complete_Prefix (Acc : Byte_Buffer; Len : Natural) return Natural is
      P : Natural := 1;
   begin
      loop
         exit when P + 5 - 1 > Len;
         declare
            RLen  : constant Natural :=
              Natural (Acc (P + 3)) * 256 + Natural (Acc (P + 4));
            Total : constant Natural := 5 + RLen;
         begin
            exit when P + Total - 1 > Len;
            P := P + Total;
         end;
      end loop;
      return P - 1;
   end Complete_Prefix;

   procedure Make_Client_Cfg (Cfg : out Config) is
      Ok : Boolean;
   begin
      Cfg.Role := G.Client;
      SPARK.Network.TLS.Auth.Extract_Public_Key (Load (Argument (4)), Cfg.Anchor, Ok);
      if Argument_Count >= 6 then     --  optional client cert (mutual TLS)
         declare
            D : constant Byte_Buffer := Load (Argument (5));
            S : constant Byte_Buffer := Load (Argument (6));
         begin
            Cfg.Cert_Len := D'Length;
            Cfg.Cert (1 .. D'Length) := D;
            Cfg.Seed := SPARK.Network.TLS.Auth.Ed_Seed (S);
         end;
      end if;
   end Make_Client_Cfg;

   procedure Make_Server_Cfg (Cfg : out Config) is
      D : constant Byte_Buffer := Load (Argument (3));
      S : constant Byte_Buffer := Load (Argument (4));
      Ok : Boolean;
   begin
      Cfg.Role := G.Server;
      Cfg.Cert_Len := D'Length;
      Cfg.Cert (1 .. D'Length) := D;
      Cfg.Seed := SPARK.Network.TLS.Auth.Ed_Seed (S);
      SPARK.Network.TLS.Auth.Extract_Public_Key (Load (Argument (5)), Cfg.Anchor, Ok);
      Cfg.Request_Auth := Argument_Count >= 6 and then Argument (6) = "require-auth";
   end Make_Server_Cfg;

   Sock   : Socket_Type;
   S      : Session;

   --  Send all Len octets of B (looping until the socket accepts them all).
   procedure Send_All (B : Byte_Buffer; Len : Natural) is
      SEA  : constant Stream_Element_Array := To_SEA (B, Len);
      From : Stream_Element_Offset := SEA'First;
      Last : Stream_Element_Offset;
   begin
      while From <= SEA'Last loop
         Send_Socket (Sock, SEA (From .. SEA'Last), Last);
         exit when Last < From;
         From := Last + 1;
      end loop;
   end Send_All;
   Acc    : Byte_Buffer (1 .. 4 * Max_Record);
   Acc_Len : Natural := 0;
   In_R   : Byte_Buffer (1 .. Max_Record);
   Out_R  : Byte_Buffer (1 .. Max_Record);
   OLen   : Record_Length;
   Ok, Done : Boolean;

   --  Pull more bytes from the socket into Acc; return False on EOF/error.
   --  Uses Receive_Socket (one recv) rather than the stream Read, which would
   --  block trying to fill the whole buffer.
   function Fill return Boolean is
      Tmp  : Stream_Element_Array (1 .. Stream_Element_Offset (Max_Record));
      Last : Stream_Element_Offset;
   begin
      Receive_Socket (Sock, Tmp, Last);
      if Last < Tmp'First then
         return False;
      end if;
      for I in Tmp'First .. Last loop
         Acc_Len := Acc_Len + 1;
         Acc (Acc_Len) := Octet (Tmp (I));
      end loop;
      return True;
   end Fill;

   --  Feed all complete records currently in Acc to Process; send responses.
   procedure Pump (Progressed : out Boolean) is
      CP : constant Natural := Complete_Prefix (Acc, Acc_Len);
   begin
      Progressed := False;
      if CP = 0 then
         return;
      end if;
      In_R (1 .. CP) := Acc (1 .. CP);
      --  shift the leftover partial record to the front
      for I in 1 .. Acc_Len - CP loop
         Acc (I) := Acc (CP + I);
      end loop;
      Acc_Len := Acc_Len - CP;
      Process (S, In_R (1 .. CP), Out_R, OLen, Ok, Done);
      if OLen > 0 then
         Send_All (Out_R, OLen);
      end if;
      Progressed := True;
   end Pump;

   Role : constant String := (if Argument_Count >= 1 then Argument (1) else "");
begin
   if Role = "client" and then Argument_Count >= 4 then
      declare
         Cfg : Config;
         Addr : Sock_Addr_Type;
      begin
         Make_Client_Cfg (Cfg);
         Init (S, Cfg);
         Create_Socket (Sock, Family_Inet, Socket_Stream);
         Addr := (Family_Inet, Inet_Addr (Argument (2)),
                  Port_Type'Value (Argument (3)));
         Connect_Socket (Sock, Addr);
         Start (S, Out_R, OLen, Ok);
         if not Ok then Put_Line ("client: ClientHello failed"); return; end if;
         Send_All (Out_R, OLen);

         while not Is_Connected (S) and then not Is_Closed (S) loop
            exit when not Fill;
            declare
               P : Boolean;
            begin
               Pump (P);
               exit when Is_Closed (S);
            end;
         end loop;

         if Is_Connected (S) then
            Put_Line ("client: handshake complete");
            Send_App_Data (S, (1 => 16#70#, 2 => 16#69#, 3 => 16#6E#, 4 => 16#67#),
                           Out_R, OLen, Ok);   --  "ping"
            if Ok then
               Send_All (Out_R, OLen);
            end if;
            --  read one app-data record back
            if Fill then
               declare
                  CP : constant Natural := Complete_Prefix (Acc, Acc_Len);
                  Plain : Byte_Buffer (1 .. Max_Fragment);
                  PLen : Natural;
                  GApp : Boolean;
                  Err  : Error_Kind;
               begin
                  if CP > 0 then
                     Recv_App_Data (S, Acc (1 .. CP), Plain, PLen, GApp, Err);
                     if GApp then
                        Put ("client: server said: ");
                        for I in 1 .. PLen loop
                           Put (Character'Val (Natural (Plain (I))));
                        end loop;
                        New_Line;
                     end if;
                  end if;
               end;
            end if;
         else
            Put_Line ("client: handshake FAILED");
            Set_Exit_Status (Failure);
         end if;
         Close_Socket (Sock);
      end;

   elsif Role = "server" and then Argument_Count >= 5 then
      declare
         Cfg : Config;
         Server_Sock, Conn : Socket_Type;
         Addr, Peer : Sock_Addr_Type;
      begin
         Make_Server_Cfg (Cfg);
         Create_Socket (Server_Sock, Family_Inet, Socket_Stream);
         Set_Socket_Option (Server_Sock, Socket_Level, (Reuse_Address, True));
         Addr := (Family_Inet, Any_Inet_Addr, Port_Type'Value (Argument (2)));
         Bind_Socket (Server_Sock, Addr);
         Listen_Socket (Server_Sock);
         Put_Line ("server: listening on port " & Argument (2));
         Accept_Socket (Server_Sock, Conn, Peer);
         Sock := Conn;         Init (S, Cfg);

         while not Is_Connected (S) and then not Is_Closed (S) loop
            exit when not Fill;
            declare
               P : Boolean;
            begin
               Pump (P);
               exit when Is_Closed (S);
            end;
         end loop;

         if Is_Connected (S) then
            Put_Line ("server: handshake complete");
            if Fill then
               declare
                  CP : constant Natural := Complete_Prefix (Acc, Acc_Len);
                  Plain : Byte_Buffer (1 .. Max_Fragment);
                  PLen : Natural;
                  GApp : Boolean;
                  Err  : Error_Kind;
               begin
                  if CP > 0 then
                     Recv_App_Data (S, Acc (1 .. CP), Plain, PLen, GApp, Err);
                     if GApp then
                        Send_App_Data (S, Plain (1 .. PLen), Out_R, OLen, Ok);
                        if Ok then
                           Send_All (Out_R, OLen);
                           Put_Line ("server: echoed" & PLen'Image & " octets");
                        end if;
                     end if;
                  end if;
               end;
            end if;
         else
            Put_Line ("server: handshake FAILED");
            Set_Exit_Status (Failure);
         end if;
         Close_Socket (Sock);
         Close_Socket (Server_Sock);
      end;

   else
      Put_Line ("usage: tls_run client <host> <port> <ca.der> [<cert.der> <seed>]");
      Put_Line ("       tls_run server <port> <cert.der> <seed> <ca.der> [require-auth]");
      Set_Exit_Status (Failure);
   end if;
end TLS_Run;

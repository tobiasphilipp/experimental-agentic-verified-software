--  https_run — a small HTTPS client and server demo over SPARK.Network.TLS
--  (SPARK_Mode Off: sockets + file IO only).  It drives the proven TLS
--  Session for the handshake, then uses SPARK.Network.HTTPS to build/parse the
--  HTTP/1.1 messages carried as TLS application data.
--
--  Usage:
--    https_run client <host> <port> <ca.der> [<path>]
--    https_run server <port> <cert.der> <seed> <ca.der>
--
--  The client issues "GET <path>" and prints the status line and body; the
--  server answers every request with a small text/plain page and closes.

with Ada.Command_Line;        use Ada.Command_Line;
with Ada.Text_IO;             use Ada.Text_IO;
with Ada.Streams;             use Ada.Streams;
with Ada.Streams.Stream_IO;
with GNAT.Sockets;            use GNAT.Sockets;
with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Ghost;
with SPARK.Network.TLS.Auth;
with SPARK.Network.TLS.Session; use SPARK.Network.TLS.Session;
with SPARK.Network.HTTPS;
with SPARK.Network.HTTPS.Client;
with SPARK.Network.HTTPS.Server;

procedure HTTPS_Run
  with SPARK_Mode => Off
is
   package G renames SPARK.Network.TLS.Ghost;
   package H renames SPARK.Network.HTTPS;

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

   Sock : Socket_Type;
   S    : Session;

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

   Acc     : Byte_Buffer (1 .. 4 * Max_Record);
   Acc_Len : Natural := 0;
   App     : Byte_Buffer (1 .. Max_Fragment);   --  accumulated plaintext
   App_Len : Natural := 0;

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

   --  Move complete records out of Acc; during the handshake feed them to
   --  Process (sending responses); once connected, decrypt them as app data
   --  into App.
   procedure Drain is
      CP : constant Natural := Complete_Prefix (Acc, Acc_Len);
      In_R : Byte_Buffer (1 .. Max_Record);
      Out_R : Byte_Buffer (1 .. Max_Record);
      OLen : Record_Length;
      Ok, Done : Boolean;
   begin
      if CP = 0 then
         return;
      end if;
      if not Is_Connected (S) then
         In_R (1 .. CP) := Acc (1 .. CP);
         for I in 1 .. Acc_Len - CP loop
            Acc (I) := Acc (CP + I);
         end loop;
         Acc_Len := Acc_Len - CP;
         Process (S, In_R (1 .. CP), Out_R, OLen, Ok, Done);
         if OLen > 0 then
            Send_All (Out_R, OLen);
         end if;
      else
         --  decrypt each complete record as application data
         declare
            P : Natural := 1;
         begin
            while P + 5 - 1 <= CP loop
               declare
                  RLen  : constant Natural :=
                    Natural (Acc (P + 3)) * 256 + Natural (Acc (P + 4));
                  Total : constant Natural := 5 + RLen;
                  Rec   : Byte_Buffer (1 .. Max_Record);
                  Plain : Byte_Buffer (1 .. Max_Fragment);
                  PLen  : Natural;
                  GApp  : Boolean;
                  Err   : Error_Kind;
               begin
                  exit when P + Total - 1 > CP;
                  Rec (1 .. Total) := Acc (P .. P + Total - 1);
                  Recv_App_Data (S, Rec (1 .. Total), Plain, PLen, GApp, Err);
                  if GApp and then App_Len + PLen <= App'Last then
                     App (App_Len + 1 .. App_Len + PLen) := Plain (1 .. PLen);
                     App_Len := App_Len + PLen;
                  end if;
                  P := P + Total;
               end;
            end loop;
            for I in 1 .. Acc_Len - CP loop
               Acc (I) := Acc (CP + I);
            end loop;
            Acc_Len := Acc_Len - CP;
         end;
      end if;
   end Drain;

   procedure Handshake is
   begin
      while not Is_Connected (S) and then not Is_Closed (S) loop
         exit when not Fill;
         Drain;
         exit when Is_Closed (S);
      end loop;
   end Handshake;

   Role : constant String := (if Argument_Count >= 1 then Argument (1) else "");
begin
   if Role = "client" and then Argument_Count >= 4 then
      declare
         Cfg  : Config;
         Addr : Sock_Addr_Type;
         Ok   : Boolean;
         --  client <ip> <port> <anchor.der> [<sni>] [<path>]
         SNI  : constant String := (if Argument_Count >= 5 then Argument (5) else "");
         Path : constant String := (if Argument_Count >= 6 then Argument (6) else "/");
         Host : constant String := (if SNI'Length > 0 then SNI else Argument (2));
         Req  : Byte_Buffer (1 .. Max_Record);
         RLen : Natural;
         Out_R : Byte_Buffer (1 .. Max_Record);
         OLen : Record_Length;
      begin
         Cfg.Role := G.Client;
         if SNI'Length in 1 .. 255 then
            Cfg.SNI_Len := SNI'Length;
            Cfg.SNI (1 .. SNI'Length) := SNI;
         end if;
         SPARK.Network.TLS.Auth.Extract_Public_Key (Load (Argument (4)), Cfg.Anchor, Ok);
         Init (S, Cfg);
         Create_Socket (Sock, Family_Inet, Socket_Stream);
         Addr := (Family_Inet, Inet_Addr (Argument (2)),
                  Port_Type'Value (Argument (3)));
         Connect_Socket (Sock, Addr);
         Start (S, Out_R, OLen, Ok);
         Send_All (Out_R, OLen);
         Handshake;
         if not Is_Connected (S) then
            Put_Line ("client: handshake FAILED");
            Set_Exit_Status (Failure);
            return;
         end if;
         Put_Line ("client: handshake complete; GET " & Path & " (Host " & Host & ")");
         SPARK.Network.HTTPS.Client.Build_Get (Host, Path, Req, RLen, Ok);
         Send_App_Data (S, Req (1 .. RLen), Out_R, OLen, Ok);
         Send_All (Out_R, OLen);
         --  read until the server closes (Connection: close)
         while Fill loop
            Drain;
            exit when Is_Closed (S);
         end loop;
         declare
            Status, BF, BL : Natural;
            POk : Boolean;
         begin
            SPARK.Network.HTTPS.Client.Parse_Response
              (App (1 .. App_Len), Status, BF, BL, POk);
            if POk then
               Put_Line ("client: response status" & Status'Image
                         & " (" & BL'Image & " body octets)");
               if BL > 0 and then BF + BL - 1 <= App_Len then
                  Put ("client: body: ");
                  for I in BF .. BF + BL - 1 loop
                     Put (Character'Val (Natural (App (I))));
                  end loop;
                  New_Line;
               end if;
            else
               Put_Line ("client: could not parse response ("
                         & App_Len'Image & " octets received)");
            end if;
         end;
         Close_Socket (Sock);

      end;

   elsif Role = "server" and then Argument_Count >= 5 then
      declare
         Cfg : Config;
         Listener, Conn : Socket_Type;
         Addr, Peer : Sock_Addr_Type;
         D : constant Byte_Buffer := Load (Argument (3));
         Sd : constant Byte_Buffer := Load (Argument (4));
         Ok : Boolean;
         Page : constant String :=
           "<html><body>Hello from SPARK.Network.HTTPS</body></html>" & H.CRLF;
         Body_B : Byte_Buffer (1 .. Page'Length);
         Resp : Byte_Buffer (1 .. Max_Record);
         RLen : Natural;
         Out_R : Byte_Buffer (1 .. Max_Record);
         OLen : Record_Length;
      begin
         Cfg.Role := G.Server;
         Cfg.Cert_Len := D'Length;
         Cfg.Cert (1 .. D'Length) := D;
         Cfg.Seed := SPARK.Network.TLS.Auth.Ed_Seed (Sd);
         SPARK.Network.TLS.Auth.Extract_Public_Key (Load (Argument (5)), Cfg.Anchor, Ok);
         for I in Page'Range loop
            Body_B (1 + (I - Page'First)) := Octet (Character'Pos (Page (I)));
         end loop;

         Create_Socket (Listener, Family_Inet, Socket_Stream);
         Set_Socket_Option (Listener, Socket_Level, (Reuse_Address, True));
         Addr := (Family_Inet, Any_Inet_Addr, Port_Type'Value (Argument (2)));
         Bind_Socket (Listener, Addr);
         Listen_Socket (Listener);
         Put_Line ("https server: listening on port " & Argument (2));
         Accept_Socket (Listener, Conn, Peer);
         Sock := Conn;
         Init (S, Cfg);
         Handshake;
         if not Is_Connected (S) then
            Put_Line ("server: handshake FAILED");
            Set_Exit_Status (Failure);
            return;
         end if;
         Put_Line ("server: handshake complete");
         --  read the request headers
         while H.Header_End (App, App_Len) = 0 loop
            exit when not Fill;
            Drain;
         end loop;
         declare
            Method : SPARK.Network.HTTPS.Server.Method_T;
            PF, PL : Natural;
            POk : Boolean;
         begin
            SPARK.Network.HTTPS.Server.Parse_Request
              (App (1 .. App_Len), Method, PF, PL, POk);
            if POk then
               Put ("server: request for ");
               for I in PF .. PF + PL - 1 loop
                  Put (Character'Val (Natural (App (I))));
               end loop;
               New_Line;
            end if;
         end;
         SPARK.Network.HTTPS.Server.Build_Response
           (200, "text/html", Body_B, Resp, RLen, Ok);
         Send_App_Data (S, Resp (1 .. RLen), Out_R, OLen, Ok);
         Send_All (Out_R, OLen);
         Put_Line ("server: sent" & RLen'Image & "-octet response");
         Close_Socket (Sock);
         Close_Socket (Listener);
      end;

   else
      Put_Line ("usage: https_run client <host> <port> <ca.der> [<path>]");
      Put_Line ("       https_run server <port> <cert.der> <seed> <ca.der>");
      Set_Exit_Status (Failure);
   end if;
end HTTPS_Run;

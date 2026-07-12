--  matrix_run — a minimal live Matrix client over the formally-verified
--  SPARK.Network.TLS transport (SPARK_Mode Off: sockets + stdin/stdout only).
--
--  It logs in (m.login.password) then runs one command:
--    list                    -- list joined rooms with their display names
--    read <room> [limit]     -- print recent messages of <room> (newest first)
--    send <room> "<message>" -- post to <room> after a typed-YES confirmation
--  <room> is a display name (matched via m.room.name) or a raw room id.  Every
--  HTTP request runs on its own TLS 1.3 connection ("Connection: close");
--  chunked responses are decoded with the proven SPARK.Network.HTTPS.Dechunk.
--
--  Usage:
--    matrix_run <ip> <port> <anchor.der> <host> <user-or-email> <command> [args]
--  The password is read from stdin at run time -- never an argument, never a
--  file, never echoed.  Posting requires typing YES at the confirmation prompt.
--
--  <anchor.der> is the trust anchor the leaf must chain to (e.g. the pinned
--  intermediate's DER).  <host> is the TLS SNI and HTTP Host.

with Ada.Command_Line;          use Ada.Command_Line;
with Ada.Text_IO;               use Ada.Text_IO;
with Ada.Streams;               use Ada.Streams;
with Ada.Streams.Stream_IO;
with GNAT.Sockets;              use GNAT.Sockets;
with SPARK.Network.TLS.Types;   use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Ghost;
with SPARK.Network.TLS.Auth;
with SPARK.Network.TLS.Session; use SPARK.Network.TLS.Session;
with SPARK.Network.HTTPS;
with SPARK.Network.HTTPS.Client;
with SPARK.Network.Matrix;

procedure Matrix_Run
  with SPARK_Mode => Off
is
   package G renames SPARK.Network.TLS.Ghost;
   package H renames SPARK.Network.HTTPS;
   package HC renames SPARK.Network.HTTPS.Client;
   package MX renames SPARK.Network.Matrix;

   Max_Resp : constant := 262_144;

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

   function To_Bytes (S : String) return Byte_Buffer is
      R : Byte_Buffer (1 .. S'Length);
   begin
      for I in S'Range loop
         R (1 + (I - S'First)) := Octet (Character'Pos (S (I)));
      end loop;
      return R;
   end To_Bytes;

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

   --  Connection state (reset per exchange).
   Sock    : Socket_Type;
   S       : Session;
   Cfg     : Config;
   Addr    : Sock_Addr_Type;
   Acc     : Byte_Buffer (1 .. 8 * Max_Record);
   Acc_Len : Natural := 0;
   App     : Byte_Buffer (1 .. Max_Fragment);
   App_Len : Natural := 0;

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

   function Fill return Boolean is
      Tmp  : Stream_Element_Array (1 .. Stream_Element_Offset (Max_Record));
      Last : Stream_Element_Offset;
   begin
      Receive_Socket (Sock, Tmp, Last);
      if Last < Tmp'First then
         return False;
      end if;
      for I in Tmp'First .. Last loop
         exit when Acc_Len >= Acc'Last;
         Acc_Len := Acc_Len + 1;
         Acc (Acc_Len) := Octet (Tmp (I));
      end loop;
      return True;
   end Fill;

   procedure Drain is
      CP : constant Natural := Complete_Prefix (Acc, Acc_Len);
      In_R, Out_R : Byte_Buffer (1 .. Max_Record);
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

   --  Run one request on a fresh TLS connection; return status + decoded body.
   procedure Exchange
     (Method   : HC.Method_Kind;
      Path     : String;
      Bearer   : String;
      Req_Body : Byte_Buffer;
      Status   : out Natural;
      Body_S   : out String;
      Body_Len : out Natural;
      Ok       : out Boolean)
   is
      Out_R : Byte_Buffer (1 .. Max_Record);
      OLen  : Record_Length;
      Req   : Byte_Buffer (1 .. Max_Record);
      RLen  : Natural;
      Done  : Boolean;
   begin
      Status := 0; Body_Len := 0; Ok := False;
      Acc_Len := 0; App_Len := 0;
      Init (S, Cfg);
      Create_Socket (Sock, Family_Inet, Socket_Stream);
      Connect_Socket (Sock, Addr);
      Start (S, Out_R, OLen, Ok);
      Send_All (Out_R, OLen);
      while not Is_Connected (S) and then not Is_Closed (S) loop
         exit when not Fill;
         Drain;
      end loop;
      if not Is_Connected (S) then
         Put_Line ("  ! TLS handshake failed");
         Close_Socket (Sock);
         Ok := False;
         return;
      end if;
      HC.Build_Request (Method, Host => Cfg.SNI (1 .. Cfg.SNI_Len),
                        Path => Path, Bearer => Bearer, Req_Body => Req_Body,
                        Out_Buf => Req, Out_Len => RLen, Success => Ok);
      if not Ok then Close_Socket (Sock); return; end if;
      Send_App_Data (S, Req (1 .. RLen), Out_R, OLen, Ok);
      Send_All (Out_R, OLen);
      while Fill loop
         Drain;
         exit when Is_Closed (S);
      end loop;
      Close_Socket (Sock);

      --  Parse status + body region; decode chunked transfer if present.
      declare
         BF, BL : Natural;
         POk    : Boolean;
         HE     : constant Natural := H.Header_End (App, App_Len);
      begin
         HC.Parse_Response (App (1 .. App_Len), Status, BF, BL, POk);
         if not POk or else HE = 0 or else HE > App_Len then
            Ok := POk;        --  status parsed but no body
            return;
         end if;
         declare
            Raw_Len : constant Natural := App_Len - HE + 1;
            Raw     : Byte_Buffer (1 .. Raw_Len) := App (HE .. App_Len);
            Dec     : Byte_Buffer (1 .. Max_Resp);
            DLen    : Natural;
            DOk     : Boolean;
            N       : Natural;
         begin
            if H.Is_Chunked (App, App_Len) then
               H.Dechunk (Raw, Raw_Len, Dec, DLen, DOk);
               if not DOk then Ok := False; return; end if;
               N := DLen;
               for I in 1 .. N loop
                  exit when I > Body_S'Last;
                  Body_S (I) := Character'Val (Natural (Dec (I)));
               end loop;
            else
               N := Raw_Len;
               for I in 1 .. N loop
                  exit when I > Body_S'Last;
                  Body_S (I) := Character'Val (Natural (Raw (I)));
               end loop;
            end if;
            Body_Len := (if N <= Body_S'Last then N else Body_S'Last);
            Ok := True;
         end;
      end;
   end Exchange;

   ---------------------------------------------------------------------------

   --  Shared login token for the session.
   Token   : String (1 .. MX.Max_Field) := (others => ' ');
   Tok_Len : Natural := 0;

   --  Resolve a room given on the command line: a raw id (starts with '!') is
   --  used as-is; otherwise it is matched against the m.room.name of each joined
   --  room.  Found = False if no joined room has that display name.
   procedure Resolve_Room
     (Q : String; RId : out String; RLen : out Natural; Found : out Boolean)
   is
      Status, Body_Len : Natural;
      Body_S : String (1 .. Max_Resp);
      Ok, Lok : Boolean;
      Rooms : MX.Str_List;
      Empty : constant Byte_Buffer (1 .. 0) := (others => 0);
   begin
      RId := (others => ' ');
      RLen := 0;
      Found := False;
      if Q'Length in 1 .. RId'Length and then Q (Q'First) = '!' then
         RId (1 .. Q'Length) := Q;
         RLen := Q'Length;
         Found := True;
         return;
      end if;
      Exchange (HC.M_GET, "/_matrix/client/v3/joined_rooms",
                Token (1 .. Tok_Len), Empty, Status, Body_S, Body_Len, Ok);
      if not Ok or else Status /= 200 then
         return;
      end if;
      MX.List_Joined_Rooms (Body_S (1 .. Body_Len), Rooms, Lok);
      for I in 1 .. Rooms.Count loop
         declare
            Cur  : constant String :=
              Rooms.Item (MX.Item_Index (I)).Data
                (1 .. Rooms.Item (MX.Item_Index (I)).Len);
            Path : String (1 .. 1024);
            PLen : Natural;
            Pok  : Boolean;
            Nm   : String (1 .. MX.Max_Field);
            NmL  : Natural;
            NmF  : Boolean;
         begin
            MX.Build_State_Name_Path (Cur, Path, PLen, Pok);
            if Pok then
               Exchange (HC.M_GET, Path (1 .. PLen), Token (1 .. Tok_Len),
                         Empty, Status, Body_S, Body_Len, Ok);
               if Ok and then Status = 200 then
                  MX.Get_String_Field (Body_S (1 .. Body_Len), "name",
                                       Nm, NmL, NmF);
                  if NmF and then Nm (1 .. NmL) = Q
                    and then Cur'Length <= RId'Length
                  then
                     RId (1 .. Cur'Length) := Cur;
                     RLen := Cur'Length;
                     Found := True;
                     return;
                  end if;
               end if;
            end if;
         end;
      end loop;
   end Resolve_Room;

   --  "list": every joined room, with its m.room.name (or "(no name)").
   procedure Cmd_List is
      Status, Body_Len : Natural;
      Body_S : String (1 .. Max_Resp);
      Ok, Lok : Boolean;
      Rooms : MX.Str_List;
      Empty : constant Byte_Buffer (1 .. 0) := (others => 0);
   begin
      Exchange (HC.M_GET, "/_matrix/client/v3/joined_rooms",
                Token (1 .. Tok_Len), Empty, Status, Body_S, Body_Len, Ok);
      if not Ok or else Status /= 200 then
         Put_Line ("joined_rooms HTTP" & Status'Image); return;
      end if;
      MX.List_Joined_Rooms (Body_S (1 .. Body_Len), Rooms, Lok);
      Put_Line ("joined rooms:" & Rooms.Count'Image);
      for I in 1 .. Rooms.Count loop
         declare
            Cur  : constant String :=
              Rooms.Item (MX.Item_Index (I)).Data
                (1 .. Rooms.Item (MX.Item_Index (I)).Len);
            Path : String (1 .. 1024);
            PLen : Natural;
            Pok  : Boolean;
            Nm   : String (1 .. MX.Max_Field);
            NmL  : Natural;
            NmF  : Boolean := False;
         begin
            MX.Build_State_Name_Path (Cur, Path, PLen, Pok);
            if Pok then
               Exchange (HC.M_GET, Path (1 .. PLen), Token (1 .. Tok_Len),
                         Empty, Status, Body_S, Body_Len, Ok);
               if Ok and then Status = 200 then
                  MX.Get_String_Field (Body_S (1 .. Body_Len), "name",
                                       Nm, NmL, NmF);
               end if;
            end if;
            if NmF then
               Put_Line ("  " & Cur & "  " & Nm (1 .. NmL));
            else
               Put_Line ("  " & Cur & "  (no name)");
            end if;
         end;
      end loop;
   end Cmd_List;

   --  "read <room> [limit]": recent messages (newest first) of a room.
   procedure Cmd_Read (Room : String; Limit : Positive) is
      RId  : String (1 .. 256);
      RLen : Natural;
      Found : Boolean;
      Status, Body_Len : Natural;
      Body_S : String (1 .. Max_Resp);
      Ok   : Boolean;
      Path : String (1 .. 1024);
      PLen : Natural;
      Msgs : MX.Msg_List;
      Mok  : Boolean;
      Empty : constant Byte_Buffer (1 .. 0) := (others => 0);
      Lim  : constant Positive := (if Limit > 999 then 999 else Limit);
   begin
      Resolve_Room (Room, RId, RLen, Found);
      if not Found then
         Put_Line ("room not found: " & Room); return;
      end if;
      MX.Build_Messages_Path (RId (1 .. RLen), Lim, Path, PLen, Ok);
      if not Ok then Put_Line ("could not build messages path"); return; end if;
      Exchange (HC.M_GET, Path (1 .. PLen), Token (1 .. Tok_Len),
                Empty, Status, Body_S, Body_Len, Ok);
      if not Ok or else Status /= 200 then
         Put_Line ("messages HTTP" & Status'Image & ": "
                   & Body_S (1 .. Natural'Min (Body_Len, 200)));
         return;
      end if;
      MX.Parse_Messages (Body_S (1 .. Body_Len), Msgs, Mok);
      Put_Line (Room & ":" & Msgs.Count'Image & " message(s), newest first:");
      for I in 1 .. Msgs.Count loop
         declare
            Sn : MX.Str_Item renames Msgs.Item (MX.Item_Index (I)).Sender;
            Tx : MX.Str_Item renames Msgs.Item (MX.Item_Index (I)).Text;
         begin
            Put_Line ("  " & Sn.Data (1 .. Sn.Len) & ": "
                      & Tx.Data (1 .. Tx.Len));
         end;
      end loop;
   end Cmd_Read;

   --  "send <room> <message>": post a message after a typed-YES confirmation.
   procedure Cmd_Send (Room : String; Message : String) is
      RId  : String (1 .. 256);
      RLen : Natural;
      Found : Boolean;
      Status, Body_Len : Natural;
      Body_S : String (1 .. Max_Resp);
      Ok   : Boolean;
      Path : String (1 .. 1024);
      PLen : Natural;
      Body_B : Byte_Buffer (1 .. MX.Max_Field);
      Body_L : Natural;
      Ans  : String (1 .. 16);
      AnsL : Natural := 0;
      Ev   : String (1 .. MX.Max_Field);
      EvL  : Natural;
      EvF  : Boolean;
   begin
      Resolve_Room (Room, RId, RLen, Found);
      if not Found then
         Put_Line ("room not found: " & Room); return;
      end if;
      New_Line;
      Put_Line ("About to POST to room " & RId (1 .. RLen) & ":");
      Put_Line ("    """ & Message & """");
      Put ("Type YES to send: ");
      Ans := (others => ' ');
      declare
         TTY : File_Type;
      begin
         Open (TTY, In_File, "/dev/tty");
         Get_Line (TTY, Ans, AnsL);
         Close (TTY);
      exception
         when others => AnsL := 0;     --  no terminal -> treat as "not YES"
      end;
      if Ans (1 .. AnsL) /= "YES" then
         Put_Line ("aborted (no message sent)."); return;
      end if;
      MX.Build_Send_Path (RId (1 .. RLen), "spark-1", Path, PLen, Ok);
      MX.Build_Message_Body (Message, Body_B, Body_L, Ok);
      Exchange (HC.M_PUT, Path (1 .. PLen), Token (1 .. Tok_Len),
                Body_B (1 .. Body_L), Status, Body_S, Body_Len, Ok);
      if Ok and then Status = 200 then
         MX.Get_String_Field (Body_S (1 .. Body_Len), "event_id", Ev, EvL, EvF);
         if EvF then
            Put_Line ("SENT. event_id = " & Ev (1 .. EvL));
         else
            Put_Line ("sent (HTTP 200) but no event_id parsed.");
         end if;
      else
         Put_Line ("send HTTP" & Status'Image & ": "
                   & Body_S (1 .. Natural'Min (Body_Len, 400)));
      end if;
   end Cmd_Send;

   procedure Run is
      User    : constant String := Argument (5);
      Command : constant String := Argument (6);
      Is_Email : constant Boolean := (for some C of User => C = '@');
      Status, Body_Len : Natural;
      Body_S : String (1 .. Max_Resp);
      Ok, Found : Boolean;
   begin
      --  login (password from stdin, never stored / echoed)
      Put_Line ("Enter Matrix password for " & User & " (input is not echoed-safe):");
      declare
         PW  : String (1 .. 256);
         PWL : Natural;
         LBuf : Byte_Buffer (1 .. MX.Max_Field);
         LLen : Natural;
      begin
         Get_Line (PW, PWL);
         MX.Build_Login_Body (Is_Email, User, PW (1 .. PWL), LBuf, LLen, Ok);
         PW := (others => ' ');     --  scrub
         if not Ok then Put_Line ("login body build failed"); return; end if;
         Exchange (HC.M_POST, "/_matrix/client/v3/login", "",
                   LBuf (1 .. LLen), Status, Body_S, Body_Len, Ok);
      end;
      if not Ok or else Status /= 200 then
         Put_Line ("login HTTP" & Status'Image & ": "
                   & Body_S (1 .. Natural'Min (Body_Len, 400)));
         return;
      end if;
      MX.Get_String_Field (Body_S (1 .. Body_Len), "access_token",
                           Token, Tok_Len, Found);
      if not Found then
         Put_Line ("no access_token in login response"); return;
      end if;
      Put_Line ("logged in.");

      if Command = "list" then
         Cmd_List;
      elsif Command = "read" then
         if Argument_Count < 7 then
            Put_Line ("usage: ... read <room> [limit]"); return;
         end if;
         Cmd_Read (Argument (7),
                   (if Argument_Count >= 8 then Positive'Value (Argument (8))
                    else 20));
      elsif Command = "send" then
         if Argument_Count < 8 then
            Put_Line ("usage: ... send <room> ""<message>"""); return;
         end if;
         Cmd_Send (Argument (7), Argument (8));
      else
         Put_Line ("unknown command: " & Command
                   & " (expected: list | read | send)");
      end if;
   end Run;

begin
   if Argument_Count < 6 then
      Put_Line ("usage: matrix_run <ip> <port> <anchor.der> <host> "
                & "<user-or-email> <command> [args]");
      Put_Line ("  commands:");
      Put_Line ("    list                     list joined rooms (id + name)");
      Put_Line ("    read <room> [limit]      recent messages of <room>");
      Put_Line ("    send <room> ""<message>""  post to <room> (YES confirms)");
      Put_Line ("  <room> is a display name or a raw room id (!...:server).");
      Put_Line ("  the password is read from stdin.");
      Set_Exit_Status (Failure);
      return;
   end if;
   Cfg.Role := G.Client;
   declare
      SNI : constant String := Argument (4);
      AOk : Boolean;
   begin
      if SNI'Length in 1 .. 255 then
         Cfg.SNI_Len := SNI'Length;
         Cfg.SNI (1 .. SNI'Length) := SNI;
      end if;
      SPARK.Network.TLS.Auth.Extract_Public_Key (Load (Argument (3)), Cfg.Anchor, AOk);
      if not AOk then
         Put_Line ("could not read trust anchor key from " & Argument (3));
         Set_Exit_Status (Failure);
         return;
      end if;
   end;
   Addr := (Family_Inet, Inet_Addr (Argument (1)),
            Port_Type'Value (Argument (2)));
   Run;
end Matrix_Run;

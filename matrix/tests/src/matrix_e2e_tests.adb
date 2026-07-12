--  End-to-end: a SPARK TLS client and server complete a handshake in-process,
--  then carry the Matrix login -> send-message flow as TLS application data.
--  The "server" side returns canned Matrix JSON (no real homeserver, no extra
--  crypto), so this exercises TLS 1.3 + HTTPS + SPARK.Network.Matrix + SPARK.JSON
--  composed over the real transport, including the SNI extension.
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types;    use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Ghost;
with SPARK.Network.TLS.Auth;
with SPARK.Network.TLS.Session;  use SPARK.Network.TLS.Session;
with SPARK.Network.HTTPS.Client;
with SPARK.Network.Matrix;
with Test_Support; use Test_Support;

package body Matrix_E2E_Tests is
   use type Byte_Buffer;
   use type Octet;
   package G renames SPARK.Network.TLS.Ghost;
   package MX renames SPARK.Network.Matrix;
   package HC renames SPARK.Network.HTTPS.Client;

   CRLF : constant String := (Character'Val (13), Character'Val (10));
   Q    : constant Character := '"';

   function To_Str (B : Byte_Buffer; Len : Natural) return String is
      R : String (1 .. Len) := (others => ' ');
   begin
      for I in 1 .. Len loop
         R (I) := Character'Val (Natural (B (I)));
      end loop;
      return R;
   end To_Str;

   function To_Bytes (S : String) return Byte_Buffer is
      R : Byte_Buffer (1 .. S'Length) := (others => 0);
   begin
      for I in S'Range loop
         R (1 + (I - S'First)) := Octet (Character'Pos (S (I)));
      end loop;
      return R;
   end To_Bytes;

   function Contains (Hay, Needle : String) return Boolean is
   begin
      if Needle'Length = 0 or else Needle'Length > Hay'Length then
         return Needle'Length = 0;
      end if;
      for I in Hay'First .. Hay'Last - Needle'Length + 1 loop
         if Hay (I .. I + Needle'Length - 1) = Needle then
            return True;
         end if;
      end loop;
      return False;
   end Contains;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("Matrix flow over TLS (in-process end-to-end)");
   end Name;

   procedure Test_Flow (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);

      function CA_Anchor return SPARK.Network.TLS.Auth.Public_Key is
         A  : SPARK.Network.TLS.Auth.Public_Key;
         Ok : Boolean;
      begin
         SPARK.Network.TLS.Auth.Extract_Public_Key
           (Load_File ("tests/certs/ca.der"), A, Ok);
         return A;
      end CA_Anchor;

      Sv, Cl : Session;
      R1, R2, R3, R4 : Byte_Buffer (1 .. Max_Record);
      L1, L2, L3, L4 : Record_Length;
      Ok, Done : Boolean;

      --  One request/response exchange over the established sessions.  The
      --  client sends Req; the test asserts the server saw Expect_In; the
      --  server replies with the HTTP response Resp; the decoded response body
      --  is returned in Body_Out (1 .. Body_Len).
      procedure Exchange
        (Req : Byte_Buffer; Expect_In : String; Resp : String;
         Body_Out : out String; Body_Len : out Natural)
      is
         Rec   : Byte_Buffer (1 .. Max_Record);
         RLen  : Record_Length;
         Plain : Byte_Buffer (1 .. Max_Fragment);
         PLen  : Natural;
         GApp  : Boolean;
         Err   : Error_Kind;
         Status, BF, BL : Natural;
         POk   : Boolean;
      begin
         Body_Out := (others => ' ');
         Body_Len := 0;
         --  client -> server
         Send_App_Data (Cl, Req, Rec, RLen, Ok);
         Assert (Ok, "client sends request");
         Recv_App_Data (Sv, Rec (1 .. RLen), Plain, PLen, GApp, Err);
         Assert (Err = No_Error and then GApp, "server receives request");
         Assert (Contains (To_Str (Plain, PLen), Expect_In),
                 "server saw expected request line/body: " & Expect_In);
         --  server -> client (canned response)
         Send_App_Data (Sv, To_Bytes (Resp), Rec, RLen, Ok);
         Assert (Ok, "server sends response");
         Recv_App_Data (Cl, Rec (1 .. RLen), Plain, PLen, GApp, Err);
         Assert (Err = No_Error and then GApp, "client receives response");
         HC.Parse_Response (Plain (1 .. PLen), Status, BF, BL, POk);
         Assert (POk and then Status = 200, "client parses 200 response");
         if BL > 0 and then BL <= Body_Out'Last then
            Body_Len := BL;
            for I in 1 .. BL loop
               Body_Out (I) := Character'Val (Natural (Plain (BF + I - 1)));
            end loop;
         end if;
      end Exchange;

   begin
      --  ---- configure + handshake (server-auth, client sends SNI) ----------
      declare
         Sv_Cfg, Cl_Cfg : Config;
         D  : constant Byte_Buffer := Load_File ("tests/certs/server.der");
         Sd : constant Byte_Buffer := Load_File ("tests/certs/server.seed");
      begin
         Sv_Cfg.Role := G.Server;
         Sv_Cfg.Cert_Len := D'Length;
         Sv_Cfg.Cert (1 .. D'Length) := D;
         Sv_Cfg.Seed := SPARK.Network.TLS.Auth.Ed_Seed (Sd);
         Sv_Cfg.Anchor := CA_Anchor;

         Cl_Cfg.Role := G.Client;
         Cl_Cfg.Anchor := CA_Anchor;
         Cl_Cfg.SNI_Len := 9;
         Cl_Cfg.SNI (1 .. 9) := "localhost";

         Init (Sv, Sv_Cfg);
         Init (Cl, Cl_Cfg);
      end;

      Start (Cl, R1, L1, Ok);                       Assert (Ok, "ClientHello");
      Process (Sv, R1 (1 .. L1), R2, L2, Ok, Done);  Assert (Ok, "server flight");
      Process (Cl, R2 (1 .. L2), R3, L3, Ok, Done);
      Assert (Ok and then Done and then Is_Connected (Cl), "client connected");
      Process (Sv, R3 (1 .. L3), R4, L4, Ok, Done);
      Assert (Ok and then Done and then Is_Connected (Sv), "server connected");

      --  ---- 1. login -------------------------------------------------------
      declare
         Body_B  : Byte_Buffer (1 .. MX.Max_Field);
         Body_L  : Natural;
         Req     : Byte_Buffer (1 .. Max_Record);
         Req_L   : Natural;
         RBody   : String (1 .. 4096);
         RB_Len  : Natural;
         Token   : String (1 .. MX.Max_Field);
         Tok_Len : Natural;
         Found   : Boolean;
         Login_Resp : constant String :=
           "HTTP/1.1 200 OK" & CRLF & "Content-Type: application/json" & CRLF
           & CRLF & "{" & Q & "user_id" & Q & ":" & Q & "@tphilipp:localhost"
           & Q & "," & Q & "access_token" & Q & ":" & Q & "syt_e2e" & Q & "}";
      begin
         MX.Build_Login_Body (True, "tphilipp@gmail.com", "dummy-pass",
                              Body_B, Body_L, Ok);
         Assert (Ok, "login body");
         HC.Build_Request (HC.M_POST, "localhost", "/_matrix/client/v3/login",
                           "", Body_B (1 .. Body_L), Req, Req_L, Ok);
         Assert (Ok, "login request");
         Exchange (Req (1 .. Req_L),
                   "POST /_matrix/client/v3/login", Login_Resp, RBody, RB_Len);
         MX.Get_String_Field (RBody (1 .. RB_Len), "access_token",
                              Token, Tok_Len, Found);
         Assert (Found and then Token (1 .. Tok_Len) = "syt_e2e",
                 "client obtained access token over TLS");

         --  ---- 2. send message in room "test" -----------------------------
         declare
            Path    : String (1 .. 1024);
            Path_L  : Natural;
            Msg_B   : Byte_Buffer (1 .. MX.Max_Field);
            Msg_L   : Natural;
            Ev      : String (1 .. MX.Max_Field);
            Ev_Len  : Natural;
            Send_Resp : constant String :=
              "HTTP/1.1 200 OK" & CRLF & "Content-Type: application/json" & CRLF
              & CRLF & "{" & Q & "event_id" & Q & ":" & Q & "$e2e:localhost"
              & Q & "}";
         begin
            MX.Build_Send_Path ("!testroom:localhost", "txn-1", Path, Path_L, Ok);
            Assert (Ok, "send path");
            MX.Build_Message_Body ("hello over verified TLS", Msg_B, Msg_L, Ok);
            Assert (Ok, "message body");
            HC.Build_Request (HC.M_PUT, "localhost", Path (1 .. Path_L),
                              Token (1 .. Tok_Len), Msg_B (1 .. Msg_L),
                              Req, Req_L, Ok);
            Assert (Ok, "send request");
            Exchange (Req (1 .. Req_L),
                      "PUT /_matrix/client/v3/rooms/!testroom:localhost/send",
                      Send_Resp, RBody, RB_Len);
            MX.Get_String_Field (RBody (1 .. RB_Len), "event_id", Ev, Ev_Len, Found);
            Assert (Found and then Ev (1 .. Ev_Len) = "$e2e:localhost",
                    "message posted; server returned event_id over TLS");
         end;

         --  ---- 3. list joined rooms ---------------------------------------
         declare
            Empty : constant Byte_Buffer (1 .. 0) := (others => 0);
            Rooms : MX.Str_List;
            Rooms_Resp : constant String :=
              "HTTP/1.1 200 OK" & CRLF & "Content-Type: application/json" & CRLF
              & CRLF & "{" & Q & "joined_rooms" & Q & ":[" & Q
              & "!testroom:localhost" & Q & "," & Q & "!other:localhost" & Q
              & "]}";
         begin
            HC.Build_Request (HC.M_GET, "localhost",
                              "/_matrix/client/v3/joined_rooms",
                              Token (1 .. Tok_Len), Empty, Req, Req_L, Ok);
            Assert (Ok, "joined_rooms request");
            Exchange (Req (1 .. Req_L),
                      "GET /_matrix/client/v3/joined_rooms", Rooms_Resp,
                      RBody, RB_Len);
            MX.List_Joined_Rooms (RBody (1 .. RB_Len), Rooms, Ok);
            Assert (Ok and then Rooms.Count = 2, "two rooms listed over TLS");
            Assert (Rooms.Item (1).Data (1 .. Rooms.Item (1).Len) =
                    "!testroom:localhost", "first room id over TLS");
         end;

         --  ---- 4. read recent messages ------------------------------------
         declare
            Empty : constant Byte_Buffer (1 .. 0) := (others => 0);
            Path   : String (1 .. 1024);
            Path_L : Natural;
            Msgs   : MX.Msg_List;
            Msgs_Resp : constant String :=
              "HTTP/1.1 200 OK" & CRLF & "Content-Type: application/json" & CRLF
              & CRLF & "{" & Q & "chunk" & Q & ":[{" & Q & "type" & Q & ":" & Q
              & "m.room.message" & Q & "," & Q & "sender" & Q & ":" & Q
              & "@tphilipp:localhost" & Q & "," & Q & "content" & Q & ":{" & Q
              & "msgtype" & Q & ":" & Q & "m.text" & Q & "," & Q & "body" & Q
              & ":" & Q & "hello over verified TLS" & Q & "}}]}";
         begin
            MX.Build_Messages_Path ("!testroom:localhost", 20, Path, Path_L, Ok);
            Assert (Ok, "messages path");
            HC.Build_Request (HC.M_GET, "localhost", Path (1 .. Path_L),
                              Token (1 .. Tok_Len), Empty, Req, Req_L, Ok);
            Assert (Ok, "messages request");
            Exchange (Req (1 .. Req_L),
                      "GET /_matrix/client/v3/rooms/!testroom:localhost/messages",
                      Msgs_Resp, RBody, RB_Len);
            MX.Parse_Messages (RBody (1 .. RB_Len), Msgs, Ok);
            Assert (Ok and then Msgs.Count = 1, "one message read back over TLS");
            Assert (Msgs.Item (1).Text.Data (1 .. Msgs.Item (1).Text.Len) =
                    "hello over verified TLS", "message body read over TLS");
         end;
      end;
   end Test_Flow;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Flow'Access, "login + post over TLS (mock server)");
   end Register_Tests;

end Matrix_E2E_Tests;

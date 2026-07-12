--  Matrix CS-API layer: request builders and response parsers, tested against
--  fixed / recorded JSON (no live transport).  Uses a dummy password.
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types;     use SPARK.Network.TLS.Types;
with SPARK.Network.Matrix;
with SPARK.Network.HTTPS.Client;

package body Matrix_Tests is
   use type Octet;

   Q   : constant Character := '"';
   CRLF : constant String := (Character'Val (13), Character'Val (10));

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

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.Network.Matrix (CS-API, mock transport)");
   end Name;

   procedure Test_Login_Body (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Buf : Byte_Buffer (1 .. SPARK.Network.Matrix.Max_Field);
      Len : Natural;
      Ok  : Boolean;
   begin
      SPARK.Network.Matrix.Build_Login_Body
        (Is_Email => True, Identifier => "user@example.com",
         Password => "test-pass", Out_Buf => Buf, Out_Len => Len, Success => Ok);
      Assert (Ok, "login body built");
      Assert (To_Str (Buf, Len) =
        "{" & Q & "type" & Q & ":" & Q & "m.login.password" & Q & "," &
        Q & "identifier" & Q & ":{" & Q & "type" & Q & ":" & Q &
        "m.id.thirdparty" & Q & "," & Q & "medium" & Q & ":" & Q & "email" & Q &
        "," & Q & "address" & Q & ":" & Q & "user@example.com" & Q & "}," &
        Q & "password" & Q & ":" & Q & "test-pass" & Q & "}",
        "email login body matches spec");

      SPARK.Network.Matrix.Build_Login_Body
        (Is_Email => False, Identifier => "alice",
         Password => "pw", Out_Buf => Buf, Out_Len => Len, Success => Ok);
      Assert (Ok and then To_Str (Buf, Len) =
        "{" & Q & "type" & Q & ":" & Q & "m.login.password" & Q & "," &
        Q & "identifier" & Q & ":{" & Q & "type" & Q & ":" & Q & "m.id.user" &
        Q & "," & Q & "user" & Q & ":" & Q & "alice" & Q & "}," &
        Q & "password" & Q & ":" & Q & "pw" & Q & "}",
        "user login body matches spec");
   end Test_Login_Body;

   procedure Test_Message_Body (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Buf : Byte_Buffer (1 .. SPARK.Network.Matrix.Max_Field);
      Len : Natural;
      Ok  : Boolean;
   begin
      SPARK.Network.Matrix.Build_Message_Body
        ("hello, room", Buf, Len, Ok);
      Assert (Ok and then To_Str (Buf, Len) =
        "{" & Q & "msgtype" & Q & ":" & Q & "m.text" & Q & "," &
        Q & "body" & Q & ":" & Q & "hello, room" & Q & "}",
        "m.text body matches spec");
   end Test_Message_Body;

   procedure Test_Parse_Responses (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Val : String (1 .. SPARK.Network.Matrix.Max_Field);
      Len : Natural;
      Found : Boolean;
   begin
      --  recorded /login response
      SPARK.Network.Matrix.Get_String_Field
        ("{" & Q & "user_id" & Q & ":" & Q & "@tphilipp:matrix.org" & Q & "," &
         Q & "access_token" & Q & ":" & Q & "syt_abc123" & Q & "," &
         Q & "device_id" & Q & ":" & Q & "DEV" & Q & "}",
         "access_token", Val, Len, Found);
      Assert (Found and then Val (1 .. Len) = "syt_abc123", "access_token parsed");

      --  recorded /send response
      SPARK.Network.Matrix.Get_String_Field
        ("{" & Q & "event_id" & Q & ":" & Q & "$evt:matrix.org" & Q & "}",
         "event_id", Val, Len, Found);
      Assert (Found and then Val (1 .. Len) = "$evt:matrix.org", "event_id parsed");

      --  missing field
      SPARK.Network.Matrix.Get_String_Field
        ("{" & Q & "errcode" & Q & ":" & Q & "M_FORBIDDEN" & Q & "}",
         "access_token", Val, Len, Found);
      Assert (not Found, "absent field reported");
   end Test_Parse_Responses;

   procedure Test_Joined_Rooms (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Room : String (1 .. SPARK.Network.Matrix.Max_Field);
      Len : Natural;
      Found : Boolean;
   begin
      SPARK.Network.Matrix.First_Joined_Room
        ("{" & Q & "joined_rooms" & Q & ":[" & Q & "!aBcD:matrix.org" & Q &
         "," & Q & "!eFgH:matrix.org" & Q & "]}",
         Room, Len, Found);
      Assert (Found and then Room (1 .. Len) = "!aBcD:matrix.org",
              "first joined room parsed");
   end Test_Joined_Rooms;

   procedure Test_Send_Path (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Path : String (1 .. 1024);
      Len : Natural;
      Ok  : Boolean;
   begin
      SPARK.Network.Matrix.Build_Send_Path
        ("!aBcD:matrix.org", "txn1", Path, Len, Ok);
      Assert (Ok and then Path (1 .. Len) =
        "/_matrix/client/v3/rooms/!aBcD:matrix.org/send/m.room.message/txn1",
        "send path built");
   end Test_Send_Path;

   procedure Test_List_Rooms (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      package MX renames SPARK.Network.Matrix;
      Rooms : MX.Str_List;
      Ok    : Boolean;
   begin
      MX.List_Joined_Rooms
        ("{" & Q & "joined_rooms" & Q & ":[" & Q & "!aBcD:matrix.org" & Q &
         "," & Q & "!eFgH:matrix.org" & Q & "," & Q & "!iJkL:matrix.org" & Q &
         "]}", Rooms, Ok);
      Assert (Ok and then Rooms.Count = 3, "three rooms listed");
      Assert (Rooms.Item (1).Data (1 .. Rooms.Item (1).Len) = "!aBcD:matrix.org",
              "room 1 id");
      Assert (Rooms.Item (3).Data (1 .. Rooms.Item (3).Len) = "!iJkL:matrix.org",
              "room 3 id");

      --  empty list is valid
      MX.List_Joined_Rooms
        ("{" & Q & "joined_rooms" & Q & ":[]}", Rooms, Ok);
      Assert (Ok and then Rooms.Count = 0, "empty joined_rooms");

      --  malformed JSON reported
      MX.List_Joined_Rooms ("{not json", Rooms, Ok);
      Assert (not Ok, "malformed response reported");
   end Test_List_Rooms;

   procedure Test_Read_Messages (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      package MX renames SPARK.Network.Matrix;
      Msgs : MX.Msg_List;
      Ok   : Boolean;
   begin
      --  /messages chunk: two m.room.message events around an m.reaction.
      MX.Parse_Messages
        ("{" & Q & "chunk" & Q & ":[" &
           "{" & Q & "type" & Q & ":" & Q & "m.room.message" & Q & "," &
                 Q & "sender" & Q & ":" & Q & "@alice:matrix.org" & Q & "," &
                 Q & "content" & Q & ":{" & Q & "msgtype" & Q & ":" & Q &
                       "m.text" & Q & "," & Q & "body" & Q & ":" & Q &
                       "first" & Q & "}}," &
           "{" & Q & "type" & Q & ":" & Q & "m.reaction" & Q & "," &
                 Q & "sender" & Q & ":" & Q & "@bob:matrix.org" & Q & "}," &
           "{" & Q & "type" & Q & ":" & Q & "m.room.message" & Q & "," &
                 Q & "sender" & Q & ":" & Q & "@bob:matrix.org" & Q & "," &
                 Q & "content" & Q & ":{" & Q & "msgtype" & Q & ":" & Q &
                       "m.text" & Q & "," & Q & "body" & Q & ":" & Q &
                       "second" & Q & "}}" &
         "]," & Q & "end" & Q & ":" & Q & "t1" & Q & "}",
         Msgs, Ok);
      Assert (Ok, "messages parsed");
      Assert (Msgs.Count = 2, "two text messages extracted (reaction skipped)");
      Assert (Msgs.Item (1).Sender.Data (1 .. Msgs.Item (1).Sender.Len) =
              "@alice:matrix.org", "msg 1 sender");
      Assert (Msgs.Item (1).Text.Data (1 .. Msgs.Item (1).Text.Len) = "first",
              "msg 1 body");
      Assert (Msgs.Item (2).Sender.Data (1 .. Msgs.Item (2).Sender.Len) =
              "@bob:matrix.org", "msg 2 sender");
      Assert (Msgs.Item (2).Text.Data (1 .. Msgs.Item (2).Text.Len) = "second",
              "msg 2 body");

      MX.Parse_Messages ("{" & Q & "chunk" & Q & ":[]}", Msgs, Ok);
      Assert (Ok and then Msgs.Count = 0, "empty chunk");
   end Test_Read_Messages;

   procedure Test_Read_Paths (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      package MX renames SPARK.Network.Matrix;
      Path : String (1 .. 1024);
      Len  : Natural;
      Ok   : Boolean;
   begin
      MX.Build_Messages_Path ("!aBcD:matrix.org", 20, Path, Len, Ok);
      Assert (Ok and then Path (1 .. Len) =
        "/_matrix/client/v3/rooms/!aBcD:matrix.org/messages?dir=b&limit=20",
        "messages path (limit 20)");

      MX.Build_Messages_Path ("!r:s", 5, Path, Len, Ok);
      Assert (Ok and then Path (1 .. Len) =
        "/_matrix/client/v3/rooms/!r:s/messages?dir=b&limit=5",
        "messages path (limit 5)");

      MX.Build_State_Name_Path ("!aBcD:matrix.org", Path, Len, Ok);
      Assert (Ok and then Path (1 .. Len) =
        "/_matrix/client/v3/rooms/!aBcD:matrix.org/state/m.room.name/",
        "room-name state path");
   end Test_Read_Paths;

   --  The full HTTP request assembly (PUT with bearer + JSON body).
   procedure Test_Http_Request (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Body_B : constant Byte_Buffer := To_Bytes ("{}");
      Out_B  : Byte_Buffer (1 .. Max_Record);
      Len    : Natural;
      Ok     : Boolean;
   begin
      SPARK.Network.HTTPS.Client.Build_Request
        (Method => SPARK.Network.HTTPS.Client.M_PUT,
         Host => "matrix.org", Path => "/p", Bearer => "syt_abc123",
         Req_Body => Body_B, Out_Buf => Out_B, Out_Len => Len, Success => Ok);
      Assert (Ok, "request built");
      Assert (To_Str (Out_B, Len) =
        "PUT /p HTTP/1.1" & CRLF &
        "Host: matrix.org" & CRLF &
        "Connection: close" & CRLF &
        "Accept: application/json" & CRLF &
        "Authorization: Bearer syt_abc123" & CRLF &
        "Content-Type: application/json" & CRLF &
        "Content-Length: 2" & CRLF & CRLF & "{}",
        "PUT request bytes match");
   end Test_Http_Request;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Login_Body'Access, "login body (email/user)");
      Register_Routine (T, Test_Message_Body'Access, "m.text message body");
      Register_Routine (T, Test_Parse_Responses'Access, "parse login/send responses");
      Register_Routine (T, Test_Joined_Rooms'Access, "first joined room");
      Register_Routine (T, Test_Send_Path'Access, "send path");
      Register_Routine (T, Test_List_Rooms'Access, "list joined rooms");
      Register_Routine (T, Test_Read_Messages'Access, "read room messages");
      Register_Routine (T, Test_Read_Paths'Access, "messages/state paths");
      Register_Routine (T, Test_Http_Request'Access, "full HTTP request bytes");
   end Register_Tests;

end Matrix_Tests;

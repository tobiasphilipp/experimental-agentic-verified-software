--  HTTP/1.1 codec round-trips: a request built by the client parses back on the
--  server, and a response built by the server parses back on the client.
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types;        use SPARK.Network.TLS.Types;
with SPARK.Network.HTTPS;            use SPARK.Network.HTTPS;
with SPARK.Network.HTTPS.Client;
with SPARK.Network.HTTPS.Server;     use SPARK.Network.HTTPS.Server;

package body HTTPS_Tests is
   use type Byte_Buffer;
   use type Method_T;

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
      return AUnit.Format ("SPARK.Network.HTTPS (request/response codec)");
   end Name;

   --  Client builds a GET; server parses method and path.
   procedure Test_Request (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Buf : Byte_Buffer (1 .. Max_Message);
      Len : Natural;
      Ok  : Boolean;
      Method : Method_T;
      PF, PL : Natural;
   begin
      SPARK.Network.HTTPS.Client.Build_Get ("example.com", "/index.html",
                                            Buf, Len, Ok);
      Assert (Ok and Len > 0, "build GET");
      Parse_Request (Buf (1 .. Len), Method, PF, PL, Ok);
      Assert (Ok, "parse request");
      Assert (Method = M_GET, "method is GET");
      Assert (Buf (PF .. PF + PL - 1) = To_Bytes ("/index.html"),
              "path round-trip");
   end Test_Request;

   --  Server builds a response; client parses status and body.
   procedure Test_Response (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Payload : constant Byte_Buffer := To_Bytes ("Hello, TLS 1.3!");
      Buf : Byte_Buffer (1 .. Max_Message);
      Len : Natural;
      Ok  : Boolean;
      Status, BF, BL : Natural;
   begin
      Build_Response (200, "text/plain", Payload, Buf, Len, Ok);
      Assert (Ok and Len > 0, "build response");
      SPARK.Network.HTTPS.Client.Parse_Response
        (Buf (1 .. Len), Status, BF, BL, Ok);
      Assert (Ok, "parse response");
      Assert (Status = 200, "status 200");
      Assert (BL = Payload'Length, "body length");
      Assert (Buf (BF .. BF + BL - 1) = Payload, "body round-trip");
   end Test_Response;

   --  Status codes render correctly (404, multi-digit).
   procedure Test_Status (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Empty : constant Byte_Buffer (1 .. 0) := (others => 0);
      Buf : Byte_Buffer (1 .. Max_Message);
      Len : Natural;
      Ok  : Boolean;
      Status, BF, BL : Natural;
   begin
      Build_Response (404, "text/plain", Empty, Buf, Len, Ok);
      SPARK.Network.HTTPS.Client.Parse_Response (Buf (1 .. Len), Status, BF, BL, Ok);
      Assert (Ok and Status = 404, "status 404 round-trip");
      Assert (BL = 0, "empty body");
   end Test_Status;

   --  Malformed inputs are rejected, not mis-parsed.
   procedure Test_Bad (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Method : Method_T;
      PF, PL, Status, BF, BL : Natural;
      Ok : Boolean;
      Junk : constant Byte_Buffer := To_Bytes ("not-a-request-line");
      --  Response with no blank line terminating the headers.
      No_Body : constant Byte_Buffer := To_Bytes ("HTTP/1.1 200 OK" & CRLF);
   begin
      Parse_Request (Junk, Method, PF, PL, Ok);
      Assert (not Ok, "request without spaces rejected");
      SPARK.Network.HTTPS.Client.Parse_Response (No_Body, Status, BF, BL, Ok);
      Assert (not Ok, "unterminated headers rejected");
   end Test_Bad;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Request'Access, "GET request round-trip");
      Register_Routine (T, Test_Response'Access, "response round-trip");
      Register_Routine (T, Test_Status'Access, "status code rendering");
      Register_Routine (T, Test_Bad'Access, "malformed rejected");
   end Register_Tests;

end HTTPS_Tests;

--  The proven HTTP request parser + response builder, exercised against benign
--  and hostile inputs: well-formed GET/POST parse; path traversal does not match
--  a route; chunked / bad-method / oversize / overflow are classified for the
--  right status; and Build_Response never reflects request bytes.

with Interfaces; use type Interfaces.Unsigned_8;
with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.HTTP;         use SPARK.Certificates.HTTP;

package body HTTP_Tests is

   CRLF : constant String := (1 => Character'Val (13), 2 => Character'Val (10));

   function B (S : String) return Byte_Array is
      R : Byte_Array (1 .. (if S'Length = 0 then 1 else S'Length));
   begin
      R := (others => 0);
      for K in 0 .. S'Length - 1 loop
         R (1 + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return R (1 .. (if S'Length = 0 then 0 else S'Length));
   end B;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Good (T : in out Fixture) is
      pragma Unreferenced (T);
      Req : Request;
   begin
      Parse (B ("GET /crl HTTP/1.1" & CRLF & "Host: x" & CRLF & CRLF), Req);
      Assert (Req.Result = PR_OK and then Req.Method = M_GET, "GET /crl parses");
      Assert (Path_Is (Req, "/crl"), "path matches /crl route");
      Assert (not Path_Is (Req, "/ocsp"), "path does not match other routes");

      Parse (B ("POST /ocsp HTTP/1.1" & CRLF & "Content-Length: 5" & CRLF
                & CRLF & "hello"), Req);
      Assert (Req.Result = PR_OK and then Req.Method = M_POST, "POST /ocsp parses");
      Assert (Req.Content_Len = 5, "Content-Length parsed");
      Assert (Req.Body_First > 0, "body located");
   end Test_Good;

   procedure Test_Traversal (T : in out Fixture) is
      pragma Unreferenced (T);
      Req : Request;
   begin
      --  Parses fine, but exact-match routing means it matches no resource.
      Parse (B ("GET /../../etc/passwd HTTP/1.1" & CRLF & CRLF), Req);
      Assert (Req.Result = PR_OK, "traversal target still parses");
      Assert (not Path_Is (Req, "/crl") and then not Path_Is (Req, "/ocsp"),
              "traversal path matches no route -> 404");
      --  A NUL byte in the target is rejected outright.
      Parse (B ("GET /cr" & Character'Val (0) & "l HTTP/1.1" & CRLF & CRLF), Req);
      Assert (Req.Result /= PR_OK, "control byte in path rejected");
   end Test_Traversal;

   procedure Test_Hostile (T : in out Fixture) is
      pragma Unreferenced (T);
      Req : Request;
   begin
      Parse (B ("PUT /crl HTTP/1.1" & CRLF & CRLF), Req);
      Assert (Req.Result = PR_Bad_Method, "PUT -> 405");

      Parse (B ("POST /ocsp HTTP/1.1" & CRLF & "Transfer-Encoding: chunked"
                & CRLF & CRLF), Req);
      Assert (Req.Result = PR_Bad, "chunked rejected (smuggling defence)");

      Parse (B ("GET /crl HTTP/1.1" & CRLF & "Content-Length: 99999999"
                & CRLF & CRLF), Req);
      Assert (Req.Result = PR_Too_Large, "oversize Content-Length -> 413");

      declare
         Long_Path : String (1 .. 400) := (others => 'a');
      begin
         Long_Path (1) := '/';
         Parse (B ("GET " & Long_Path & " HTTP/1.1" & CRLF & CRLF), Req);
         Assert (Req.Result = PR_Too_Large, "oversize path -> 413");
      end;

      Parse (B ("GET /crl HTTP/1.1no-crlf-here"), Req);
      Assert (Req.Result = PR_Bad, "missing CRLF -> 400");

      Parse (B ("garbage"), Req);
      Assert (Req.Result /= PR_OK, "garbage rejected");
   end Test_Hostile;

   procedure Test_Response (T : in out Fixture) is
      pragma Unreferenced (T);
      Payload : constant Byte_Array := (16#30#, 16#82#, 16#01#, 16#02#);
      Out_Buf : Byte_Array (1 .. Max_Response);
      Last    : Natural;
      Ok      : Boolean;
   begin
      Build_Response (OK_200, CT_CRL, Payload, Out_Buf, Last, Ok);
      Assert (Ok and then Last > Payload'Length, "response built");
      --  Status line prefix.
      declare
         Prefix : constant Byte_Array := B ("HTTP/1.1 200 OK");
      begin
         Assert ((for all K in 0 .. Prefix'Length - 1 =>
                    Out_Buf (1 + K) = Prefix (Prefix'First + K)),
                 "status line is well-formed");
      end;
      --  Payload is the tail of the response (verbatim, after the headers).
      Assert ((for all K in 0 .. Payload'Length - 1 =>
                 Out_Buf (Last - Payload'Length + 1 + K) = Payload (Payload'First + K)),
              "payload appended verbatim");
   end Test_Response;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("HTTP: well-formed GET/POST", Test_Good'Access));
      S.Add_Test (Caller.Create ("HTTP: path traversal / control bytes", Test_Traversal'Access));
      S.Add_Test (Caller.Create ("HTTP: hostile requests classified", Test_Hostile'Access));
      S.Add_Test (Caller.Create ("HTTP: response build (no reflection)", Test_Response'Access));
      return S;
   end Suite;

end HTTP_Tests;

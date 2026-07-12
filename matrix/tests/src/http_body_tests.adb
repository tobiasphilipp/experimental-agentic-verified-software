--  HTTP/1.1 response body framing: Content-Length, chunked detection, and
--  chunked decoding (RFC 7230 §3.3 / §4.1), used by the live-transport shell.
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;
with SPARK.Network.HTTPS;
with Test_Support; use Test_Support;

package body HTTP_Body_Tests is
   use type Octet;
   package H renames SPARK.Network.HTTPS;
   CRLF : constant String := (Character'Val (13), Character'Val (10));

   function B (S : String) return Byte_Buffer is
      R : Byte_Buffer (1 .. S'Length);
   begin
      for I in S'Range loop
         R (1 + (I - S'First)) := Octet (Character'Pos (S (I)));
      end loop;
      return R;
   end B;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.Network.HTTPS body framing");
   end Name;

   procedure Test_Content_Length (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      R : constant Byte_Buffer :=
        B ("HTTP/1.1 200 OK" & CRLF & "Content-Type: application/json" & CRLF
           & "Content-Length: 42" & CRLF & CRLF & "...");
      N : constant Byte_Buffer :=
        B ("HTTP/1.1 200 OK" & CRLF & "Connection: close" & CRLF & CRLF);
   begin
      Assert (H.Content_Length (R, R'Length) = 42, "Content-Length parsed");
      Assert (H.Content_Length (N, N'Length) = -1, "absent Content-Length = -1");
      --  case-insensitive header name
      declare
         L : constant Byte_Buffer :=
           B ("HTTP/1.1 200 OK" & CRLF & "content-length: 7" & CRLF & CRLF);
      begin
         Assert (H.Content_Length (L, L'Length) = 7, "lowercase name parsed");
      end;
   end Test_Content_Length;

   procedure Test_Chunked (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      C : constant Byte_Buffer :=
        B ("HTTP/1.1 200 OK" & CRLF & "Transfer-Encoding: chunked" & CRLF & CRLF);
      P : constant Byte_Buffer :=
        B ("HTTP/1.1 200 OK" & CRLF & "Content-Length: 3" & CRLF & CRLF);
   begin
      Assert (H.Is_Chunked (C, C'Length), "chunked detected");
      Assert (not H.Is_Chunked (P, P'Length), "non-chunked not detected");
   end Test_Chunked;

   procedure Test_Dechunk (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Body_In : constant Byte_Buffer :=
        B ("4" & CRLF & "Wiki" & CRLF & "5" & CRLF & "pedia" & CRLF
           & "0" & CRLF & CRLF);
      Out_B : Byte_Buffer (1 .. 256);
      Out_L : Natural;
      Ok    : Boolean;
   begin
      H.Dechunk (Body_In, Body_In'Length, Out_B, Out_L, Ok);
      Assert (Ok, "well-formed chunked body decodes");
      declare
         R : String (1 .. Out_L);
      begin
         for I in 1 .. Out_L loop
            R (I) := Character'Val (Natural (Out_B (I)));
         end loop;
         Assert (R = "Wikipedia", "chunk framing stripped");
      end;

      --  truncated (missing final 0-chunk) is reported, not accepted
      declare
         Trunc : constant Byte_Buffer := B ("4" & CRLF & "Wiki" & CRLF);
      begin
         H.Dechunk (Trunc, Trunc'Length, Out_B, Out_L, Ok);
         Assert (not Ok, "incomplete chunked body rejected");
      end;
   end Test_Dechunk;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Content_Length'Access, "Content-Length");
      Register_Routine (T, Test_Chunked'Access, "chunked detection");
      Register_Routine (T, Test_Dechunk'Access, "chunked decoding");
   end Register_Tests;

end HTTP_Body_Tests;

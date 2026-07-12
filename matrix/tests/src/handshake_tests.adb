--  Handshake codec round-trips (RFC 8446 §4): build a message, parse it back,
--  and check the fields the state machine relies on, plus the downgrade-sentinel
--  detection (§4.1.3) and the HRR marker (§4.1.4).
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types;     use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Handshake; use SPARK.Network.TLS.Handshake;

package body Handshake_Tests is
   use type Byte_Buffer;
   use type U16;
   use type Octet;

   subtype Big is Byte_Buffer (1 .. Max_Handshake);

   function Slice (Buf : Byte_Buffer; S : Span) return Byte_Buffer is
     (Buf (S.First .. S.First + S.Len - 1));

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.Network.TLS.Handshake (RFC 8446 §4)");
   end Name;

   procedure Test_Client_Hello (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Rnd : constant Hello_Random := (others => 16#AB#);
      Sid : constant Byte_Buffer (1 .. 32) := (others => 16#11#);
      XS  : constant Byte_Buffer (1 .. 32) := (others => 16#22#);
      HS  : constant Byte_Buffer (1 .. Hybrid_Share_CH) := (others => 16#33#);
      No_Cookie : constant Byte_Buffer (1 .. 0) := (others => 0);
      Buf : Big;
      Len : Natural;
      Ok  : Boolean;
      CH  : Client_Hello;
   begin
      Build_Client_Hello (Rnd, Sid, True, XS, True, HS, No_Cookie, "example.com",
                          Buf, Len, Ok);
      Assert (Ok, "build ClientHello ok");
      Parse_Client_Hello (Buf (1 .. Len), CH);
      Assert (CH.Status = No_Error, "parse ClientHello ok");
      Assert (Byte_Buffer (CH.Random) = Byte_Buffer (Rnd), "random round-trip");
      Assert (CH.Has_AES128GCM, "offers TLS_AES_128_GCM_SHA256");
      Assert (CH.Has_TLS13, "supported_versions has 1.3");
      Assert (CH.Offer_X25519 and CH.Offer_Hybrid, "offers both groups");
      Assert (CH.Has_X_Share and CH.X25519_Share.Len = 32, "x25519 key_share");
      Assert (CH.Has_H_Share and CH.Hybrid_Share.Len = Hybrid_Share_CH,
              "hybrid key_share");
      Assert (CH.Has_Ed25519, "signature_algorithms has ed25519");
      Assert (CH.Has_SNI, "SNI present");
      Assert (Slice (Buf, CH.SNI) = Byte_Buffer'(16#65#, 16#78#, 16#61#, 16#6D#,
              16#70#, 16#6C#, 16#65#, 16#2E#, 16#63#, 16#6F#, 16#6D#),
              "SNI = example.com");
   end Test_Client_Hello;

   procedure Test_Server_Hello (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Rnd : constant Hello_Random := (others => 16#5C#);
      Sid : constant Byte_Buffer (1 .. 32) := (others => 16#11#);
      SS  : constant Byte_Buffer (1 .. 32) := (others => 16#44#);
      Buf : Big;
      Len : Natural;
      Ok  : Boolean;
      SH  : Server_Hello;
   begin
      Build_Server_Hello (Rnd, Sid, Group_X25519, SS, Buf, Len, Ok);
      Assert (Ok, "build ServerHello ok");
      Parse_Server_Hello (Buf (1 .. Len), SH);
      Assert (SH.Status = No_Error, "parse ServerHello ok");
      Assert (not SH.Is_HRR, "not HRR");
      Assert (not SH.Downgrade, "no downgrade sentinel");
      Assert (SH.Cipher_Suite = TLS_AES_128_GCM_SHA256, "cipher suite");
      Assert (SH.Has_TLS13, "selected 1.3");
      Assert (SH.Selected_Group = Group_X25519, "selected group");
      Assert (SH.Has_Key_Share and SH.Key_Share.Len = 32, "key_share");
   end Test_Server_Hello;

   procedure Test_Downgrade (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Rnd : Hello_Random := (others => 16#5C#);
      Sid : constant Byte_Buffer (1 .. 0) := (others => 0);
      SS  : constant Byte_Buffer (1 .. 32) := (others => 16#44#);
      Buf : Big;
      Len : Natural;
      Ok  : Boolean;
      SH  : Server_Hello;
   begin
      Rnd (25 .. 32) := Downgrade_TLS12;   --  RFC 8446 §4.1.3 sentinel
      Build_Server_Hello (Rnd, Sid, Group_X25519, SS, Buf, Len, Ok);
      Assert (Ok, "build ok");
      Parse_Server_Hello (Buf (1 .. Len), SH);
      Assert (SH.Downgrade, "downgrade sentinel detected");
   end Test_Downgrade;

   procedure Test_HRR (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Sid : constant Byte_Buffer (1 .. 32) := (others => 16#11#);
      Cookie : constant Byte_Buffer (1 .. 4) := (1, 2, 3, 4);
      Buf : Big;
      Len : Natural;
      Ok  : Boolean;
      SH  : Server_Hello;
   begin
      Build_Hello_Retry_Request (Sid, Group_X25519MLKEM768, Cookie, Buf, Len, Ok);
      Assert (Ok, "build HRR ok");
      Parse_Server_Hello (Buf (1 .. Len), SH);
      Assert (SH.Status = No_Error and SH.Is_HRR, "parsed as HRR");
      Assert (SH.Selected_Group = Group_X25519MLKEM768, "HRR selected group");
      Assert (SH.Has_Cookie and Slice (Buf, SH.Cookie) = Cookie, "cookie echo");
   end Test_HRR;

   procedure Test_Simple_Msgs (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Buf : Big;
      Len : Natural;
      Ok  : Boolean;
      Err : Error_Kind;
   begin
      --  Finished
      declare
         VD : constant Hash_Output := (others => 16#7E#);
         Got : Hash_Output;
      begin
         Build_Finished (VD, Buf, Len, Ok);
         Assert (Ok, "build Finished");
         Parse_Finished (Buf (1 .. Len), Got, Err);
         Assert (Err = No_Error and Byte_Buffer (Got) = Byte_Buffer (VD),
                 "Finished round-trip");
      end;
      --  Certificate
      declare
         DER : constant Byte_Buffer (1 .. 50) := (others => 16#3A#);
         Leaf : Span;
         Has  : Boolean;
      begin
         Build_Certificate (DER, Buf, Len, Ok);
         Assert (Ok, "build Certificate");
         Parse_Certificate (Buf (1 .. Len), Leaf, Has, Err);
         Assert (Err = No_Error and Has, "parse Certificate");
         Assert (Slice (Buf, Leaf) = DER, "leaf cert round-trip");
      end;
      --  CertificateVerify
      declare
         Sig : constant Byte_Buffer (1 .. 64) := (others => 16#9C#);
         Scheme : U16;
         SSpan  : Span;
      begin
         Build_Certificate_Verify (Sig, Buf, Len, Ok);
         Assert (Ok, "build CertificateVerify");
         Parse_Certificate_Verify (Buf (1 .. Len), Scheme, SSpan, Err);
         Assert (Err = No_Error and Scheme = Sig_Ed25519, "scheme ed25519");
         Assert (Slice (Buf, SSpan) = Sig, "signature round-trip");
      end;
      --  KeyUpdate
      declare
         Req : Boolean;
      begin
         Build_Key_Update (True, Buf, Len, Ok);
         Parse_Key_Update (Buf (1 .. Len), Req, Err);
         Assert (Err = No_Error and Req, "key_update requested");
         Build_Key_Update (False, Buf, Len, Ok);
         Parse_Key_Update (Buf (1 .. Len), Req, Err);
         Assert (Err = No_Error and not Req, "key_update not requested");
      end;
   end Test_Simple_Msgs;

   --  A truncated message must be rejected, not over-read.
   procedure Test_Truncation (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Short : constant Byte_Buffer (1 .. 3) := (HT_Finished, 0, 0);  --  header cut
      Got : Hash_Output;
      Err : Error_Kind;
   begin
      Parse_Finished (Short, Got, Err);
      Assert (Err /= No_Error, "truncated Finished rejected");
   end Test_Truncation;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Client_Hello'Access, "ClientHello round-trip");
      Register_Routine (T, Test_Server_Hello'Access, "ServerHello round-trip");
      Register_Routine (T, Test_Downgrade'Access, "downgrade sentinel (§4.1.3)");
      Register_Routine (T, Test_HRR'Access, "HelloRetryRequest (§4.1.4)");
      Register_Routine (T, Test_Simple_Msgs'Access, "Finished/Cert/CV/KeyUpdate");
      Register_Routine (T, Test_Truncation'Access, "truncation rejected");
   end Register_Tests;

end Handshake_Tests;

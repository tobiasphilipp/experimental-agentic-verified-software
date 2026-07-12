--  Authentication (RFC 8446 §4.4): Ed25519 key extraction and chain-link
--  verification against the test PKI (tests/certs/*.der), and the
--  CertificateVerify / Finished round-trips.
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Auth;  use SPARK.Network.TLS.Auth;
with SPARK.Crypto.Ed25519;
with Test_Support; use Test_Support;

package body Auth_Tests is
   use type Byte_Buffer;
   use type Octet;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.Network.TLS.Auth (Ed25519 certs)");
   end Name;

   --  Extract leaf key, and verify the leaf cert chains to the CA.
   procedure Test_Chain (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      CA     : constant Byte_Buffer := Load_File ("tests/certs/ca.der");
      Server : constant Byte_Buffer := Load_File ("tests/certs/server.der");
      CA_Pub, Sv_Pub : Ed_Public;
      Ok, Valid : Boolean;
   begin
      Extract_Ed25519_Key (CA, CA_Pub, Ok);
      Assert (Ok, "extract CA Ed25519 key");
      Extract_Ed25519_Key (Server, Sv_Pub, Ok);
      Assert (Ok, "extract server Ed25519 key");

      Verify_Cert_Signature (Server, CA_Pub, Valid);
      Assert (Valid, "server cert verifies under CA key");

      Verify_Cert_Signature (Server, Sv_Pub, Valid);
      Assert (not Valid, "server cert does NOT verify under its own key");
   end Test_Chain;

   --  A non-certificate / garbage buffer is rejected, not mis-parsed.
   procedure Test_Bad_Cert (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Junk : constant Byte_Buffer (1 .. 40) := (others => 16#5A#);
      Key  : Ed_Public;
      Ok   : Boolean;
   begin
      Extract_Ed25519_Key (Junk, Key, Ok);
      Assert (not Ok, "garbage rejected by key extraction");
   end Test_Bad_Cert;

   --  CertificateVerify sign/verify round-trip and negative cases (§4.4.3).
   procedure Test_Cert_Verify (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Seed : constant Ed_Seed := (others => 16#42#);
      Pub  : Ed_Public;
      TH   : constant Hash_Output := (others => 16#AA#);
      Sig  : Ed_Sig;
   begin
      SPARK.Crypto.Ed25519.Keypair (Seed, Pub);
      Sign_Cert_Verify (True, Seed, TH, Sig);
      Assert (Verify_Cert_Verify (True, Pub, TH, Sig),
              "server CertificateVerify round-trip");
      Assert (not Verify_Cert_Verify (False, Pub, TH, Sig),
              "wrong context (client) rejected");
      declare
         Bad : Ed_Sig := Sig;
      begin
         Bad (1) := Bad (1) xor 1;
         Assert (not Verify_Cert_Verify (True, Pub, TH, Bad),
                 "tampered signature rejected");
      end;
   end Test_Cert_Verify;

   --  Finished MAC is deterministic and key-dependent (§4.4.4).
   procedure Test_Finished (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      FK1 : constant Hash_Output := (others => 16#11#);
      FK2 : constant Hash_Output := (others => 16#22#);
      TH  : constant Hash_Output := (others => 16#33#);
      A, B, C : Hash_Output;
   begin
      Compute_Finished (FK1, TH, A);
      Compute_Finished (FK1, TH, B);
      Compute_Finished (FK2, TH, C);
      Assert (Byte_Buffer (A) = Byte_Buffer (B), "Finished MAC deterministic");
      Assert (Byte_Buffer (A) /= Byte_Buffer (C), "Finished MAC key-dependent");
   end Test_Finished;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Chain'Access, "Ed25519 chain-link verify");
      Register_Routine (T, Test_Bad_Cert'Access, "garbage cert rejected");
      Register_Routine (T, Test_Cert_Verify'Access, "CertificateVerify (§4.4.3)");
      Register_Routine (T, Test_Finished'Access, "Finished MAC (§4.4.4)");
   end Register_Tests;

end Auth_Tests;

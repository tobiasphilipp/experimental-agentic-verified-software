--  SPARK.Network.TLS.Auth generalized peer authentication (RSA / ECDSA-P256),
--  the wiring that lets the TLS handshake validate real public-CA server certs.
--  Fixtures from tests/interop/crypto/gen_tls.sh (OpenSSL).
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Auth;   use SPARK.Network.TLS.Auth;
with Test_Support;             use Test_Support;
with Interfaces;               use type Interfaces.Unsigned_8;

package body Auth_Classical_Tests is

   Dir : constant String := "tests/interop/crypto/";

   --  The transcript hash baked into cv_server.bin (32 octets of 0xAB).
   function TH return Hash_Output is (others => 16#AB#);

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.Network.TLS.Auth RSA/ECDSA peer auth");
   end Name;

   --  chain link: leaf TBS signed by its CA (RSA PKCS#1 v1.5 / ECDSA-SHA256)
   procedure Test_Issuer_Sig (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      RSA_CA   : constant Byte_Buffer := Load_File (Dir & "rsa_ca.der");
      RSA_Leaf : constant Byte_Buffer := Load_File (Dir & "rsa_leaf.der");
      EC_CA    : constant Byte_Buffer := Load_File (Dir & "ec_ca.der");
      EC_Leaf  : constant Byte_Buffer := Load_File (Dir & "ec_leaf.der");
      CA_Key   : Public_Key;
      Ok       : Boolean;
      Valid    : Boolean;
   begin
      Extract_Public_Key (RSA_CA, CA_Key, Ok);
      Assert (Ok and then CA_Key.Kind = K_RSA, "RSA CA key extracted");
      Verify_Issuer_Sig (RSA_Leaf, CA_Key, Valid);
      Assert (Valid, "RSA leaf TBS verifies under its CA");
      declare
         Bad : Byte_Buffer := RSA_Leaf;
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;
         Verify_Issuer_Sig (Bad, CA_Key, Valid);
         Assert (not Valid, "tampered RSA leaf rejected");
      end;

      Extract_Public_Key (EC_CA, CA_Key, Ok);
      Assert (Ok and then CA_Key.Kind = K_ECDSA_P256, "ECDSA CA key extracted");
      Verify_Issuer_Sig (EC_Leaf, CA_Key, Valid);
      Assert (Valid, "ECDSA leaf TBS verifies under its CA");

      --  cross: an ECDSA leaf does not verify under the RSA CA key.
      Verify_Issuer_Sig (EC_Leaf, CA_Key, Valid);  --  (re-establish EC CA)
      Extract_Public_Key (RSA_CA, CA_Key, Ok);
      Verify_Issuer_Sig (EC_Leaf, CA_Key, Valid);
      Assert (not Valid, "ECDSA leaf under RSA CA rejected");
   end Test_Issuer_Sig;

   --  CertificateVerify: the §4.4.3 server content signed by the leaf key with
   --  the negotiated TLS 1.3 scheme.
   procedure Test_Handshake_Sig (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      RSA_Leaf : constant Byte_Buffer := Load_File (Dir & "rsa_leaf.der");
      EC_Leaf  : constant Byte_Buffer := Load_File (Dir & "ec_leaf.der");
      RSA_Sig  : constant Byte_Buffer := Load_File (Dir & "cv_rsa.sig");
      EC_Sig   : constant Byte_Buffer := Load_File (Dir & "cv_ec.sig");
      Key      : Public_Key;
      Ok       : Boolean;
   begin
      Extract_Public_Key (RSA_Leaf, Key, Ok);
      Assert (Ok and then Key.Kind = K_RSA, "RSA leaf key extracted");
      Assert (Verify_Handshake_Sig
                (True, Key, Sig_RSA_PSS_SHA256, TH, RSA_Sig),
              "RSA-PSS CertificateVerify accepted");
      Assert (not Verify_Handshake_Sig
                (False, Key, Sig_RSA_PSS_SHA256, TH, RSA_Sig),
              "RSA-PSS rejected for wrong (client) context");
      declare
         Bad_TH : Hash_Output := TH;
      begin
         Bad_TH (1) := Bad_TH (1) xor 1;
         Assert (not Verify_Handshake_Sig
                   (True, Key, Sig_RSA_PSS_SHA256, Bad_TH, RSA_Sig),
                 "RSA-PSS rejected for wrong transcript hash");
      end;

      Extract_Public_Key (EC_Leaf, Key, Ok);
      Assert (Ok and then Key.Kind = K_ECDSA_P256, "ECDSA leaf key extracted");
      Assert (Verify_Handshake_Sig
                (True, Key, Sig_ECDSA_P256, TH, EC_Sig),
              "ECDSA-P256 CertificateVerify accepted");
      --  scheme/key mismatch is rejected
      Assert (not Verify_Handshake_Sig
                (True, Key, Sig_RSA_PSS_SHA256, TH, EC_Sig),
              "ECDSA key with RSA scheme rejected");
   end Test_Handshake_Sig;

   --  multi-cert chain: leaf <- intermediate <- root(anchor)
   procedure Test_Chain (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Leaf  : constant Byte_Buffer := Load_File (Dir & "chain_leaf.der");
      Inter : constant Byte_Buffer := Load_File (Dir & "chain_int.der");
      Root  : constant Byte_Buffer := Load_File (Dir & "chain_root.der");
      Anchor, Leaf_Key : Public_Key;
      Ok, Valid : Boolean;

      procedure Put (Chain : in out Cert_Array; Idx : Positive; D : Byte_Buffer) is
      begin
         Chain (Idx).Len := D'Length;
         Chain (Idx).Data (1 .. D'Length) := D;
      end Put;
   begin
      Extract_Public_Key (Root, Anchor, Ok);
      Assert (Ok and then Anchor.Kind = K_RSA, "root anchor key extracted");

      declare
         Chain : Cert_Array;
      begin
         Put (Chain, 1, Leaf);
         Put (Chain, 2, Inter);
         Verify_Chain (Chain, 2, Anchor, Leaf_Key, Valid);
         Assert (Valid, "leaf <- intermediate <- root chain verifies");
         Assert (Leaf_Key.Kind = K_RSA, "leaf key recovered");
      end;

      --  A leaf presented without its intermediate does not chain to the root.
      declare
         Chain : Cert_Array;
      begin
         Put (Chain, 1, Leaf);
         Verify_Chain (Chain, 1, Anchor, Leaf_Key, Valid);
         Assert (not Valid, "leaf without intermediate rejected");
      end;
   end Test_Chain;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Issuer_Sig'Access, "issuer signature (chain link)");
      Register_Routine (T, Test_Handshake_Sig'Access, "CertificateVerify dispatch");
      Register_Routine (T, Test_Chain'Access, "multi-cert chain to anchor");
   end Register_Tests;

end Auth_Classical_Tests;

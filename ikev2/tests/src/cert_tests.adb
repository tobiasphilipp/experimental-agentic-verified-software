with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with Ada.Streams.Stream_IO; use Ada.Streams.Stream_IO;
with Ada.Streams;          use Ada.Streams;
with IKEv2.Types; use IKEv2.Types;
with IKEv2.Wire;  use IKEv2.Wire;
with IKEv2.Cert;  use IKEv2.Cert;

package body Cert_Tests is
   use type Octet;
   use type Byte_Buffer;

   subtype Cert_Buffer is Byte_Buffer (1 .. 4096);

   --  Load a DER file (run from the repo root) into a 1-based Byte_Buffer.
   procedure Load (Path : String; Buf : out Cert_Buffer; Len : out Natural)
   is
      F : File_Type;
      S : Stream_Element_Array (1 .. 4096);
      L : Stream_Element_Offset;
   begin
      Buf := (others => 0);
      Open (F, In_File, Path);
      Read (Stream (F).all, S, L);
      Close (F);
      Len := Natural (L);
      for I in 1 .. Len loop
         Buf (I) := Octet (S (Stream_Element_Offset (I)));
      end loop;
   end Load;

   --  Validate the pqc X.509 parser on a real OpenSSL Ed25519 leaf certificate:
   --  extract its public key, and verify the chain link to the CA.
   procedure Test_Cert_Reuse (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Leaf, CA : Cert_Buffer;
      LL, CL   : Natural;
      Pub, CA_Pub : Byte_Buffer (1 .. 32);
      Ok       : Boolean;
      Expect_Pub : constant Byte_Buffer (1 .. 32) :=
        (16#5F#, 16#4C#, 16#25#, 16#48#, 16#D4#, 16#5D#, 16#67#, 16#DA#,
         16#8E#, 16#8C#, 16#83#, 16#12#, 16#03#, 16#1D#, 16#33#, 16#0A#,
         16#80#, 16#34#, 16#29#, 16#EB#, 16#51#, 16#F3#, 16#0A#, 16#F2#,
         16#F6#, 16#52#, 16#6F#, 16#8A#, 16#C5#, 16#A3#, 16#3C#, 16#A0#);
   begin
      Load ("tests/certs/init.crt", Leaf, LL);
      Load ("tests/certs/ca.crt", CA, CL);
      Assert (LL > 0 and CL > 0, "certs loaded");

      Cert_Pubkey (Leaf (1 .. LL), Pub, Ok);
      Assert (Ok, "leaf public key extracted");
      Assert (Pub = Expect_Pub, "extracted Ed25519 key matches OpenSSL");

      Cert_Pubkey (CA (1 .. CL), CA_Pub, Ok);
      Assert (Ok, "CA public key extracted");

      Assert (Cert_Verify (Leaf (1 .. LL), CA_Pub),
              "leaf certificate verifies under the CA key");
      Assert (not Cert_Verify (Leaf (1 .. LL), Expect_Pub),
              "leaf does not verify under the wrong key");
   end Test_Cert_Reuse;

   --  AUTH digital-signature wrapper round-trip (RFC 7427 / RFC 8420).
   procedure Test_Auth_Data (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Sig : constant Byte_Buffer (1 .. 64) := (others => 16#9C#);
      Data : Byte_Buffer (1 .. 128);
      Len  : Message_Length;
      Ok   : Boolean;
      Sig_First : Cursor_Pos;
   begin
      Build_Auth_Data (Sig, Data, Len, Ok);
      Assert (Ok and Len = Auth_Data_Len, "auth data built (72 octets)");
      Assert (Data (1) = 16#07# and Data (2) = 16#30#, "ASN.1 length + SEQUENCE");

      Parse_Auth_Data (Data (1 .. Len), 1, Len, Sig_First, Ok);
      Assert (Ok, "auth data prefix recognised");
      Assert (Data (Sig_First .. Sig_First + 63) = Sig, "signature recovered");
   end Test_Auth_Data;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("IKEv2.Cert");
   end Name;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Cert_Reuse'Access, "X.509 Ed25519 reuse");
      Register_Routine (T, Test_Auth_Data'Access, "RFC 7427 auth data");
   end Register_Tests;

end Cert_Tests;

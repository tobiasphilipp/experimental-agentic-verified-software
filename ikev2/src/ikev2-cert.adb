with SPARK.Certificates;
with SPARK.Certificates.X509;

package body IKEv2.Cert
  with SPARK_Mode => On
is
   use type Octet;
   use type SPARK.Certificates.Parse_Status;

   package X509 renames SPARK.Certificates.X509;

   --  RFC 8420 §A.1: ASN.1 length 0x07 then SEQUENCE { OID 1.3.101.112 }.
   Ed25519_Auth_Prefix : constant Byte_Buffer (1 .. Auth_Prefix_Len) :=
     (16#07#, 16#30#, 16#05#, 16#06#, 16#03#, 16#2B#, 16#65#, 16#70#);

   procedure Build_Auth_Data
     (Sig : Byte_Buffer; Out_Data : out Byte_Buffer;
      Len : out Message_Length; Ok : out Boolean)
   is
   begin
      Out_Data := (others => 0);
      Out_Data (1 .. Auth_Prefix_Len) := Ed25519_Auth_Prefix;
      Out_Data (Auth_Prefix_Len + 1 .. Auth_Data_Len) := Sig;
      Len := Auth_Data_Len;
      Ok  := True;
   end Build_Auth_Data;

   procedure Parse_Auth_Data
     (Buf : Byte_Buffer; Data_First : Cursor_Pos; Data_Len : Message_Length;
      Sig_First : out Cursor_Pos; Ok : out Boolean)
   is
   begin
      Sig_First := 1;
      Ok := False;
      if Data_Len /= Auth_Data_Len then
         return;
      end if;
      --  Match the fixed Ed25519 algorithm prefix.
      for I in 0 .. Auth_Prefix_Len - 1 loop
         if Buf (Data_First + I) /= Ed25519_Auth_Prefix (Ed25519_Auth_Prefix'First + I)
         then
            return;
         end if;
      end loop;
      Sig_First := Data_First + Auth_Prefix_Len;
      Ok := True;
   end Parse_Auth_Data;

   procedure Cert_Pubkey
     (Cert : Byte_Buffer; Pub : out Byte_Buffer; Ok : out Boolean)
   is
      Info : X509.Cert_Info;
   begin
      Pub := (others => 0);
      Ok  := False;
      X509.Parse (Cert, Info);
      if Info.Status /= SPARK.Certificates.Parse_OK
        or else Info.Pub_Key.Length /= Pub_Key_Len
      then
         return;
      end if;
      --  Slice the span directly (X509.Get is ghost/proof-only -- an
      --  unconstrained result would need the secondary stack, which Muen lacks).
      Pub := Cert (Info.Pub_Key.First .. Info.Pub_Key.First + Info.Pub_Key.Length - 1);
      Ok  := True;
   end Cert_Pubkey;

   function Cert_Verify (Cert : Byte_Buffer; CA_Pub : Byte_Buffer) return Boolean
   is
      Info : X509.Cert_Info;
   begin
      X509.Parse (Cert, Info);
      if Info.Status /= SPARK.Certificates.Parse_OK
        or else Info.Sig_Value.Length /= Crypto.Sig_Len
      then
         return False;
      end if;
      --  Slice the spans directly into Verify (X509.Get is ghost/proof-only;
      --  slice arguments use no secondary stack, unlike an unconstrained result).
      return Crypto.Verify
        (CA_Pub,
         Cert (Info.TBS.First .. Info.TBS.First + Info.TBS.Length - 1),
         Cert (Info.Sig_Value.First
               .. Info.Sig_Value.First + Info.Sig_Value.Length - 1));
   end Cert_Verify;

end IKEv2.Cert;

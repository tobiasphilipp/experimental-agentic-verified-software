with SPARK.Certificates;       use SPARK.Certificates;
with SPARK.Certificates.X509;
with SPARK.Certificates.DER;
with SPARK.Certificates.OID;
with SPARK.Crypto.Ed25519;
with SPARK.Crypto.RSA;
with SPARK.Crypto.ECDSA_P256;
with SPARK.Crypto.HMAC;

package body SPARK.Network.TLS.Auth
  with SPARK_Mode => On
is
   use type Octet;
   use type U16;

   package X509 renames SPARK.Certificates.X509;
   package D    renames SPARK.Certificates.DER;
   package OIDp renames SPARK.Certificates.OID;

   Server_Ctx : constant String := "TLS 1.3, server CertificateVerify";
   Client_Ctx : constant String := "TLS 1.3, client CertificateVerify";
   Ctx_Len    : constant := 33;                  --  both context strings
   Content_Len : constant := 64 + Ctx_Len + 1 + Hash_Len;   --  = 130

   --  Ed25519 OID 1.3.101.112 → DER value octets 2B 65 70.
   Ed_OID_0 : constant Octet := 16#2B#;
   Ed_OID_1 : constant Octet := 16#65#;
   Ed_OID_2 : constant Octet := 16#70#;

   --  Build the §4.4.3 signed content into a fixed 130-octet buffer.
   procedure CV_Content
     (Server_Context : Boolean; TH : Hash_Output; Content : out Byte_Buffer)
     with Pre => Content'First = 1 and then Content'Length = Content_Len
   is
   begin
      Content := (others => 0);
      for I in 1 .. 64 loop
         Content (I) := 16#20#;
      end loop;
      for I in 1 .. Ctx_Len loop
         Content (64 + I) :=
           (if Server_Context
            then Octet (Character'Pos (Server_Ctx (Server_Ctx'First + I - 1)))
            else Octet (Character'Pos (Client_Ctx (Client_Ctx'First + I - 1))));
      end loop;
      Content (64 + Ctx_Len + 1) := 0;
      Content (64 + Ctx_Len + 2 .. Content_Len) := Byte_Buffer (TH);
   end CV_Content;

   ---------------------------------------------------------------------------

   procedure Extract_Ed25519_Key
     (Cert_DER : Byte_Buffer; Key : out Ed_Public; Ok : out Boolean)
   is
      Info : X509.Cert_Info;
   begin
      Key := (others => 0);
      Ok := False;
      X509.Parse (Cert_DER, Info);
      if Info.Status /= Parse_OK then
         return;
      end if;

      --  Algorithm must be Ed25519.
      declare
         Alg : constant Byte_Buffer := Cert_DER (Info.SPKI_Alg.First .. Info.SPKI_Alg.First + Info.SPKI_Alg.Length - 1);
      begin
         if Alg'Length /= 3
           or else Alg (Alg'First) /= Ed_OID_0
           or else Alg (Alg'First + 1) /= Ed_OID_1
           or else Alg (Alg'First + 2) /= Ed_OID_2
         then
            return;
         end if;
      end;

      --  Public key = last 32 octets of the BIT STRING payload.
      declare
         PK : constant Byte_Buffer := Cert_DER (Info.Pub_Key.First .. Info.Pub_Key.First + Info.Pub_Key.Length - 1);
      begin
         if PK'Length < 32 then
            return;
         end if;
         Key := PK (PK'Last - 31 .. PK'Last);
         Ok := True;
      end;
   end Extract_Ed25519_Key;

   ---------------------------------------------------------------------------

   procedure Verify_Cert_Signature
     (Cert_DER : Byte_Buffer; Issuer_Pub : Ed_Public; Valid : out Boolean)
   is
      Info : X509.Cert_Info;
   begin
      Valid := False;
      X509.Parse (Cert_DER, Info);
      if Info.Status /= Parse_OK then
         return;
      end if;
      declare
         TBS  : constant Byte_Buffer := Cert_DER (Info.TBS.First .. Info.TBS.First + Info.TBS.Length - 1);
         SigV : constant Byte_Buffer := Cert_DER (Info.Sig_Value.First .. Info.Sig_Value.First + Info.Sig_Value.Length - 1);
         Sig  : Ed_Sig;
      begin
         if TBS'Length = 0
           or else TBS'Length > SPARK.Crypto.Ed25519.Max_Message
           or else SigV'Length < 64
         then
            return;
         end if;
         Sig := SigV (SigV'Last - 63 .. SigV'Last);
         Valid := SPARK.Crypto.Ed25519.Verify (Issuer_Pub, TBS, Sig);
      end;
   end Verify_Cert_Signature;

   ---------------------------------------------------------------------------

   procedure Sign_Cert_Verify
     (Server_Context  : Boolean;
      Seed            : Ed_Seed;
      Transcript_Hash : Hash_Output;
      Sig             : out Ed_Sig)
   is
      Content : Byte_Buffer (1 .. Content_Len);
   begin
      CV_Content (Server_Context, Transcript_Hash, Content);
      SPARK.Crypto.Ed25519.Sign (Seed, Content, Sig);
   end Sign_Cert_Verify;

   function Verify_Cert_Verify
     (Server_Context  : Boolean;
      Pub             : Ed_Public;
      Transcript_Hash : Hash_Output;
      Sig             : Ed_Sig) return Boolean
   is
      Content : Byte_Buffer (1 .. Content_Len);
   begin
      CV_Content (Server_Context, Transcript_Hash, Content);
      return SPARK.Crypto.Ed25519.Verify (Pub, Content, Sig);
   end Verify_Cert_Verify;

   ---------------------------------------------------------------------------
   --  Generalized peer authentication (Ed25519 / RSA / ECDSA-P256)
   ---------------------------------------------------------------------------

   --  Parse an RSAPublicKey SEQUENCE { modulus, publicExponent } out of an
   --  SPKI BIT STRING payload into Key (Kind already set to K_RSA).
   procedure Load_RSA (Payload : Byte_Buffer; Key : in out Public_Key;
                       Ok : out Boolean)
   is
   begin
      Ok := False;
      if Payload'Length < 8 or else Payload'Length > Max_Object then
         return;
      end if;
      declare
         B  : constant Byte_Buffer (1 .. Payload'Length) := Payload;
         St : D.Buf_Index := 1;
      begin
         if B (1) = 0 then                       --  skip BIT STRING pad octet
            if B'Last < 2 then
               return;
            end if;
            St := 2;
         end if;
         declare
            Seq : constant D.Element := D.Read (B, St);
         begin
            if Seq.Status /= Parse_OK or else Seq.Tag /= D.Tag_Sequence
              or else Seq.Content_First > B'Last
            then
               return;
            end if;
            declare
               IN_E : constant D.Element := D.Read (B, Seq.Content_First);
            begin
               if IN_E.Status /= Parse_OK or else IN_E.Tag /= D.Tag_Integer
                 or else IN_E.Length = 0 or else IN_E.Next > B'Last
               then
                  return;
               end if;
               declare
                  IE_E : constant D.Element := D.Read (B, IN_E.Next);
               begin
                  if IE_E.Status /= Parse_OK or else IE_E.Tag /= D.Tag_Integer
                    or else IE_E.Length = 0
                  then
                     return;
                  end if;
                  declare
                     NF  : Natural := IN_E.Content_First;
                     NL  : constant Natural := IN_E.Content_First + IN_E.Length - 1;
                     EF  : Natural := IE_E.Content_First;
                     EL  : constant Natural := IE_E.Content_First + IE_E.Length - 1;
                     NLn, ELn : Natural;
                  begin
                     while NF < NL and then B (NF) = 0 loop
                        pragma Loop_Invariant (NF in IN_E.Content_First .. NL);
                        pragma Loop_Variant (Decreases => NL - NF);
                        NF := NF + 1;
                     end loop;
                     while EF < EL and then B (EF) = 0 loop
                        pragma Loop_Invariant (EF in IE_E.Content_First .. EL);
                        pragma Loop_Variant (Decreases => EL - EF);
                        EF := EF + 1;
                     end loop;
                     NLn := NL - NF + 1;
                     ELn := EL - EF + 1;
                     if NLn not in 1 .. Max_RSA_Mod
                       or else ELn not in 1 .. Max_RSA_Exp
                     then
                        return;
                     end if;
                     Key.N := (others => 0);
                     Key.E := (others => 0);
                     Key.N (1 .. NLn) := B (NF .. NL);
                     Key.E (1 .. ELn) := B (EF .. EL);
                     Key.N_Len := NLn;
                     Key.E_Len := ELn;
                     Ok := True;
                  end;
               end;
            end;
         end;
      end;
   end Load_RSA;

   procedure Extract_Public_Key
     (Cert_DER : Byte_Buffer; Key : out Public_Key; Ok : out Boolean)
   is
      Info : X509.Cert_Info;
   begin
      Key := No_Key;
      Ok  := False;
      X509.Parse (Cert_DER, Info);
      if Info.Status /= Parse_OK then
         return;
      end if;
      declare
         Alg : constant Byte_Buffer := Cert_DER (Info.SPKI_Alg.First .. Info.SPKI_Alg.First + Info.SPKI_Alg.Length - 1);
         PK  : constant Byte_Buffer := Cert_DER (Info.Pub_Key.First .. Info.Pub_Key.First + Info.Pub_Key.Length - 1);
      begin
         if Alg'Length = 3
           and then Alg (Alg'First) = Ed_OID_0
           and then Alg (Alg'First + 1) = Ed_OID_1
           and then Alg (Alg'First + 2) = Ed_OID_2
         then
            if PK'Length < 32 then
               return;
            end if;
            Key.Kind := K_Ed25519;
            Key.Ed   := PK (PK'Last - 31 .. PK'Last);
            Ok := True;
         elsif OIDp.Equals (Alg, OIDp.RSA_Encryption) then
            Key.Kind := K_RSA;
            Load_RSA (PK, Key, Ok);
            if not Ok then
               Key := No_Key;
            end if;
         elsif OIDp.Equals (Alg, OIDp.EC_Public_Key) then
            if PK'Length < 65 then
               return;
            end if;
            declare
               Pt : constant Byte_Buffer := PK (PK'Last - 64 .. PK'Last);
            begin
               if Pt (Pt'First) /= 16#04# then
                  return;
               end if;
               Key.Kind  := K_ECDSA_P256;
               Key.Point := Pt;
               Ok := True;
            end;
         else
            return;
         end if;
      end;
   end Extract_Public_Key;

   procedure Verify_Issuer_Sig
     (Cert_DER : Byte_Buffer; Issuer : Public_Key; Valid : out Boolean)
   is
      Info : X509.Cert_Info;
   begin
      Valid := False;
      X509.Parse (Cert_DER, Info);
      if Info.Status /= Parse_OK then
         return;
      end if;
      declare
         TBS  : constant Byte_Buffer := Cert_DER (Info.TBS.First .. Info.TBS.First + Info.TBS.Length - 1);
         SigV : constant Byte_Buffer := Cert_DER (Info.Sig_Value.First .. Info.Sig_Value.First + Info.Sig_Value.Length - 1);
         SAlg : constant Byte_Buffer := Cert_DER (Info.Sig_Alg.First .. Info.Sig_Alg.First + Info.Sig_Alg.Length - 1);
      begin
         if TBS'Length not in 1 .. Max_Cert then
            return;
         end if;

         if SAlg'Length = 3
           and then SAlg (SAlg'First) = Ed_OID_0
           and then SAlg (SAlg'First + 1) = Ed_OID_1
           and then SAlg (SAlg'First + 2) = Ed_OID_2
           and then Issuer.Kind = K_Ed25519
         then
            if SigV'Length < 64
              or else TBS'Length > SPARK.Crypto.Ed25519.Max_Message
            then
               return;
            end if;
            declare
               Sg : constant Ed_Sig := SigV (SigV'Last - 63 .. SigV'Last);
            begin
               Valid := SPARK.Crypto.Ed25519.Verify (Issuer.Ed, TBS, Sg);
            end;

         elsif OIDp.Equals (SAlg, OIDp.RSA_SHA256)
           and then Issuer.Kind = K_RSA
         then
            if Issuer.N_Len not in 1 .. Max_RSA_Mod
              or else Issuer.E_Len not in 1 .. Max_RSA_Exp
              or else SigV'Length < Issuer.N_Len
            then
               return;
            end if;
            Valid := SPARK.Crypto.RSA.Verify_PKCS1_SHA256
              (N       => Issuer.N (1 .. Issuer.N_Len),
               E       => Issuer.E (1 .. Issuer.E_Len),
               Sig     => SigV (SigV'Last - Issuer.N_Len + 1 .. SigV'Last),
               Message => TBS);

         elsif OIDp.Equals (SAlg, OIDp.ECDSA_SHA256)
           and then Issuer.Kind = K_ECDSA_P256
         then
            declare
               SF : Natural := SigV'First;
            begin
               if SigV'Length >= 2 and then SigV (SigV'First) = 0
                 and then SigV (SigV'First + 1) = D.Tag_Sequence
               then
                  SF := SigV'First + 1;          --  skip BIT STRING pad octet
               end if;
               if SigV'Last - SF + 1 not in 1 .. 150 then
                  return;
               end if;
               Valid := SPARK.Crypto.ECDSA_P256.Verify_DER_SHA256
                 (Pub => Issuer.Point, Sig => SigV (SF .. SigV'Last), Message => TBS);
            end;
         else
            Valid := False;
         end if;
      end;
   end Verify_Issuer_Sig;

   procedure Verify_Chain
     (Certs    : Cert_Array;
      Count    : Natural;
      Anchor   : Public_Key;
      Leaf_Key : out Public_Key;
      Valid    : out Boolean)
   is
      Keys : array (1 .. Max_Cert_Chain) of Public_Key := (others => No_Key);
      Kok  : Boolean;
      V    : Boolean;
   begin
      Leaf_Key := No_Key;
      Valid    := False;
      --  Extract every cert's public key.
      for I in 1 .. Count loop
         if Certs (I).Len not in 1 .. Max_Chain_Cert then
            return;
         end if;
         Extract_Public_Key (Certs (I).Data (1 .. Certs (I).Len), Keys (I), Kok);
         if not Kok then
            return;
         end if;
      end loop;
      Leaf_Key := Keys (1);
      --  Each cert is signed by the next one's key; the top by the anchor.
      for I in 1 .. Count loop
         if Certs (I).Len not in 1 .. Max_Chain_Cert then
            return;
         end if;
         Verify_Issuer_Sig
           (Certs (I).Data (1 .. Certs (I).Len),
            (if I < Count then Keys (I + 1) else Anchor), V);
         if not V then
            Valid := False;
            return;
         end if;
      end loop;
      Valid := True;
   end Verify_Chain;

   function Verify_Handshake_Sig
     (Server_Context  : Boolean;
      Key             : Public_Key;
      Scheme          : U16;
      Transcript_Hash : Hash_Output;
      Sig             : Byte_Buffer) return Boolean
   is
      Content : Byte_Buffer (1 .. Content_Len);
   begin
      CV_Content (Server_Context, Transcript_Hash, Content);

      if Scheme = Sig_Ed25519 and then Key.Kind = K_Ed25519 then
         if Sig'Length /= 64 then
            return False;
         end if;
         declare
            Sg : constant Ed_Sig := Sig (Sig'First .. Sig'First + 63);
         begin
            return SPARK.Crypto.Ed25519.Verify (Key.Ed, Content, Sg);
         end;

      elsif Scheme = Sig_ECDSA_P256 and then Key.Kind = K_ECDSA_P256 then
         if Sig'Length not in 1 .. 150 then
            return False;
         end if;
         return SPARK.Crypto.ECDSA_P256.Verify_DER_SHA256
           (Pub => Key.Point, Sig => Sig, Message => Content);

      elsif Scheme = Sig_RSA_PSS_SHA256 and then Key.Kind = K_RSA then
         if Key.N_Len not in 1 .. Max_RSA_Mod
           or else Key.E_Len not in 1 .. Max_RSA_Exp
           or else Sig'Length /= Key.N_Len
         then
            return False;
         end if;
         return SPARK.Crypto.RSA.Verify_PSS_SHA256
           (N => Key.N (1 .. Key.N_Len), E => Key.E (1 .. Key.E_Len),
            Sig => Sig, Message => Content);

      else
         return False;
      end if;
   end Verify_Handshake_Sig;

   ---------------------------------------------------------------------------

   procedure Compute_Finished
     (Finished_Key    : Hash_Output;
      Transcript_Hash : Hash_Output;
      Verify_Data     : out Hash_Output)
   is
   begin
      SPARK.Crypto.HMAC.HMAC_SHA256
        (Byte_Buffer (Finished_Key), Byte_Buffer (Transcript_Hash), Verify_Data);
   end Compute_Finished;

end SPARK.Network.TLS.Auth;

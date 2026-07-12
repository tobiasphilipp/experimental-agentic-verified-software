with SPARK.Certificates.OID;
with SPARK.Crypto.SHA2;

package body SPARK.Certificates.CMS
  with SPARK_Mode => On
is
   use SPARK.Certificates.Writer;
   package SH renames SPARK.Crypto.SHA2;

   Empty : constant Byte_Array (1 .. 0) := (others => 0);

   --  PKCS#7 / CMS OIDs (DER value octets).
   ID_SignedData : constant Byte_Array :=          --  1.2.840.113549.1.7.2
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#07#, 16#02#);
   ID_Data : constant Byte_Array :=                --  1.2.840.113549.1.7.1
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#07#, 16#01#);
   Attr_Content_Type : constant Byte_Array :=      --  1.2.840.113549.1.9.3
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#09#, 16#03#);
   Attr_Message_Digest : constant Byte_Array :=    --  1.2.840.113549.1.9.4
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#09#, 16#04#);
   Attr_Signing_Time : constant Byte_Array :=      --  1.2.840.113549.1.9.5
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#09#, 16#05#);
   SHA512_OID : constant Byte_Array :=             --  2.16.840.1.101.3.4.2.3
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#03#);

   ----------------------------------------------------------------- Certs_Only

   function Certs_Only (Cert_DERs : Byte_Array) return Writer.Builder is
      Signed_Data : constant Builder :=
        Seq (Int_V ((1 => 1))                       --  version 1
             & Set_TLV (Writer.Empty)               --  digestAlgorithms (none)
             & Seq (OID_V (ID_Data))                --  encapContentInfo (id-data)
             & Wrap (16#A0#, Raw (Cert_DERs))       --  certificates [0] IMPLICIT
             & Set_TLV (Writer.Empty));             --  signerInfos (none)
   begin
      return Seq (OID_V (ID_SignedData) & Explicit (16#A0#, Signed_Data));
   end Certs_Only;

   ----------------------------------------------------------------- Sign_Encap

   procedure Sign_Encap
     (EContent_Type : Byte_Array;
      EContent      : Byte_Array;
      Issuer_DN     : Byte_Array;
      Serial        : Byte_Array;
      Signer_SK     : Byte_Array;
      Signer_Ed     : Byte_Array;
      Signing_Time  : String;
      Cert_DER      : Byte_Array;
      Include_Cert  : Boolean;
      Resp          : out Writer.Builder;
      Ok            : out Boolean)
   is
      Comp_OID : Byte_Array renames OID.Composite_MLDSA65_Ed25519;
      Zero_Rnd : constant Byte_Array (1 .. 32) := (others => 0);
      MD       : Byte_Array (1 .. 64);

      Alg_SHA512 : constant Builder := Seq (OID_V (SHA512_OID) & Raw ((16#05#, 16#00#)));
      Alg_Comp   : constant Builder := Seq (OID_V (Comp_OID));
   begin
      Resp := Writer.Empty;
      Ok   := False;
      SH.SHA512 (EContent, MD);

      declare
         --  signedAttrs content, in ascending OID order (.3 < .4 < .5) so the
         --  SET OF is already DER-sorted.
         Attrs : constant Builder :=
           Seq (OID_V (Attr_Content_Type) & Set_TLV (OID_V (EContent_Type)))
           & Seq (OID_V (Attr_Message_Digest) & Set_TLV (Oct (Raw (MD))))
           & Seq (OID_V (Attr_Signing_Time)
                  & Set_TLV (Wrap (16#18#, Raw_String (Signing_Time))));
         --  The signature is computed over the SET-OF encoding (tag 0x31).
         Signed_Attrs_Set : constant Builder := Set_TLV (Attrs);
      begin
         if not Writer.Ok (Signed_Attrs_Set) then
            return;
         end if;
         declare
            SAb_Buf : Byte_Array (1 .. Writer.Max_Len) := (others => 0);
            SAb_Len : Writer.Count;
         begin
            To_Bytes (Signed_Attrs_Set, SAb_Buf, SAb_Len);
          declare
            SAb : constant Byte_Array := SAb_Buf (1 .. SAb_Len);
            Sig : Byte_Array (1 .. CS.Composite_Sig_Len);
            Sok : Boolean;
          begin
            CS.Sign (Signer_SK, Signer_Ed, SAb, Empty, Zero_Rnd, Sig, Sok);
            declare
               Signer_Info : constant Builder :=
                 Seq (Int_V ((1 => 1))                          --  version 1
                      & Seq (Raw (Issuer_DN) & Int_V (Serial))  --  issuerAndSerialNumber
                      & Alg_SHA512                              --  digestAlgorithm
                      & Wrap (16#A0#, Attrs)                    --  signedAttrs [0] IMPLICIT
                      & Alg_Comp                                --  signatureAlgorithm
                      & Oct (Raw (Sig)));                       --  signature OCTET STRING
               Certs : constant Builder :=
                 (if Include_Cert then Wrap (16#A0#, Raw (Cert_DER))
                  else Writer.Empty);
               Encap : constant Builder :=
                 Seq (OID_V (EContent_Type)
                      & Explicit (16#A0#, Oct (Raw (EContent))));  --  eContent [0] EXPLICIT
               Signed_Data : constant Builder :=
                 Seq (Int_V ((1 => 3))                  --  version 3 (non-id-data eContent)
                      & Set_TLV (Alg_SHA512)            --  digestAlgorithms
                      & Encap
                      & Certs
                      & Set_TLV (Signer_Info));         --  signerInfos
            begin
               Resp := Seq (OID_V (ID_SignedData) & Explicit (16#A0#, Signed_Data));
               Ok := Sok and then Writer.Ok (Resp);
            end;
          end;
         end;
      end;
   end Sign_Encap;

end SPARK.Certificates.CMS;

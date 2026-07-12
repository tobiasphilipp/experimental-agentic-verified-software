with Ada.Strings.Unbounded;
with Ada.Strings.Fixed;
with Interfaces;             use type Interfaces.Unsigned_8;
with SPARK.Certificates.DER;
with SPARK.Certificates.X509;
with SPARK.Certificates.OID;

package body Cert_View is

   use SPARK.Certificates;
   package U renames Ada.Strings.Unbounded;
   package X renames SPARK.Certificates.X509;
   package DR renames SPARK.Certificates.DER;

   Hex_Digit : constant String := "0123456789abcdef";

   function N_Img (N : Integer) return String is
     (Ada.Strings.Fixed.Trim (Integer'Image (N), Ada.Strings.Left));

   function Hex (Data : Byte_Array; Max : Natural := 16) return String is
      Count  : constant Natural := Natural'Min (Data'Length, Max);
      Result : String (1 .. Count * 2);
      P      : Natural := 0;
   begin
      for I in 0 .. Count - 1 loop
         declare
            B : constant Byte := Data (Data'First + I);
         begin
            Result (P + 1) := Hex_Digit (Natural (B) / 16 + 1);
            Result (P + 2) := Hex_Digit (Natural (B) mod 16 + 1);
            P := P + 2;
         end;
      end loop;
      return Result & (if Data'Length > Max then "..." else "");
   end Hex;

   function Printable (Data : Byte_Array) return String is
      R : String (1 .. Data'Length);
      P : Natural := 0;
   begin
      for B of Data loop
         P := P + 1;
         R (P) := (if B in 32 .. 126 then Character'Val (Natural (B)) else '.');
      end loop;
      return R;
   end Printable;

   --  Decode OBJECT IDENTIFIER value octets to dotted form.
   function OID_Dotted (V : Byte_Array) return String is
      Result : U.Unbounded_String;
      Acc    : Natural := 0;
   begin
      if V'Length = 0 then
         return "<empty>";
      end if;
      declare
         B0 : constant Natural := Natural (V (V'First));
         A1 : constant Natural := Natural'Min (B0 / 40, 2);
      begin
         Result := U.To_Unbounded_String (N_Img (A1) & "." & N_Img (B0 - A1 * 40));
      end;
      for I in V'First + 1 .. V'Last loop
         Acc := Acc * 128 + Natural (V (I) and 16#7F#);
         if (V (I) and 16#80#) = 0 then
            U.Append (Result, String'("." & N_Img (Acc)));
            Acc := 0;
         end if;
      end loop;
      return U.To_String (Result);
   end OID_Dotted;

   --  The first attribute value (common name) in a DN, found by walking
   --  RDNSequence -> RDN (SET) -> AttributeTypeAndValue (SEQUENCE { OID, value }).
   function First_Text (DN : Byte_Array) return String is
   begin
      if DN'Length = 0 or else DN'Length > 65_535 then
         return "<n/a>";
      end if;
      declare
         B   : constant Byte_Array (1 .. DN'Length) := DN;
         Seq : constant DR.Element := DR.Read (B, 1);
         IC  : DR.Buf_Pos;
      begin
         if not DR.Is_OK (Seq) or else Seq.Tag /= DR.Tag_Sequence
           or else Seq.Length = 0
         then
            return "<n/a>";
         end if;
         IC := Seq.Content_First;
         while IC < Seq.Next loop
            declare
               RDN : constant DR.Element := DR.Read (B, IC);
            begin
               exit when not DR.Is_OK (RDN);
               if RDN.Tag = DR.Tag_Set and then RDN.Length > 0 then
                  declare
                     ATV : constant DR.Element := DR.Read (B, RDN.Content_First);
                  begin
                     if DR.Is_OK (ATV) and then ATV.Tag = DR.Tag_Sequence
                       and then ATV.Length > 0
                     then
                        declare
                           OIDe : constant DR.Element := DR.Read (B, ATV.Content_First);
                        begin
                           if DR.Is_OK (OIDe) and then OIDe.Tag = DR.Tag_OID
                             and then OIDe.Next < ATV.Next
                           then
                              declare
                                 Val : constant DR.Element := DR.Read (B, OIDe.Next);
                              begin
                                 if DR.Is_OK (Val) and then Val.Length > 0
                                   and then Val.Tag in 16#0C# | 16#13# | 16#16#
                                 then
                                    return Printable
                                      (B (Val.Content_First
                                          .. Val.Content_First + Val.Length - 1));
                                 end if;
                              end;
                           end if;
                        end;
                     end if;
                  end;
               end if;
               IC := RDN.Next;
            end;
         end loop;
         return "<n/a>";
      end;
   end First_Text;

   function Sl (Cert : Byte_Array; S : X.Span) return Byte_Array is
     (if S.Length = 0 then Cert (Cert'First .. Cert'First - 1)
      else Cert (S.First .. S.First + S.Length - 1));

   --  1-based copy of a span (so the DER reader can re-walk the extension value).
   function Copy1 (Cert : Byte_Array; S : X.Span) return Byte_Array is
      R : Byte_Array (1 .. S.Length) := (others => 0);
   begin
      if S.Length > 0 then
         R := Cert (S.First .. S.First + S.Length - 1);
      end if;
      return R;
   end Copy1;

   function Elem_Bytes (B : Byte_Array; E : SPARK.Certificates.DER.Element) return Byte_Array is
     (if E.Length = 0 then B (B'First .. B'First - 1)
      else B (E.Content_First .. E.Content_First + E.Length - 1));

   function IP_Str (B : Byte_Array) return String is
   begin
      if B'Length = 4 then
         return N_Img (Natural (B (B'First))) & "." & N_Img (Natural (B (B'First + 1)))
              & "." & N_Img (Natural (B (B'First + 2))) & "." & N_Img (Natural (B (B'First + 3)));
      else
         return Hex (B, 16);
      end if;
   end IP_Str;

   --  subjectAltName: SEQUENCE OF GeneralName.
   function Decode_SAN (B : Byte_Array) return String is
      Result : U.Unbounded_String;
   begin
      if B'Length = 0 then return " (empty)"; end if;
      declare
         Seq : constant DR.Element := DR.Read (B, 1);
         I   : DR.Buf_Pos;
      begin
         if not DR.Is_OK (Seq) or else Seq.Tag /= DR.Tag_Sequence then
            return " (unparsed)";
         end if;
         I := Seq.Content_First;
         while I < Seq.Next loop
            declare
               GN : constant DR.Element := DR.Read (B, I);
            begin
               exit when not DR.Is_OK (GN);
               declare
                  C : constant Byte_Array := Elem_Bytes (B, GN);
               begin
                  case GN.Tag is
                     when 16#81# => U.Append (Result, String'(" email:" & Printable (C)));
                     when 16#82# => U.Append (Result, String'(" DNS:" & Printable (C)));
                     when 16#86# => U.Append (Result, String'(" URI:" & Printable (C)));
                     when 16#87# => U.Append (Result, String'(" IP:" & IP_Str (C)));
                     when 16#A4# => U.Append (Result, String'(" dirName:" & First_Text (C)));
                     when others => U.Append (Result, String'(" [tag " & Hex ((1 => GN.Tag)) & "]"));
                  end case;
               end;
               I := GN.Next;
            end;
         end loop;
         return U.To_String (Result);
      end;
   end Decode_SAN;

   --  extendedKeyUsage: SEQUENCE OF KeyPurposeId (OID).
   function Decode_EKU (B : Byte_Array) return String is
      Result : U.Unbounded_String;
      function Named (V : Byte_Array) return String is
        (if OID.Equals (V, OID.EKU_Server_Auth) then "(serverAuth)"
         elsif OID.Equals (V, OID.EKU_Client_Auth) then "(clientAuth)"
         elsif OID.Equals (V, OID.EKU_Code_Signing) then "(codeSigning)"
         else "");
   begin
      if B'Length = 0 then return " (empty)"; end if;
      declare
         Seq : constant DR.Element := DR.Read (B, 1);
         I   : DR.Buf_Pos;
      begin
         if not DR.Is_OK (Seq) or else Seq.Tag /= DR.Tag_Sequence then
            return " (unparsed)";
         end if;
         I := Seq.Content_First;
         while I < Seq.Next loop
            declare
               O : constant DR.Element := DR.Read (B, I);
            begin
               exit when not DR.Is_OK (O);
               if O.Tag = DR.Tag_OID and then O.Length > 0 then
                  declare
                     V : constant Byte_Array := Elem_Bytes (B, O);
                  begin
                     U.Append (Result, String'(" " & OID_Dotted (V) & Named (V)));
                  end;
               end if;
               I := O.Next;
            end;
         end loop;
         return U.To_String (Result);
      end;
   end Decode_EKU;

   --  subjectKeyIdentifier: an OCTET STRING; print its bytes.
   function Decode_SKI (B : Byte_Array) return String is
   begin
      if B'Length = 0 then return "(empty)"; end if;
      declare
         O : constant DR.Element := DR.Read (B, 1);
      begin
         if DR.Is_OK (O) and then O.Tag = DR.Tag_Octet_String and then O.Length > 0 then
            return Hex (Elem_Bytes (B, O), 24);
         end if;
         return Hex (B, 24);
      end;
   end Decode_SKI;

   --  authorityKeyIdentifier: SEQUENCE { [0] keyIdentifier, ... }; print keyid.
   function Decode_AKI (B : Byte_Array) return String is
   begin
      if B'Length = 0 then return "(empty)"; end if;
      declare
         Seq : constant DR.Element := DR.Read (B, 1);
         I   : DR.Buf_Pos;
      begin
         if not DR.Is_OK (Seq) or else Seq.Tag /= DR.Tag_Sequence then
            return "(unparsed)";
         end if;
         I := Seq.Content_First;
         while I < Seq.Next loop
            declare
               E : constant DR.Element := DR.Read (B, I);
            begin
               exit when not DR.Is_OK (E);
               if E.Tag = 16#80# and then E.Length > 0 then
                  return "keyid:" & Hex (Elem_Bytes (B, E), 24);
               end if;
               I := E.Next;
            end;
         end loop;
         return "(no keyid)";
      end;
   end Decode_AKI;

   function Describe (Cert : SPARK.Certificates.Byte_Array) return String is
      Info : X.Cert_Info;
      R    : U.Unbounded_String;
      procedure L (S : String) is begin U.Append (R, String'(S & ASCII.LF)); end L;
   begin
      X.Parse (Cert, Info);
      L ("Certificate (" & N_Img (Cert'Length) & " bytes)");
      L ("  parse status : " & Parse_Status'Image (Info.Status));
      if Info.Status /= Parse_OK then
         return U.To_String (R);
      end if;
      L ("  serial       : " & Hex (Sl (Cert, Info.Serial)));
      L ("  issuer  CN   : " & First_Text (Sl (Cert, Info.Issuer)));
      L ("  subject CN   : " & First_Text (Sl (Cert, Info.Subject)));
      L ("  notBefore    : " & Printable (Sl (Cert, Info.Not_Before))
         & " (" & X.Time_Kind'Image (Info.NB_Kind) & ")");
      L ("  notAfter     : " & Printable (Sl (Cert, Info.Not_After))
         & " (" & X.Time_Kind'Image (Info.NA_Kind) & ")");
      declare
         Alg  : constant Byte_Array := Sl (Cert, Info.SPKI_Alg);
         Comp : constant Boolean := OID.Equals (Alg, OID.Composite_MLDSA65_Ed25519);
      begin
         L ("  SPKI alg     : " & OID_Dotted (Alg)
            & (if Comp then "  (id-MLDSA65-Ed25519-SHA512)" else ""));
      end;
      L ("  public key   : " & N_Img (Info.Pub_Key.Length) & " bytes  "
         & Hex (Sl (Cert, Info.Pub_Key)));
      L ("  sig alg      : " & OID_Dotted (Sl (Cert, Info.Sig_Alg)));
      L ("  signature    : " & N_Img (Info.Sig_Value.Length) & " bytes  "
         & Hex (Sl (Cert, Info.Sig_Value)));
      L ("  TBS span     : " & N_Img (Info.TBS.Length) & " bytes");
      L ("  extensions:");
      L ("    basicConstraints : cA=" & Boolean'Image (Info.Is_CA)
         & "  pathLen=" & (if Info.Path_Len_Present then N_Img (Info.Path_Len) else "-"));
      if Info.Has_Key_Usage then
         L ("    keyUsage         :"
            & (if Info.Key_Usage.Digital_Signature then " digitalSignature" else "")
            & (if Info.Key_Usage.Key_Cert_Sign then " keyCertSign" else "")
            & (if Info.Key_Usage.CRL_Sign then " cRLSign" else ""));
      end if;
      if Info.Has_EKU then
         L ("    extKeyUsage      :" & Decode_EKU (Copy1 (Cert, Info.EKU)));
      end if;
      if Info.Has_SAN then
         L ("    subjectAltName   :" & Decode_SAN (Copy1 (Cert, Info.SAN)));
      end if;
      if Info.Has_AKI then
         L ("    authorityKeyId   : " & Decode_AKI (Copy1 (Cert, Info.AKI)));
      end if;
      if Info.Has_SKI then
         L ("    subjectKeyId     : " & Decode_SKI (Copy1 (Cert, Info.SKI)));
      end if;
      if Info.Has_NC then
         L ("    nameConstraints  : present (" & N_Img (Info.Name_Constraints.Length) & " bytes)");
      end if;
      if Info.Has_CP then
         L ("    certPolicies     : present (" & N_Img (Info.Cert_Policies.Length) & " bytes)");
      end if;
      if Info.Has_CRLDP then
         L ("    crlDistPoints    : present (" & N_Img (Info.CRL_DP.Length) & " bytes)");
      end if;
      if Info.Has_AIA then
         L ("    authorityInfoAcc : present (" & N_Img (Info.AIA.Length) & " bytes)");
      end if;
      if Info.Has_Unknown_Critical then
         L ("    !! unrecognized CRITICAL extension present");
      end if;
      return U.To_String (R);
   end Describe;

end Cert_View;

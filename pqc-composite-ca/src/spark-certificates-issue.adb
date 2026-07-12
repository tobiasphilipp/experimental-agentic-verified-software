with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.OID;

package body SPARK.Certificates.Issue
  with SPARK_Mode => On
is
   use SPARK.Certificates.Writer;

   CN_OID    : constant Byte_Array := (16#55#, 16#04#, 16#03#);  --  2.5.4.3 commonName
   Empty_Ctx : constant Byte_Array (1 .. 0)  := (others => 0);
   Zero_Rnd  : constant Byte_Array (1 .. 32) := (others => 0);


   function PS (S : String) return Builder is
     (Wrap (16#13#, Raw_String (S)))
     with Pre => S'Length <= Max_DNS;

   function Name (CN : String) return Builder is
     (Seq (Set_TLV (Seq (OID_V (CN_OID) & PS (CN)))))
     with Pre => CN'Length <= Max_Name;

   --  Distinguished-Name attribute type OIDs (id-at = 2.5.4.x).
   C_OID  : constant Byte_Array := (16#55#, 16#04#, 16#06#);  --  country
   ST_OID : constant Byte_Array := (16#55#, 16#04#, 16#08#);  --  state / province
   L_OID  : constant Byte_Array := (16#55#, 16#04#, 16#07#);  --  locality
   O_OID  : constant Byte_Array := (16#55#, 16#04#, 16#0A#);  --  organization
   OU_OID : constant Byte_Array := (16#55#, 16#04#, 16#0B#);  --  organizational unit

   --  One RDN (a SET of one AttributeTypeAndValue), PrintableString value.
   function Attr (Oid : Byte_Array; Val : String) return Builder is
     (Set_TLV (Seq (OID_V (Oid) & PS (Val))))
     with Pre => Val'Length <= Max_Name;

   function Build_Name
     (CN : String := ""; O  : String := ""; OU : String := "";
      C  : String := ""; L  : String := ""; ST : String := "") return Builder
   is
      R : Builder := Empty;
   begin
      --  Most-significant first (C .. CN); a CN-only name is byte-identical to Name.
      if C'Length  > 0 then R := R & Attr (C_OID,  C);  end if;
      if ST'Length > 0 then R := R & Attr (ST_OID, ST); end if;
      if L'Length  > 0 then R := R & Attr (L_OID,  L);  end if;
      if O'Length  > 0 then R := R & Attr (O_OID,  O);  end if;
      if OU'Length > 0 then R := R & Attr (OU_OID, OU); end if;
      if CN'Length > 0 then R := R & Attr (CN_OID, CN); end if;
      return Seq (R);
   end Build_Name;

   function BC_Ext (Spec : Cert_Spec) return Builder
     with Pre => Spec.Path_Len <= 255
   is
      PL  : constant Builder :=
        (if not Spec.Path_Len_Present then Empty
         elsif Spec.Path_Len < 128 then Int_V ((1 => Byte (Spec.Path_Len)))
         else Int_V ((16#00#, Byte (Spec.Path_Len))));
      Val : constant Builder := Seq (Bool (Spec.Is_CA) & PL);
   begin
      return Seq (OID_V (OID.Basic_Constraints) & Bool (True) & Oct (Val));
   end BC_Ext;

   function KU_Ext (U : Key_Usage_Flags) return Builder is
      B : Byte    := 0;
      H : Integer := -1;
   begin
      if U.Digital_Signature then B := B or 16#80#; H := Integer'Max (H, 0); end if;
      if U.Key_Cert_Sign     then B := B or 16#04#; H := Integer'Max (H, 5); end if;
      if U.CRL_Sign          then B := B or 16#02#; H := Integer'Max (H, 6); end if;
      if H < 0 then
         return Empty;
      end if;
      declare
         Unused : constant Natural := 7 - H;        --  H in 0..6
         BS     : constant Builder := Wrap (16#03#, Raw ((Byte (Unused), B)));
      begin
         return Seq (OID_V (OID.Key_Usage) & Bool (True) & Oct (BS));
      end;
   end KU_Ext;

   function EKU_Ext (E : EKU_Flags) return Builder is
      Purposes : Builder := Empty;
   begin
      if E.Server_Auth  then Purposes := Purposes & OID_V (OID.EKU_Server_Auth);  end if;
      if E.Client_Auth  then Purposes := Purposes & OID_V (OID.EKU_Client_Auth);  end if;
      if E.Code_Signing then Purposes := Purposes & OID_V (OID.EKU_Code_Signing); end if;
      if Length (Purposes) = 0 then
         return Empty;
      end if;
      return Seq (OID_V (OID.Ext_Key_Usage) & Oct (Seq (Purposes)));
   end EKU_Ext;

   function SAN_Ext (DNS : String) return Builder
     with Pre => DNS'Length <= Max_DNS
   is
      GN : constant Builder := Wrap (16#82#, Raw_String (DNS));  --  [2] dNSName
   begin
      return Seq (OID_V (OID.Subject_Alt_Name) & Oct (Seq (GN)));
   end SAN_Ext;

   --  nameConstraints with optional permitted/excluded dNSName subtrees (critical).
   function NC_Ext (Permit, Exclude : String) return Builder
     with Pre => Permit'Length <= Max_DNS and then Exclude'Length <= Max_DNS
   is
      function Subtree (DNS : String) return Builder is
        (Seq (Wrap (16#82#, Raw_String (DNS))))
        with Pre => DNS'Length <= Max_DNS;
      P : constant Builder :=
        (if Permit'Length > 0 then Wrap (16#A0#, Subtree (Permit)) else Empty);
      E : constant Builder :=
        (if Exclude'Length > 0 then Wrap (16#A1#, Subtree (Exclude)) else Empty);
   begin
      return Seq (OID_V (OID.Name_Constraints) & Bool (True) & Oct (Seq (P & E)));
   end NC_Ext;

   --  cRLDistributionPoints with one DistributionPoint fullName = a URI ([6]).
   function CDP_Ext (URL : String) return Builder
     with Pre => URL'Length <= Max_URL
   is
      GN : constant Builder := Wrap (16#86#, Raw_String (URL));        --  [6] URI
      DP : constant Builder := Seq (Wrap (16#A0#, Wrap (16#A0#, GN)));
   begin
      return Seq (OID_V (OID.CRL_Dist_Points) & Oct (Seq (DP)));
   end CDP_Ext;

   --  authorityInfoAccess with one accessDescription: id-ad-ocsp -> a URI ([6]).
   function AIA_Ext (URL : String) return Builder
     with Pre => URL'Length <= Max_URL
   is
      AD : constant Builder :=
        Seq (OID_V (OID.AD_OCSP) & Wrap (16#86#, Raw_String (URL)));
   begin
      return Seq (OID_V (OID.Authority_Info_Access) & Oct (Seq (AD)));
   end AIA_Ext;

   function Build_TBS
     (Alg_OID      : Byte_Array;
      Issuer_Name  : Writer.Builder;
      Subject_Name : Writer.Builder;
      Subject_PK   : Byte_Array;
      Serial       : Byte_Array;
      Not_Before   : String;
      Not_After    : String;
      Spec         : Cert_Spec;
      SAN_DNS      : String;
      NC_Permit    : String := "";
      NC_Exclude   : String := "";
      CRL_URL      : String := "";
      OCSP_URL     : String := "") return Writer.Builder
   is
      Alg      : constant Builder := Seq (OID_V (Alg_OID));
      Version  : constant Builder := Explicit (16#A0#, Int_V ((1 => 2)));
      Ser_B    : constant Builder := Int_V (Serial);
      Validity : constant Builder := Seq (UTCTime (Not_Before) & UTCTime (Not_After));
      SPKI     : constant Builder := Seq (Alg & Bits (Subject_PK));

      BC  : constant Builder := (if Spec.Is_CA then BC_Ext (Spec) else Empty);
      KU  : constant Builder := (if Spec.Has_Key_Usage then KU_Ext (Spec.Usage) else Empty);
      EKU : constant Builder := (if Spec.Has_EKU then EKU_Ext (Spec.EKU) else Empty);
      SAN : constant Builder := (if SAN_DNS'Length > 0 then SAN_Ext (SAN_DNS) else Empty);
      NC  : constant Builder :=
        (if NC_Permit'Length > 0 or else NC_Exclude'Length > 0
         then NC_Ext (NC_Permit, NC_Exclude) else Empty);
      CDP : constant Builder := (if CRL_URL'Length  > 0 then CDP_Ext (CRL_URL)  else Empty);
      AIA : constant Builder := (if OCSP_URL'Length > 0 then AIA_Ext (OCSP_URL) else Empty);

      Exts_Content : constant Builder := BC & KU & EKU & SAN & NC & CDP & AIA;
      Base : constant Builder :=
        Version & Ser_B & Alg & Issuer_Name & Validity & Subject_Name & SPKI;
      TBS_Content : constant Builder :=
        (if Length (Exts_Content) > 0
         then Base & Explicit (16#A3#, Seq (Exts_Content))
         else Base);
   begin
      return Seq (TBS_Content);
   end Build_TBS;

   --  CN-only convenience overload (issuer name from a common name).
   function Build_TBS
     (Alg_OID      : Byte_Array;
      Issuer_CN    : String;
      Subject_Name : Writer.Builder;
      Subject_PK   : Byte_Array;
      Serial       : Byte_Array;
      Not_Before   : String;
      Not_After    : String;
      Spec         : Cert_Spec;
      SAN_DNS      : String;
      NC_Permit    : String := "";
      NC_Exclude   : String := "") return Writer.Builder
   is (Build_TBS (Alg_OID, Build_Name (CN => Issuer_CN), Subject_Name, Subject_PK,
                  Serial, Not_Before, Not_After, Spec, SAN_DNS, NC_Permit, NC_Exclude));

   function Wrap_Cert
     (TBS : Byte_Array; Alg_OID : Byte_Array; Signature : Byte_Array)
      return Writer.Builder
   is (Seq (Raw (TBS) & Seq (OID_V (Alg_OID)) & Bits (Signature)));

   procedure Issue_With_Names
     (Issuer_SK      : Byte_Array;
      Issuer_Ed_Seed : Byte_Array;
      Issuer_Name    : Writer.Builder;
      Subject_Name   : Writer.Builder;
      Subject_PK     : Byte_Array;
      Serial         : Byte_Array;
      Not_Before     : String;
      Not_After      : String;
      Spec           : Cert_Spec;
      SAN_DNS        : String;
      NC_Permit      : String := "";
      NC_Exclude     : String := "";
      CRL_URL        : String := "";
      OCSP_URL       : String := "";
      Cert           : out Writer.Builder;
      Ok             : out Boolean)
   is
      TBS_B : constant Builder :=
        Build_TBS (OID.Composite_MLDSA65_Ed25519, Issuer_Name, Subject_Name, Subject_PK,
                   Serial, Not_Before, Not_After, Spec, SAN_DNS, NC_Permit, NC_Exclude,
                   CRL_URL, OCSP_URL);
   begin
      Cert := Empty;
      Ok   := False;
      if not Writer.Ok (TBS_B) then
         return;
      end if;
      declare
         TBS_Buf : Byte_Array (1 .. Writer.Max_Len) := (others => 0);
         TBS_Len : Writer.Count;
         Sig     : Byte_Array (1 .. Composite_Sig.Composite_Sig_Len);
         Sign_Ok : Boolean;
      begin
         To_Bytes (TBS_B, TBS_Buf, TBS_Len);
         declare
            TBS_Bytes : constant Byte_Array := TBS_Buf (1 .. TBS_Len);
         begin
            Composite_Sig.Sign (Issuer_SK, Issuer_Ed_Seed, TBS_Bytes,
                                Empty_Ctx, Zero_Rnd, Sig, Sign_Ok);
            Cert := Wrap_Cert (TBS_Bytes, OID.Composite_MLDSA65_Ed25519, Sig);
            Ok   := Sign_Ok and then Writer.Ok (Cert);
         end;
      end;
   end Issue_With_Names;

   procedure Issue_With_Subject
     (Issuer_SK      : Byte_Array;
      Issuer_Ed_Seed : Byte_Array;
      Issuer_CN      : String;
      Subject_Name   : Writer.Builder;
      Subject_PK     : Byte_Array;
      Serial         : Byte_Array;
      Not_Before     : String;
      Not_After      : String;
      Spec           : Cert_Spec;
      SAN_DNS        : String;
      NC_Permit      : String := "";
      NC_Exclude     : String := "";
      Cert           : out Writer.Builder;
      Ok             : out Boolean)
   is
   begin
      Issue_With_Names
        (Issuer_SK, Issuer_Ed_Seed, Build_Name (CN => Issuer_CN), Subject_Name,
         Subject_PK, Serial, Not_Before, Not_After, Spec, SAN_DNS,
         NC_Permit, NC_Exclude, Cert => Cert, Ok => Ok);
   end Issue_With_Subject;

   procedure Issue
     (Issuer_SK      : Byte_Array;
      Issuer_Ed_Seed : Byte_Array;
      Issuer_CN      : String;
      Subject_CN     : String;
      Subject_PK     : Byte_Array;
      Not_Before     : String;
      Not_After      : String;
      Spec           : Cert_Spec;
      SAN_DNS        : String;
      Cert           : out Writer.Builder;
      Ok             : out Boolean)
   is
   begin
      Issue_With_Subject (Issuer_SK, Issuer_Ed_Seed, Issuer_CN, Name (Subject_CN),
                          Subject_PK, Serial => (1 => 16#2A#),
                          Not_Before => Not_Before, Not_After => Not_After,
                          Spec => Spec, SAN_DNS => SAN_DNS, Cert => Cert, Ok => Ok);
   end Issue;

   procedure Self_Sign
     (SK         : Byte_Array;
      Ed_Seed    : Byte_Array;
      CN         : String;
      PK         : Byte_Array;
      Not_Before : String;
      Not_After  : String;
      Spec       : Cert_Spec;
      Cert       : out Writer.Builder;
      Ok         : out Boolean)
   is
   begin
      Issue (SK, Ed_Seed, CN, CN, PK, Not_Before, Not_After, Spec, "", Cert, Ok);
   end Self_Sign;

end SPARK.Certificates.Issue;

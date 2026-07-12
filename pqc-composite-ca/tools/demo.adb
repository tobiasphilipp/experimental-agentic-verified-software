--  End-to-end demonstration of the proven PQC X.509 library: issue composite
--  and pure ML-DSA chains, verify them (and reject tampering), then exercise
--  CRL + OCSP revocation and the RFC 5280 policy tree -- all in process.

with Ada.Text_IO;            use Ada.Text_IO;
with Ada.Command_Line;       use Ada.Command_Line;
with Interfaces;             use type Interfaces.Unsigned_8;
with SPARK.Certificates;           use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.MLDSA_Issue;
with SPARK.Certificates.Writer;    use SPARK.Certificates.Writer;
with SPARK.Certificates.OID;
with SPARK.Certificates.Chain;
with SPARK.Certificates.CRL;
with SPARK.Certificates.OCSP;
with SPARK.Certificates.Policy_Tree;

procedure Demo is
   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;
   package MI renames SPARK.Certificates.MLDSA_Issue;
   package CH renames SPARK.Certificates.Chain;
   package RV renames SPARK.Certificates.CRL;
   package OC renames SPARK.Certificates.OCSP;
   package PT renames SPARK.Certificates.Policy_Tree;

   Pass : Natural := 0;
   Fail : Natural := 0;

   procedure Check (Label : String; Cond : Boolean) is
   begin
      if Cond then
         Pass := Pass + 1;
         Put_Line ("  [ ok ] " & Label);
      else
         Fail := Fail + 1;
         Put_Line ("  [FAIL] " & Label);
      end if;
   end Check;

   procedure Section (S : String) is
   begin
      New_Line; Put_Line ("== " & S & " ==");
   end Section;

   Empty_Ctx : constant Byte_Array (1 .. 0)  := (others => 0);
   Zero_Rnd  : constant Byte_Array (1 .. 32) := (others => 0);
   CN_OID    : constant Byte_Array := (16#55#, 16#04#, 16#03#);
   SHA256_OID : constant Byte_Array :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#01#);
   Comp_OID  : Byte_Array renames OID.Composite_MLDSA65_Ed25519;

   NB  : constant String := "250101000000Z";
   NA  : constant String := "350101000000Z";
   Now : constant String := "300101000000Z";

   CA_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Path_Len_Present => True, Path_Len => 2,
      Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, CRL_Sign => True, others => False),
      others => <>);
   Leaf_Spec : constant I.Cert_Spec :=
     (Has_Key_Usage => True, Usage => (Digital_Signature => True, others => False),
      Has_EKU => True, EKU => (Server_Auth => True, others => False), others => <>);

   function Str (S : String) return Byte_Array is
      V : Byte_Array (1 .. S'Length);
   begin
      for K in 0 .. S'Length - 1 loop
         V (1 + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return V;
   end Str;

   function PS (S : String) return Builder is (Wrap (16#13#, Raw (Str (S))));
   function Name (CN : String) return Builder is
     (Seq (Set_TLV (Seq (OID_V (CN_OID) & PS (CN)))));
   function GT (S : String) return Builder is (Wrap (16#18#, Raw (Str (S))));

   --  A composite-signed CRL listing one serial.
   function Build_CRL (SK, ES : Byte_Array; CN, TU, NU : String;
                       Serial : Byte_Array) return Byte_Array is
      Rev : constant Builder := Seq (Seq (Int_V (Serial) & UTCTime (TU)));
      TBS : constant Builder :=
        Seq (Int_V ((1 => 1)) & Seq (OID_V (Comp_OID)) & Name (CN)
             & UTCTime (TU) & UTCTime (NU) & Rev);
      TBSb : constant Byte_Array := To_Bytes (TBS);
      Sig  : Byte_Array (1 .. CS.Composite_Sig_Len);
      Ok   : Boolean;
   begin
      CS.Sign (SK, ES, TBSb, Empty_Ctx, Zero_Rnd, Sig, Ok);
      return To_Bytes (Seq (Raw (TBSb) & Seq (OID_V (Comp_OID)) & Bits (Sig)));
   end Build_CRL;

   type OStatus is (Good, Revoked_S);
   --  A composite-signed OCSP response for one serial.
   function Build_OCSP (SK, ES : Byte_Array; CN : String; Serial : Byte_Array;
                        K : OStatus; TU, NU : String) return Byte_Array is
      CStat : constant Builder :=
        (if K = Good then Wrap (16#80#, Empty) else Wrap (16#A1#, GT (TU)));
      CertID : constant Builder :=
        Seq (Seq (OID_V (SHA256_OID) & Raw ((16#05#, 16#00#)))
             & Oct (Raw ((1 .. 4 => 0)))
             & Oct (Raw ((1 .. 4 => 0)))
             & Int_V (Serial));
      Single : constant Builder :=
        Seq (CertID & CStat & GT (TU) & Explicit (16#A0#, GT (NU)));
      TBS  : constant Builder :=
        Seq (Explicit (16#A1#, Name (CN)) & GT (TU) & Seq (Single));
      TBSb : constant Byte_Array := To_Bytes (TBS);
      Sig  : Byte_Array (1 .. CS.Composite_Sig_Len);
      Ok   : Boolean;
   begin
      CS.Sign (SK, ES, TBSb, Empty_Ctx, Zero_Rnd, Sig, Ok);
      declare
         Basic : constant Byte_Array :=
           To_Bytes (Seq (Raw (TBSb) & Seq (OID_V (Comp_OID)) & Bits (Sig)));
      begin
         return To_Bytes
           (Seq (Wrap (16#0A#, Raw ((1 => 0)))
                 & Explicit (16#A0#, Seq (OID_V (OID.OCSP_Basic) & Oct (Raw (Basic))))));
      end;
   end Build_OCSP;

begin
   Put_Line ("PQC composite/ML-DSA X.509 CA -- end-to-end demonstration");

   --  ----------------------------------------------------------------- composite
   Section ("Composite ML-DSA-65 + Ed25519 chain (issue + verify)");
   declare
      PKr, PKi, PKl : Byte_Array (1 .. CS.Composite_PK_Len);
      SKr, SKi, SKl : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ESr, ESi, ESl : Byte_Array (1 .. CS.Ed_Seed_Len);
      Rb, Ib, Lb    : Builder;
      Ok : Boolean;
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#11#), PKr, SKr, ESr);
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#22#), PKi, SKi, ESi);
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#33#), PKl, SKl, ESl);
      I.Self_Sign (SKr, ESr, "PQC Root CA", PKr, NB, NA, CA_Spec, Rb, Ok);
      I.Issue (SKr, ESr, "PQC Root CA", "PQC Intermediate CA", PKi, NB, NA,
               CA_Spec, "", Ib, Ok);
      I.Issue (SKi, ESi, "PQC Intermediate CA", "service.example.com", PKl, NB, NA,
               Leaf_Spec, "service.example.com", Lb, Ok);
      declare
         Root  : constant Byte_Array := To_Bytes (Rb);
         Inter : constant Byte_Array := To_Bytes (Ib);
         Leaf  : constant Byte_Array := To_Bytes (Lb);
         Bad   : Byte_Array := Leaf;
      begin
         Put_Line ("  issued Root (" & Root'Length'Image & " B), Intermediate ("
                   & Inter'Length'Image & " B), Leaf (" & Leaf'Length'Image & " B)");
         Check ("3-cert chain verifies",
                CH.Verify_Chain3 (Leaf, Inter, Root, Now) = Valid);
         Bad (Bad'Last) := Bad (Bad'Last) xor 16#FF#;
         Check ("tampered leaf signature is rejected",
                CH.Verify_Chain3 (Bad, Inter, Root, Now) = Bad_Signature);
         Check ("expired (now after notAfter) is rejected",
                CH.Verify_Chain3 (Leaf, Inter, Root, "360101000000Z") = Expired);
      end;
   end;

   --  --------------------------------------------------------------- pure ML-DSA
   Section ("Pure ML-DSA-65 (FIPS 204) chain (issue + verify)");
   declare
      PKr : Byte_Array (1 .. MI.Pub_Key_Length (MI.V65));
      SKr : Byte_Array (1 .. MI.Secret_Key_Length (MI.V65));
      PKl : Byte_Array (1 .. MI.Pub_Key_Length (MI.V65));
      SKl : Byte_Array (1 .. MI.Secret_Key_Length (MI.V65));
      Rb, Lb : Builder;
      Ok : Boolean;
   begin
      MI.Gen (MI.V65, (1 .. 32 => 16#44#), PKr, SKr);
      MI.Gen (MI.V65, (1 .. 32 => 16#55#), PKl, SKl);
      MI.Issue (MI.V65, SKr, "ML-DSA Root", Name ("ML-DSA Root"), PKr, (1 => 1),
                NB, NA, CA_Spec, "", Cert => Rb, Ok => Ok);
      MI.Issue (MI.V65, SKr, "ML-DSA Root", Name ("leaf"), PKl, (1 => 2),
                NB, NA, Leaf_Spec, "leaf.example.com", Cert => Lb, Ok => Ok);
      declare
         Root : constant Byte_Array := To_Bytes (Rb);
         Leaf : constant Byte_Array := To_Bytes (Lb);
      begin
         Check ("pure ML-DSA-65 leaf <- root verifies",
                CH.Verify_Link (Leaf, Root, Now) = Valid
                and then CH.Verify_Self_Signed (Root, Now) = Valid);
      end;
   end;

   --  ------------------------------------------------------------------ CRL
   Section ("CRL revocation (RFC 5280 #5)");
   declare
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      Cb : Builder; Ok : Boolean;
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#11#), PK, SK, ES);
      I.Self_Sign (SK, ES, "PQC Root CA", PK, NB, NA, CA_Spec, Cb, Ok);
      declare
         CA  : constant Byte_Array := To_Bytes (Cb);
         Crl : constant Byte_Array :=
           Build_CRL (SK, ES, "PQC Root CA", "260101000000Z", "350101000000Z",
                      (1 => 16#2A#));
      begin
         Check ("serial 0x2A is revoked",
                RV.Check (Crl, CA, (1 => 16#2A#), Now) = Revoked);
         Check ("serial 0x99 is not on the CRL (Valid)",
                RV.Check (Crl, CA, (1 => 16#99#), Now) = Valid);
      end;
   end;

   --  ------------------------------------------------------------------ OCSP
   Section ("OCSP revocation (RFC 6960)");
   declare
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      Cb : Builder; Ok : Boolean;
      G_Now : constant OC.Gen_Time_String := "20300101000000Z";
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#11#), PK, SK, ES);
      I.Self_Sign (SK, ES, "PQC Root CA", PK, NB, NA, CA_Spec, Cb, Ok);
      declare
         CA   : constant Byte_Array := To_Bytes (Cb);
         Good_R : constant Byte_Array :=
           Build_OCSP (SK, ES, "PQC Root CA", (1 => 16#2A#), Good,
                       "20260101000000Z", "20350101000000Z");
         Revd_R : constant Byte_Array :=
           Build_OCSP (SK, ES, "PQC Root CA", (1 => 16#2A#), Revoked_S,
                       "20260101000000Z", "20350101000000Z");
      begin
         Check ("OCSP good status => Valid",
                OC.Check (Good_R, CA, (1 => 16#2A#), G_Now) = Valid);
         Check ("OCSP revoked status => Revoked",
                OC.Check (Revd_R, CA, (1 => 16#2A#), G_Now) = Revoked);
      end;
   end;

   --  ------------------------------------------------------------------ policy
   Section ("Certificate policy tree (RFC 5280 #6.1)");
   declare
      P_A : constant Byte_Array := (16#2A#, 16#03#, 16#04#);
      function Cert (Iss, Sub : String; Exts : Builder) return Byte_Array is
         Dummy : constant Byte_Array (1 .. 4) := (others => 0);
         TBS : constant Builder :=
           Seq (Explicit (16#A0#, Int_V ((1 => 2))) & Int_V ((1 => 1))
                & Seq (OID_V (Comp_OID)) & Name (Iss)
                & Seq (UTCTime (NB) & UTCTime (NA)) & Name (Sub)
                & Seq (Seq (OID_V (Comp_OID)) & Bits (Dummy))
                & Explicit (16#A3#, Seq (Exts)));
      begin
         return To_Bytes (Seq (Raw (To_Bytes (TBS))
                & Seq (OID_V (Comp_OID)) & Bits (Dummy)));
      end Cert;
      function CP (P : Byte_Array) return Builder is
        (Seq (OID_V (OID.Cert_Policies) & Oct (Seq (Seq (OID_V (P))))));
      BC : constant Builder :=
        Seq (OID_V (OID.Basic_Constraints) & Oct (Seq (Bool (True))));
      User : PT.User_Policy_Set;
      Arr  : CH.Chain_Array (1 .. 3);
   begin
      Arr := (1 => CH.To_Cert (Cert ("Inter", "Leaf",  CP (P_A))),
              2 => CH.To_Cert (Cert ("Root",  "Inter", CP (P_A))),
              3 => CH.To_Cert (Cert ("Root",  "Root",  BC)));
      User.Count := 1; User.Items (1) := PT.To_OID (P_A);
      Check ("consistent policy P_A satisfies user-required {P_A}",
             PT.Validate (Arr, User, Require_Explicit => True) = Valid);
      Check ("require-explicit with no policies is rejected",
             PT.Validate
               ((1 => CH.To_Cert (Cert ("Root", "Leaf", BC)),
                 2 => CH.To_Cert (Cert ("Root", "Root", BC))),
                Require_Explicit => True) = Policy_Violation);
   end;

   New_Line;
   Put_Line ("Summary:" & Pass'Image & " ok," & Fail'Image & " failed.");
   if Fail > 0 then
      Set_Exit_Status (1);
   end if;
end Demo;

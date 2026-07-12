--  certtool: build / view / mutate / verify composite X.509 certificates.
--
--    certtool view   <cert.der>
--    certtool pubkey --seed <64-hex>                 (print composite public key)
--    certtool issue  [flags] --out <file.der>
--        --alg composite | ml-dsa-44 | ml-dsa-65 | ml-dsa-87   (default composite)
--    certtool mutate <in.der> <out.der> <op> [time]
--        op = flip-sig | flip-key | flip-issuer | flip-subject | flip-serial
--           | expire <YYMMDDHHMMSSZ> | not-yet <YYMMDDHHMMSSZ>
--    certtool verify <YYMMDDHHMMSSZ> <leaf.der> [int.der ...] <root.der>
--        (chain order = argument order; reorder to test a wrong chain)
--    certtool gen-crl  --issuer-seed <hex> --issuer-cn <name> [--serial <hex>]
--                      [--this <13t>] [--next <13t>] --out <crl.der>
--    certtool crl  <crl.der> <issuer.der> <serial-hex> <YYMMDDHHMMSSZ>
--    certtool gen-ocsp --issuer-seed <hex> --issuer-cn <name> [--serial <hex>]
--                      [--status good|revoked] [--this <15t>] [--next <15t>] --out <der>
--    certtool ocsp <resp.der> <responder.der> <serial-hex> <YYYYMMDDHHMMSSZ>
--    certtool policy <leaf.der> [int.der ...] <root.der>
--                      [--require-explicit] [--policy <oid-hex>]
--    certtool path <YYMMDDHHMMSSZ> <leaf.der> [--inter <der>]... [--anchor <der>]...
--        (discover + verify a path from the leaf to a trusted anchor)
--    certtool db-add    <db-dir> <cert.der>           record an issued certificate
--    certtool db-revoke <db-dir> <serial-hex> <YYMMDDHHMMSSZ> [reason]
--    certtool db-list   <db-dir>                       list the database
--    certtool db-gen-crl <db-dir> --issuer-seed <hex> --issuer-cn <name>
--                        [--this <13t>] [--next <13t>] --out <crl.der>  (CRL from db)
--
--  'issue' flags (a 32-byte seed is 64 hex chars; a composite public key is
--  3968 hex chars):
--    --issuer-seed <hex>   --issuer-cn <name>     who signs (and the issuer DN)
--    --subject-seed <hex> | --subject-pubkey <hex> | --subject-from-cert <der>
--    --subject-cn <name>   --serial <hex>
--    multi-RDN DNs: --subject-o/-ou/-c/-l/-st <val> and --issuer-o/-ou/-c/-l/-st <val>
--    distribution: --crl-url <uri>  (cRLDistributionPoints)  --ocsp-url <uri> (AIA)
--    --not-before <time>   --not-after <time>
--    --ca  --path-len <n>  --key-cert-sign  --digital-signature  --crl-sign
--    --eku-server  --eku-client  --eku-codesign  --san <dns-name>
--    --nc-permit <dns-subtree>   --nc-exclude <dns-subtree>   (nameConstraints)
--
--  Build deliberately-wrong certificates by choosing a mismatching issuer-cn or
--  a different issuer-seed (wrong signer), then confirm rejection with 'verify'.

with Ada.Command_Line;        use Ada.Command_Line;
with Ada.Text_IO;             use Ada.Text_IO;
with Ada.Streams;             use Ada.Streams;
with Ada.Streams.Stream_IO;
with Interfaces;              use type Interfaces.Unsigned_8;
with SPARK.Certificates;            use SPARK.Certificates;
with SPARK.Certificates.Chain;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.MLDSA_Issue;
with SPARK.Certificates.Writer;
with SPARK.Certificates.X509;
with SPARK.Certificates.OID;
with SPARK.Certificates.CRL;
with SPARK.Certificates.OCSP;
with SPARK.Certificates.Policy_Tree;
with SPARK.Certificates.Path;
with SPARK.Certificates.Cert_DB;
with SPARK.Certificates.Cert_DB.Store;
with SPARK.Certificates.TSA;
with SPARK.Certificates.Audit.Store;
with Cert_View;
with Cert_Mutate;

procedure Certtool is

   package CS renames SPARK.Certificates.Composite_Sig;
   package W  renames SPARK.Certificates.Writer;
   package X  renames SPARK.Certificates.X509;
   package MI renames SPARK.Certificates.MLDSA_Issue;
   package RV renames SPARK.Certificates.CRL;
   package OC renames SPARK.Certificates.OCSP;
   package PT renames SPARK.Certificates.Policy_Tree;
   package PTH renames SPARK.Certificates.Path;
   package CDB renames SPARK.Certificates.Cert_DB;
   package CDS renames SPARK.Certificates.Cert_DB.Store;
   use type W.Builder;
   use type CDB.Cert_Status;
   use type SPARK.Certificates.Byte_Array;

   --  Minimal big-endian DER INTEGER value octets for a non-negative N.
   function Int_Octets (N : Natural) return Byte_Array is
      Tmp : array (1 .. 5) of Byte;
      Cnt : Natural := 0;
      V   : Natural := N;
   begin
      if V = 0 then
         return (1 => 0);
      end if;
      while V > 0 loop
         Cnt := Cnt + 1;
         Tmp (Cnt) := Byte (V mod 256);
         V := V / 256;
      end loop;
      declare
         R : Byte_Array (1 .. Cnt);
      begin
         for I in 1 .. Cnt loop
            R (I) := Tmp (Cnt - I + 1);
         end loop;
         if R (1) >= 16#80# then
            return (1 => 0) & R;          --  keep it positive
         else
            return R;
         end if;
      end;
   end Int_Octets;

   function Hex_Str (B : Byte_Array) return String is
      Dg : constant String := "0123456789abcdef";
      R  : String (1 .. 2 * B'Length);
      P  : Natural := 1;
   begin
      for I in B'Range loop
         R (P)     := Dg (Natural (B (I) / 16) + 1);
         R (P + 1) := Dg (Natural (B (I) mod 16) + 1);
         P := P + 2;
      end loop;
      return R;
   end Hex_Str;

   Comp_OID  : Byte_Array renames SPARK.Certificates.OID.Composite_MLDSA65_Ed25519;
   Empty_Ctx : constant Byte_Array (1 .. 0)  := (others => 0);
   Zero_Rnd  : constant Byte_Array (1 .. 32) := (others => 0);
   SHA256_OID : constant Byte_Array :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#01#);
   SHA512_OID : constant Byte_Array :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#03#);

   Bad_Input : exception;

   package SIO renames Ada.Streams.Stream_IO;

   function Load (Path : String) return Byte_Array is
      F : SIO.File_Type;
   begin
      SIO.Open (F, SIO.In_File, Path);
      declare
         Len  : constant Natural := Natural (SIO.Size (F));
         SEA  : Stream_Element_Array (1 .. Stream_Element_Offset (Len));
         Last : Stream_Element_Offset;
         R    : Byte_Array (1 .. Len);
      begin
         SIO.Read (F, SEA, Last);
         SIO.Close (F);
         for I in 1 .. Len loop
            R (I) := Byte (SEA (Stream_Element_Offset (I)));
         end loop;
         return R;
      end;
   end Load;

   procedure Save (Path : String; Data : Byte_Array) is
      F   : SIO.File_Type;
      SEA : Stream_Element_Array (1 .. Stream_Element_Offset (Data'Length));
   begin
      for K in 0 .. Data'Length - 1 loop
         SEA (Stream_Element_Offset (K + 1)) := Stream_Element (Data (Data'First + K));
      end loop;
      SIO.Create (F, SIO.Out_File, Path);
      SIO.Write (F, SEA);
      SIO.Close (F);
   end Save;

   --  Flag access: "--name value" / "--name".
   function Find (Name : String) return Natural is
   begin
      for I in 2 .. Argument_Count loop
         if Argument (I) = "--" & Name then
            return I;
         end if;
      end loop;
      return 0;
   end Find;

   function Has (Name : String) return Boolean is (Find (Name) /= 0);

   function Opt (Name : String; Default : String := "") return String is
      I : constant Natural := Find (Name);
   begin
      if I /= 0 and then I < Argument_Count then
         return Argument (I + 1);
      end if;
      return Default;
   end Opt;

   function Nyb (C : Character) return Natural is
     (case C is
        when '0' .. '9' => Character'Pos (C) - Character'Pos ('0'),
        when 'a' .. 'f' => Character'Pos (C) - Character'Pos ('a') + 10,
        when 'A' .. 'F' => Character'Pos (C) - Character'Pos ('A') + 10,
        when others     => 16);

   function Is_Hex (S : String) return Boolean is
   begin
      if S'Length = 0 or else S'Length mod 2 /= 0 then
         return False;
      end if;
      for C of S loop
         if Nyb (C) = 16 then
            return False;
         end if;
      end loop;
      return True;
   end Is_Hex;

   function From_Hex (S : String) return Byte_Array is
      R : Byte_Array (1 .. S'Length / 2);
      P : Natural := S'First;
   begin
      for I in R'Range loop
         R (I) := Byte (16 * Nyb (S (P)) + Nyb (S (P + 1)));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   --  Demand a 32-byte seed / 1984-byte key / N-byte hex, else raise Bad_Input.
   function Hex_Of (Name : String; Bytes : Natural) return Byte_Array is
      S : constant String := Opt (Name);
   begin
      if not Is_Hex (S) or else S'Length /= Bytes * 2 then
         Put_Line ("error: --" & Name & " must be " & Bytes'Image & " bytes of hex");
         raise Bad_Input;
      end if;
      return From_Hex (S);
   end Hex_Of;

   function CN_Name (CN : String) return W.Builder is
      CN_OID : constant Byte_Array := (16#55#, 16#04#, 16#03#);
      V      : Byte_Array (1 .. CN'Length);
   begin
      for K in 0 .. CN'Length - 1 loop
         V (1 + K) := Byte (Character'Pos (CN (CN'First + K)));
      end loop;
      return W.Seq (W.Set_TLV (W.Seq (W.OID_V (CN_OID) & W.Wrap (16#13#, W.Raw (V)))));
   end CN_Name;

   function To_B (S : String) return Byte_Array is
      V : Byte_Array (1 .. S'Length);
   begin
      for K in 0 .. S'Length - 1 loop
         V (1 + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return V;
   end To_B;

   function GT (S : String) return W.Builder is (W.Wrap (16#18#, W.Raw (To_B (S))));

   --  A composite-signed CRL listing one revoked serial.
   function Build_CRL
     (SK, ES : Byte_Array; CN, TU, NU : String; Serial : Byte_Array)
      return Byte_Array
   is
      Rev : constant W.Builder :=
        W.Seq (W.Seq (W.Int_V (Serial) & W.UTCTime (TU)));
      TBS : constant W.Builder :=
        W.Seq (W.Int_V ((1 => 1)) & W.Seq (W.OID_V (Comp_OID)) & CN_Name (CN)
               & W.UTCTime (TU) & W.UTCTime (NU) & Rev);
      TBSb : constant Byte_Array := W.To_Bytes (TBS);
      Sig  : Byte_Array (1 .. CS.Composite_Sig_Len);
      Ok   : Boolean;
   begin
      CS.Sign (SK, ES, TBSb, Empty_Ctx, Zero_Rnd, Sig, Ok);
      return W.To_Bytes
        (W.Seq (W.Raw (TBSb) & W.Seq (W.OID_V (Comp_OID)) & W.Bits (Sig)));
   end Build_CRL;

   --  A composite-signed OCSP response (good/revoked) for one serial.
   function Build_OCSP
     (SK, ES : Byte_Array; CN : String; Serial : Byte_Array;
      Revoked_Status : Boolean; TU, NU : String) return Byte_Array
   is
      CStat : constant W.Builder :=
        (if Revoked_Status then W.Wrap (16#A1#, GT (TU))
         else W.Wrap (16#80#, W.Empty));
      CertID : constant W.Builder :=
        W.Seq (W.Seq (W.OID_V (SHA256_OID) & W.Raw ((16#05#, 16#00#)))
               & W.Oct (W.Raw ((1 .. 4 => 0)))
               & W.Oct (W.Raw ((1 .. 4 => 0)))
               & W.Int_V (Serial));
      Single : constant W.Builder :=
        W.Seq (CertID & CStat & GT (TU) & W.Explicit (16#A0#, GT (NU)));
      TBS  : constant W.Builder :=
        W.Seq (W.Explicit (16#A1#, CN_Name (CN)) & GT (TU) & W.Seq (Single));
      TBSb : constant Byte_Array := W.To_Bytes (TBS);
      Sig  : Byte_Array (1 .. CS.Composite_Sig_Len);
      Ok   : Boolean;
   begin
      CS.Sign (SK, ES, TBSb, Empty_Ctx, Zero_Rnd, Sig, Ok);
      declare
         Basic : constant Byte_Array := W.To_Bytes
           (W.Seq (W.Raw (TBSb) & W.Seq (W.OID_V (Comp_OID)) & W.Bits (Sig)));
      begin
         return W.To_Bytes
           (W.Seq (W.Wrap (16#0A#, W.Raw ((1 => 0)))
                   & W.Explicit (16#A0#,
                       W.Seq (W.OID_V (SPARK.Certificates.OID.OCSP_Basic)
                              & W.Oct (W.Raw (Basic))))));
      end;
   end Build_OCSP;

   procedure Do_Issue is
      Iss_Seed : constant Byte_Array := Hex_Of ("issuer-seed", 32);
      Iss_CN   : constant String := Opt ("issuer-cn");
      Sub_CN   : constant String := Opt ("subject-cn");
      NB       : constant String := Opt ("not-before", "250101000000Z");
      NA       : constant String := Opt ("not-after",  "350101000000Z");
      SAN      : constant String := Opt ("san", "");
      NC_P     : constant String := Opt ("nc-permit", "");
      NC_E     : constant String := Opt ("nc-exclude", "");
      Crl_U    : constant String := Opt ("crl-url", "");
      Ocsp_U   : constant String := Opt ("ocsp-url", "");
      Out_File : constant String := Opt ("out");
      Alg      : constant String := Opt ("alg", "composite");

      function Build_Spec return SPARK.Certificates.Issue.Cert_Spec is
         Spec : SPARK.Certificates.Issue.Cert_Spec;
      begin
         Spec.Is_CA := Has ("ca");
         if Has ("path-len") then
            declare
               V : Integer;
            begin
               V := Integer'Value (Opt ("path-len"));
               if V not in 0 .. 255 then raise Constraint_Error; end if;
               Spec.Path_Len_Present := True;
               Spec.Path_Len := V;
            exception
               when others =>
                  Put_Line ("error: --path-len must be 0..255"); raise Bad_Input;
            end;
         end if;
         Spec.Usage.Digital_Signature := Has ("digital-signature");
         Spec.Usage.Key_Cert_Sign     := Has ("key-cert-sign");
         Spec.Usage.CRL_Sign          := Has ("crl-sign");
         Spec.Has_Key_Usage := Spec.Usage.Digital_Signature or Spec.Usage.Key_Cert_Sign
                               or Spec.Usage.CRL_Sign;
         Spec.EKU.Server_Auth  := Has ("eku-server");
         Spec.EKU.Client_Auth  := Has ("eku-client");
         Spec.EKU.Code_Signing := Has ("eku-codesign");
         Spec.Has_EKU := Spec.EKU.Server_Auth or Spec.EKU.Client_Auth or Spec.EKU.Code_Signing;
         return Spec;
      end Build_Spec;

      function Get_Serial return Byte_Array is
      begin
         if Has ("random-serial") then
            return R : Byte_Array (1 .. 16) do
               SPARK.Certificates.Keys.Random_Serial (R);   --  CSPRNG, 128-bit
            end return;
         end if;
         declare
            S : constant Byte_Array :=
              (if Has ("serial") then Hex_Of ("serial", Opt ("serial")'Length / 2)
               else (1 => 16#2A#));
         begin
            if S'Length not in 1 .. 32 then
               Put_Line ("error: --serial must be 1..32 bytes of hex"); raise Bad_Input;
            end if;
            return S;
         end;
      end Get_Serial;

      procedure Save_Cert (Cert : W.Builder; Ok : Boolean) is
      begin
         if Ok and then W.Ok (Cert) then
            Save (Out_File, W.To_Bytes (Cert));
            Put_Line ("wrote " & Out_File);
         else
            Put_Line ("error: issuance overflowed the encoder"); raise Bad_Input;
         end if;
      end Save_Cert;

      --  Build a DN from --<prefix>-cn/-o/-ou/-c/-l/-st flags.
      function DN_Name (Prefix : String) return W.Builder is
         function F (S : String) return String is
            V : constant String := Opt (Prefix & "-" & S);
         begin
            if V'Length > SPARK.Certificates.Issue.Max_Name then
               Put_Line ("error: --" & Prefix & "-" & S & " too long");
               raise Bad_Input;
            end if;
            return V;
         end F;
      begin
         return SPARK.Certificates.Issue.Build_Name
           (CN => F ("cn"), O => F ("o"), OU => F ("ou"),
            C => F ("c"), L => F ("l"), ST => F ("st"));
      end DN_Name;

      procedure Issue_Composite is
         IssPK : Byte_Array (1 .. CS.Composite_PK_Len);
         IssSK : Byte_Array (1 .. CS.MLDSA_SK_Len);
         IssES : Byte_Array (1 .. CS.Ed_Seed_Len);
         Spec   : constant SPARK.Certificates.Issue.Cert_Spec := Build_Spec;
         Serial : constant Byte_Array := Get_Serial;
         Sub_Name : W.Builder;
         Sub_PK   : Byte_Array (1 .. CS.Composite_PK_Len);
         Cert : W.Builder;
         Ok   : Boolean;
      begin
         SPARK.Certificates.Keys.Gen (Iss_Seed, IssPK, IssSK, IssES);
         if Has ("subject-from-cert") then
            declare
               C    : constant Byte_Array := Load (Opt ("subject-from-cert"));
               Info : X.Cert_Info;
            begin
               X.Parse (C, Info);
               if Info.Status /= Parse_OK
                 or else Info.Pub_Key.Length /= CS.Composite_PK_Len
               then
                  Put_Line ("error: --subject-from-cert is not a composite cert");
                  raise Bad_Input;
               end if;
               Sub_PK := C (Info.Pub_Key.First .. Info.Pub_Key.First + Info.Pub_Key.Length - 1);
               Sub_Name := W.Raw (C (Info.Subject.First
                                     .. Info.Subject.First + Info.Subject.Length - 1));
            end;
         else
            if Sub_CN'Length not in 1 .. SPARK.Certificates.Issue.Max_Name then
               Put_Line ("error: --subject-cn required"); raise Bad_Input;
            end if;
            Sub_Name := DN_Name ("subject");
            if Has ("subject-pubkey") then
               Sub_PK := Hex_Of ("subject-pubkey", CS.Composite_PK_Len);
            else
               declare
                  Sd  : constant Byte_Array := Hex_Of ("subject-seed", 32);
                  SK2 : Byte_Array (1 .. CS.MLDSA_SK_Len);
                  ES2 : Byte_Array (1 .. CS.Ed_Seed_Len);
               begin
                  SPARK.Certificates.Keys.Gen (Sd, Sub_PK, SK2, ES2);
               end;
            end if;
         end if;
         SPARK.Certificates.Issue.Issue_With_Names
           (IssSK, IssES, DN_Name ("issuer"), Sub_Name, Sub_PK, Serial, NB, NA, Spec, SAN,
            NC_Permit => NC_P, NC_Exclude => NC_E,
            CRL_URL => Crl_U, OCSP_URL => Ocsp_U, Cert => Cert, Ok => Ok);
         Save_Cert (Cert, Ok);
      end Issue_Composite;

      procedure Issue_Pure (V : MI.Variant) is
         IssPK  : Byte_Array (1 .. MI.Pub_Key_Length (V));
         IssSK  : Byte_Array (1 .. MI.Secret_Key_Length (V));
         Sub_PK : Byte_Array (1 .. MI.Pub_Key_Length (V));
         Spec   : constant SPARK.Certificates.Issue.Cert_Spec := Build_Spec;
         Serial : constant Byte_Array := Get_Serial;
         Cert : W.Builder;
         Ok   : Boolean;
      begin
         if Sub_CN'Length not in 1 .. SPARK.Certificates.Issue.Max_Name then
            Put_Line ("error: --subject-cn required"); raise Bad_Input;
         end if;
         MI.Gen (V, Iss_Seed, IssPK, IssSK);
         if Has ("subject-pubkey") then
            Sub_PK := Hex_Of ("subject-pubkey", MI.Pub_Key_Length (V));
         else
            declare
               Sd  : constant Byte_Array := Hex_Of ("subject-seed", 32);
               SK2 : Byte_Array (1 .. MI.Secret_Key_Length (V));
            begin
               MI.Gen (V, Sd, Sub_PK, SK2);
            end;
         end if;
         MI.Issue (V, IssSK, Iss_CN, CN_Name (Sub_CN), Sub_PK, Serial, NB, NA, Spec, SAN,
                   NC_Permit => NC_P, NC_Exclude => NC_E, Cert => Cert, Ok => Ok);
         Save_Cert (Cert, Ok);
      end Issue_Pure;

   begin
      if Iss_CN'Length not in 1 .. SPARK.Certificates.Issue.Max_Name
        or else SAN'Length > SPARK.Certificates.Issue.Max_DNS
        or else NC_P'Length > SPARK.Certificates.Issue.Max_DNS
        or else NC_E'Length > SPARK.Certificates.Issue.Max_DNS
        or else Crl_U'Length > SPARK.Certificates.Issue.Max_URL
        or else Ocsp_U'Length > SPARK.Certificates.Issue.Max_URL
        or else NB'Length /= 13 or else NA'Length /= 13 or else Out_File = ""
      then
         Put_Line ("error: bad/missing --issuer-cn / --not-before / --not-after / --out");
         raise Bad_Input;
      end if;
      if Alg = "composite" then
         Issue_Composite;
      elsif Alg = "ml-dsa-44" then
         Issue_Pure (MI.V44);
      elsif Alg = "ml-dsa-65" then
         Issue_Pure (MI.V65);
      elsif Alg = "ml-dsa-87" then
         Issue_Pure (MI.V87);
      else
         Put_Line ("error: --alg must be composite | ml-dsa-44 | ml-dsa-65 | ml-dsa-87");
         raise Bad_Input;
      end if;
   end Do_Issue;

   procedure Do_Pubkey is
      Seed : constant Byte_Array := Hex_Of ("seed", 32);
      PK   : Byte_Array (1 .. CS.Composite_PK_Len);
      SK   : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES   : Byte_Array (1 .. CS.Ed_Seed_Len);
      Hexd : constant String := "0123456789abcdef";
      Line : String (1 .. PK'Length * 2);
      P    : Natural := 0;
   begin
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, ES);
      for B of PK loop
         Line (P + 1) := Hexd (Natural (B) / 16 + 1);
         Line (P + 2) := Hexd (Natural (B) mod 16 + 1);
         P := P + 2;
      end loop;
      Put_Line (Line);
   end Do_Pubkey;

   procedure Do_Mutate is
      Cert : constant Byte_Array := Load (Argument (2));
      Op   : constant String := Argument (4);
      R    : Byte_Array (1 .. Cert'Length);
   begin
      if Op = "flip-sig" then
         R := Cert_Mutate.Flip (Cert, Cert_Mutate.Signature);
      elsif Op = "flip-key" then
         R := Cert_Mutate.Flip (Cert, Cert_Mutate.Public_Key);
      elsif Op = "flip-issuer" then
         R := Cert_Mutate.Flip (Cert, Cert_Mutate.Issuer_Name);
      elsif Op = "flip-subject" then
         R := Cert_Mutate.Flip (Cert, Cert_Mutate.Subject_Name);
      elsif Op = "flip-serial" then
         R := Cert_Mutate.Flip (Cert, Cert_Mutate.TBS_Serial);
      elsif Op = "expire" and then Argument_Count = 5 and then Argument (5)'Length = 13 then
         R := Cert_Mutate.Set_Not_After (Cert, Argument (5));
      elsif Op = "not-yet" and then Argument_Count = 5 and then Argument (5)'Length = 13 then
         R := Cert_Mutate.Set_Not_Before (Cert, Argument (5));
      else
         raise Bad_Input;
      end if;
      Save (Argument (3), R);
      Put_Line ("wrote " & Argument (3) & " (" & Op & ")");
   end Do_Mutate;

   procedure Do_Verify is
      N     : constant Positive := Argument_Count - 2;
      Now   : constant SPARK.Certificates.Chain.Time_String := Argument (2);
      Certs : SPARK.Certificates.Chain.Chain_Array (1 .. N);
   begin
      for I in 1 .. N loop
         declare
            C : constant Byte_Array := Load (Argument (2 + I));
         begin
            if C'Length not in 1 .. SPARK.Certificates.Chain.Max_Cert then
               Put_Line ("error: " & Argument (2 + I) & " too large");
               raise Bad_Input;
            end if;
            Certs (I) := SPARK.Certificates.Chain.To_Cert (C);
         end;
      end loop;
      Put_Line ("Verify_Chain => "
                & Verify_Status'Image (SPARK.Certificates.Chain.Verify_Chain (Certs, Now)));
   end Do_Verify;

   procedure Do_Crl is
      Crl : constant Byte_Array := Load (Argument (2));
      Iss : constant Byte_Array := Load (Argument (3));
   begin
      if not Is_Hex (Argument (4)) or else Argument (5)'Length /= 13
        or else Crl'Length not in 1 .. Max_Object
        or else Iss'Length not in 1 .. Max_Object
      then
         Put_Line ("usage: certtool crl <crl.der> <issuer.der> <serial-hex> <YYMMDDHHMMSSZ>");
         raise Bad_Input;
      end if;
      declare
         Ser : constant Byte_Array := From_Hex (Argument (4));
         Now : constant RV.Time_String := Argument (5);
      begin
         if Ser'Length not in 1 .. Max_Object then raise Bad_Input; end if;
         Put_Line ("CRL.Check => "
                   & Verify_Status'Image (RV.Check (Crl, Iss, Ser, Now)));
      end;
   end Do_Crl;

   procedure Do_Ocsp is
      Resp : constant Byte_Array := Load (Argument (2));
      Resp_Buf : constant Byte_Array := Load (Argument (3));   --  responder cert
   begin
      if not Is_Hex (Argument (4)) or else Argument (5)'Length /= 15
        or else Resp'Length not in 1 .. Max_Object
        or else Resp_Buf'Length not in 1 .. Max_Object
      then
         Put_Line ("usage: certtool ocsp <resp.der> <responder.der> <serial-hex> <YYYYMMDDHHMMSSZ>");
         raise Bad_Input;
      end if;
      declare
         Ser : constant Byte_Array := From_Hex (Argument (4));
         Now : constant OC.Gen_Time_String := Argument (5);
      begin
         if Ser'Length not in 1 .. Max_Object then raise Bad_Input; end if;
         Put_Line ("OCSP.Check => "
                   & Verify_Status'Image (OC.Check (Resp, Resp_Buf, Ser, Now)));
      end;
   end Do_Ocsp;

   procedure Do_Policy is
      First_Flag : Natural := Argument_Count + 1;
   begin
      for I in 2 .. Argument_Count loop
         if Argument (I)'Length >= 2
           and then Argument (I) (Argument (I)'First .. Argument (I)'First + 1) = "--"
         then
            First_Flag := I;
            exit;
         end if;
      end loop;
      declare
         N : constant Integer := First_Flag - 2;   --  leading cert-file args
      begin
         if N < 1 then
            Put_Line ("usage: certtool policy <leaf.der> [int.der ...] <root.der>"
                      & " [--require-explicit] [--policy <oid-hex>]");
            raise Bad_Input;
         end if;
         declare
            Certs : SPARK.Certificates.Chain.Chain_Array (1 .. N);
            User  : PT.User_Policy_Set;
         begin
            for I in 1 .. N loop
               declare
                  C : constant Byte_Array := Load (Argument (1 + I));
               begin
                  if C'Length not in 1 .. SPARK.Certificates.Chain.Max_Cert then
                     raise Bad_Input;
                  end if;
                  Certs (I) := SPARK.Certificates.Chain.To_Cert (C);
               end;
            end loop;
            if Has ("policy") and then Is_Hex (Opt ("policy")) then
               User.Count := 1;
               User.Items (1) := PT.To_OID (From_Hex (Opt ("policy")));
            end if;
            Put_Line ("Policy_Tree.Validate => "
                      & Verify_Status'Image
                          (PT.Validate (Certs, User,
                                        Require_Explicit => Has ("require-explicit"))));
         end;
      end;
   end Do_Policy;

   procedure Do_Gen_Crl is
      Seed  : constant Byte_Array := Hex_Of ("issuer-seed", 32);
      CN    : constant String := Opt ("issuer-cn", "PQC Root CA");
      TU    : constant String := Opt ("this", "260101000000Z");
      NU    : constant String := Opt ("next", "350101000000Z");
      Out_F : constant String := Opt ("out");
      Serial : constant Byte_Array :=
        (if Has ("serial") and then Is_Hex (Opt ("serial"))
         then From_Hex (Opt ("serial")) else (1 => 16#2A#));
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
   begin
      if Out_F = "" or else CN'Length = 0 then raise Bad_Input; end if;
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, ES);
      Save (Out_F, Build_CRL (SK, ES, CN, TU, NU, Serial));
      Put_Line ("wrote " & Out_F & " (CRL signed by " & CN & ")");
   end Do_Gen_Crl;

   procedure Do_Gen_Ocsp is
      Seed  : constant Byte_Array := Hex_Of ("issuer-seed", 32);
      CN    : constant String := Opt ("issuer-cn", "PQC Root CA");
      TU    : constant String := Opt ("this", "20260101000000Z");
      NU    : constant String := Opt ("next", "20350101000000Z");
      Out_F : constant String := Opt ("out");
      Status : constant String := Opt ("status", "good");
      Serial : constant Byte_Array :=
        (if Has ("serial") and then Is_Hex (Opt ("serial"))
         then From_Hex (Opt ("serial")) else (1 => 16#2A#));
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
   begin
      if Out_F = "" or else CN'Length = 0 then raise Bad_Input; end if;
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, ES);
      Save (Out_F,
            Build_OCSP (SK, ES, CN, Serial, Revoked_Status => (Status = "revoked"),
                        TU => TU, NU => NU));
      Put_Line ("wrote " & Out_F & " (OCSP " & Status & " for " & CN & ")");
   end Do_Gen_Ocsp;

   --  Path discovery: assemble + verify leaf -> intermediates -> trusted anchor
   --  from an unordered pool of --inter/--anchor certificates.
   procedure Do_Path is
      Leaf : constant Byte_Array := Load (Argument (3));
      Inters, Anchors : PTH.Cert_Store := PTH.Empty_Store;
      B : Boolean;
   begin
      if Argument (2)'Length /= 13
        or else Leaf'Length not in 1 .. SPARK.Certificates.Chain.Max_Cert
      then
         Put_Line ("usage: certtool path <YYMMDDHHMMSSZ> <leaf.der>"
                   & " [--inter <der>]... [--anchor <der>]...");
         raise Bad_Input;
      end if;
      for K in 4 .. Argument_Count - 1 loop
         if Argument (K) = "--anchor" or else Argument (K) = "--inter" then
            declare
               C : constant Byte_Array := Load (Argument (K + 1));
            begin
               if C'Length in 1 .. SPARK.Certificates.Chain.Max_Cert then
                  if Argument (K) = "--anchor" then
                     PTH.Add (Anchors, C, B);
                  else
                     PTH.Add (Inters, C, B);
                  end if;
               end if;
            end;
         end if;
      end loop;
      Put_Line ("Verify_To_Anchor => "
                & Verify_Status'Image
                    (PTH.Verify_To_Anchor (Leaf, Inters, Anchors, Argument (2))));
   end Do_Path;

   --  Issued-certificate database (file-backed) commands.
   procedure Do_DB_Add is
      Cert : constant Byte_Array := Load (Argument (3));
      Ok : Boolean;
   begin
      if Cert'Length not in 1 .. Max_Object then raise Bad_Input; end if;
      CDS.Record_Issued (Argument (2), Cert, Ok);
      if Ok then
         Put_Line ("recorded in " & Argument (2));
      else
         Put_Line ("error: not recorded (duplicate serial or IO error)");
         raise Bad_Input;
      end if;
   end Do_DB_Add;

   procedure Do_DB_Revoke is
      Reason : Natural := 0;
   begin
      if not Is_Hex (Argument (3)) or else Argument (4)'Length /= 13 then
         Put_Line ("usage: certtool db-revoke <db-dir> <serial-hex> <YYMMDDHHMMSSZ> [reason]");
         raise Bad_Input;
      end if;
      if Argument_Count >= 5 then
         Reason := Natural'Value (Argument (5));
         if Reason > 255 then raise Bad_Input; end if;
      end if;
      declare
         Ser : constant Byte_Array := From_Hex (Argument (3));
         Ok  : Boolean;
      begin
         if Ser'Length not in 1 .. 32 then raise Bad_Input; end if;
         CDS.Mark_Revoked (Argument (2), CDB.Make_Serial (Ser), Argument (4), Reason, Ok);
         if Ok then
            Put_Line ("revoked serial " & Argument (3));
         else
            Put_Line ("error: serial not found in the database");
            raise Bad_Input;
         end if;
      end;
   end Do_DB_Revoke;

   procedure Do_DB_List is
      D  : CDB.DB;
      Ok : Boolean;
   begin
      CDS.Open (Argument (2), D, Ok);
      if not Ok then
         Put_Line ("error: cannot open database " & Argument (2)); raise Bad_Input;
      end if;
      Put_Line (D.Count'Image & " certificate(s):");
      for I in 1 .. D.Count loop
         declare
            R : CDB.Cert_Record renames D.Records (I);
         begin
            Put_Line
              ("  " & Hex_Str (R.Serial.Data (1 .. R.Serial.Len))
               & "  " & (if R.Status = CDB.Revoked then "REVOKED" else "active ")
               & "  " & R.Not_Before & ".." & R.Not_After
               & "  CN=" & R.CN.Data (1 .. R.CN.Len));
         end;
      end loop;
   end Do_DB_List;

   --  Generate one composite-signed CRL covering every revoked entry in the DB.
   procedure Do_DB_Gen_CRL is
      Seed  : constant Byte_Array := Hex_Of ("issuer-seed", 32);
      CN    : constant String := Opt ("issuer-cn", "PQC Root CA");
      TU    : constant String := Opt ("this", "260101000000Z");
      NU    : constant String := Opt ("next", "350101000000Z");
      Out_F : constant String := Opt ("out");
      D     : CDB.DB;
      Ok    : Boolean;
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      Rev : W.Builder := W.Empty;
      N   : Natural := 0;
   begin
      if Out_F = "" then raise Bad_Input; end if;
      CDS.Open (Argument (2), D, Ok);
      if not Ok then
         Put_Line ("error: cannot open database " & Argument (2)); raise Bad_Input;
      end if;
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, ES);
      for I in 1 .. D.Count loop
         if D.Records (I).Status = CDB.Revoked then
            declare
               RC      : constant Natural := D.Records (I).Reason;
               Entry_B : W.Builder :=
                 W.Int_V (D.Records (I).Serial.Data (1 .. D.Records (I).Serial.Len))
                 & W.UTCTime (D.Records (I).Revoked_At);
            begin
               --  crlEntryExtensions: CRLReason (2.5.29.21) carrying the recorded
               --  CRL reason code as an ENUMERATED (0x0A), when one was given.
               if RC in 1 .. 255 then
                  Entry_B := Entry_B
                    & W.Seq (W.Seq (W.OID_V (SPARK.Certificates.OID.CRL_Reason)
                                    & W.Oct (W.Wrap (16#0A#,
                                               W.Raw ((1 => Byte (RC)))))));
               end if;
               Rev := Rev & W.Seq (Entry_B);
               N := N + 1;
            end;
         end if;
      end loop;
      declare
         CRL_No : constant Natural := CDS.Next_CRL_Number (Argument (2));
         --  crlExtensions [0] { crlNumber }  (monotonic per CA).
         CRL_Ext : constant W.Builder :=
           W.Explicit (16#A0#,
             W.Seq (W.Seq (W.OID_V (SPARK.Certificates.OID.CRL_Number)
                           & W.Oct (W.Int_V (Int_Octets (CRL_No))))));
         TBS : constant W.Builder :=
           W.Seq (W.Int_V ((1 => 1)) & W.Seq (W.OID_V (Comp_OID)) & CN_Name (CN)
                  & W.UTCTime (TU) & W.UTCTime (NU) & W.Seq (Rev) & CRL_Ext);
         TBSb : constant Byte_Array := W.To_Bytes (TBS);
         Sig  : Byte_Array (1 .. CS.Composite_Sig_Len);
         Sok  : Boolean;
      begin
         CS.Sign (SK, ES, TBSb, Empty_Ctx, Zero_Rnd, Sig, Sok);
         Save (Out_F,
               W.To_Bytes (W.Seq (W.Raw (TBSb) & W.Seq (W.OID_V (Comp_OID)) & W.Bits (Sig))));
         Put_Line ("wrote " & Out_F & " (" & N'Image & " revoked,  crlNumber"
                   & CRL_No'Image & ")");
      end;
   end Do_DB_Gen_CRL;

   --  Build a minimal DER OCSPRequest for a serial (to POST at an OCSP server).
   procedure Do_Gen_OCSP_Req is
      Serial : constant Byte_Array :=
        (if Has ("serial") and then Is_Hex (Opt ("serial"))
         then From_Hex (Opt ("serial")) else (1 => 16#2A#));
      Out_F : constant String := Opt ("out");
      CertID : constant W.Builder :=
        W.Seq (W.Seq (W.OID_V (SHA256_OID) & W.Raw ((16#05#, 16#00#)))
               & W.Oct (W.Raw ((1 .. 4 => 0))) & W.Oct (W.Raw ((1 .. 4 => 0)))
               & W.Int_V (Serial));
      Req_List : constant W.Builder := W.Seq (W.Seq (CertID));
      --  Optional nonce (RFC 8954): requestExtensions [2] { ocsp-nonce }.
      Exts : constant W.Builder :=
        (if Has ("nonce") and then Is_Hex (Opt ("nonce"))
         then W.Explicit (16#A2#,
                W.Seq (W.Seq (W.OID_V (SPARK.Certificates.OID.OCSP_Nonce)
                              & W.Oct (W.Oct (W.Raw (From_Hex (Opt ("nonce"))))))))
         else W.Empty);
   begin
      if Out_F = "" then raise Bad_Input; end if;
      --  OCSPRequest = SEQ{ tbsRequest = SEQ{ requestList [, requestExtensions] } }
      Save (Out_F, W.To_Bytes (W.Seq (W.Seq (Req_List & Exts))));
      Put_Line ("wrote " & Out_F & " (OCSPRequest)");
   end Do_Gen_OCSP_Req;

   --  Tamper-evident audit log:  audit-add <dir> <time> <event> <subject>
   procedure Do_Audit_Add is
      Ok : Boolean;
   begin
      SPARK.Certificates.Audit.Store.Append
        (Argument (2), Argument (3), Argument (4), Argument (5), Ok);
      if Ok then
         Put_Line ("audit: appended");
      else
         Put_Line ("audit: append failed (broken chain or IO error)");
         Set_Exit_Status (Failure);
      end if;
   end Do_Audit_Add;

   procedure Do_Audit_Verify is
      Good  : Boolean;
      Bad   : Natural;
      Count : Natural;
   begin
      SPARK.Certificates.Audit.Store.Verify (Argument (2), Good, Bad, Count);
      if Good then
         Put_Line ("audit: OK (" & Count'Image & " records, chain intact)");
      else
         Put_Line ("audit: TAMPERED at line" & Bad'Image);
         Set_Exit_Status (Failure);
      end if;
   end Do_Audit_Verify;

   --  RFC 3161:  tsa-req --imprint <128hex> [--nonce <hex>] --out <file>
   procedure Do_TSA_Req is
      Imprint : constant Byte_Array := Hex_Of ("imprint", 64);
      Out_F   : constant String := Opt ("out");
      MI : constant W.Builder :=
        W.Seq (W.Seq (W.OID_V (SHA512_OID) & W.Raw ((16#05#, 16#00#)))
               & W.Oct (W.Raw (Imprint)));
      Nonce_B : constant W.Builder :=
        (if Has ("nonce") and then Is_Hex (Opt ("nonce"))
         then W.Int_V (From_Hex (Opt ("nonce"))) else W.Empty);
   begin
      if Out_F = "" then raise Bad_Input; end if;
      Save (Out_F,
            W.To_Bytes (W.Seq (W.Int_V ((1 => 1)) & MI & Nonce_B & W.Bool (True))));
      Put_Line ("wrote " & Out_F & " (TimeStampReq)");
   end Do_TSA_Req;

   --  tsa-reply <req.tsq> <signer-cert.der> --seed <64hex> --time <15>
   --                                        [--serial <hex>] --out <file>
   procedure Do_TSA_Reply is
      Req  : constant Byte_Array := Load (Argument (2));
      Cert : constant Byte_Array := Load (Argument (3));
      Seed : constant Byte_Array := Hex_Of ("seed", 32);
      TSerial : constant Byte_Array :=
        (if Has ("serial") and then Is_Hex (Opt ("serial"))
         then From_Hex (Opt ("serial")) else (1 => 16#01#));
      GT    : constant String := Opt ("time");
      Out_F : constant String := Opt ("out");
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      Ci : X.Cert_Info;
      Hash_OID  : Byte_Array (1 .. 32);  Hash_Len  : Natural;
      Imp       : Byte_Array (1 .. 64);  Imp_Len   : Natural;
      Nonce     : Byte_Array (1 .. 32);  Nonce_Len : Natural;
      Has_N     : Boolean;
      ROk, BOk  : Boolean;
      Resp      : W.Builder;
   begin
      if Req'Length not in 1 .. Max_Object or else Cert'Length not in 1 .. Max_Object
        or else GT'Length /= 15
      then
         raise Bad_Input;
      end if;
      X.Parse (Cert, Ci);
      if Ci.Status /= Parse_OK then
         Put_Line ("tsa-reply: bad signer cert"); raise Bad_Input;
      end if;
      SPARK.Certificates.TSA.Request_Imprint
        (Req, Hash_OID, Hash_Len, Imp, Imp_Len, Nonce, Nonce_Len, Has_N, ROk);
      if not ROk then
         Put_Line ("tsa-reply: bad TimeStampReq"); raise Bad_Input;
      end if;
      SPARK.Certificates.Keys.Gen (Seed, PK, SK, ES);
      declare
         Iss : constant Byte_Array (1 .. Ci.Issuer.Length) :=
           Cert (Ci.Issuer.First .. Ci.Issuer.First + Ci.Issuer.Length - 1);
         Ser : constant Byte_Array (1 .. Ci.Serial.Length) :=
           Cert (Ci.Serial.First .. Ci.Serial.First + Ci.Serial.Length - 1);
      begin
         SPARK.Certificates.TSA.Build_Response
           (SK, ES, Iss, Ser, Cert, True,
            Hash_OID (1 .. Hash_Len), Imp (1 .. Imp_Len), TSerial, GT,
            Nonce (1 .. Nonce_Len), Has_N, Resp, BOk);
         if BOk and then W.Ok (Resp) and then Out_F /= "" then
            Save (Out_F, W.To_Bytes (Resp));
            Put_Line ("wrote " & Out_F & " (TimeStampResp)");
         else
            Put_Line ("tsa-reply: failed"); Set_Exit_Status (Failure);
         end if;
      end;
   end Do_TSA_Reply;

   procedure Usage is
   begin
      Put_Line ("usage: certtool view|pubkey|issue|mutate|verify"
                & "|gen-crl|crl|gen-ocsp|ocsp|policy|tsa-req|tsa-reply"
                & "|audit-add|audit-verify ...  (see source header)");
   end Usage;

begin
   if Argument_Count < 1 then
      Usage; Set_Exit_Status (Failure); return;
   end if;

   if Argument (1) = "view" and then Argument_Count = 2 then
      Put (Cert_View.Describe (Load (Argument (2))));
   elsif Argument (1) = "pubkey" then
      Do_Pubkey;
   elsif Argument (1) = "issue" then
      Do_Issue;
   elsif Argument (1) = "mutate" and then Argument_Count >= 4 then
      Do_Mutate;
   elsif Argument (1) = "verify" and then Argument_Count >= 3
     and then Argument (2)'Length = 13
   then
      Do_Verify;
   elsif Argument (1) = "gen-crl" then
      Do_Gen_Crl;
   elsif Argument (1) = "crl" and then Argument_Count = 5 then
      Do_Crl;
   elsif Argument (1) = "gen-ocsp" then
      Do_Gen_Ocsp;
   elsif Argument (1) = "ocsp" and then Argument_Count = 5 then
      Do_Ocsp;
   elsif Argument (1) = "policy" and then Argument_Count >= 2 then
      Do_Policy;
   elsif Argument (1) = "path" and then Argument_Count >= 3
     and then Argument (2)'Length = 13
   then
      Do_Path;
   elsif Argument (1) = "db-add" and then Argument_Count = 3 then
      Do_DB_Add;
   elsif Argument (1) = "db-revoke" and then Argument_Count >= 4 then
      Do_DB_Revoke;
   elsif Argument (1) = "db-list" and then Argument_Count = 2 then
      Do_DB_List;
   elsif Argument (1) = "db-gen-crl" and then Argument_Count >= 2 then
      Do_DB_Gen_CRL;
   elsif Argument (1) = "gen-ocsp-req" then
      Do_Gen_OCSP_Req;
   elsif Argument (1) = "tsa-req" then
      Do_TSA_Req;
   elsif Argument (1) = "tsa-reply" and then Argument_Count >= 3 then
      Do_TSA_Reply;
   elsif Argument (1) = "audit-add" and then Argument_Count = 5 then
      Do_Audit_Add;
   elsif Argument (1) = "audit-verify" and then Argument_Count = 2 then
      Do_Audit_Verify;
   else
      Usage; Set_Exit_Status (Failure);
   end if;
exception
   when Bad_Input =>
      Set_Exit_Status (Failure);
end Certtool;

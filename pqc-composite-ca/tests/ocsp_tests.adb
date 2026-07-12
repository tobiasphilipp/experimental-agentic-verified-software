with Certificates_Test_Support; use Certificates_Test_Support;
--  OCSP (RFC 6960) response verification: build a real composite-signed
--  BasicOCSPResponse via Writer + Composite_Sig.Sign, then verify it with
--  SPARK.Certificates.OCSP.Check.

with Interfaces; use type Interfaces.Unsigned_8;
with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
use type SPARK.Certificates.Byte_Array;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.OID;
with SPARK.Certificates.OCSP;

package body OCSP_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;
   package OC renames SPARK.Certificates.OCSP;

   Empty_Ctx : constant Byte_Array (1 .. 0)  := (others => 0);
   Zero_Rnd  : constant Byte_Array (1 .. 32) := (others => 0);
   CN_OID    : constant Byte_Array := (16#55#, 16#04#, 16#03#);
   SHA256_OID : constant Byte_Array :=
     (16#60#, 16#86#, 16#48#, 16#01#, 16#65#, 16#03#, 16#04#, 16#02#, 16#01#);
   Comp_OID  : Byte_Array renames OID.Composite_MLDSA65_Ed25519;

   PU       : constant String := "20260101000000Z";
   TU       : constant String := "20260101000000Z";
   NU       : constant String := "20270101000000Z";
   Now_OK   : constant OC.Gen_Time_String := "20260601000000Z";
   Now_Late : constant OC.Gen_Time_String := "20280101000000Z";

   CA_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, CRL_Sign => True, others => False),
      others => <>);

   type Status_Kind is (Good, Revoked_S, Unknown_S);

   function Str (S : String) return Byte_Array is
      V : Byte_Array (1 .. S'Length);
   begin
      for K in 0 .. S'Length - 1 loop
         V (1 + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return V;
   end Str;

   function PS (S : String) return Builder is (Wrap (16#13#, Raw (Str (S))));
   function CN_Name (CN : String) return Builder is
     (Seq (Set_TLV (Seq (OID_V (CN_OID) & PS (CN)))));
   function GT (S : String) return Builder is (Wrap (16#18#, Raw (Str (S))));

   function CertID (Serial : Byte_Array) return Builder is
     (Seq (Seq (OID_V (SHA256_OID) & Raw ((16#05#, 16#00#)))
           & Oct (Raw ((1 .. 4 => 0)))
           & Oct (Raw ((1 .. 4 => 0)))
           & Int_V (Serial)));

   function Status_B (K : Status_Kind) return Builder is
     (case K is
        when Good      => Wrap (16#80#, Empty),
        when Revoked_S => Wrap (16#A1#, GT (TU)),
        when Unknown_S => Wrap (16#82#, Empty));

   --  Build a signed OCSPResponse with one SingleResponse for Serial.
   function Build_OCSP
     (SK, ES : Byte_Array; CN : String; Serial : Byte_Array;
      K : Status_Kind; This_U, Next_U : String) return Byte_Array
   is
      Single : constant Builder :=
        Seq (CertID (Serial) & Status_B (K) & GT (This_U)
             & Explicit (16#A0#, GT (Next_U)));
      TBS  : constant Builder :=
        Seq (Explicit (16#A1#, CN_Name (CN)) & GT (PU) & Seq (Single));
      TBSb : constant Byte_Array := To_Bytes (TBS);
      Sig  : Byte_Array (1 .. CS.Composite_Sig_Len);
      Ok   : Boolean;
   begin
      CS.Sign (SK, ES, TBSb, Empty_Ctx, Zero_Rnd, Sig, Ok);
      declare
         Basic : constant Byte_Array :=
           To_Bytes (Seq (Raw (TBSb) & Seq (OID_V (Comp_OID)) & Bits (Sig)));
         Resp_Bytes : constant Builder :=
           Seq (OID_V (OID.OCSP_Basic) & Oct (Raw (Basic)));
      begin
         return To_Bytes
           (Seq (Wrap (16#0A#, Raw ((1 => 0)))           --  responseStatus = 0
                 & Explicit (16#A0#, Resp_Bytes)));
      end;
   end Build_OCSP;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_OCSP (T : in out Fixture) is
      pragma Unreferenced (T);
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      CA_B : Builder;
      Ok : Boolean;
      Target : constant Byte_Array := (1 => 16#2A#);
      Other  : constant Byte_Array := (1 => 16#99#);
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#11#), PK, SK, ES);
      I.Self_Sign (SK, ES, "Root CA", PK, "260101000000Z", "300101000000Z",
                   CA_Spec, CA_B, Ok);
      Assert (Ok, "responder CA self-signed");

      declare
         CA   : constant Byte_Array := To_Bytes (CA_B);
         Good_R : constant Byte_Array := Build_OCSP (SK, ES, "Root CA", Target, Good, TU, NU);
         Revd_R : constant Byte_Array := Build_OCSP (SK, ES, "Root CA", Target, Revoked_S, TU, NU);
         Unkn_R : constant Byte_Array := Build_OCSP (SK, ES, "Root CA", Target, Unknown_S, TU, NU);
         Bad    : Byte_Array := Good_R;
      begin
         Assert (OC.Check (Good_R, CA, Target, Now_OK) = Valid,
                 "good status => Valid");
         Assert (OC.Check (Revd_R, CA, Target, Now_OK) = Revoked,
                 "revoked status => Revoked");
         Assert (OC.Check (Unkn_R, CA, Target, Now_OK) = Cert_Status_Unknown,
                 "unknown status => Cert_Status_Unknown");
         Assert (OC.Check (Good_R, CA, Other, Now_OK) = Cert_Status_Unknown,
                 "no SingleResponse for the serial => Cert_Status_Unknown");
         Assert (OC.Check (Good_R, CA, Target, Now_Late) = Expired,
                 "after nextUpdate => Expired");
         Bad (Bad'Last) := Bad (Bad'Last) xor 16#FF#;
         Assert (OC.Check (Bad, CA, Target, Now_OK) = Bad_Signature,
                 "tampered response => Bad_Signature");
      end;
   end Test_OCSP;

   procedure Test_Request_Serial (T : in out Fixture) is
      pragma Unreferenced (T);
      Reqq : constant Byte_Array :=
        To_Bytes (Seq (Seq (Seq (Seq (CertID ((16#10#, 16#01#)))))));
      Ser  : Byte_Array (1 .. 32);
      SLen : Natural;
      Ok   : Boolean;
   begin
      OC.Request_Serial (Reqq, Ser, SLen, Ok);
      Assert (Ok and then SLen = 2, "OCSP request serial extracted");
      Assert (Ser (1) = 16#10# and then Ser (2) = 16#01#, "serial octets correct");
   end Test_Request_Serial;

   procedure Test_Build_Response (T : in out Fixture) is
      pragma Unreferenced (T);
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      CA_B : Builder;
      Resp : Builder;
      Ok : Boolean;
      Target : constant Byte_Array := (16#10#, 16#01#);
      This_U : constant OC.Gen_Time_String := "20260101000000Z";
      Next_U : constant OC.Gen_Time_String := "20350101000000Z";
      Rev_At : constant OC.Gen_Time_String := "20300101000000Z";
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#11#), PK, SK, ES);
      I.Self_Sign (SK, ES, "Root CA", PK, "260101000000Z", "350101000000Z",
                   CA_Spec, CA_B, Ok);
      declare
         CA : constant Byte_Array := To_Bytes (CA_B);
      begin
         OC.Build_Response (SK, ES, "Root CA", Target, True,
                            This_U, Next_U, Rev_At, Empty_Ctx, False, Resp, Ok);
         Assert (Ok, "revoked response built");
         Assert (OC.Check (To_Bytes (Resp), CA, Target, Now_OK) = Revoked,
                 "built revoked response verifies as Revoked");
         OC.Build_Response (SK, ES, "Root CA", Target, False,
                            This_U, Next_U, Rev_At, Empty_Ctx, False, Resp, Ok);
         Assert (Ok, "good response built");
         Assert (OC.Check (To_Bytes (Resp), CA, Target, Now_OK) = Valid,
                 "built good response verifies as Valid");
      end;
   end Test_Build_Response;

   procedure Test_Nonce (T : in out Fixture) is
      pragma Unreferenced (T);
      N_Bytes : constant Byte_Array :=
        (16#DE#, 16#AD#, 16#BE#, 16#EF#, 16#11#, 16#22#, 16#33#, 16#44#);
      Nonce_Ext : constant Builder :=
        Seq (OID_V (OID.OCSP_Nonce) & Oct (Oct (Raw (N_Bytes))));
      Tbs : constant Builder :=
        Seq (Seq (Seq (CertID ((16#10#, 16#01#))))
             & Explicit (16#A2#, Seq (Nonce_Ext)));
      Reqq : constant Byte_Array := To_Bytes (Seq (Tbs));
      NBuf : Byte_Array (1 .. 128);
      NLen : Natural;
      Has  : Boolean;
      Ser  : Byte_Array (1 .. 32);
      SLen : Natural;
      Sok  : Boolean;
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      CA_B, Resp : Builder;
      Ok : Boolean;
   begin
      OC.Request_Nonce (Reqq, NBuf, NLen, Has);
      Assert (Has and then NLen = 8, "nonce extracted from request");
      Assert (NBuf (1 .. 8) = N_Bytes, "nonce octets match");
      OC.Request_Serial (Reqq, Ser, SLen, Sok);
      Assert (Sok and then SLen = 2, "serial still parses with nonce present");

      --  A response that echoes the nonce still verifies.
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#11#), PK, SK, ES);
      I.Self_Sign (SK, ES, "Root CA", PK, "260101000000Z", "350101000000Z",
                   CA_Spec, CA_B, Ok);
      OC.Build_Response (SK, ES, "Root CA", (16#10#, 16#01#), False,
                         "20260101000000Z", "20350101000000Z", "20300101000000Z",
                         NBuf (1 .. NLen), True, Resp, Ok);
      Assert (Ok, "response with nonce built");
      Assert (OC.Check (To_Bytes (Resp), To_Bytes (CA_B), (16#10#, 16#01#), Now_OK) = Valid,
              "nonce-bearing response still verifies");
   end Test_Nonce;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("OCSP: parse + verify + per-serial status", Test_OCSP'Access));
      S.Add_Test (Caller.Create ("OCSP: request serial extraction", Test_Request_Serial'Access));
      S.Add_Test (Caller.Create ("OCSP: build response + verify round-trip", Test_Build_Response'Access));
      S.Add_Test (Caller.Create ("OCSP: nonce parse + echo round-trip", Test_Nonce'Access));
      return S;
   end Suite;

end OCSP_Tests;

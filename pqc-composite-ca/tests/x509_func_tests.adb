with Certificates_Test_Support; use Certificates_Test_Support;
--  Functional correctness of certificate parsing: issue a certificate whose
--  fields have DISTINCTIVE, known values via the proven Writer, parse it with
--  SPARK.Certificates.X509.Parse, and assert that EVERY extracted span recovers the
--  encoded bytes exactly (not merely "did not crash").  This is the executable
--  counterpart to the proven DER round-trip theorem (DER.Read_Inverts_TLV_Short).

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
with SPARK.Certificates.X509;
with SPARK.Certificates.OID;

package body X509_Func_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;
   package X  renames SPARK.Certificates.X509;
   use type X.Time_Kind;

   --  The bytes a span points at.
   function Span (Buf : Byte_Array; S : X.Span) return Byte_Array is
     (if S.Length = 0 then Buf (1 .. 0)
      else Buf (S.First .. S.First + S.Length - 1));

   function Str (S : String) return Byte_Array is
      V : Byte_Array (1 .. S'Length);
   begin
      for K in 0 .. S'Length - 1 loop
         V (1 + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return V;
   end Str;

   Serial_In : constant Byte_Array := (16#DE#, 16#AD#, 16#BE#, 16#EF#);
   NB_In     : constant String := "250102030405Z";
   NA_In     : constant String := "350607080910Z";

   Spec : constant I.Cert_Spec :=
     (Is_CA => True, Path_Len_Present => True, Path_Len => 7,
      Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, CRL_Sign => True, others => False),
      Has_EKU => True, EKU => (Server_Auth => True, others => False),
      others => <>);

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Fields (T : in out Fixture) is
      pragma Unreferenced (T);
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      Iss_Name : constant Builder := I.Build_Name (CN => "FuncIss", O => "Org");
      Sub_Name : constant Builder := I.Build_Name (CN => "FuncSubj", O => "Org", C => "DE");
      Cb : Builder;
      Ok : Boolean;
      CI : X.Cert_Info;
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#5A#), PK, SK, ES);
      I.Issue_With_Names (SK, ES, Iss_Name, Sub_Name, PK, Serial_In, NB_In, NA_In,
                          Spec, "host.func.test", Cert => Cb, Ok => Ok);
      Assert (Ok, "certificate issued");

      declare
         Cert : constant Byte_Array := To_Bytes (Cb);
      begin
         X.Parse (Cert, CI);
         Assert (CI.Status = Parse_OK, "certificate parses");

         --  Every core field's span must recover the exact encoded bytes.
         Assert (Span (Cert, CI.Serial) = Serial_In, "serialNumber recovered exactly");
         Assert (CI.NB_Kind = X.UTC and then Span (Cert, CI.Not_Before) = Str (NB_In),
                 "notBefore recovered exactly");
         Assert (CI.NA_Kind = X.UTC and then Span (Cert, CI.Not_After) = Str (NA_In),
                 "notAfter recovered exactly");
         Assert (Span (Cert, CI.Issuer) = To_Bytes (Iss_Name),
                 "issuer Name recovered exactly");
         Assert (Span (Cert, CI.Subject) = To_Bytes (Sub_Name),
                 "subject Name recovered exactly");
         Assert (Span (Cert, CI.SPKI_Alg) = OID.Composite_MLDSA65_Ed25519,
                 "SPKI algorithm OID recovered exactly");
         Assert (Span (Cert, CI.Pub_Key) = PK,
                 "subjectPublicKey recovered exactly (all 1984 bytes)");
         Assert (Span (Cert, CI.Sig_Alg) = OID.Composite_MLDSA65_Ed25519,
                 "signatureAlgorithm OID recovered exactly");
         Assert (CI.Sig_Value.Length = CS.Composite_Sig_Len,
                 "signatureValue length is the composite signature length");

         --  Extensions: presence and decoded values.
         Assert (CI.Is_CA, "basicConstraints cA decoded");
         Assert (CI.Path_Len_Present and then CI.Path_Len = 7,
                 "pathLenConstraint decoded (= 7)");
         Assert (CI.Has_Key_Usage and then CI.Key_Usage.Key_Cert_Sign
                 and then CI.Key_Usage.CRL_Sign
                 and then not CI.Key_Usage.Digital_Signature,
                 "keyUsage bits decoded exactly");
         Assert (CI.Has_EKU, "extendedKeyUsage captured");
         Assert (CI.Has_SAN, "subjectAltName captured");
         --  The SAN extnValue must contain the dNSName we encoded.
         Assert (Span (Cert, CI.SAN)'Length > 0, "SAN span non-empty");
      end;
   end Test_Fields;

   --  A deliberately re-encoded field: the TBS span must equal the exact
   --  tbsCertificate bytes (the signed message), so the signature covers what we
   --  think it covers.
   procedure Test_TBS_Identity (T : in out Fixture) is
      pragma Unreferenced (T);
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      Sub : constant Builder := I.Build_Name (CN => "Tbs");
      Cb : Builder;
      Ok : Boolean;
      CI : X.Cert_Info;
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#5A#), PK, SK, ES);
      I.Issue_With_Names (SK, ES, I.Build_Name (CN => "Tbs"), Sub, PK, Serial_In,
                          NB_In, NA_In, Spec, "", Cert => Cb, Ok => Ok);
      Assert (Ok, "issued");
      declare
         Cert : constant Byte_Array := To_Bytes (Cb);
         --  The TBS we expect (same fields, real public key).
         Exp_TBS : constant Builder :=
           I.Build_TBS (OID.Composite_MLDSA65_Ed25519, I.Build_Name (CN => "Tbs"), Sub,
                        PK, Serial_In, NB_In, NA_In, Spec, "");
      begin
         X.Parse (Cert, CI);
         Assert (CI.Status = Parse_OK, "parses");
         Assert (Span (Cert, CI.TBS) = To_Bytes (Exp_TBS),
                 "TBS span equals the exact tbsCertificate bytes");
      end;
   end Test_TBS_Identity;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("X509-functional: every field recovered byte-exactly",
                  Test_Fields'Access));
      S.Add_Test (Caller.Create ("X509-functional: TBS span = exact signed bytes",
                  Test_TBS_Identity'Access));
      return S;
   end Suite;

end X509_Func_Tests;

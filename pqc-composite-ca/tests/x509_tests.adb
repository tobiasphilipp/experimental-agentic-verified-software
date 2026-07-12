with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with Interfaces;                 use type Interfaces.Unsigned_8;
with SPARK.Certificates;               use SPARK.Certificates;
with SPARK.Certificates.X509;
with SPARK.Certificates.OID;
with Certificates_Test_Support;  use Certificates_Test_Support;
with Der_Writer;                 use Der_Writer;

package body X509_Tests is

   use type SPARK.Certificates.Byte_Array;

   package X renames SPARK.Certificates.X509;
   use type X.Time_Kind;

   Composite_OID : constant Byte_Array := SPARK.Certificates.OID.Composite_MLDSA65_Ed25519;
   CN_OID        : constant Byte_Array := (16#55#, 16#04#, 16#03#);          --  2.5.4.3
   BC_OID        : constant Byte_Array := SPARK.Certificates.OID.Basic_Constraints; --  2.5.29.19

   --  PrintableString TLV from an ASCII string.
   function PS (S : String) return Byte_Array is
      V : Byte_Array (1 .. S'Length);
      P : Natural := 0;
   begin
      for C of S loop
         P := P + 1;
         V (P) := Byte (Character'Pos (C));
      end loop;
      return Explicit_TLV (16#13#, V);
   end PS;

   --  A minimal Name: SEQUENCE { SET { SEQUENCE { OID cn, PrintableString val } } }.
   function Name (CN : String) return Byte_Array is
     (Sequence_TLV (Set_TLV (Sequence_TLV (OID_TLV (CN_OID) & PS (CN)))));

   --  Build a complete composite certificate (structure only; the key/sig bytes
   --  are arbitrary placeholders since X509 is purely structural).
   function Make_Cert
     (Issuer_CN, Subject_CN : String;
      Pub, Sig              : Byte_Array;
      Is_CA                 : Boolean;
      NB, NA                : String) return Byte_Array
   is
      Version  : constant Byte_Array := Explicit_TLV (16#A0#, Integer_TLV ((1 => 2)));
      Serial   : constant Byte_Array := Integer_TLV ((1 => 16#2A#));
      Sig_Alg  : constant Byte_Array := Sequence_TLV (OID_TLV (Composite_OID));
      Validity : constant Byte_Array :=
        Sequence_TLV (Utctime_TLV (NB) & Utctime_TLV (NA));
      SPKI     : constant Byte_Array :=
        Sequence_TLV (Sequence_TLV (OID_TLV (Composite_OID)) & Bit_String_TLV (Pub));
      BC_Ext   : constant Byte_Array :=
        Sequence_TLV (OID_TLV (BC_OID)
                      & Octet_String_TLV (Sequence_TLV (Boolean_TLV (Is_CA))));
      Exts     : constant Byte_Array := Explicit_TLV (16#A3#, Sequence_TLV (BC_Ext));
      TBS      : constant Byte_Array :=
        Sequence_TLV (Version & Serial & Sig_Alg & Name (Issuer_CN)
                      & Validity & Name (Subject_CN) & SPKI & Exts);
   begin
      return Sequence_TLV (TBS & Sequence_TLV (OID_TLV (Composite_OID))
                           & Bit_String_TLV (Sig));
   end Make_Cert;

   function Slice (Buf : Byte_Array; S : X.Span) return Byte_Array is
     (Buf (S.First .. S.First + S.Length - 1));

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Parse_Fields (T : in out Fixture) is
      pragma Unreferenced (T);
      Pub  : constant Byte_Array := (1 .. 1984 => 16#AB#);
      Sig  : constant Byte_Array := (1 .. 3373 => 16#CD#);
      Cert : constant Byte_Array :=
        Make_Cert ("Root CA", "Leaf", Pub, Sig, True, "260101000000Z", "270101000000Z");
      Info : X.Cert_Info;
   begin
      X.Parse (Cert, Info);
      Assert (Info.Status = Parse_OK, "certificate parses");
      Assert (To_Hex (Slice (Cert, Info.SPKI_Alg)) = To_Hex (Composite_OID),
              "SPKI algorithm OID extracted");
      Assert (To_Hex (Slice (Cert, Info.Sig_Alg)) = To_Hex (Composite_OID),
              "signatureAlgorithm OID extracted");
      Assert (To_Hex (Slice (Cert, Info.Pub_Key)) = To_Hex (Pub),
              "composite public key extracted (1984 bytes)");
      Assert (To_Hex (Slice (Cert, Info.Sig_Value)) = To_Hex (Sig),
              "composite signature extracted (3373 bytes)");
      Assert (To_Hex (Slice (Cert, Info.Issuer)) = To_Hex (Name ("Root CA")),
              "issuer Name extracted");
      Assert (To_Hex (Slice (Cert, Info.Subject)) = To_Hex (Name ("Leaf")),
              "subject Name extracted");
      Assert (Info.NB_Kind = X.UTC and then Info.NA_Kind = X.UTC, "validity is UTCTime");
      Assert (Info.Not_Before.Length = 13 and then Info.Not_After.Length = 13,
              "notBefore/notAfter are 13-octet UTCTimes");
      Assert (Info.Is_CA, "basicConstraints cA = TRUE detected");
      --  TBS span must be exactly the inner tbsCertificate DER.
      Assert (Info.TBS.Length > 0 and then Cert (Info.TBS.First) = 16#30#,
              "TBS span starts at a SEQUENCE tag");
   end Test_Parse_Fields;

   procedure Test_Not_CA (T : in out Fixture) is
      pragma Unreferenced (T);
      Pub  : constant Byte_Array := (1 .. 8 => 1);
      Sig  : constant Byte_Array := (1 .. 8 => 2);
      Cert : constant Byte_Array :=
        Make_Cert ("CA", "End", Pub, Sig, False, "260101000000Z", "270101000000Z");
      Info : X.Cert_Info;
   begin
      X.Parse (Cert, Info);
      Assert (Info.Status = Parse_OK, "non-CA certificate parses");
      Assert (not Info.Is_CA, "cA = FALSE reported as not a CA");
   end Test_Not_CA;

   procedure Test_Garbage (T : in out Fixture) is
      pragma Unreferenced (T);
      Info : X.Cert_Info;
   begin
      X.Parse (From_Hex ("deadbeef"), Info);
      Assert (Info.Status /= Parse_OK, "garbage rejected, no exception");
   end Test_Garbage;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("X509: parse composite cert fields", Test_Parse_Fields'Access));
      S.Add_Test (Caller.Create ("X509: non-CA basicConstraints", Test_Not_CA'Access));
      S.Add_Test (Caller.Create ("X509: garbage rejected", Test_Garbage'Access));
      return S;
   end Suite;

end X509_Tests;

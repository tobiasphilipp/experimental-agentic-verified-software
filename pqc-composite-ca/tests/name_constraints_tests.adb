with Certificates_Test_Support; use Certificates_Test_Support;
--  RFC 5280 dNSName nameConstraints matching, exercised directly on hand-built
--  NameConstraints / SubjectAltName DER values.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.Name_Constraints;

package body Name_Constraints_Tests is

   package NC renames SPARK.Certificates.Name_Constraints;

   function Str (S : String) return Byte_Array is
      V : Byte_Array (1 .. S'Length);
   begin
      for K in 0 .. S'Length - 1 loop
         V (1 + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return V;
   end Str;

   function DNS_GN (Name : String) return Builder is (Wrap (16#82#, Raw (Str (Name))));
   function Subtree (Name : String) return Builder is (Seq (DNS_GN (Name)));

   function NC_Val (Permit, Exclude : String) return Byte_Array is
      P : constant Builder := (if Permit'Length > 0 then Wrap (16#A0#, Subtree (Permit)) else Empty);
      E : constant Builder := (if Exclude'Length > 0 then Wrap (16#A1#, Subtree (Exclude)) else Empty);
   begin
      return To_Bytes (Seq (P & E));
   end NC_Val;

   function SAN1 (Name : String) return Byte_Array is (To_Bytes (Seq (DNS_GN (Name))));
   function SAN2 (A, B : String) return Byte_Array is
     (To_Bytes (Seq (DNS_GN (A) & DNS_GN (B))));

   --  rfc822Name ([1]) helpers.
   function Email_GN (S : String) return Builder is (Wrap (16#81#, Raw (Str (S))));
   function NC_Email (Permit, Exclude : String) return Byte_Array is
      P : constant Builder :=
        (if Permit'Length > 0 then Wrap (16#A0#, Seq (Email_GN (Permit))) else Empty);
      E : constant Builder :=
        (if Exclude'Length > 0 then Wrap (16#A1#, Seq (Email_GN (Exclude))) else Empty);
   begin
      return To_Bytes (Seq (P & E));
   end NC_Email;
   function SAN_Email (S : String) return Byte_Array is (To_Bytes (Seq (Email_GN (S))));

   --  iPAddress ([7]) helpers.  A constraint base is address ++ mask.
   function IP_GN (B : Byte_Array) return Builder is (Wrap (16#87#, Raw (B)));
   function NC_IP_Permit (Net_Mask : Byte_Array) return Byte_Array is
     (To_Bytes (Seq (Wrap (16#A0#, Seq (IP_GN (Net_Mask))))));
   function SAN_IP (Addr : Byte_Array) return Byte_Array is
     (To_Bytes (Seq (IP_GN (Addr))));

   --  directoryName ([4]) helpers.  Build minimal DNs and dirName constraints.
   OID_C  : constant Byte_Array := (16#55#, 16#04#, 16#06#);  --  2.5.4.6  country
   OID_O  : constant Byte_Array := (16#55#, 16#04#, 16#0A#);  --  2.5.4.10 organization
   OID_CN : constant Byte_Array := (16#55#, 16#04#, 16#03#);  --  2.5.4.3  commonName

   function PS (S : String) return Builder is (Wrap (16#13#, Raw (Str (S))));
   function RDN (Oid : Byte_Array; Val : String) return Builder is
     (Set_TLV (Seq (OID_V (Oid) & PS (Val))));

   --  A subject Name SEQUENCE (1-based DER), and a dirName-constrained NC value.
   function Subject_DN (R : Builder) return Byte_Array is (To_Bytes (Seq (R)));
   function Dir_Subtree (R : Builder) return Builder is (Seq (Wrap (16#A4#, Seq (R))));
   function NC_Dir (Permit, Exclude : Builder; Has_P, Has_E : Boolean) return Byte_Array is
      P : constant Builder := (if Has_P then Wrap (16#A0#, Dir_Subtree (Permit)) else Empty);
      E : constant Builder := (if Has_E then Wrap (16#A1#, Dir_Subtree (Exclude)) else Empty);
   begin
      return To_Bytes (Seq (P & E));
   end NC_Dir;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Permitted (T : in out Fixture) is
      pragma Unreferenced (T);
      C : constant Byte_Array := NC_Val ("example.com", "");
   begin
      Assert (NC.Satisfies (C, SAN1 ("host.example.com")), "subdomain permitted");
      Assert (NC.Satisfies (C, SAN1 ("example.com")), "apex permitted");
      Assert (NC.Satisfies (C, SAN1 ("a.b.example.com")), "deep subdomain permitted");
      Assert (not NC.Satisfies (C, SAN1 ("other.org")), "outside permitted rejected");
      Assert (not NC.Satisfies (C, SAN1 ("notexample.com")), "label-suffix trap rejected");
   end Test_Permitted;

   procedure Test_Excluded (T : in out Fixture) is
      pragma Unreferenced (T);
      C : constant Byte_Array := NC_Val ("", "bad.com");
   begin
      Assert (NC.Satisfies (C, SAN1 ("good.com")), "unrelated name allowed");
      Assert (not NC.Satisfies (C, SAN1 ("bad.com")), "excluded apex rejected");
      Assert (not NC.Satisfies (C, SAN1 ("x.bad.com")), "excluded subdomain rejected");
   end Test_Excluded;

   procedure Test_Both_And_Multi (T : in out Fixture) is
      pragma Unreferenced (T);
      C : constant Byte_Array := NC_Val ("example.com", "evil.example.com");
   begin
      Assert (NC.Satisfies (C, SAN1 ("ok.example.com")), "permitted and not excluded");
      Assert (not NC.Satisfies (C, SAN1 ("host.evil.example.com")), "permitted but excluded rejected");
      --  Multi-valued SAN: one good, one outside the permitted subtree.
      Assert (not NC.Satisfies (C, SAN2 ("ok.example.com", "other.org")),
              "one bad name in a multi-valued SAN fails");
      Assert (NC.Satisfies (C, SAN2 ("a.example.com", "b.example.com")),
              "all names permitted");
      --  No constraints at all -> anything goes.
      Assert (NC.Satisfies (NC_Val ("", ""), SAN1 ("anything.org")),
              "empty nameConstraints imposes nothing");
   end Test_Both_And_Multi;

   procedure Test_Email (T : in out Fixture) is
      pragma Unreferenced (T);
      Host : constant Byte_Array := NC_Email ("example.com", "");   --  host form
      Dom  : constant Byte_Array := NC_Email (".example.com", "");  --  subdomains
      Box  : constant Byte_Array := NC_Email ("admin@example.com", "");
      Excl : constant Byte_Array := NC_Email ("", "bad.com");
   begin
      --  Host-form constraint: the host part must equal "example.com".
      Assert (NC.Satisfies (Host, SAN_Email ("user@example.com")), "host match permitted");
      Assert (not NC.Satisfies (Host, SAN_Email ("user@host.example.com")),
              "host-form does not cover subdomains");
      --  Leading-dot domain: covers strict subdomains, not the apex.
      Assert (NC.Satisfies (Dom, SAN_Email ("user@host.example.com")), "subdomain permitted");
      Assert (not NC.Satisfies (Dom, SAN_Email ("user@example.com")),
              "leading-dot excludes the apex");
      --  Full mailbox constraint: exact address only.
      Assert (NC.Satisfies (Box, SAN_Email ("admin@example.com")), "exact mailbox permitted");
      Assert (not NC.Satisfies (Box, SAN_Email ("root@example.com")),
              "different mailbox rejected");
      --  Excluded host.
      Assert (NC.Satisfies (Excl, SAN_Email ("a@good.com")), "unrelated email allowed");
      Assert (not NC.Satisfies (Excl, SAN_Email ("a@bad.com")), "excluded host rejected");
   end Test_Email;

   procedure Test_IP (T : in out Fixture) is
      pragma Unreferenced (T);
      --  192.168.0.0/16  ->  address 192.168.0.0, mask 255.255.0.0
      Permit : constant Byte_Array :=
        NC_IP_Permit ((192, 168, 0, 0, 255, 255, 0, 0));
   begin
      Assert (NC.Satisfies (Permit, SAN_IP ((192, 168, 5, 9))), "in-subnet IP permitted");
      Assert (NC.Satisfies (Permit, SAN_IP ((192, 168, 255, 254))), "edge in-subnet permitted");
      Assert (not NC.Satisfies (Permit, SAN_IP ((10, 0, 0, 1))), "out-of-subnet IP rejected");
      Assert (not NC.Satisfies (Permit, SAN_IP ((192, 169, 0, 1))), "off-by-one octet rejected");
   end Test_IP;

   procedure Test_DirName (T : in out Fixture) is
      pragma Unreferenced (T);
      Permit_RDNs : constant Builder := RDN (OID_C, "US") & RDN (OID_O, "Example");
      Excl_RDNs   : constant Builder := RDN (OID_C, "US") & RDN (OID_O, "Evil");
      NC_P : constant Byte_Array := NC_Dir (Permit_RDNs, Empty, True, False);
      NC_E : constant Byte_Array := NC_Dir (Empty, Excl_RDNs, False, True);
      Subj_In : constant Byte_Array :=
        Subject_DN (RDN (OID_C, "US") & RDN (OID_O, "Example") & RDN (OID_CN, "leaf"));
      Subj_Out : constant Byte_Array :=
        Subject_DN (RDN (OID_C, "DE") & RDN (OID_O, "Example") & RDN (OID_CN, "leaf"));
      Subj_Evil : constant Byte_Array :=
        Subject_DN (RDN (OID_C, "US") & RDN (OID_O, "Evil") & RDN (OID_CN, "x"));
   begin
      Assert (NC.Subject_Within (NC_P, Subj_In),
              "subject under permitted dirName accepted");
      Assert (not NC.Subject_Within (NC_P, Subj_Out),
              "subject outside permitted dirName (different country) rejected");
      Assert (NC.Subject_Within (NC_P, Subject_DN (Permit_RDNs)),
              "subject equal to the permitted dirName accepted");
      Assert (NC.Subject_Within (NC_E, Subj_In),
              "subject not under excluded dirName accepted");
      Assert (not NC.Subject_Within (NC_E, Subj_Evil),
              "subject under excluded dirName rejected");
   end Test_DirName;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("NameConstraints: permitted subtrees", Test_Permitted'Access));
      S.Add_Test (Caller.Create ("NameConstraints: excluded subtrees", Test_Excluded'Access));
      S.Add_Test (Caller.Create ("NameConstraints: combined + multi-valued", Test_Both_And_Multi'Access));
      S.Add_Test (Caller.Create ("NameConstraints: rfc822Name (email)", Test_Email'Access));
      S.Add_Test (Caller.Create ("NameConstraints: iPAddress (CIDR)", Test_IP'Access));
      S.Add_Test (Caller.Create ("NameConstraints: directoryName (subject DN)", Test_DirName'Access));
      return S;
   end Suite;

end Name_Constraints_Tests;

with Certificates_Test_Support; use Certificates_Test_Support;
--  Issued-certificate database: the proven core (From_Cert extraction, model
--  insert/dedup/revoke, fixed-width codec round-trip) and a real file/directory
--  round-trip through the non-proven Store shell.

with Interfaces; use type Interfaces.Unsigned_8;
with Ada.Directories;
with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.Cert_DB;
with SPARK.Certificates.Cert_DB.Store;

package body Cert_DB_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;
   package DB renames SPARK.Certificates.Cert_DB;
   package ST renames SPARK.Certificates.Cert_DB.Store;
   use type DB.Cert_Status;

   CA_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, others => False), others => <>);

   --  A self-signed certificate with the given CN and serial.
   function Mk_Cert (CN : String; Serial : Byte_Array) return Byte_Array is
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      Cb : Builder;
      Ok : Boolean;
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => Byte (CN'Length)), PK, SK, ES);
      I.Issue_With_Subject
        (SK, ES, CN, I.Build_Name (CN => CN), PK, Serial,
         "250101000000Z", "350101000000Z", CA_Spec, "", Cert => Cb, Ok => Ok);
      return To_Bytes (Cb);
   end Mk_Cert;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_From_Cert (T : in out Fixture) is
      pragma Unreferenced (T);
      C  : constant Byte_Array := Mk_Cert ("alice", (1 => 16#2A#));
      R  : DB.Cert_Record;
      Ok : Boolean;
   begin
      DB.From_Cert (C, R, Ok);
      Assert (Ok, "From_Cert parses the certificate");
      Assert (R.Serial.Len = 1 and then R.Serial.Data (1) = 16#2A#,
              "serial extracted");
      Assert (R.CN.Len = 5 and then R.CN.Data (1 .. 5) = "alice",
              "subject CN extracted");
      Assert (R.Status = DB.Active, "new record is Active");
      Assert (R.Not_Before = "250101000000Z", "notBefore extracted");
   end Test_From_Cert;

   procedure Test_Model (T : in out Fixture) is
      pragma Unreferenced (T);
      C  : constant Byte_Array := Mk_Cert ("svc", (1 => 16#55#));
      D  : DB.DB := DB.Empty_DB;
      R  : DB.Cert_Record;
      Ok, Ok2 : Boolean;
   begin
      DB.From_Cert (C, R, Ok);
      DB.Insert (D, R, Ok);
      Assert (Ok and then D.Count = 1, "first insert succeeds");
      DB.Insert (D, R, Ok2);
      Assert (not Ok2 and then D.Count = 1, "duplicate serial rejected");
      Assert (DB.Find (D, R.Serial) = 1, "found by serial");
      Assert (not DB.Is_Revoked (D, R.Serial), "initially not revoked");
      DB.Revoke (D, R.Serial, "300101000000Z", 1, Ok);
      Assert (Ok and then DB.Is_Revoked (D, R.Serial), "revoke then Is_Revoked");
   end Test_Model;

   procedure Test_Codec (T : in out Fixture) is
      pragma Unreferenced (T);
      C  : constant Byte_Array := Mk_Cert ("codec-cn", (16#01#, 16#FE#, 16#42#));
      R, R2 : DB.Cert_Record;
      Line  : String (1 .. DB.Line_Len);
      Last  : Natural;
      Ok    : Boolean;
   begin
      DB.From_Cert (C, R, Ok);
      DB.Format (R, Line, Last);
      Assert (Last = DB.Line_Len, "formatted line is fixed width");
      DB.Parse_Line (Line (1 .. Last), R2, Ok);
      Assert (Ok, "round-trips through Parse_Line");
      Assert (DB.Same_Serial (R.Serial, R2.Serial), "serial preserved");
      Assert (R.CN.Len = R2.CN.Len and then R.Status = R2.Status
              and then R.Not_Before = R2.Not_Before and then R.Not_After = R2.Not_After,
              "fields preserved");
   end Test_Codec;

   procedure Test_IO (T : in out Fixture) is
      pragma Unreferenced (T);
      Dir : constant String := "/tmp/pqc_certdb_test";
      C   : constant Byte_Array := Mk_Cert ("bob", (1 => 16#07#));
      Ser : constant DB.Serial_T := DB.Make_Serial ((1 => 16#07#));
      D   : DB.DB;
      Ok  : Boolean;
   begin
      if Ada.Directories.Exists (Dir) then
         Ada.Directories.Delete_Tree (Dir);
      end if;
      ST.Record_Issued (Dir, C, Ok);
      Assert (Ok, "Record_Issued writes cert + index");
      ST.Open (Dir, D, Ok);
      Assert (Ok and then DB.Find (D, Ser) /= 0, "re-opened DB contains the serial");
      ST.Mark_Revoked (Dir, Ser, "300101000000Z", 1, Ok);
      Assert (Ok, "Mark_Revoked persists");
      ST.Open (Dir, D, Ok);
      Assert (DB.Is_Revoked (D, Ser), "revocation survives a reload");
      Ada.Directories.Delete_Tree (Dir);
   end Test_IO;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("CertDB: From_Cert extraction", Test_From_Cert'Access));
      S.Add_Test (Caller.Create ("CertDB: model insert/dedup/revoke", Test_Model'Access));
      S.Add_Test (Caller.Create ("CertDB: fixed-width codec round-trip", Test_Codec'Access));
      S.Add_Test (Caller.Create ("CertDB: file/dir IO round-trip", Test_IO'Access));
      return S;
   end Suite;

end Cert_DB_Tests;

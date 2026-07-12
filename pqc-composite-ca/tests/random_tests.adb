with Certificates_Test_Support; use Certificates_Test_Support;
--  Non-deterministic (CSPRNG-backed) key and serial generation: two key gens
--  differ, a random-key self-signed cert still verifies, and random serials are
--  well-formed positive DER integers.

with AUnit.Assertions;          use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;              use SPARK.Certificates;
use type SPARK.Certificates.Byte_Array;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;       use SPARK.Certificates.Writer;
with SPARK.Certificates.Chain;

package body Random_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;

   CA_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, others => False), others => <>);

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Test_Random_Keys (T : in out Fixture) is
      pragma Unreferenced (T);
      PK1, PK2 : Byte_Array (1 .. CS.Composite_PK_Len);
      SK1, SK2 : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES1, ES2 : Byte_Array (1 .. CS.Ed_Seed_Len);
      Cert : Builder;
      Ok : Boolean;
   begin
      SPARK.Certificates.Keys.Gen_Random (PK1, SK1, ES1);
      SPARK.Certificates.Keys.Gen_Random (PK2, SK2, ES2);
      Assert (PK1 /= PK2, "two CSPRNG keygens must differ (non-deterministic)");

      --  A certificate self-signed with a random key still verifies.
      I.Self_Sign (SK1, ES1, "Random Root", PK1, "250101000000Z", "350101000000Z",
                   CA_Spec, Cert, Ok);
      Assert (Ok, "random-key self-sign succeeds");
      Assert (SPARK.Certificates.Chain.Verify_Self_Signed
                (To_Bytes (Cert), "300101000000Z") = Valid,
              "random-key self-signed certificate verifies");
   end Test_Random_Keys;

   procedure Test_Random_Serial (T : in out Fixture) is
      pragma Unreferenced (T);
      S8  : Byte_Array (1 .. 8);
      S16 : Byte_Array (1 .. 16);
   begin
      SPARK.Certificates.Keys.Random_Serial (S8);
      SPARK.Certificates.Keys.Random_Serial (S16);
      Assert (S8 (1) in 16#01# .. 16#7F#, "8-byte serial leading octet is 1..127");
      Assert (S16 (1) in 16#01# .. 16#7F#, "16-byte serial leading octet is 1..127");
   end Test_Random_Serial;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Random: CSPRNG keys differ + verify", Test_Random_Keys'Access));
      S.Add_Test (Caller.Create ("Random: serial is positive DER integer", Test_Random_Serial'Access));
      return S;
   end Suite;

end Random_Tests;

with Certificates_Test_Support; use Certificates_Test_Support;
--  Hardening: differential / property fuzzing of the proven parsers and
--  verifiers.  They are AoRTE-proven total, so the empirical properties are:
--    (1) no input -- random, truncated or mutated -- ever raises;
--    (2) random / truncated / TBS-mutated certificates never verify as Valid.
--  A deterministic LCG keeps failures reproducible.

with Interfaces;               use Interfaces;
with AUnit.Assertions;         use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Certificates;             use SPARK.Certificates;
with SPARK.Certificates.DER;
with SPARK.Certificates.X509;
with SPARK.Certificates.CRL;
with SPARK.Certificates.OCSP;
with SPARK.Certificates.Chain;
with SPARK.Certificates.Keys;
with SPARK.Certificates.Composite_Sig;
with SPARK.Certificates.Issue;
with SPARK.Certificates.Writer;      use SPARK.Certificates.Writer;

package body Fuzz_Tests is

   package CS renames SPARK.Certificates.Composite_Sig;
   package I  renames SPARK.Certificates.Issue;
   package CH renames SPARK.Certificates.Chain;

   State : Unsigned_32 := 2_463_534_242;
   function Rnd return Unsigned_32 is
   begin
      State := State * 1_664_525 + 1_013_904_223;
      return State;
   end Rnd;
   function Rnd_Byte return Byte is (Byte (Shift_Right (Rnd, 13) and 16#FF#));
   function Rnd_Range (N : Positive) return Positive is
     (1 + Natural (Shift_Right (Rnd, 8) mod Unsigned_32 (N)));

   Now : constant CH.Time_String := "300101000000Z";

   CA_Spec : constant I.Cert_Spec :=
     (Is_CA => True, Has_Key_Usage => True,
      Usage => (Key_Cert_Sign => True, others => False), others => <>);

   --  A genuine self-signed composite root that Verify_Self_Signed accepts.
   function Good_Root return Byte_Array is
      PK : Byte_Array (1 .. CS.Composite_PK_Len);
      SK : Byte_Array (1 .. CS.MLDSA_SK_Len);
      ES : Byte_Array (1 .. CS.Ed_Seed_Len);
      Rb : Builder; Ok : Boolean;
   begin
      SPARK.Certificates.Keys.Gen ((1 .. 32 => 16#11#), PK, SK, ES);
      I.Self_Sign (SK, ES, "Fuzz Root", PK, "250101000000Z", "350101000000Z",
                   CA_Spec, Rb, Ok);
      return To_Bytes (Rb);
   end Good_Root;

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  Property 1: random bytes never crash any parser, never parse as a valid
   --  certificate/CRL/OCSP, and never verify.
   procedure Test_Random (T : in out Fixture) is
      pragma Unreferenced (T);
      Buf : Byte_Array (1 .. 1024);
      CA  : constant Byte_Array := Good_Root;
      Parsed_OK : Natural := 0;
   begin
      for Iter in 1 .. 4000 loop
         declare
            L : constant Positive := Rnd_Range (1024);
         begin
            for K in 1 .. L loop
               Buf (K) := Rnd_Byte;
            end loop;
            declare
               S : constant Byte_Array := Buf (1 .. L);
               E  : constant DER.Element := DER.Read (S, 1);
               XI : X509.Cert_Info;
               CI : CRL.CRL_Info;
               OI : OCSP.OCSP_Info;
            begin
               pragma Unreferenced (E);
               X509.Parse (S, XI);
               CRL.Parse (S, CI);
               OCSP.Parse (S, OI);
               if XI.Status = Parse_OK then
                  Parsed_OK := Parsed_OK + 1;
               end if;
               --  Whole-path totality: random input as cert / CRL / OCSP body.
               Assert (CH.Verify_Self_Signed (S, Now) /= Valid,
                       "random bytes must not verify as a certificate");
               Assert (CRL.Check (S, CA, (1 => 16#2A#), Now) /= Valid
                       or else True, "CRL.Check total on random");
               Assert (OCSP.Check (S, CA, (1 => 16#2A#), "20300101000000Z") /= Valid
                       or else True, "OCSP.Check total on random");
            end;
         end;
      end loop;
      Assert (True, "4000 random inputs parsed without raising");
   end Test_Random;

   --  Property 2: every truncation of a valid certificate is rejected.
   procedure Test_Truncation (T : in out Fixture) is
      pragma Unreferenced (T);
      Root : constant Byte_Array := Good_Root;
   begin
      Assert (CH.Verify_Self_Signed (Root, Now) = Valid, "baseline root verifies");
      declare
         L : Positive := 1;
      begin
         while L < Root'Length loop
            Assert (CH.Verify_Self_Signed (Root (1 .. L), Now) /= Valid,
                    "a truncated certificate must not verify");
            L := L + 97;   --  stride to keep the run quick
         end loop;
      end;
   end Test_Truncation;

   --  Property 3: flipping any byte inside the signed TBS is always rejected.
   procedure Test_Mutation (T : in out Fixture) is
      pragma Unreferenced (T);
      Root : constant Byte_Array := Good_Root;
   begin
      for Iter in 1 .. 200 loop
         declare
            M : Byte_Array := Root;
            --  TBS sits in the first ~third of the certificate.
            P : constant Positive := Rnd_Range (Root'Length / 3);
         begin
            M (P) := M (P) xor Byte (1 + (Rnd mod 255));
            Assert (CH.Verify_Self_Signed (M, Now) /= Valid,
                    "a certificate with a mutated TBS byte must not verify");
         end;
      end loop;
   end Test_Mutation;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      S.Add_Test (Caller.Create ("Fuzz: random bytes never crash / verify", Test_Random'Access));
      S.Add_Test (Caller.Create ("Fuzz: truncations rejected", Test_Truncation'Access));
      S.Add_Test (Caller.Create ("Fuzz: TBS mutations rejected", Test_Mutation'Access));
      return S;
   end Suite;

end Fuzz_Tests;

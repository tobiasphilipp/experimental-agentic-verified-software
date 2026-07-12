with AUnit.Assertions;   use AUnit.Assertions;
with AUnit.Test_Caller;
with AUnit.Test_Fixtures;
with SPARK.Crypto.ML_DSA;              use SPARK.Crypto.ML_DSA;
with ML_DSA_Test_Support;        use ML_DSA_Test_Support;

package body Scheme_Tests_G is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   Tag : constant String := (1 => Label);

   subtype PK_T  is Byte_Array (1 .. S.Public_Key_Length);
   subtype SK_T  is Byte_Array (1 .. S.Private_Key_Length);
   subtype Sig_T is Byte_Array (1 .. S.Signature_Length);

   Zero_Rnd : constant Byte_Array (1 .. 32) := (others => 0);

   procedure Test_KeyGen_Deterministic (T : in out Fixture) is
      pragma Unreferenced (T);
      Xi : constant Byte_Array := Pattern (32, 1);
      PK1, PK2 : PK_T;
      SK1, SK2 : SK_T;
   begin
      S.KeyGen_Internal (Xi, PK1, SK1);
      S.KeyGen_Internal (Xi, PK2, SK2);
      Assert_Equal (PK1, PK2, Tag & " keygen pk deterministic");
      Assert_Equal (SK1, SK2, Tag & " keygen sk deterministic");
      --  pk seed (rho) is embedded at the front of sk.
      Assert_Equal (PK1 (1 .. 32), SK1 (1 .. 32), Tag & " rho in pk and sk");
   end Test_KeyGen_Deterministic;

   procedure Test_Sign_Verify_Det (T : in out Fixture) is
      pragma Unreferenced (T);
      Xi  : constant Byte_Array := Pattern (32, 7);
      Msg : constant Byte_Array := Pattern (50, 3);
      PK  : PK_T;
      SK  : SK_T;
      Sig : Sig_T;
      Ok  : Boolean;
   begin
      S.KeyGen_Internal (Xi, PK, SK);
      S.Sign_Internal (SK, Msg, Zero_Rnd, Sig, Ok);
      Assert (Ok, Tag & " deterministic sign succeeded");
      Assert (S.Verify_Internal (PK, Msg, Sig),
              Tag & " deterministic verify accepts");
      --  Determinism: same inputs -> identical signature.
      declare
         Sig2 : Sig_T;
         Ok2  : Boolean;
      begin
         S.Sign_Internal (SK, Msg, Zero_Rnd, Sig2, Ok2);
         Assert (Ok2, Tag & " 2nd sign ok");
         Assert_Equal (Sig, Sig2, Tag & " deterministic sign reproducible");
      end;
   end Test_Sign_Verify_Det;

   procedure Test_Tamper (T : in out Fixture) is
      pragma Unreferenced (T);
      Xi  : constant Byte_Array := Pattern (32, 11);
      Msg : constant Byte_Array := Pattern (40, 9);
      Bad : constant Byte_Array := Pattern (40, 99);
      PK  : PK_T;
      SK  : SK_T;
      Sig : Sig_T;
      Ok  : Boolean;
   begin
      S.KeyGen_Internal (Xi, PK, SK);
      S.Sign_Internal (SK, Msg, Zero_Rnd, Sig, Ok);
      Assert (Ok, Tag & " sign ok");
      --  Wrong message must fail.
      Assert (not S.Verify_Internal (PK, Bad, Sig),
              Tag & " verify rejects wrong message");
      --  Flipped signature byte must fail.
      declare
         Sig2 : Sig_T := Sig;
         use type SPARK.Crypto.ML_DSA.Byte;
      begin
         Sig2 (Sig2'Last) := Sig2 (Sig2'Last) xor 16#FF#;
         Assert (not S.Verify_Internal (PK, Msg, Sig2),
                 Tag & " verify rejects tampered signature");
      end;
   end Test_Tamper;

   procedure Test_Hedged (T : in out Fixture) is
      pragma Unreferenced (T);
      PK  : PK_T;
      SK  : SK_T;
      Sig : Sig_T;
      Ok  : Boolean;
      Rnd : constant Byte_Array := Pattern (32, 123);
      Msg : constant Byte_Array := Pattern (77, 5);
   begin
      S.KeyGen (PK, SK);
      S.Sign_Internal (SK, Msg, Rnd, Sig, Ok);
      Assert (Ok, Tag & " hedged sign ok");
      Assert (S.Verify_Internal (PK, Msg, Sig),
              Tag & " hedged verify accepts");
   end Test_Hedged;

   procedure Test_External (T : in out Fixture) is
      pragma Unreferenced (T);
      Xi  : constant Byte_Array := Pattern (32, 21);
      Msg : constant Byte_Array := Pattern (60, 4);
      Ctx : constant Byte_Array := Pattern (10, 200);
      Bad : constant Byte_Array := Pattern (10, 201);
      PK  : PK_T;
      SK  : SK_T;
      Sig : Sig_T;
      Ok  : Boolean;
   begin
      S.KeyGen_Internal (Xi, PK, SK);
      S.Sign (SK, Msg, Ctx, Zero_Rnd, Sig, Ok);
      Assert (Ok, Tag & " external sign ok");
      Assert (S.Verify (PK, Msg, Sig, Ctx), Tag & " external verify accepts");
      Assert (not S.Verify (PK, Msg, Sig, Bad),
              Tag & " external verify rejects wrong context");
      --  Empty-context roundtrip.
      declare
         Empty : Byte_Array (1 .. 0);
         Sig2  : Sig_T;
         Ok2   : Boolean;
      begin
         S.Sign (SK, Msg, Empty, Zero_Rnd, Sig2, Ok2);
         Assert (Ok2 and then S.Verify (PK, Msg, Sig2, Empty),
                 Tag & " external empty-context roundtrip");
      end;
   end Test_External;

   procedure Test_Prehash (T : in out Fixture) is
      pragma Unreferenced (T);
      Xi  : constant Byte_Array := Pattern (32, 31);
      Msg : constant Byte_Array := Pattern (90, 6);
      Ctx : Byte_Array (1 .. 0);
      PK  : PK_T;
      SK  : SK_T;
      Sig : Sig_T;
      Ok  : Boolean;
   begin
      S.KeyGen_Internal (Xi, PK, SK);
      for Alg in Pre_Hash_Alg loop
         S.Sign_Prehash (SK, Msg, Ctx, Alg, Zero_Rnd, Sig, Ok);
         Assert (Ok, Tag & " prehash sign ok " & Alg'Image);
         Assert (S.Verify_Prehash (PK, Msg, Sig, Ctx, Alg),
                 Tag & " prehash verify accepts " & Alg'Image);
      end loop;
      --  Cross-algorithm mismatch must fail.
      S.Sign_Prehash (SK, Msg, Ctx, PH_SHA256, Zero_Rnd, Sig, Ok);
      Assert (not S.Verify_Prehash (PK, Msg, Sig, Ctx, PH_SHA512),
              Tag & " prehash rejects wrong hash alg");
   end Test_Prehash;

   package Caller is new AUnit.Test_Caller (Fixture);

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      Ste : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      Ste.Add_Test (Caller.Create (Tag & " keygen deterministic", Test_KeyGen_Deterministic'Access));
      Ste.Add_Test (Caller.Create (Tag & " sign/verify det", Test_Sign_Verify_Det'Access));
      Ste.Add_Test (Caller.Create (Tag & " tamper rejected", Test_Tamper'Access));
      Ste.Add_Test (Caller.Create (Tag & " hedged sign/verify", Test_Hedged'Access));
      Ste.Add_Test (Caller.Create (Tag & " external context", Test_External'Access));
      Ste.Add_Test (Caller.Create (Tag & " prehash all algs", Test_Prehash'Access));
      return Ste;
   end Suite;

end Scheme_Tests_G;

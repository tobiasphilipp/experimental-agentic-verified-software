--  Throughput benchmark for the post-quantum algorithms: ML-DSA
--  (keygen/sign/verify), ML-KEM and FrodoKEM (keygen/encaps/decaps).
--
--  SPARK-only: OpenSSL 3.1.4 implements none of these, so there is no external
--  baseline column.  Same measurement methodology as tools/crypto_bench.adb
--  (warm-up, iteration auto-scaling to >= ~0.5 s, 5 repeats reporting the
--  minimum time, a dead-code-elimination accumulator).  One timed "operation"
--  is a single keygen/sign/verify/encaps/decaps; metrics are ops/s and us/op.
--
--  The deterministic/seeded entry points are used for reproducible timing.
--  Output: one "impl=spark ... op=..." line per (algorithm, operation), plus an
--  "info ..." line of object sizes, for scripts/pqc_bench_report.py.

with Ada.Real_Time;        use Ada.Real_Time;
with Ada.Text_IO;          use Ada.Text_IO;
with Ada.Long_Float_Text_IO;
with Ada.Strings.Fixed;
with Interfaces;
use type Interfaces.Unsigned_8;
use type Interfaces.Unsigned_32;

with SPARK.Crypto.ML_DSA;
with SPARK.Crypto.ML_DSA.Scheme;
with SPARK.Crypto.ML_DSA.MLDSA_44;
with SPARK.Crypto.ML_DSA.MLDSA_65;
with SPARK.Crypto.ML_DSA.MLDSA_87;

with SPARK.Crypto.ML_KEM;
with SPARK.Crypto.LMS;
with SPARK.Crypto.XMSS;

with SPARK.Crypto.Frodo;
with SPARK.Crypto.Frodo.Scheme;
with SPARK.Crypto.Frodo.Frodo_640_AES;
with SPARK.Crypto.Frodo.Frodo_640_SHAKE;
with SPARK.Crypto.Frodo.Frodo_976_AES;
with SPARK.Crypto.Frodo.Frodo_976_SHAKE;
with SPARK.Crypto.Frodo.Frodo_1344_AES;
with SPARK.Crypto.Frodo.Frodo_1344_SHAKE;

procedure PQC_Bench is

   Acc : Interfaces.Unsigned_8 := 0;   --  DCE sink

   function Fmt (X : Long_Float; Aft : Natural := 2) return String is
      Buf : String (1 .. 48);
   begin
      Ada.Long_Float_Text_IO.Put (Buf, X, Aft => Aft, Exp => 0);
      return Ada.Strings.Fixed.Trim (Buf, Ada.Strings.Both);
   end Fmt;

   function Img (N : Long_Long_Integer) return String is
     (Ada.Strings.Fixed.Trim (N'Image, Ada.Strings.Both));

   function Img (N : Integer) return String is (Img (Long_Long_Integer (N)));

   --  Timing engine: warm-up, calibrate, 5 repeats, report the minimum.
   generic
      with procedure Op;
   procedure Measure (Tag : String; Op_Name : String);

   procedure Measure (Tag : String; Op_Name : String) is
      Warm  : constant := 3;
      Reps  : constant := 5;
      Iters : Long_Long_Integer := 1;
      T0, T1 : Time;
      Elapsed : Long_Float := 0.0;
      Times : array (1 .. Reps) of Long_Float := (others => 0.0);
   begin
      for I in 1 .. Warm loop
         Op;
      end loop;

      loop
         T0 := Clock;
         for I in 1 .. Iters loop
            Op;
         end loop;
         T1 := Clock;
         Elapsed := Long_Float (To_Duration (T1 - T0));
         exit when Elapsed >= 0.1 or else Iters > 2 ** 34;
         Iters := Iters * 2;
      end loop;
      if Elapsed > 0.0 then
         Iters := Long_Long_Integer'Max
           (1, Long_Long_Integer (Long_Float (Iters) * (0.5 / Elapsed)));
      end if;

      for R in 1 .. Reps loop
         T0 := Clock;
         for I in 1 .. Iters loop
            Op;
         end loop;
         T1 := Clock;
         Times (R) := Long_Float (To_Duration (T1 - T0));
      end loop;

      for I in 2 .. Reps loop
         declare
            V : constant Long_Float := Times (I);
            J : Integer := I - 1;
         begin
            while J >= 1 and then Times (J) > V loop
               Times (J + 1) := Times (J);
               J := J - 1;
            end loop;
            Times (J + 1) := V;
         end;
      end loop;

      declare
         Min_S : constant Long_Float := Long_Float'Max (Times (1), 1.0e-12);
         Med_S : constant Long_Float :=
           Long_Float'Max (Times ((Reps + 1) / 2), 1.0e-12);
         Us_Op : constant Long_Float := Min_S / Long_Float (Iters) * 1.0e6;
         Ops   : constant Long_Float := Long_Float (Iters) / Min_S;
         Ops_M : constant Long_Float := Long_Float (Iters) / Med_S;
      begin
         Put_Line
           ("impl=spark alg=" & Tag & " op=" & Op_Name
            & " iters=" & Img (Iters)
            & " us_per_op=" & Fmt (Us_Op)
            & " ops_per_s=" & Fmt (Ops)
            & " ops_per_s_median=" & Fmt (Ops_M));
      end;
   end Measure;

   --  ML-DSA: one timing per parameter set (keygen / sign / verify). -------
   generic
      with package Inst is new SPARK.Crypto.ML_DSA.Scheme (<>);
      Tag : String;
   procedure Bench_MLDSA;

   procedure Bench_MLDSA is
      use SPARK.Crypto.ML_DSA;
      Xi  : Byte_Array (1 .. Inst.Seed_Length) := (others => 0);
      Rnd : constant Byte_Array (1 .. Inst.Rnd_Length) := (others => 0);
      MP  : Byte_Array (1 .. 64) := (others => 16#5A#);
      PK  : Byte_Array (1 .. Inst.Public_Key_Length);
      SK  : Byte_Array (1 .. Inst.Private_Key_Length);
      Sig : Byte_Array (1 .. Inst.Signature_Length);
      Ok  : Boolean := False;
      Ctr : Interfaces.Unsigned_32 := 0;

      --  Vary the seed/message each iteration so keygen and (especially) the
      --  signing rejection loop are averaged over the input distribution,
      --  rather than fixed to one possibly-unlucky sample.
      procedure Stamp (B : in out Byte_Array) is
      begin
         Ctr := Ctr + 1;
         B (B'First)     := Interfaces.Unsigned_8 (Ctr and 16#FF#);
         B (B'First + 1) := Interfaces.Unsigned_8 (Interfaces.Shift_Right (Ctr, 8) and 16#FF#);
         B (B'First + 2) := Interfaces.Unsigned_8 (Interfaces.Shift_Right (Ctr, 16) and 16#FF#);
         B (B'First + 3) := Interfaces.Unsigned_8 (Interfaces.Shift_Right (Ctr, 24) and 16#FF#);
      end Stamp;

      procedure Do_KG is
      begin
         Stamp (Xi);
         Inst.KeyGen_Internal (Xi, PK, SK);
         Acc := Acc xor PK (1);
      end Do_KG;

      procedure Do_Sign is
      begin
         Stamp (MP);
         Inst.Sign_Internal (SK, MP, Rnd, Sig, Ok);
         Acc := Acc xor Sig (1);
         if Ok then Acc := Acc xor 1; end if;
      end Do_Sign;

      procedure Do_Verify is
         V : constant Boolean := Inst.Verify_Internal (PK, MP, Sig);
      begin
         if V then Acc := Acc xor 1; end if;
      end Do_Verify;

      procedure M_KG     is new Measure (Do_KG);
      procedure M_Sign   is new Measure (Do_Sign);
      procedure M_Verify is new Measure (Do_Verify);
   begin
      Inst.KeyGen_Internal (Xi, PK, SK);
      Inst.Sign_Internal (SK, MP, Rnd, Sig, Ok);
      Put_Line ("info alg=" & Tag
                & " pk=" & Img (Inst.Public_Key_Length)
                & " sk=" & Img (Inst.Private_Key_Length)
                & " sig=" & Img (Inst.Signature_Length));
      M_KG (Tag, "keygen");
      M_Sign (Tag, "sign");
      M_Verify (Tag, "verify");
   end Bench_MLDSA;

   --  FrodoKEM: one timing per variant (keygen / encaps / decaps). ---------
   generic
      with package Inst is new SPARK.Crypto.Frodo.Scheme (<>);
      Tag : String;
   procedure Bench_Frodo;

   procedure Bench_Frodo is
      KSeed : constant Inst.Keygen_Seed := (others => 0);
      ESeed : constant Inst.Encaps_Seed := (others => 0);
      PK : Inst.Public_Key;
      SK : Inst.Secret_Key;
      CT : Inst.Ciphertext;
      SS : Inst.Shared_Key;

      procedure Do_KG is
      begin
         Inst.Keygen_Deterministic (KSeed, PK, SK);
         Acc := Acc xor PK (PK'First);
      end Do_KG;

      procedure Do_Enc is
      begin
         Inst.Encaps_Deterministic (ESeed, PK, CT, SS);
         Acc := Acc xor CT (CT'First);
      end Do_Enc;

      procedure Do_Dec is
      begin
         Inst.Decaps (CT, SK, SS);
         Acc := Acc xor SS (SS'First);
      end Do_Dec;

      procedure M_KG  is new Measure (Do_KG);
      procedure M_Enc is new Measure (Do_Enc);
      procedure M_Dec is new Measure (Do_Dec);
   begin
      Inst.Keygen_Deterministic (KSeed, PK, SK);
      Inst.Encaps_Deterministic (ESeed, PK, CT, SS);
      Put_Line ("info alg=" & Tag
                & " pk=" & Img (Inst.Public_Key_Bytes)
                & " sk=" & Img (Inst.Secret_Key_Bytes)
                & " ct=" & Img (Inst.Ciphertext_Bytes));
      M_KG (Tag, "keygen");
      M_Enc (Tag, "encaps");
      M_Dec (Tag, "decaps");
   end Bench_Frodo;

   --  ML-KEM: runtime-dispatched, one call per parameter set. --------------
   procedure Bench_MLKEM
     (P : SPARK.Crypto.ML_KEM.Parameter_Set; Tag : String)
   is
      use SPARK.Crypto.ML_KEM;
      EKL : constant Positive := Encapsulation_Key_Length (P);
      DKL : constant Positive := Decapsulation_Key_Length (P);
      CTL : constant Positive := Ciphertext_Length (P);
      D  : constant Seed := (others => 0);
      Z  : constant Seed := (others => 0);
      M  : constant Seed := (others => 0);
      EK : Byte_Array (1 .. EKL);
      DK : Byte_Array (1 .. DKL);
      CT : Byte_Array (1 .. CTL);
      KK : Shared_Secret;

      procedure Do_KG is
      begin
         KeyGen_Internal (P, D, Z, EK, DK);
         Acc := Acc xor EK (1);
      end Do_KG;

      procedure Do_Enc is
      begin
         Encaps_Internal (P, EK, M, KK, CT);
         Acc := Acc xor CT (1);
      end Do_Enc;

      procedure Do_Dec is
      begin
         Decaps_Internal (P, DK, CT, KK);
         Acc := Acc xor KK (1);
      end Do_Dec;

      procedure M_KG  is new Measure (Do_KG);
      procedure M_Enc is new Measure (Do_Enc);
      procedure M_Dec is new Measure (Do_Dec);
   begin
      KeyGen_Internal (P, D, Z, EK, DK);
      Encaps_Internal (P, EK, M, KK, CT);
      Put_Line ("info alg=" & Tag
                & " pk=" & Img (EKL) & " sk=" & Img (DKL) & " ct=" & Img (CTL));
      M_KG (Tag, "keygen");
      M_Enc (Tag, "encaps");
      M_Dec (Tag, "decaps");
   end Bench_MLKEM;

   --  LMS keygen / sign / verify (stateful hash-based signature). -----------
   procedure Bench_LMS
     (Lms : SPARK.Crypto.LMS.LMS_Algorithm;
      Ots : SPARK.Crypto.LMS.LMOTS_Algorithm; Tag : String)
   is
      use SPARK.Crypto.LMS;
      Ident : constant Byte_Array (1 .. 16) := (others => 16#A5#);
      Sd    : constant Byte_Array (1 .. 32) := (others => 16#5A#);
      Msg   : constant Byte_Array (1 .. 32) := (others => 16#11#);
      SK    : Private_Key;
      PK    : Byte_Array (1 .. LMS_Public_Key_Length);
      Sig   : Byte_Array (1 .. LMS_Signature_Length (Lms, Ots));
      Ok    : Boolean;

      procedure Do_KG is
      begin
         LMS_KeyGen (Lms, Ots, Ident, Sd, SK, PK);
         Acc := Acc xor PK (1);
      end Do_KG;

      procedure Do_Sign is
      begin
         SK.Q := 0;                      --  reset so we always sign leaf 0
         LMS_Sign (SK, Msg, Sig, Ok);
         Acc := Acc xor Sig (1);
      end Do_Sign;

      procedure Do_Verify is
         V : constant Boolean := LMS_Verify (PK, Msg, Sig);
      begin
         if V then Acc := Acc xor 1; end if;
      end Do_Verify;

      procedure M_KG  is new Measure (Do_KG);
      procedure M_Sg  is new Measure (Do_Sign);
      procedure M_Vf  is new Measure (Do_Verify);
   begin
      LMS_KeyGen (Lms, Ots, Ident, Sd, SK, PK);
      SK.Q := 0;
      LMS_Sign (SK, Msg, Sig, Ok);
      Put_Line ("info alg=" & Tag & " pk=" & Img (Integer (LMS_Public_Key_Length))
                & " sk=0 sig=" & Img (LMS_Signature_Length (Lms, Ots)));
      M_KG (Tag, "keygen");
      M_Sg (Tag, "sign");
      M_Vf (Tag, "verify");
   end Bench_LMS;

   --  XMSS single-tree keygen / sign / verify. ----------------------------
   procedure Bench_XMSS (P : SPARK.Crypto.XMSS.Parameter_Set; Tag : String) is
      use SPARK.Crypto.XMSS;
      S1  : constant Byte_Array (1 .. 32) := (others => 16#11#);
      S2  : constant Byte_Array (1 .. 32) := (others => 16#22#);
      S3  : constant Byte_Array (1 .. 32) := (others => 16#33#);
      Msg : constant Byte_Array (1 .. 32) := (others => 16#44#);
      SK  : Private_Key;
      PK  : Byte_Array (1 .. XMSS_Public_Key_Length);
      Sig : Byte_Array (1 .. XMSS_Signature_Length (P));
      Ok  : Boolean;

      procedure Do_KG is
      begin
         KeyGen (P, S1, S2, S3, SK, PK);
         Acc := Acc xor PK (1);
      end Do_KG;

      procedure Do_Sign is
      begin
         SK.Idx := 0;
         Sign (SK, Msg, Sig, Ok);
         Acc := Acc xor Sig (1);
      end Do_Sign;

      procedure Do_Verify is
         V : constant Boolean := Verify (PK, Msg, Sig);
      begin
         if V then Acc := Acc xor 1; end if;
      end Do_Verify;

      procedure M_KG is new Measure (Do_KG);
      procedure M_Sg is new Measure (Do_Sign);
      procedure M_Vf is new Measure (Do_Verify);
   begin
      KeyGen (P, S1, S2, S3, SK, PK);
      SK.Idx := 0;
      Sign (SK, Msg, Sig, Ok);
      Put_Line ("info alg=" & Tag & " pk=" & Img (Integer (XMSS_Public_Key_Length))
                & " sk=0 sig=" & Img (XMSS_Signature_Length (P)));
      M_KG (Tag, "keygen");
      M_Sg (Tag, "sign");
      M_Vf (Tag, "verify");
   end Bench_XMSS;

   --  XMSS^MT multi-tree keygen / sign / verify. ---------------------------
   procedure Bench_XMSSMT (P : SPARK.Crypto.XMSS.MT_Parameter_Set; Tag : String) is
      use SPARK.Crypto.XMSS;
      S1  : constant Byte_Array (1 .. 32) := (others => 16#11#);
      S2  : constant Byte_Array (1 .. 32) := (others => 16#22#);
      S3  : constant Byte_Array (1 .. 32) := (others => 16#33#);
      Msg : constant Byte_Array (1 .. 32) := (others => 16#44#);
      SK  : MT_Private_Key;
      PK  : Byte_Array (1 .. MT_Public_Key_Length);
      Sig : Byte_Array (1 .. MT_Signature_Length (P));
      Ok  : Boolean;

      procedure Do_KG is
      begin
         MT_KeyGen (P, S1, S2, S3, SK, PK);
         Acc := Acc xor PK (1);
      end Do_KG;

      procedure Do_Sign is
      begin
         SK.Idx := 0;
         MT_Sign (SK, Msg, Sig, Ok);
         Acc := Acc xor Sig (1);
      end Do_Sign;

      procedure Do_Verify is
         V : constant Boolean := MT_Verify (PK, Msg, Sig);
      begin
         if V then Acc := Acc xor 1; end if;
      end Do_Verify;

      procedure M_KG is new Measure (Do_KG);
      procedure M_Sg is new Measure (Do_Sign);
      procedure M_Vf is new Measure (Do_Verify);
   begin
      MT_KeyGen (P, S1, S2, S3, SK, PK);
      SK.Idx := 0;
      MT_Sign (SK, Msg, Sig, Ok);
      Put_Line ("info alg=" & Tag & " pk=" & Img (Integer (MT_Public_Key_Length))
                & " sk=0 sig=" & Img (MT_Signature_Length (P)));
      M_KG (Tag, "keygen");
      M_Sg (Tag, "sign");
      M_Vf (Tag, "verify");
   end Bench_XMSSMT;

   procedure B_MLDSA_44 is new Bench_MLDSA (SPARK.Crypto.ML_DSA.MLDSA_44, "ML-DSA-44");
   procedure B_MLDSA_65 is new Bench_MLDSA (SPARK.Crypto.ML_DSA.MLDSA_65, "ML-DSA-65");
   procedure B_MLDSA_87 is new Bench_MLDSA (SPARK.Crypto.ML_DSA.MLDSA_87, "ML-DSA-87");

   procedure B_F640A  is new Bench_Frodo (SPARK.Crypto.Frodo.Frodo_640_AES,    "FrodoKEM-640-AES");
   procedure B_F640S  is new Bench_Frodo (SPARK.Crypto.Frodo.Frodo_640_SHAKE,  "FrodoKEM-640-SHAKE");
   procedure B_F976A  is new Bench_Frodo (SPARK.Crypto.Frodo.Frodo_976_AES,    "FrodoKEM-976-AES");
   procedure B_F976S  is new Bench_Frodo (SPARK.Crypto.Frodo.Frodo_976_SHAKE,  "FrodoKEM-976-SHAKE");
   procedure B_F1344A is new Bench_Frodo (SPARK.Crypto.Frodo.Frodo_1344_AES,   "FrodoKEM-1344-AES");
   procedure B_F1344S is new Bench_Frodo (SPARK.Crypto.Frodo.Frodo_1344_SHAKE, "FrodoKEM-1344-SHAKE");

begin
   B_MLDSA_44;
   B_MLDSA_65;
   B_MLDSA_87;

   Bench_MLKEM (SPARK.Crypto.ML_KEM.ML_KEM_512,  "ML-KEM-512");
   Bench_MLKEM (SPARK.Crypto.ML_KEM.ML_KEM_768,  "ML-KEM-768");
   Bench_MLKEM (SPARK.Crypto.ML_KEM.ML_KEM_1024, "ML-KEM-1024");

   B_F640A;
   B_F640S;
   B_F976A;
   B_F976S;
   B_F1344A;
   B_F1344S;

   Bench_LMS (SPARK.Crypto.LMS.LMS_SHA256_M32_H5,  SPARK.Crypto.LMS.LMOTS_SHA256_N32_W4, "LMS-H5-W4");
   Bench_LMS (SPARK.Crypto.LMS.LMS_SHA256_M32_H5,  SPARK.Crypto.LMS.LMOTS_SHA256_N32_W8, "LMS-H5-W8");
   Bench_LMS (SPARK.Crypto.LMS.LMS_SHA256_M32_H10, SPARK.Crypto.LMS.LMOTS_SHA256_N32_W4, "LMS-H10-W4");

   Bench_XMSS (SPARK.Crypto.XMSS.XMSS_SHA2_10_256, "XMSS-SHA2_10_256");
   Bench_XMSSMT (SPARK.Crypto.XMSS.XMSSMT_SHA2_20_4_256, "XMSSMT-SHA2_20/4_256");

   Put_Line ("acc=" & Img (Integer (Acc)));
end PQC_Bench;

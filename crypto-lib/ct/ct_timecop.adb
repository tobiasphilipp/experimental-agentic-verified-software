--  TIMECOP harness: poison the secret inputs of a primitive, run it, and let
--  Valgrind/Memcheck flag any secret-dependent branch or memory access.  One
--  primitive per invocation (Argument 1); run under:
--      valgrind --error-exitcode=1 ./bin/ct_timecop <primitive>
--
--  A non-zero Valgrind exit (or any "depends on uninitialised value") means a
--  constant-time violation, reported with the Ada source line.

with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use Interfaces;
with Interfaces.C;
with System;

with SPARK.Crypto.Backend;
with SPARK.Crypto.AES;
with SPARK.Crypto.AES_CTR;
with SPARK.Crypto.AES_BS;
with SPARK.Crypto.AES_GCM;
with SPARK.Crypto.SHA2;
with SPARK.Crypto.SHA3;
with SPARK.Crypto.HMAC;
with SPARK.Crypto.X25519;
with SPARK.Crypto.Ed25519;
with SPARK.Crypto.ML_KEM;
with SPARK.Crypto.Frodo;
with SPARK.Crypto.Frodo.Frodo_640_AES;
with SPARK.Crypto.LMS;
with SPARK.Crypto.XMSS;
with CT_Poison;

procedure CT_Timecop is

   subtype Byte       is SPARK.Crypto.Backend.Byte;
   subtype Byte_Array is SPARK.Crypto.Backend.Byte_Array;

   --  Sink that consumes one output byte per primitive so the optimizer cannot
   --  elide the work; printed at the end (after unpoisoning).
   Sink : Byte := 0;

   procedure Poison (P : System.Address; N : Natural) is
   begin
      CT_Poison.Poison (P, Interfaces.C.size_t (N));
   end Poison;

   procedure Unpoison (P : System.Address; N : Natural) is
   begin
      CT_Poison.Unpoison (P, Interfaces.C.size_t (N));
   end Unpoison;

   --  AES-256 single block: poison key and plaintext.
   procedure Run_AES256 is
      Key : Byte_Array (1 .. 32) := (others => 16#2b#);
      Inp : Byte_Array (1 .. 16) := (others => 16#3c#);
      Outp : Byte_Array (1 .. 16);
   begin
      Poison (Key (1)'Address, 32);
      Poison (Inp (1)'Address, 16);
      SPARK.Crypto.AES.AES256_ECB (Key, Inp, Outp);
      Unpoison (Outp (1)'Address, 16);
      Sink := Sink xor Outp (1);
   end Run_AES256;

   --  AES-256-CTR: poison key and plaintext (counter is public).
   procedure Run_AES_CTR is
      Key : Byte_Array (1 .. 32) := (others => 16#2b#);
      Ctr : Byte_Array (1 .. 16) := (others => 0);
      Inp : Byte_Array (1 .. 64) := (others => 16#3c#);
      Outp : Byte_Array (1 .. 64);
   begin
      Poison (Key (1)'Address, 32);
      Poison (Inp (1)'Address, 64);
      SPARK.Crypto.AES_CTR.Crypt (Key, Ctr, Inp, Outp);
      Unpoison (Outp (1)'Address, 64);
      Sink := Sink xor Outp (1);
   end Run_AES_CTR;

   --  Bitsliced AES-256-CTR: poison key and plaintext (counter is public).
   procedure Run_AES_BS is
      Key : Byte_Array (1 .. 32) := (others => 16#2b#);
      Ctr : Byte_Array (1 .. 16) := (others => 0);
      Inp : Byte_Array (1 .. 64) := (others => 16#3c#);
      Outp : Byte_Array (1 .. 64);
   begin
      Poison (Key (1)'Address, 32);
      Poison (Inp (1)'Address, 64);
      SPARK.Crypto.AES_BS.Crypt (Key, Ctr, Inp, Outp);
      Unpoison (Outp (1)'Address, 64);
      Sink := Sink xor Outp (1);
   end Run_AES_BS;

   --  SHA-256: poison the whole (secret) message.
   procedure Run_SHA256 is
      Msg : Byte_Array (1 .. 64) := (others => 16#61#);
      Dig : Byte_Array (1 .. 32);
   begin
      Poison (Msg (1)'Address, 64);
      SPARK.Crypto.SHA2.SHA256 (Msg, Dig);
      Unpoison (Dig (1)'Address, 32);
      Sink := Sink xor Dig (1);
   end Run_SHA256;

   --  SHA3-256: poison the secret message.
   procedure Run_SHA3 is
      Msg : Byte_Array (1 .. 64) := (others => 16#61#);
      Dig : Byte_Array (1 .. 32);
   begin
      Poison (Msg (1)'Address, 64);
      SPARK.Crypto.SHA3.SHA3_256 (Msg, Dig);
      Unpoison (Dig (1)'Address, 32);
      Sink := Sink xor Dig (1);
   end Run_SHA3;

   --  HMAC-SHA256: poison key and data.
   procedure Run_HMAC is
      Key : Byte_Array (1 .. 32) := (others => 16#0b#);
      Dat : Byte_Array (1 .. 64) := (others => 16#61#);
      Mac : Byte_Array (1 .. 32);
   begin
      Poison (Key (1)'Address, 32);
      Poison (Dat (1)'Address, 64);
      SPARK.Crypto.HMAC.HMAC_SHA256 (Key, Dat, Mac);
      Unpoison (Mac (1)'Address, 32);
      Sink := Sink xor Mac (1);
   end Run_HMAC;

   --  X25519: poison the secret scalar.
   procedure Run_X25519 is
      Scalar : Byte_Array (1 .. 32) := (others => 16#a5#);
      U      : Byte_Array (1 .. 32) := (others => 0);
      Res    : Byte_Array (1 .. 32);
   begin
      U (1) := 9;
      Poison (Scalar (1)'Address, 32);
      SPARK.Crypto.X25519.X25519 (Scalar, U, Res);
      Unpoison (Res (1)'Address, 32);
      Sink := Sink xor Res (1);
   end Run_X25519;

   --  Ed25519 signing: poison the secret seed.
   procedure Run_Ed25519 is
      Seed : Byte_Array (1 .. 32) := (others => 16#9d#);
      Msg  : Byte_Array (1 .. 16) := (others => 16#61#);
      Sig  : Byte_Array (1 .. 64);
   begin
      Poison (Seed (1)'Address, 32);
      SPARK.Crypto.Ed25519.Sign (Seed, Msg, Sig);
      Unpoison (Sig (1)'Address, 64);
      Sink := Sink xor Sig (1);
   end Run_Ed25519;

   --  ML-KEM-768 decapsulation: poison the secret decapsulation key.
   --  ML-KEM decapsulation for any parameter set.  DK = dk_PKE || ek_PKE || H ||
   --  z; only dk_PKE (= DK - ek_PKE - H(32) - z(32)) and z are secret -- the
   --  embedded public key legitimately drives variable-time matrix-A sampling
   --  from the public seed rho, so leave it unpoisoned.
   procedure Run_MLKEM_P (Param : SPARK.Crypto.ML_KEM.Parameter_Set) is
      package MK renames SPARK.Crypto.ML_KEM;
      EK : MK.Byte_Array (1 .. MK.Encapsulation_Key_Length (Param));
      DK : MK.Byte_Array (1 .. MK.Decapsulation_Key_Length (Param));
      CT : MK.Byte_Array (1 .. MK.Ciphertext_Length (Param));
      K1, K2 : MK.Shared_Secret;
      Dk_PKE : constant Natural := DK'Length - EK'Length - 64;
   begin
      MK.KeyGen (Param, EK, DK);
      MK.Encaps (Param, EK, K1, CT);
      Poison (DK (1)'Address, Dk_PKE);          --  dk_PKE (secret key s)
      Poison (DK (DK'Length - 31)'Address, 32); --  z (implicit-rejection secret)
      MK.Decaps (Param, DK, CT, K2);
      Unpoison (K2 (1)'Address, 32);
      Sink := Sink xor K2 (1);
   end Run_MLKEM_P;

   procedure Run_MLKEM     is begin Run_MLKEM_P (SPARK.Crypto.ML_KEM.ML_KEM_768);  end;
   procedure Run_MLKEM_512 is begin Run_MLKEM_P (SPARK.Crypto.ML_KEM.ML_KEM_512);  end;
   procedure Run_MLKEM_1024 is begin Run_MLKEM_P (SPARK.Crypto.ML_KEM.ML_KEM_1024); end;

   --  Hash of a secret message (SHA-2/3 are constant-time by construction).
   procedure Run_SHA512 is
      Msg : Byte_Array (1 .. 64) := (others => 16#61#);
      Dig : Byte_Array (1 .. 64);
   begin
      Poison (Msg (1)'Address, 64);
      SPARK.Crypto.SHA2.SHA512 (Msg, Dig);
      Unpoison (Dig (1)'Address, 64);
      Sink := Sink xor Dig (1);
   end Run_SHA512;

   procedure Run_SHA3_512 is
      Msg : Byte_Array (1 .. 64) := (others => 16#61#);
      Dig : Byte_Array (1 .. 64);
   begin
      Poison (Msg (1)'Address, 64);
      SPARK.Crypto.SHA3.SHA3_512 (Msg, Dig);
      Unpoison (Dig (1)'Address, 64);
      Sink := Sink xor Dig (1);
   end Run_SHA3_512;

   procedure Run_SHAKE is
      Msg : Byte_Array (1 .. 64) := (others => 16#61#);
      O1  : Byte_Array (1 .. 32);
      O2  : Byte_Array (1 .. 32);
   begin
      Poison (Msg (1)'Address, 64);
      SPARK.Crypto.SHA3.SHAKE128 (Msg, O1);
      SPARK.Crypto.SHA3.SHAKE256 (Msg, O2);
      Unpoison (O1 (1)'Address, 32);
      Unpoison (O2 (1)'Address, 32);
      Sink := Sink xor O1 (1) xor O2 (1);
   end Run_SHAKE;

   --  AES-256-GCM: key + plaintext secret; IV and AAD public.
   procedure Run_AES_GCM is
      Key : Byte_Array (1 .. 32) := (others => 16#2b#);
      IV  : Byte_Array (1 .. 12) := (others => 16#00#);
      AAD : Byte_Array (1 .. 16) := (others => 16#11#);
      PT  : Byte_Array (1 .. 64) := (others => 16#3c#);
      CT  : Byte_Array (1 .. 64);
      Tag : Byte_Array (1 .. 16);
      RP  : Byte_Array (1 .. 64);
      Ok  : Boolean;
   begin
      Poison (Key (1)'Address, 32);
      Poison (PT (1)'Address, 64);
      SPARK.Crypto.AES_GCM.Encrypt (Key, IV, AAD, PT, CT, Tag);
      --  Decrypt path: key + ciphertext secret.
      Poison (CT (1)'Address, 64);
      SPARK.Crypto.AES_GCM.Decrypt (Key, IV, AAD, CT, Tag, RP, Ok);
      Unpoison (CT (1)'Address, 64);
      Unpoison (RP (1)'Address, 64);
      Unpoison (Ok'Address, 1);   --  the auth result is a declassified output
      Sink := Sink xor CT (1) xor RP (1) xor Boolean'Pos (Ok);
   end Run_AES_GCM;

   --  FrodoKEM-640-AES decapsulation: the whole secret key is poisoned (the
   --  embedded public seed only drives constant-time AES matrix expansion).
   procedure Run_FRODO is
      package S renames SPARK.Crypto.Frodo.Frodo_640_AES;
      PK : S.Public_Key;
      SK : S.Secret_Key;
      CT : S.Ciphertext;
      SSE, SSD : S.Shared_Key;
   begin
      S.Keygen (PK, SK);
      S.Encaps (PK, CT, SSE);
      Poison (SK (SK'First)'Address, SK'Length);
      S.Decaps (CT, SK, SSD);
      Unpoison (SSD (SSD'First)'Address, SSD'Length);
      Sink := Sink xor SSD (SSD'First);
   end Run_FRODO;

   --  LMS (RFC 8554) signing: poison only the secret seed Sd; the leaf index Q
   --  is public state and legitimately selects the OTS.
   procedure Run_LMS is
      use SPARK.Crypto.LMS;
      Lms_A : constant LMS_Algorithm   := LMS_SHA256_M32_H5;
      Ots_A : constant LMOTS_Algorithm := LMOTS_SHA256_N32_W1;
      Ident : Byte_Array (1 .. 16) := (others => 16#22#);
      Sd    : Byte_Array (1 .. 32) := (others => 16#33#);
      SK    : Private_Key;
      PK    : Byte_Array (1 .. LMS_Public_Key_Length);
      Msg   : Byte_Array (1 .. 16) := (others => 16#41#);
      Sig   : Byte_Array (1 .. LMS_Signature_Length (Lms_A, Ots_A));
      Ok    : Boolean;
   begin
      LMS_KeyGen (Lms_A, Ots_A, Ident, Sd, SK, PK);
      Poison (SK.Sd (SK.Sd'First)'Address, 32);
      LMS_Sign (SK, Msg, Sig, Ok);
      Unpoison (Sig (Sig'First)'Address, Sig'Length);
      Unpoison (Ok'Address, 1);
      Sink := Sink xor Sig (Sig'First);
   end Run_LMS;

   --  XMSS (RFC 8391) signing: poison the secret seeds SK_Seed and SK_PRF; the
   --  public seed, root and leaf index are public.
   procedure Run_XMSS is
      use SPARK.Crypto.XMSS;
      P        : constant Parameter_Set := XMSS_SHA2_10_256;
      SK_Seed  : Byte_Array (1 .. 32) := (others => 16#33#);
      SK_PRF   : Byte_Array (1 .. 32) := (others => 16#44#);
      Pub_Seed : Byte_Array (1 .. 32) := (others => 16#55#);
      SK       : Private_Key;
      PK       : Byte_Array (1 .. XMSS_Public_Key_Length);
      Msg      : Byte_Array (1 .. 16) := (others => 16#41#);
      Sig      : Byte_Array (1 .. XMSS_Signature_Length (P));
      Ok       : Boolean;
   begin
      KeyGen (P, SK_Seed, SK_PRF, Pub_Seed, SK, PK);
      Poison (SK.SK_Seed (SK.SK_Seed'First)'Address, 32);
      Poison (SK.SK_PRF (SK.SK_PRF'First)'Address, 32);
      Sign (SK, Msg, Sig, Ok);
      Unpoison (Sig (Sig'First)'Address, Sig'Length);
      Unpoison (Ok'Address, 1);
      Sink := Sink xor Sig (Sig'First);
   end Run_XMSS;

   Name : constant String := (if Argument_Count >= 1 then Argument (1) else "");
begin
   if    Name = "aes256"  then Run_AES256;
   elsif Name = "aesctr"  then Run_AES_CTR;
   elsif Name = "aesbs"   then Run_AES_BS;
   elsif Name = "sha256"  then Run_SHA256;
   elsif Name = "sha3"    then Run_SHA3;
   elsif Name = "hmac"    then Run_HMAC;
   elsif Name = "x25519"  then Run_X25519;
   elsif Name = "ed25519" then Run_Ed25519;
   elsif Name = "mlkem"   then Run_MLKEM;
   elsif Name = "mlkem512" then Run_MLKEM_512;
   elsif Name = "mlkem1024" then Run_MLKEM_1024;
   elsif Name = "sha512"  then Run_SHA512;
   elsif Name = "sha3_512" then Run_SHA3_512;
   elsif Name = "shake"   then Run_SHAKE;
   elsif Name = "aesgcm"  then Run_AES_GCM;
   elsif Name = "frodo"   then Run_FRODO;
   elsif Name = "lms"     then Run_LMS;
   elsif Name = "xmss"    then Run_XMSS;
   else
      Put_Line ("usage: ct_timecop aes256|aesctr|aesbs|aesgcm|sha256|sha512|"
                & "sha3|sha3_512|shake|hmac|x25519|ed25519|"
                & "mlkem|mlkem512|mlkem1024|frodo|lms|xmss");
      Set_Exit_Status (2);
      return;
   end if;
   Put_Line (Name & " done (sink=" & Byte'Image (Sink) & ")");
end CT_Timecop;

with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with IKEv2.Types;  use IKEv2.Types;
with IKEv2.Crypto; use IKEv2.Crypto;

package body Crypto_Tests is
   use type Octet;
   use type Byte_Buffer;

   --  HMAC-SHA-256 known answer (RFC 4231 test case 1).
   procedure Test_PRF_KAT (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Key  : constant Byte_Buffer (1 .. 20) := (others => 16#0B#);
      Data : constant Byte_Buffer (1 .. 8) :=
        (16#48#, 16#69#, 16#20#, 16#54#, 16#68#, 16#65#, 16#72#, 16#65#); -- "Hi There"
      Want : constant Byte_Buffer (1 .. 32) :=
        (16#B0#, 16#34#, 16#4C#, 16#61#, 16#D8#, 16#DB#, 16#38#, 16#53#,
         16#5C#, 16#A8#, 16#AF#, 16#CE#, 16#AF#, 16#0B#, 16#F1#, 16#2B#,
         16#88#, 16#1D#, 16#C2#, 16#00#, 16#C9#, 16#83#, 16#3D#, 16#A7#,
         16#26#, 16#E9#, 16#37#, 16#6C#, 16#2E#, 16#32#, 16#CF#, 16#F7#);
      Mac : Byte_Buffer (1 .. 32);
   begin
      PRF (Key, Data, Mac);
      Assert (Mac = Want, "HMAC-SHA-256 RFC 4231 case 1");
   end Test_PRF_KAT;

   --  prf+ first block must equal prf(K, S | 0x01) (RFC 7296 §2.13).
   procedure Test_PRF_Plus_Prefix
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      Key  : constant Byte_Buffer (1 .. 32) := (others => 16#11#);
      Seed : constant Byte_Buffer (1 .. 10) := (others => 16#22#);
      S1   : Byte_Buffer (1 .. 11);
      T1   : Byte_Buffer (1 .. 32);
      Out_Buf : Byte_Buffer (1 .. 100);
   begin
      S1 (1 .. 10) := Seed;
      S1 (11) := 1;
      PRF (Key, S1, T1);
      PRF_Plus (Key, Seed, Out_Buf);
      Assert (Out_Buf (1 .. 32) = T1, "prf+ T1 = prf(K, S|0x01)");
   end Test_PRF_Plus_Prefix;

   --  AES-256-GCM round-trip and tamper detection.
   procedure Test_AEAD_Roundtrip
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      SK_E : constant Byte_Buffer (1 .. SK_E_Len) := (others => 16#37#);
      IV   : constant Byte_Buffer (1 .. GCM_IV_Len) :=
        (1, 2, 3, 4, 5, 6, 7, 8);
      AAD  : constant Byte_Buffer (1 .. 12) := (others => 16#5A#);
      Plain : constant Byte_Buffer (1 .. 40) := (others => 16#A5#);
      Cipher : Byte_Buffer (1 .. 40);
      Tag    : Byte_Buffer (1 .. ICV_Len);
      Got    : Byte_Buffer (1 .. 40);
      Valid  : Boolean;
      Bad_Tag : Byte_Buffer (1 .. ICV_Len);
   begin
      AEAD_Encrypt (SK_E, IV, AAD, Plain, Cipher, Tag);
      AEAD_Decrypt (SK_E, IV, AAD, Cipher, Tag, Got, Valid);
      Assert (Valid, "GCM decrypt validates");
      Assert (Got = Plain, "GCM round-trip plaintext");

      Bad_Tag := Tag;
      Bad_Tag (1) := Bad_Tag (1) xor 16#FF#;
      AEAD_Decrypt (SK_E, IV, AAD, Cipher, Bad_Tag, Got, Valid);
      Assert (not Valid, "GCM rejects a tampered tag");
   end Test_AEAD_Roundtrip;

   --  X25519 contributory key agreement: both sides compute the same secret.
   procedure Test_DH_Agreement
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      A_Priv, A_Pub, B_Priv, B_Pub : Byte_Buffer (1 .. DH_Len);
      Sh_A, Sh_B : Byte_Buffer (1 .. DH_Len);
   begin
      DH_Keypair (A_Priv, A_Pub);
      DH_Keypair (B_Priv, B_Pub);
      DH_Shared (A_Priv, B_Pub, Sh_A);
      DH_Shared (B_Priv, A_Pub, Sh_B);
      Assert (Sh_A = Sh_B, "X25519 shared secrets agree");
   end Test_DH_Agreement;

   --  Ed25519 sign/verify round-trip and rejection of altered messages.
   procedure Test_Ed25519
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      Seed : constant Byte_Buffer (1 .. Seed_Len) := (others => 16#42#);
      Pub  : Byte_Buffer (1 .. Pub_Len);
      Msg  : constant Byte_Buffer (1 .. 50) := (others => 16#7E#);
      Bad  : Byte_Buffer (1 .. 50) := (others => 16#7E#);
      Sig  : Byte_Buffer (1 .. Sig_Len);
   begin
      Public_From_Seed (Seed, Pub);
      Sign (Seed, Msg, Sig);
      Assert (Verify (Pub, Msg, Sig), "Ed25519 verifies a good signature");
      Bad (1) := 16#00#;
      Assert (not Verify (Pub, Bad, Sig), "Ed25519 rejects altered message");
   end Test_Ed25519;

   --  Initiator and responder derive identical key schedules from the same
   --  transcript (the core interop invariant of the handshake).
   procedure Test_Derive_Symmetry
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      Ni : constant Byte_Buffer (1 .. 32) := (others => 16#01#);
      Nr : constant Byte_Buffer (1 .. 32) := (others => 16#02#);
      Sh : constant Byte_Buffer (1 .. DH_Len) := (others => 16#03#);
      SPIi : constant SPI := (1, 1, 1, 1, 1, 1, 1, 1);
      SPIr : constant SPI := (2, 2, 2, 2, 2, 2, 2, 2);
      KS1, KS2 : Key_Schedule;
   begin
      Derive_Keys (Ni, Nr, Sh, SPIi, SPIr, KS1);
      Derive_Keys (Ni, Nr, Sh, SPIi, SPIr, KS2);
      Assert (KS1.SK_d = KS2.SK_d and then KS1.SK_ei = KS2.SK_ei
              and then KS1.SK_er = KS2.SK_er and then KS1.SK_pi = KS2.SK_pi
              and then KS1.SK_pr = KS2.SK_pr,
              "key derivation is deterministic");
      Assert (KS1.SK_ei /= KS1.SK_er, "SK_ei and SK_er differ");
   end Test_Derive_Symmetry;

   --  ML-KEM-768 encapsulate/decapsulate agree on the same shared secret.
   procedure Test_KEM_Agreement
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      EK   : Byte_Buffer (1 .. ML_KEM_EK_Len);
      DK   : Byte_Buffer (1 .. ML_KEM_DK_Len);
      CT   : Byte_Buffer (1 .. ML_KEM_CT_Len);
      SS_R : Byte_Buffer (1 .. KEM_SS_Len);   --  responder (encaps)
      SS_I : Byte_Buffer (1 .. KEM_SS_Len);   --  initiator (decaps)
      Ok   : Boolean;
   begin
      KEM_Keypair (EK, DK, Ok);
      Assert (Ok, "ML-KEM keygen ok");
      KEM_Encaps (EK, SS_R, CT, Ok);
      Assert (Ok, "ML-KEM encaps ok");
      KEM_Decaps (DK, CT, SS_I, Ok);
      Assert (Ok, "ML-KEM decaps ok");
      Assert (SS_I = SS_R, "ML-KEM-768 shared secrets agree");
   end Test_KEM_Agreement;

   --  RFC 9370 key update mixes in the KEM secret and changes the schedule.
   procedure Test_Update_Keys
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      Ni : constant Byte_Buffer (1 .. 32) := (others => 16#11#);
      Nr : constant Byte_Buffer (1 .. 32) := (others => 16#22#);
      Sh : constant Byte_Buffer (1 .. DH_Len) := (others => 16#33#);
      KEM_SS : constant Byte_Buffer (1 .. KEM_SS_Len) := (others => 16#44#);
      SPIi : constant SPI := (1, 1, 1, 1, 1, 1, 1, 1);
      SPIr : constant SPI := (2, 2, 2, 2, 2, 2, 2, 2);
      KS0, KS1, KS2 : Key_Schedule;
   begin
      Derive_Keys (Ni, Nr, Sh, SPIi, SPIr, KS0);
      Update_Keys (KS0.SK_d, KEM_SS, Ni, Nr, SPIi, SPIr, KS1);
      Update_Keys (KS0.SK_d, KEM_SS, Ni, Nr, SPIi, SPIr, KS2);
      Assert (KS1.SK_ei = KS2.SK_ei and then KS1.SK_d = KS2.SK_d,
              "key update is deterministic");
      Assert (KS1.SK_ei /= KS0.SK_ei,
              "post-quantum key update changes the keys");
   end Test_Update_Keys;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("IKEv2.Crypto");
   end Name;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_PRF_KAT'Access, "PRF HMAC-SHA256 KAT");
      Register_Routine (T, Test_PRF_Plus_Prefix'Access, "prf+ prefix");
      Register_Routine (T, Test_AEAD_Roundtrip'Access, "AES-GCM round-trip");
      Register_Routine (T, Test_DH_Agreement'Access, "X25519 agreement");
      Register_Routine (T, Test_Ed25519'Access, "Ed25519 sign/verify");
      Register_Routine (T, Test_Derive_Symmetry'Access, "key derivation");
      Register_Routine (T, Test_KEM_Agreement'Access, "ML-KEM-768 agreement");
      Register_Routine (T, Test_Update_Keys'Access, "RFC 9370 key update");
   end Register_Tests;

end Crypto_Tests;

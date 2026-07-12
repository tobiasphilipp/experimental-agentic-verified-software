with SPARK.Crypto.HMAC;
with SPARK.Crypto.AES_GCM;
with SPARK.Crypto.X25519;
with SPARK.Crypto.Ed25519;
with SPARK.Crypto.Random;
with SPARK.Crypto.ML_KEM;

package body IKEv2.Crypto
  with SPARK_Mode => On
is
   use type Octet;
   use type Byte_Buffer;

   ----------------------------------------------------------------------------
   --  PRF / prf+
   ----------------------------------------------------------------------------

   procedure PRF (Key, Data : Byte_Buffer; Mac : out Byte_Buffer) is
   begin
      SPARK.Crypto.HMAC.HMAC_SHA256 (Key, Data, Mac);
   end PRF;

   procedure PRF_Plus (Key, Seed : Byte_Buffer; Out_Bytes : out Byte_Buffer) is
      T          : Byte_Buffer (1 .. PRF_Len) := (others => 0);
      In_Buf     : Byte_Buffer (1 .. PRF_Len + Seed'Length + 1) := (others => 0);
      Pos        : Natural := 0;
      Counter    : Octet := 1;
      First_Iter : Boolean := True;
   begin
      Out_Bytes := (others => 0);
      loop
         --  Assemble the prf input: [T(i-1)] | Seed | i  (RFC 7296 §2.13).
         declare
            Off : Natural;
         begin
            if First_Iter then
               Off := 0;
            else
               In_Buf (1 .. PRF_Len) := T;
               Off := PRF_Len;
            end if;
            In_Buf (Off + 1 .. Off + Seed'Length) := Seed;
            In_Buf (Off + Seed'Length + 1) := Counter;
            PRF (Key, In_Buf (1 .. Off + Seed'Length + 1), T);
         end;
         First_Iter := False;

         --  Emit min(PRF_Len, remaining) octets of this block.
         declare
            Rem_Out : constant Natural := Out_Bytes'Length - Pos;
            N       : constant Natural :=
              (if Rem_Out < PRF_Len then Rem_Out else PRF_Len);
         begin
            for I in 1 .. N loop
               Out_Bytes (Pos + I) := T (I);
               pragma Loop_Invariant (Pos + I <= Out_Bytes'Length);
            end loop;
            Pos := Pos + N;
         end;

         exit when Pos >= Out_Bytes'Length;
         exit when Counter = 255;
         Counter := Counter + 1;

         pragma Loop_Invariant (Pos <= Out_Bytes'Length);
         pragma Loop_Invariant (Pos >= 1);
         pragma Loop_Variant (Increases => Pos);
      end loop;
   end PRF_Plus;

   --  Common key expansion: {SK_d|SK_ei|SK_er|SK_pi|SK_pr} =
   --  prf+(SKEYSEED, Ni | Nr | SPIi | SPIr).  No SK_ai/SK_ar (AEAD, RFC 5282).
   procedure Expand
     (SKEYSEED, Ni, Nr : Byte_Buffer; SPIi, SPIr : SPI; KS : out Key_Schedule)
     with Pre => SKEYSEED'Length = PRF_Len
                 and then Ni'Length in 16 .. Max_Nonce
                 and then Nr'Length in 16 .. Max_Nonce
   is
      L_Ni : constant Positive := Ni'Length;
      L_Nr : constant Positive := Nr'Length;
      Seed : Byte_Buffer (1 .. L_Ni + L_Nr + 2 * SPI_Size) := (others => 0);
      KM   : Byte_Buffer (1 .. PRF_Len + 2 * SK_E_Len + 2 * PRF_Len);
   begin
      Seed (1 .. L_Ni)               := Ni;
      Seed (L_Ni + 1 .. L_Ni + L_Nr) := Nr;
      Seed (L_Ni + L_Nr + 1 .. L_Ni + L_Nr + SPI_Size) := SPIi;
      Seed (L_Ni + L_Nr + SPI_Size + 1 .. L_Ni + L_Nr + 2 * SPI_Size) := SPIr;
      PRF_Plus (SKEYSEED, Seed, KM);
      KS.SK_d  := KM (1 .. 32);
      KS.SK_ei := KM (33 .. 68);
      KS.SK_er := KM (69 .. 104);
      KS.SK_pi := KM (105 .. 136);
      KS.SK_pr := KM (137 .. 168);
   end Expand;

   procedure Derive_Keys
     (Ni, Nr, Shared : Byte_Buffer; SPIi, SPIr : SPI; KS : out Key_Schedule)
   is
      L_Ni     : constant Positive := Ni'Length;
      L_Nr     : constant Positive := Nr'Length;
      NiNr     : Byte_Buffer (1 .. L_Ni + L_Nr) := (others => 0);
      SKEYSEED : Byte_Buffer (1 .. PRF_Len);
   begin
      --  SKEYSEED = prf(Ni | Nr, g^ir)               (RFC 7296 §2.14)
      NiNr (1 .. L_Ni)               := Ni;
      NiNr (L_Ni + 1 .. L_Ni + L_Nr) := Nr;
      PRF (NiNr, Shared, SKEYSEED);
      Expand (SKEYSEED, Ni, Nr, SPIi, SPIr, KS);
   end Derive_Keys;

   procedure Update_Keys
     (Old_SK_d, SK_New, Ni, Nr : Byte_Buffer; SPIi, SPIr : SPI;
      KS : out Key_Schedule)
   is
      L_Ni     : constant Positive := Ni'Length;
      L_Nr     : constant Positive := Nr'Length;
      Data     : Byte_Buffer (1 .. KEM_SS_Len + L_Ni + L_Nr) := (others => 0);
      SKEYSEED : Byte_Buffer (1 .. PRF_Len);
   begin
      --  SKEYSEED(n) = prf(SK_d(n-1), SK(n) | Ni | Nr)   (RFC 9370 §2.2.2)
      Data (1 .. KEM_SS_Len)                          := SK_New;
      Data (KEM_SS_Len + 1 .. KEM_SS_Len + L_Ni)      := Ni;
      Data (KEM_SS_Len + L_Ni + 1 .. KEM_SS_Len + L_Ni + L_Nr) := Nr;
      PRF (Old_SK_d, Data, SKEYSEED);
      Expand (SKEYSEED, Ni, Nr, SPIi, SPIr, KS);
   end Update_Keys;

   procedure Derive_Child_Keys
     (SK_d, Ni, Nr : Byte_Buffer; ESP_SK_I, ESP_SK_R : out Byte_Buffer)
   is
      L_Ni : constant Positive := Ni'Length;
      L_Nr : constant Positive := Nr'Length;
      Seed : Byte_Buffer (1 .. L_Ni + L_Nr) := (others => 0);
      KM   : Byte_Buffer (1 .. 2 * SK_E_Len) := (others => 0);
   begin
      --  KEYMAT = prf+(SK_d, Ni | Nr)
      Seed (1 .. L_Ni)               := Ni;
      Seed (L_Ni + 1 .. L_Ni + L_Nr) := Nr;
      PRF_Plus (SK_d, Seed, KM);
      ESP_SK_I := KM (1 .. SK_E_Len);
      ESP_SK_R := KM (SK_E_Len + 1 .. 2 * SK_E_Len);
   end Derive_Child_Keys;

   ----------------------------------------------------------------------------
   --  AEAD
   ----------------------------------------------------------------------------

   procedure AEAD_Encrypt
     (SK_E, IV, AAD, Plain : Byte_Buffer;
      Cipher : out Byte_Buffer; Tag : out Byte_Buffer)
   is
      Key   : constant Byte_Buffer (1 .. Enc_Key_Len) :=
        SK_E (SK_E'First .. SK_E'First + Enc_Key_Len - 1);
      Nonce : Byte_Buffer (1 .. GCM_Nonce_Len) := (others => 0);
   begin
      --  Nonce = salt | IV  (RFC 5282 §4); salt is the trailing 4 octets of SK_E.
      Nonce (1 .. Salt_Len) := SK_E (SK_E'First + Enc_Key_Len .. SK_E'Last);
      Nonce (Salt_Len + 1 .. GCM_Nonce_Len) := IV;
      SPARK.Crypto.AES_GCM.Encrypt (Key, Nonce, AAD, Plain, Cipher, Tag);
   end AEAD_Encrypt;

   procedure AEAD_Decrypt
     (SK_E, IV, AAD, Cipher, Tag : Byte_Buffer;
      Plain : out Byte_Buffer; Valid : out Boolean)
   is
      Key   : constant Byte_Buffer (1 .. Enc_Key_Len) :=
        SK_E (SK_E'First .. SK_E'First + Enc_Key_Len - 1);
      Nonce : Byte_Buffer (1 .. GCM_Nonce_Len) := (others => 0);
   begin
      Nonce (1 .. Salt_Len) := SK_E (SK_E'First + Enc_Key_Len .. SK_E'Last);
      Nonce (Salt_Len + 1 .. GCM_Nonce_Len) := IV;
      SPARK.Crypto.AES_GCM.Decrypt (Key, Nonce, AAD, Cipher, Tag, Plain, Valid);
   end AEAD_Decrypt;

   ----------------------------------------------------------------------------
   --  DH / randomness / signatures
   ----------------------------------------------------------------------------

   procedure DH_Keypair (Priv : out Byte_Buffer; Pub : out Byte_Buffer) is
   begin
      SPARK.Crypto.Random.Random_Bytes (Priv);
      SPARK.Crypto.X25519.Public_Key (Priv, Pub);
   end DH_Keypair;

   procedure DH_Shared (Priv, Peer_Pub : Byte_Buffer; Shared : out Byte_Buffer)
   is
   begin
      SPARK.Crypto.X25519.X25519 (Priv, Peer_Pub, Shared);
   end DH_Shared;

   procedure Gen_Random (Out_Bytes : out Byte_Buffer) is
   begin
      SPARK.Crypto.Random.Random_Bytes (Out_Bytes);
   end Gen_Random;

   ----------------------------------------------------------------------------
   --  ML-KEM-768 (local 1-based copies satisfy the library's First=1 pre's)
   ----------------------------------------------------------------------------

   --  ML_KEM has its OWN Byte_Array type (distinct from Backend.Byte_Array),
   --  so convert at the boundary.
   package MK renames SPARK.Crypto.ML_KEM;

   --  In each wrapper, the size-equality guard lets the prover identify the
   --  library's length functions with our constants, so the array conversions
   --  to/from ML_KEM.Byte_Array are in range.
   procedure KEM_Keypair
     (EK : out Byte_Buffer; DK : out Byte_Buffer; Ok : out Boolean) is
   begin
      EK := (others => 0);
      DK := (others => 0);
      Ok := False;
      if MK.Encapsulation_Key_Length (MK.ML_KEM_768) = ML_KEM_EK_Len
        and then MK.Decapsulation_Key_Length (MK.ML_KEM_768) = ML_KEM_DK_Len
      then
         declare
            EKL : MK.Byte_Array (1 .. MK.Encapsulation_Key_Length (MK.ML_KEM_768));
            DKL : MK.Byte_Array (1 .. MK.Decapsulation_Key_Length (MK.ML_KEM_768));
         begin
            MK.KeyGen (MK.ML_KEM_768, EKL, DKL);
            EK := Byte_Buffer (EKL);
            DK := Byte_Buffer (DKL);
            Ok := True;
         end;
      end if;
   end KEM_Keypair;

   procedure KEM_Encaps
     (EK : Byte_Buffer; SS : out Byte_Buffer; CT : out Byte_Buffer;
      Ok : out Boolean)
   is
   begin
      SS := (others => 0);
      CT := (others => 0);
      Ok := False;
      if MK.Encapsulation_Key_Length (MK.ML_KEM_768) = ML_KEM_EK_Len
        and then MK.Ciphertext_Length (MK.ML_KEM_768) = ML_KEM_CT_Len
      then
         declare
            EKL : constant MK.Byte_Array
              (1 .. MK.Encapsulation_Key_Length (MK.ML_KEM_768)) :=
                MK.Byte_Array (EK);
            CTL : MK.Byte_Array (1 .. MK.Ciphertext_Length (MK.ML_KEM_768));
            SSL : MK.Shared_Secret;
         begin
            MK.Encaps (MK.ML_KEM_768, EKL, SSL, CTL);
            SS := Byte_Buffer (SSL);
            CT := Byte_Buffer (CTL);
            Ok := True;
         end;
      end if;
   end KEM_Encaps;

   procedure KEM_Decaps
     (DK, CT : Byte_Buffer; SS : out Byte_Buffer; Ok : out Boolean)
   is
   begin
      SS := (others => 0);
      Ok := False;
      if MK.Decapsulation_Key_Length (MK.ML_KEM_768) = ML_KEM_DK_Len
        and then MK.Ciphertext_Length (MK.ML_KEM_768) = ML_KEM_CT_Len
      then
         declare
            DKL : constant MK.Byte_Array
              (1 .. MK.Decapsulation_Key_Length (MK.ML_KEM_768)) :=
                MK.Byte_Array (DK);
            CTL : constant MK.Byte_Array
              (1 .. MK.Ciphertext_Length (MK.ML_KEM_768)) := MK.Byte_Array (CT);
            SSL : MK.Shared_Secret;
         begin
            MK.Decaps (MK.ML_KEM_768, DKL, CTL, SSL);
            SS := Byte_Buffer (SSL);
            Ok := True;
         end;
      end if;
   end KEM_Decaps;

   procedure Sign (Seed, Msg : Byte_Buffer; Sig : out Byte_Buffer) is
   begin
      SPARK.Crypto.Ed25519.Sign (Seed, Msg, Sig);
   end Sign;

   function Verify (Pub, Msg, Sig : Byte_Buffer) return Boolean is
     (SPARK.Crypto.Ed25519.Verify (Pub, Msg, Sig));

   procedure Public_From_Seed (Seed : Byte_Buffer; Pub : out Byte_Buffer) is
   begin
      SPARK.Crypto.Ed25519.Keypair (Seed, Pub);
   end Public_From_Seed;

end IKEv2.Crypto;

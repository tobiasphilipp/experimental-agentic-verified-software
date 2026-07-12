with Interfaces; use Interfaces;
with SPARK.Crypto.SHA2;

package body SPARK.Crypto.XMSS
  with SPARK_Mode => On
is
   use type Interfaces.Unsigned_8;
   use type Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_64;
   use type SPARK.Crypto.Byte_Array;

   subtype Word is Interfaces.Unsigned_32;
   subtype U64  is Interfaces.Unsigned_64;

   --  High / low 32-bit halves of a 64-bit tree address.
   function Hi32 (X : U64) return Word is (Word (Shift_Right (X, 32) and 16#FFFF_FFFF#));
   function Lo32 (X : U64) return Word is (Word (X and 16#FFFF_FFFF#));

   --  ADRS: eight 32-bit words (RFC 8391 §2.5).
   type ADRS is array (0 .. 7) of Word;
   Zero_ADRS : constant ADRS := (others => 0);

   --  2**k lookup (k <= 20).
   type Pow2_T is array (Natural range 0 .. 20) of Positive;
   Pow2 : constant Pow2_T :=
     (1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384,
      32768, 65536, 131072, 262144, 524288, 1048576);

   ---------------------------------------------------------------------------
   --  Byte / ADRS helpers
   ---------------------------------------------------------------------------

   --  Constrained result subtypes.  Helpers return these (not the unconstrained
   --  Byte_Array) so results are built in the caller's frame with no secondary
   --  stack (No_Secondary_Stack / Muen).  N = 32 here.
   subtype Word_Bytes is Byte_Array (1 .. 4);
   subtype N_Bytes    is Byte_Array (1 .. N);

   function U32_Bytes (X : Word) return Word_Bytes is
     (1 => Byte (Shift_Right (X, 24) and 16#FF#),
      2 => Byte (Shift_Right (X, 16) and 16#FF#),
      3 => Byte (Shift_Right (X, 8)  and 16#FF#),
      4 => Byte (X and 16#FF#));

   --  The postcondition exposes ADRS_Bytes word-by-word (each word's 4 bytes =
   --  U32_Bytes of that ADRS word), so equal addresses serialise equal
   --  (Lemma_ADRS_Cong) -- needed for PRF congruence.
   function ADRS_Bytes (A : ADRS) return N_Bytes
     with Post => (for all K in 0 .. 7 =>
                     (for all J in 0 .. 3 =>
                        ADRS_Bytes'Result (1 + K * 4 + J) = U32_Bytes (A (K)) (1 + J)))
   is
      R : Byte_Array (1 .. 32) := (others => 0);
   begin
      for K in 0 .. 7 loop
         pragma Loop_Invariant
           (for all KK in 0 .. K - 1 =>
              (for all J in 0 .. 3 =>
                 R (1 + KK * 4 + J) = U32_Bytes (A (KK)) (1 + J)));
         R (1 + K * 4 .. 4 + K * 4) := U32_Bytes (A (K));
      end loop;
      return R;
   end ADRS_Bytes;

   --  SHA-256 of Input, as 32 bytes.  The postcondition exposes the verified
   --  SHA-256 digest model so equal-content inputs hash equal (Lemma_Hash_Cong)
   --  -- the structural basis of the WOTS+ chain / Merkle-tree round-trip proofs.
   function Hash (Input : Byte_Array) return N_Bytes
     with Pre  => Input'Length <= SPARK.Crypto.SHA2.Max_Length,
          Post => (for all I in 0 .. N - 1 =>
                     Hash'Result (1 + I)
                     = SPARK.Crypto.SHA2.Sha256_Digest (Input) (1 + I))
   is
      O : Byte_Array (1 .. N);
   begin
      SPARK.Crypto.SHA2.SHA256 (Input, O);
      return O;
   end Hash;

   --  Hash is a deterministic function of its input bytes: equal-length,
   --  equal-content inputs hash to the same 32 bytes (via the proved SHA-256
   --  digest congruence).  Discharges the opaque-Hash congruence that array "="
   --  does not auto-fire -- the foundation of every XMSS structural equality.
   procedure Lemma_Hash_Cong (A, B : Byte_Array)
     with Ghost,
          Pre  => A'Length <= SPARK.Crypto.SHA2.Max_Length
                  and then B'Length <= SPARK.Crypto.SHA2.Max_Length
                  and then A'Length = B'Length
                  and then (for all K in 0 .. A'Length - 1 =>
                              A (A'First + K) = B (B'First + K)),
          Post => Hash (A) = Hash (B)
   is
   begin
      SPARK.Crypto.SHA2.Sha256_Digest_Cong (A, B);
   end Lemma_Hash_Cong;

   --  Array extensionality: equal length + equal positional bytes => "=".
   --  Handles the sliding "=" between arrays whose 'First differ, which gnatprove
   --  does not auto-fire (as Lemma_Bytes_Eq does on the LMS side).
   procedure Lemma_Bytes_Eq (A, B : Byte_Array)
     with Ghost,
          Pre  => A'Length = B'Length
                  and then (for all K in 0 .. A'Length - 1 =>
                              A (A'First + K) = B (B'First + K)),
          Post => A = B
   is begin null; end Lemma_Bytes_Eq;

   --  Equal ADRS serialise equal: ADRS is constrained (0..7) so A1 = A2 is
   --  logical equality, and U32_Bytes congruence on the scalar words is direct
   --  (transparent expr-fn).  Foundation of PRF congruence.
   procedure Lemma_ADRS_Cong (A1, A2 : ADRS)
     with Ghost, Pre => A1 = A2, Post => ADRS_Bytes (A1) = ADRS_Bytes (A2)
   is
   begin
      pragma Assert
        (for all M in 0 .. 31 =>
           ADRS_Bytes (A1) (1 + M) = U32_Bytes (A1 (M / 4)) (1 + M mod 4));
      pragma Assert
        (for all M in 0 .. 31 =>
           ADRS_Bytes (A1) (1 + M) = ADRS_Bytes (A2) (1 + M));
      Lemma_Bytes_Eq (ADRS_Bytes (A1), ADRS_Bytes (A2));
   end Lemma_ADRS_Cong;

   --  toByte(domain, 32): 31 zero bytes followed by the domain byte.
   function Domain_Prefix (D : Byte) return N_Bytes
   is
      R : Byte_Array (1 .. 32) := (others => 0);
   begin
      R (32) := D;
      return R;
   end Domain_Prefix;

   --  The postcondition exposes Xor_N element-wise, so equal-content inputs xor
   --  equal (Lemma_Xor_Cong) -- gnatprove gives NO congruence for a function
   --  without a postcondition, so the WOTS+ chain reasoning needs this.
   function Xor_N (A, B : Byte_Array) return N_Bytes
     with Pre  => A'Length = N and then B'Length = N,
          Post => (for all I in 0 .. N - 1 =>
                     Xor_N'Result (1 + I)
                     = (A (A'First + I) xor B (B'First + I)))
   is
      R : Byte_Array (1 .. N) := (others => 0);
   begin
      for I in 0 .. N - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              R (1 + J) = (A (A'First + J) xor B (B'First + J)));
         R (1 + I) := A (A'First + I) xor B (B'First + I);
      end loop;
      return R;
   end Xor_N;

   --  Equal-content second operand => equal xor (via Xor_N's element-wise Post).
   --  Positional Pre (not "=") to avoid the differing-'First logical-equality gap.
   procedure Lemma_Xor_Cong (X, B1, B2 : Byte_Array)
     with Ghost,
          Pre  => X'Length = N and then B1'Length = N and then B2'Length = N
                  and then (for all K in 0 .. N - 1 =>
                              B1 (B1'First + K) = B2 (B2'First + K)),
          Post => Xor_N (X, B1) = Xor_N (X, B2)
   is
   begin
      Lemma_Bytes_Eq (Xor_N (X, B1), Xor_N (X, B2));
   end Lemma_Xor_Cong;

   --  Equal-content FIRST operand => equal xor (mirror of Lemma_Xor_Cong; the
   --  chain-composition step varies the chain value, not the bitmask).
   procedure Lemma_Xor_Cong1 (A1, A2, Y : Byte_Array)
     with Ghost,
          Pre  => A1'Length = N and then A2'Length = N and then Y'Length = N
                  and then (for all K in 0 .. N - 1 =>
                              A1 (A1'First + K) = A2 (A2'First + K)),
          Post => Xor_N (A1, Y) = Xor_N (A2, Y)
   is
   begin
      Lemma_Bytes_Eq (Xor_N (A1, Y), Xor_N (A2, Y));
   end Lemma_Xor_Cong1;

   --  Transparent byte model of F's hash input (domain 0 || Key || M), so F has
   --  a postcondition gnatprove can reason about -- a function with NO Post gets
   --  NO congruence, which the WOTS+ chain needs.
   function F_Buf (Key, M : Byte_Array) return Byte_Array is
     ([for K in 1 .. 32 + N + N =>
         (if K <= 32 then Domain_Prefix (0) (K)
          elsif K <= 32 + N then Key (Key'First + (K - 33))
          else M (M'First + (K - 33 - N)))])
     with Ghost, Pre  => Key'Length = N and then M'Length = N,
          Post => F_Buf'Result'Length = 32 + 2 * N
                  and then F_Buf'Result'First = 1;

   --  F(KEY, M) = SHA256(toByte(0,32) || KEY || M).
   function F (Key, M : Byte_Array) return N_Bytes
     with Pre  => Key'Length = N and then M'Length = N,
          Post => F'Result = Hash (F_Buf (Key, M))
   is
      Buf : Byte_Array (1 .. 32 + N + N) := (others => 0);
   begin
      Buf (1 .. 32) := Domain_Prefix (0);
      Buf (33 .. 32 + N) := Key;
      Buf (33 + N .. 32 + 2 * N) := M;
      pragma Assert
        (for all K in 0 .. 32 + 2 * N - 1 =>
           Buf (1 + K) = F_Buf (Key, M) (1 + K));
      Lemma_Hash_Cong (Buf, F_Buf (Key, M));
      return Hash (Buf);
   end F;

   --  Equal-content inputs => equal F (via F's Post + the transparent F_Buf).
   procedure Lemma_F_Cong (K1, M1, K2, M2 : Byte_Array)
     with Ghost,
          Pre  => K1'Length = N and then M1'Length = N
                  and then K2'Length = N and then M2'Length = N
                  and then (for all K in 0 .. N - 1 =>
                              K1 (K1'First + K) = K2 (K2'First + K))
                  and then (for all K in 0 .. N - 1 =>
                              M1 (M1'First + K) = M2 (M2'First + K)),
          Post => F (K1, M1) = F (K2, M2)
   is
   begin
      Lemma_Bytes_Eq (F_Buf (K1, M1), F_Buf (K2, M2));
      Lemma_Hash_Cong (F_Buf (K1, M1), F_Buf (K2, M2));
   end Lemma_F_Cong;

   --  Transparent byte model of H_Two's hash input (domain 1 || Key || M), so
   --  H_Two has a postcondition gnatprove can reason about (no Post => no
   --  congruence), which the L-tree node hashing needs.
   function H_Two_Buf (Key, M : Byte_Array) return Byte_Array is
     ([for K in 1 .. 32 + N + 2 * N =>
         (if K <= 32 then Domain_Prefix (1) (K)
          elsif K <= 32 + N then Key (Key'First + (K - 33))
          else M (M'First + (K - 33 - N)))])
     with Ghost, Pre  => Key'Length = N and then M'Length = 2 * N,
          Post => H_Two_Buf'Result'Length = 32 + N + 2 * N
                  and then H_Two_Buf'Result'First = 1;

   --  H(KEY, M) = SHA256(toByte(1,32) || KEY || M), M = 2n bytes.
   function H_Two (Key, M : Byte_Array) return N_Bytes
     with Pre  => Key'Length = N and then M'Length = 2 * N,
          Post => H_Two'Result = Hash (H_Two_Buf (Key, M))
   is
      Buf : Byte_Array (1 .. 32 + N + 2 * N) := (others => 0);
   begin
      Buf (1 .. 32) := Domain_Prefix (1);
      Buf (33 .. 32 + N) := Key;
      Buf (33 + N .. 32 + 3 * N) := M;
      pragma Assert
        (for all K in 0 .. 32 + N + 2 * N - 1 =>
           Buf (1 + K) = H_Two_Buf (Key, M) (1 + K));
      Lemma_Hash_Cong (Buf, H_Two_Buf (Key, M));
      return Hash (Buf);
   end H_Two;

   --  Equal-content inputs => equal H_Two (via H_Two's Post + transparent
   --  H_Two_Buf), the L-tree analogue of Lemma_F_Cong.
   procedure Lemma_H_Two_Cong (K1, M1, K2, M2 : Byte_Array)
     with Ghost,
          Pre  => K1'Length = N and then M1'Length = 2 * N
                  and then K2'Length = N and then M2'Length = 2 * N
                  and then (for all K in 0 .. N - 1 =>
                              K1 (K1'First + K) = K2 (K2'First + K))
                  and then (for all K in 0 .. 2 * N - 1 =>
                              M1 (M1'First + K) = M2 (M2'First + K)),
          Post => H_Two (K1, M1) = H_Two (K2, M2)
   is
   begin
      Lemma_Bytes_Eq (H_Two_Buf (K1, M1), H_Two_Buf (K2, M2));
      Lemma_Hash_Cong (H_Two_Buf (K1, M1), H_Two_Buf (K2, M2));
   end Lemma_H_Two_Cong;

   --  Transparent byte model of PRF's hash input (domain 3 || Key || ADRS_Bytes).
   function PRF_Buf (Key : Byte_Array; A : ADRS) return Byte_Array is
     ([for K in 1 .. 32 + N + 32 =>
         (if K <= 32 then Domain_Prefix (3) (K)
          elsif K <= 32 + N then Key (Key'First + (K - 33))
          else ADRS_Bytes (A) (K - 32 - N))])
     with Ghost, Pre  => Key'Length = N,
          Post => PRF_Buf'Result'Length = 32 + N + 32
                  and then PRF_Buf'Result'First = 1;

   --  PRF(KEY, ADRS) = SHA256(toByte(3,32) || KEY || ADRS).
   function PRF (Key : Byte_Array; A : ADRS) return N_Bytes
     with Pre  => Key'Length = N,
          Post => PRF'Result = Hash (PRF_Buf (Key, A))
   is
      Buf : Byte_Array (1 .. 32 + N + 32) := (others => 0);
   begin
      Buf (1 .. 32) := Domain_Prefix (3);
      Buf (33 .. 32 + N) := Key;
      Buf (33 + N .. 32 + N + 32) := ADRS_Bytes (A);
      pragma Assert
        (for all K in 0 .. 32 + N + 32 - 1 =>
           Buf (1 + K) = PRF_Buf (Key, A) (1 + K));
      Lemma_Hash_Cong (Buf, PRF_Buf (Key, A));
      return Hash (Buf);
   end PRF;

   --  Equal addresses => equal PRF (via PRF's Post, ADRS congruence, F_Buf-style
   --  transparent PRF_Buf).
   procedure Lemma_PRF_Cong (Key : Byte_Array; A1, A2 : ADRS)
     with Ghost, Pre  => Key'Length = N and then A1 = A2,
          Post => PRF (Key, A1) = PRF (Key, A2)
   is
   begin
      Lemma_ADRS_Cong (A1, A2);
      Lemma_Bytes_Eq (PRF_Buf (Key, A1), PRF_Buf (Key, A2));
      Lemma_Hash_Cong (PRF_Buf (Key, A1), PRF_Buf (Key, A2));
   end Lemma_PRF_Cong;

   --  Equal-content seeds => equal PRF (the seed sits in PRF_Buf; the foundation
   --  of the public-seed congruence chain for the round-trip).
   procedure Lemma_PRF_Key_Cong (Key1, Key2 : Byte_Array; A : ADRS)
     with Ghost,
          Pre  => Key1'Length = N and then Key2'Length = N
                  and then (for all K in 0 .. N - 1 =>
                              Key1 (Key1'First + K) = Key2 (Key2'First + K)),
          Post => PRF (Key1, A) = PRF (Key2, A)
   is
   begin
      Lemma_Bytes_Eq (PRF_Buf (Key1, A), PRF_Buf (Key2, A));
      Lemma_Hash_Cong (PRF_Buf (Key1, A), PRF_Buf (Key2, A));
   end Lemma_PRF_Key_Cong;

   --  Transparent byte model of PRF_KG's hash input (domain 4 || SK_Seed ||
   --  Pub_Seed || ADRS_Bytes), so equal-content seeds give an equal digest.
   function PRF_KG_Buf (SK_Seed, Pub_Seed : Byte_Array; A : ADRS) return Byte_Array
   is
     ([for K in 1 .. 32 + N + N + 32 =>
         (if K <= 32 then Domain_Prefix (4) (K)
          elsif K <= 32 + N then SK_Seed (SK_Seed'First + (K - 33))
          elsif K <= 32 + 2 * N then Pub_Seed (Pub_Seed'First + (K - 33 - N))
          else ADRS_Bytes (A) (K - 32 - 2 * N))])
     with Ghost, Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N,
          Post => PRF_KG_Buf'Result'Length = 32 + N + N + 32
                  and then PRF_KG_Buf'Result'First = 1;

   --  PRF_keygen(SK_seed, SEED || ADRS) (SP 800-208), domain 4.
   function PRF_KG (SK_Seed, Pub_Seed : Byte_Array; A : ADRS) return N_Bytes
     with Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N,
          Post => PRF_KG'Result = Hash (PRF_KG_Buf (SK_Seed, Pub_Seed, A))
   is
      Buf : Byte_Array (1 .. 32 + N + N + 32) := (others => 0);
   begin
      Buf (1 .. 32) := Domain_Prefix (4);
      Buf (33 .. 32 + N) := SK_Seed;
      Buf (33 + N .. 32 + 2 * N) := Pub_Seed;
      Buf (33 + 2 * N .. 32 + 2 * N + 32) := ADRS_Bytes (A);
      pragma Assert
        (for all K in 0 .. 32 + N + N + 32 - 1 =>
           Buf (1 + K) = PRF_KG_Buf (SK_Seed, Pub_Seed, A) (1 + K));
      Lemma_Hash_Cong (Buf, PRF_KG_Buf (SK_Seed, Pub_Seed, A));
      return Hash (Buf);
   end PRF_KG;

   --  Equal-content seeds => equal PRF_KG (the seeds sit in PRF_KG_Buf).
   procedure Lemma_PRF_KG_Input_Cong (SK1, PS1, SK2, PS2 : Byte_Array; A : ADRS)
     with Ghost,
          Pre  => SK1'Length = N and then SK2'Length = N
                  and then PS1'Length = N and then PS2'Length = N
                  and then (for all K in 0 .. N - 1 =>
                              SK1 (SK1'First + K) = SK2 (SK2'First + K))
                  and then (for all K in 0 .. N - 1 =>
                              PS1 (PS1'First + K) = PS2 (PS2'First + K)),
          Post => PRF_KG (SK1, PS1, A) = PRF_KG (SK2, PS2, A)
   is
   begin
      Lemma_Bytes_Eq (PRF_KG_Buf (SK1, PS1, A), PRF_KG_Buf (SK2, PS2, A));
      Lemma_Hash_Cong (PRF_KG_Buf (SK1, PS1, A), PRF_KG_Buf (SK2, PS2, A));
   end Lemma_PRF_KG_Input_Cong;

   --  H_msg(r || root || toByte(idx,n), M) = SHA256(toByte(2,32) || KEY || M).
   --  Transparent model of H_Msg's hash input: prefix(2) || R || Root || idx || M.
   --  Exposing H_Msg = Hash (this buffer) lets equal-content arguments give an
   --  equal digest (Lemma_H_Msg_Cong), as the verifier needs the same message
   --  digest the signer used.
   function H_Msg_Buf (R, Root, Idx_B, M : Byte_Array) return Byte_Array is
     ([for K in 1 .. 32 + 3 * N + M'Length =>
         (if K <= 32 then Domain_Prefix (2) (K)
          elsif K <= 32 + N then R (R'First + (K - 33))
          elsif K <= 32 + 2 * N then Root (Root'First + (K - (33 + N)))
          elsif K <= 32 + 3 * N then Idx_B (Idx_B'First + (K - (33 + 2 * N)))
          else M (M'First + (K - (33 + 3 * N))))])
     with Ghost,
          Pre => R'Length = N and then Root'Length = N and then Idx_B'Length = N
                 and then M'Length <= Max_Message;
   --  Hidden so H_Msg's Post stays an opaque Hash (.) term for the many callers
   --  (Sign / Verify): a transparent buffer aggregate would bloat every VC that
   --  mentions a message digest.  Unfolded only here and in Lemma_H_Msg_Cong.
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", H_Msg_Buf);

   function H_Msg (R, Root, Idx_B, M : Byte_Array) return N_Bytes
     with Pre  => R'Length = N and then Root'Length = N and then Idx_B'Length = N
                  and then M'Length <= Max_Message,
          Post => H_Msg'Result = Hash (H_Msg_Buf (R, Root, Idx_B, M))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", H_Msg_Buf);
      Buf : Byte_Array (1 .. 32 + 3 * N + Max_Message) := (others => 0);
      L   : constant Natural := 32 + 3 * N + M'Length;
   begin
      Buf (1 .. 32) := Domain_Prefix (2);
      Buf (33 .. 32 + N) := R;
      Buf (33 + N .. 32 + 2 * N) := Root;
      Buf (33 + 2 * N .. 32 + 3 * N) := Idx_B;
      for I in 0 .. M'Length - 1 loop
         pragma Loop_Invariant (32 + 3 * N + I < Buf'Last);
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 => Buf (33 + 3 * N + J) = M (M'First + J));
         pragma Loop_Invariant (Buf (1 .. 32 + 3 * N) = Buf'Loop_Entry (1 .. 32 + 3 * N));
         Buf (33 + 3 * N + I) := M (M'First + I);
      end loop;
      --  Buf (1 .. L) is exactly the model buffer; equal arrays hash equal.
      pragma Assert
        (for all K in 1 .. L => Buf (K) = H_Msg_Buf (R, Root, Idx_B, M) (K));
      Lemma_Hash_Cong (Buf (1 .. L), H_Msg_Buf (R, Root, Idx_B, M));
      return Hash (Buf (1 .. L));
   end H_Msg;

   --  Equal-content (R, Root, idx) give an equal message digest: H_Msg sees its
   --  arguments only through the assembled buffer.  M is shared (the message),
   --  so kept fixed.  The verifier reconstructs the same digest the signer used.
   procedure Lemma_H_Msg_Cong
     (R1, R2, Root1, Root2, Idx_B1, Idx_B2, M : Byte_Array)
     with Ghost,
          Pre  => R1'Length = N and then R2'Length = N
                  and then Root1'Length = N and then Root2'Length = N
                  and then Idx_B1'Length = N and then Idx_B2'Length = N
                  and then M'Length <= Max_Message
                  and then (for all K in 0 .. N - 1 =>
                              R1 (R1'First + K) = R2 (R2'First + K))
                  and then (for all K in 0 .. N - 1 =>
                              Root1 (Root1'First + K) = Root2 (Root2'First + K))
                  and then (for all K in 0 .. N - 1 =>
                              Idx_B1 (Idx_B1'First + K) = Idx_B2 (Idx_B2'First + K)),
          Post => H_Msg (R1, Root1, Idx_B1, M) = H_Msg (R2, Root2, Idx_B2, M)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", H_Msg_Buf);
   begin
      Lemma_Hash_Cong (H_Msg_Buf (R1, Root1, Idx_B1, M),
                       H_Msg_Buf (R2, Root2, Idx_B2, M));
   end Lemma_H_Msg_Cong;

   ---------------------------------------------------------------------------
   --  RAND_HASH and the Winternitz chain
   ---------------------------------------------------------------------------

   --  RAND_HASH(L, R, SEED, ADRS) = H(KEY, (L xor BM0) || (R xor BM1)).
   --  ADRS with only the keyAndMask word (7) set to V (words 0..6 kept) -- what
   --  Rand_Hash varies for its key / two bitmasks.  Non-ghost so the body builds
   --  its addresses AS this term (the Post then matches definitionally).
   function Set7 (A : ADRS; V : Word) return ADRS is
     (A with delta 7 => V);

   --  Transparent model of Rand_Hash's 2n-byte hash message:
   --  (Lft xor PRF bitmask 1) || (Rgt xor PRF bitmask 2).
   function RH_M (Lft, Rgt, Pub_Seed : Byte_Array; A : ADRS) return Byte_Array is
     ([for K in 1 .. 2 * N =>
         (if K <= N then Xor_N (Lft, PRF (Pub_Seed, Set7 (A, 1))) (K)
          else Xor_N (Rgt, PRF (Pub_Seed, Set7 (A, 2))) (K - N))])
     with Ghost,
          Pre  => Lft'Length = N and then Rgt'Length = N
                  and then Pub_Seed'Length = N,
          Post => RH_M'Result'Length = 2 * N and then RH_M'Result'First = 1;

   function Rand_Hash (Lft, Rgt, Pub_Seed : Byte_Array; A : ADRS) return N_Bytes
     with Pre  => Lft'Length = N and then Rgt'Length = N and then Pub_Seed'Length = N,
          Post => Rand_Hash'Result
                  = H_Two (PRF (Pub_Seed, Set7 (A, 0)),
                           RH_M (Lft, Rgt, Pub_Seed, A))
   is
      Key : constant Byte_Array (1 .. N) := PRF (Pub_Seed, Set7 (A, 0));
      BM0 : constant Byte_Array (1 .. N) := PRF (Pub_Seed, Set7 (A, 1));
      BM1 : constant Byte_Array (1 .. N) := PRF (Pub_Seed, Set7 (A, 2));
      M   : Byte_Array (1 .. 2 * N) := (others => 0);
   begin
      M (1 .. N) := Xor_N (Lft, BM0);
      M (N + 1 .. 2 * N) := Xor_N (Rgt, BM1);
      --  M = RH_M (Lft, Rgt, ., A) (BM0/BM1 are the Set7 (A,1/2) bitmasks);
      --  bridge to the model under H_Two.
      pragma Assert
        (for all K in 0 .. 2 * N - 1 =>
           M (1 + K) = RH_M (Lft, Rgt, Pub_Seed, A) (1 + K));
      Lemma_H_Two_Cong (Key, M, PRF (Pub_Seed, Set7 (A, 0)),
                        RH_M (Lft, Rgt, Pub_Seed, A));
      return H_Two (Key, M);
   end Rand_Hash;

   --  Equal node values (same address) => equal Rand_Hash: the two halves
   --  Lft/Rgt xor the same bitmasks match (Lemma_Xor_Cong1), so the H_Two
   --  messages match (Lemma_H_Two_Cong).  Used for the L-tree leaf round-trip.
   procedure Lemma_Rand_Hash_Cong
     (Lft1, Rgt1, Lft2, Rgt2, Pub_Seed : Byte_Array; A : ADRS)
     with Ghost,
          Pre  => Lft1'Length = N and then Rgt1'Length = N
                  and then Lft2'Length = N and then Rgt2'Length = N
                  and then Pub_Seed'Length = N
                  and then (for all K in 0 .. N - 1 =>
                              Lft1 (Lft1'First + K) = Lft2 (Lft2'First + K))
                  and then (for all K in 0 .. N - 1 =>
                              Rgt1 (Rgt1'First + K) = Rgt2 (Rgt2'First + K)),
          Post => Rand_Hash (Lft1, Rgt1, Pub_Seed, A)
                  = Rand_Hash (Lft2, Rgt2, Pub_Seed, A)
   is
      B1 : constant Byte_Array (1 .. N) := PRF (Pub_Seed, Set7 (A, 1)) with Ghost;
      B2 : constant Byte_Array (1 .. N) := PRF (Pub_Seed, Set7 (A, 2)) with Ghost;
   begin
      --  the two messages agree half-by-half ...
      Lemma_Xor_Cong1 (Lft1, Lft2, B1);
      Lemma_Xor_Cong1 (Rgt1, Rgt2, B2);
      pragma Assert
        (for all K in 0 .. 2 * N - 1 =>
           RH_M (Lft1, Rgt1, Pub_Seed, A) (1 + K)
           = RH_M (Lft2, Rgt2, Pub_Seed, A) (1 + K));
      Lemma_Bytes_Eq (RH_M (Lft1, Rgt1, Pub_Seed, A),
                      RH_M (Lft2, Rgt2, Pub_Seed, A));
      --  ... so the H_Two over the same key matches.
      Lemma_H_Two_Cong
        (PRF (Pub_Seed, Set7 (A, 0)), RH_M (Lft1, Rgt1, Pub_Seed, A),
         PRF (Pub_Seed, Set7 (A, 0)), RH_M (Lft2, Rgt2, Pub_Seed, A));
   end Lemma_Rand_Hash_Cong;

   --  Equal-content seeds => equal RH_M message (the seed enters only through the
   --  two PRF bitmasks).
   procedure Lemma_RH_M_PS_Cong (Lft, Rgt, PS1, PS2 : Byte_Array; A : ADRS)
     with Ghost,
          Pre  => Lft'Length = N and then Rgt'Length = N
                  and then PS1'Length = N and then PS2'Length = N
                  and then (for all K in 0 .. N - 1 =>
                              PS1 (PS1'First + K) = PS2 (PS2'First + K)),
          Post => RH_M (Lft, Rgt, PS1, A) = RH_M (Lft, Rgt, PS2, A)
   is
   begin
      Lemma_PRF_Key_Cong (PS1, PS2, Set7 (A, 1));
      Lemma_PRF_Key_Cong (PS1, PS2, Set7 (A, 2));
      Lemma_Xor_Cong (Lft, PRF (PS1, Set7 (A, 1)), PRF (PS2, Set7 (A, 1)));
      Lemma_Xor_Cong (Rgt, PRF (PS1, Set7 (A, 2)), PRF (PS2, Set7 (A, 2)));
      Lemma_Bytes_Eq (RH_M (Lft, Rgt, PS1, A), RH_M (Lft, Rgt, PS2, A));
   end Lemma_RH_M_PS_Cong;

   --  Equal-content seeds => equal RAND_HASH (seed enters via the key PRF and the
   --  two RH_M bitmasks).
   procedure Lemma_Rand_Hash_PS_Cong (Lft, Rgt, PS1, PS2 : Byte_Array; A : ADRS)
     with Ghost,
          Pre  => Lft'Length = N and then Rgt'Length = N
                  and then PS1'Length = N and then PS2'Length = N
                  and then (for all K in 0 .. N - 1 =>
                              PS1 (PS1'First + K) = PS2 (PS2'First + K)),
          Post => Rand_Hash (Lft, Rgt, PS1, A) = Rand_Hash (Lft, Rgt, PS2, A)
   is
   begin
      Lemma_PRF_Key_Cong (PS1, PS2, Set7 (A, 0));
      Lemma_RH_M_PS_Cong (Lft, Rgt, PS1, PS2, A);
      Lemma_H_Two_Cong (PRF (PS1, Set7 (A, 0)), RH_M (Lft, Rgt, PS1, A),
                        PRF (PS2, Set7 (A, 0)), RH_M (Lft, Rgt, PS2, A));
   end Lemma_Rand_Hash_PS_Cong;

   --  Functional model of the WOTS+ chain.  Chain = Chain_Spec (the loop
   --  computes it) and the model COMPOSES (Lemma_Chain_Compose): chaining
   --  S1 + S2 steps = chaining S1 then S2.  That composition is the WOTS+
   --  round-trip core (PK_From_Sig resumes, from the signature, the chain
   --  Sign stopped at, reaching the public key).  Now that F/PRF/Xor_N carry
   --  determinism postconditions, their congruence (Lemma_F/PRF/Xor_Cong)
   --  discharges each step's working-address rewrite.

   --  ADRS with the hash-address word (6) and key/bitmask word (7) set --
   --  what the chain loop writes into its working address each step.
   function Set67 (A : ADRS; I : Natural; V : Word) return ADRS is
     (A with delta 6 => Word (I), 7 => V)
     with Ghost;

   --  Functional model of the WOTS+ chain.  One step at index I is
   --  F (PRF key, Tmp xor PRF bitmask); we inline that step directly into the
   --  recursion rather than naming a separate Chain_Step function, because
   --  gnatprove would not reliably fold a Chain_Step call back from its
   --  expanded F-form inside the loop body (the expanded form proves, the
   --  re-folded call does not).  Hidden globally so Chain's Post (= Chain_Spec)
   --  stays an opaque term for the WOTS/tree/verify callers (keeping their VC
   --  context small); unfolded only inside Chain and Lemma_Chain_Compose.
   function Chain_Spec
     (X : Byte_Array; Start, Steps : Natural; Pub_Seed : Byte_Array; A : ADRS)
      return N_Bytes
   is (if Steps = 0 then X
       else F (PRF (Pub_Seed, Set67 (A, Start + Steps - 1, 0)),
               Xor_N (Chain_Spec (X, Start, Steps - 1, Pub_Seed, A),
                      PRF (Pub_Seed, Set67 (A, Start + Steps - 1, 1)))))
     with Ghost, Subprogram_Variant => (Decreases => Steps),
          Pre => X'Length = N and then Pub_Seed'Length = N
                 and then Start <= W and then Steps <= W
                 and then Start + Steps <= W;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Chain_Spec);

   --  chain(X, start, steps, SEED, ADRS): apply F steps times.
   function Chain
     (X : Byte_Array; Start, Steps : Natural; Pub_Seed : Byte_Array; A : ADRS)
      return N_Bytes
     with Pre  => X'Length = N and then Pub_Seed'Length = N
                  and then Start <= W and then Steps <= W
                  and then Start + Steps <= W,
          Post => Chain'Result = Chain_Spec (X, Start, Steps, Pub_Seed, A)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Chain_Spec);
      Tmp : Byte_Array (1 .. N) := X;
      A2  : ADRS := A;
      Key : Byte_Array (1 .. N);
      BM  : Byte_Array (1 .. N);
   begin
      for C in 1 .. Steps loop
         --  A2's structural words stay equal to A (the loop only writes words
         --  6/7), so each step's working address is exactly Set67 (A, I, .) --
         --  making the body equal Chain_Step and Tmp equal the model.
         pragma Loop_Invariant (for all K in 0 .. 5 => A2 (K) = A (K));
         pragma Loop_Invariant (Tmp = Chain_Spec (X, Start, C - 1, Pub_Seed, A));
         declare
            I    : constant Natural := Start + C - 1;
            T0   : constant Byte_Array (1 .. N) := Tmp with Ghost;
            Prev : constant Byte_Array (1 .. N) :=
              Chain_Spec (X, Start, C - 1, Pub_Seed, A) with Ghost;
         begin
            A2 (6) := Word (I);          --  hash address
            A2 (7) := 0;  Key := PRF (Pub_Seed, A2);
            pragma Assert (A2 = Set67 (A, I, 0));
            Lemma_PRF_Cong (Pub_Seed, A2, Set67 (A, I, 0));
            A2 (7) := 1;  BM  := PRF (Pub_Seed, A2);
            pragma Assert (A2 = Set67 (A, I, 1));
            Lemma_PRF_Cong (Pub_Seed, A2, Set67 (A, I, 1));
            Lemma_Xor_Cong (Tmp, BM, PRF (Pub_Seed, Set67 (A, I, 1)));
            Lemma_F_Cong (Key, Xor_N (Tmp, BM),
                          PRF (Pub_Seed, Set67 (A, I, 0)),
                          Xor_N (Tmp, PRF (Pub_Seed, Set67 (A, I, 1))));
            Tmp := F (Key, Xor_N (Tmp, BM));
            --  (a) Lemma_F_Cong rewrote Key/BM to their Set67 (A,..) forms, so
            --  Tmp is exactly the inlined chain step over T0 at index I.
            pragma Assert
              (Tmp = F (PRF (Pub_Seed, Set67 (A, I, 0)),
                        Xor_N (T0, PRF (Pub_Seed, Set67 (A, I, 1)))));
            --  (b) T0 = Prev = Chain_Spec (.., C-1) (the invariant), but that
            --  array equality does not rewrite under the F/xor on its own;
            --  bridge it so the step over T0 equals the step over Prev -- which
            --  IS the Chain_Spec (.., C) unfold (I = Start + C - 1).
            pragma Assert (T0 = Prev);
            Lemma_Xor_Cong1 (T0, Prev, PRF (Pub_Seed, Set67 (A, I, 1)));
            Lemma_F_Cong
              (PRF (Pub_Seed, Set67 (A, I, 0)),
               Xor_N (T0, PRF (Pub_Seed, Set67 (A, I, 1))),
               PRF (Pub_Seed, Set67 (A, I, 0)),
               Xor_N (Prev, PRF (Pub_Seed, Set67 (A, I, 1))));
            pragma Assert (Tmp = Chain_Spec (X, Start, C, Pub_Seed, A));
         end;
      end loop;
      return Tmp;
   end Chain;

   --  The chain composes: chaining S1 + S2 steps from Start = chaining S1 then
   --  S2 more.  Structural induction on S2 (both sides take one more chain step
   --  at the same index over the equal-by-IH shorter chain).
   procedure Lemma_Chain_Compose
     (X : Byte_Array; Start, S1, S2 : Natural; Pub_Seed : Byte_Array; A : ADRS)
     with Ghost,
          Subprogram_Variant => (Decreases => S2),
          Pre  => X'Length = N and then Pub_Seed'Length = N
                  and then Start <= W and then S1 <= W and then S2 <= W
                  and then Start + S1 + S2 <= W,
          Post => Chain_Spec (X, Start, S1 + S2, Pub_Seed, A)
                  = Chain_Spec (Chain_Spec (X, Start, S1, Pub_Seed, A),
                                Start + S1, S2, Pub_Seed, A)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Chain_Spec);
   begin
      if S2 /= 0 then
         declare
            Idx : constant Natural := Start + S1 + S2 - 1;
            K   : constant Byte_Array (1 .. N) :=
              PRF (Pub_Seed, Set67 (A, Idx, 0)) with Ghost;
            B   : constant Byte_Array (1 .. N) :=
              PRF (Pub_Seed, Set67 (A, Idx, 1)) with Ghost;
            --  the two (equal-by-IH) shorter chains the last step folds over
            In1 : constant Byte_Array (1 .. N) :=
              Chain_Spec (X, Start, S1 + S2 - 1, Pub_Seed, A) with Ghost;
            In2 : constant Byte_Array (1 .. N) :=
              Chain_Spec (Chain_Spec (X, Start, S1, Pub_Seed, A),
                          Start + S1, S2 - 1, Pub_Seed, A) with Ghost;
         begin
            Lemma_Chain_Compose (X, Start, S1, S2 - 1, Pub_Seed, A);
            pragma Assert (In1 = In2);   --  the induction hypothesis
            --  The last step F (K, . xor B) is a function of its chain input,
            --  but array equality of In1/In2 does not rewrite under the hashes
            --  on its own -- bridge it with the xor/F congruence lemmas.
            Lemma_Xor_Cong1 (In1, In2, B);
            Lemma_F_Cong (K, Xor_N (In1, B), K, Xor_N (In2, B));
            --  Both full chains unfold to that same last step over In1 / In2.
            pragma Assert
              (Chain_Spec (X, Start, S1 + S2, Pub_Seed, A) = F (K, Xor_N (In1, B)));
            pragma Assert
              (Chain_Spec (Chain_Spec (X, Start, S1, Pub_Seed, A),
                           Start + S1, S2, Pub_Seed, A) = F (K, Xor_N (In2, B)));
         end;
      end if;
   end Lemma_Chain_Compose;

   --  Equal-content seeds => equal chain (induction on Steps; the seed enters
   --  each step only through the F key PRF and the bitmask PRF).
   procedure Lemma_Chain_PS_Cong
     (X : Byte_Array; Start, Steps : Natural; PS1, PS2 : Byte_Array; A : ADRS)
     with Ghost, Subprogram_Variant => (Decreases => Steps),
          Pre  => X'Length = N and then PS1'Length = N and then PS2'Length = N
                  and then Start <= W and then Steps <= W and then Start + Steps <= W
                  and then (for all K in 0 .. N - 1 =>
                              PS1 (PS1'First + K) = PS2 (PS2'First + K)),
          Post => Chain_Spec (X, Start, Steps, PS1, A)
                  = Chain_Spec (X, Start, Steps, PS2, A)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Chain_Spec);
   begin
      if Steps /= 0 then
         Lemma_Chain_PS_Cong (X, Start, Steps - 1, PS1, PS2, A);  -- IH
         Lemma_PRF_Key_Cong (PS1, PS2, Set67 (A, Start + Steps - 1, 0));
         Lemma_PRF_Key_Cong (PS1, PS2, Set67 (A, Start + Steps - 1, 1));
         Lemma_Xor_Cong
           (Chain_Spec (X, Start, Steps - 1, PS1, A),
            PRF (PS1, Set67 (A, Start + Steps - 1, 1)),
            PRF (PS2, Set67 (A, Start + Steps - 1, 1)));
         Lemma_Xor_Cong1
           (Chain_Spec (X, Start, Steps - 1, PS1, A),
            Chain_Spec (X, Start, Steps - 1, PS2, A),
            PRF (PS2, Set67 (A, Start + Steps - 1, 1)));
         Lemma_F_Cong
           (PRF (PS1, Set67 (A, Start + Steps - 1, 0)),
            Xor_N (Chain_Spec (X, Start, Steps - 1, PS1, A),
                   PRF (PS1, Set67 (A, Start + Steps - 1, 1))),
            PRF (PS2, Set67 (A, Start + Steps - 1, 0)),
            Xor_N (Chain_Spec (X, Start, Steps - 1, PS2, A),
                   PRF (PS2, Set67 (A, Start + Steps - 1, 1))));
      end if;
   end Lemma_Chain_PS_Cong;

   --  Chaining is a function of its input chain value: equal-content inputs
   --  give equal chains.  (Like the address case, array "=" of the inputs does
   --  not rewrite under the hidden Chain_Spec; induction on Steps + the xor/F
   --  congruence on the running value.)  Used to substitute, in the round-trip,
   --  a WOTS signature element for the partial chain Sign stopped at.
   procedure Lemma_Chain_Input_Cong
     (X1, X2 : Byte_Array; Start, Steps : Natural; Pub_Seed : Byte_Array;
      A : ADRS)
     with Ghost,
          Subprogram_Variant => (Decreases => Steps),
          Pre  => X1'Length = N and then X2'Length = N and then Pub_Seed'Length = N
                  and then Start <= W and then Steps <= W and then Start + Steps <= W
                  and then (for all K in 0 .. N - 1 =>
                              X1 (X1'First + K) = X2 (X2'First + K)),
          Post => Chain_Spec (X1, Start, Steps, Pub_Seed, A)
                  = Chain_Spec (X2, Start, Steps, Pub_Seed, A)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Chain_Spec);
   begin
      if Steps = 0 then
         Lemma_Bytes_Eq (X1, X2);   --  Chain_Spec (.,0) = X1 = X2
      else
         declare
            Idx : constant Natural := Start + Steps - 1;
            K   : constant Byte_Array (1 .. N) :=
              PRF (Pub_Seed, Set67 (A, Idx, 0)) with Ghost;
            B   : constant Byte_Array (1 .. N) :=
              PRF (Pub_Seed, Set67 (A, Idx, 1)) with Ghost;
            C1  : constant Byte_Array (1 .. N) :=
              Chain_Spec (X1, Start, Steps - 1, Pub_Seed, A) with Ghost;
            C2  : constant Byte_Array (1 .. N) :=
              Chain_Spec (X2, Start, Steps - 1, Pub_Seed, A) with Ghost;
         begin
            Lemma_Chain_Input_Cong (X1, X2, Start, Steps - 1, Pub_Seed, A);
            pragma Assert (C1 = C2);   --  the induction hypothesis
            Lemma_Xor_Cong1 (C1, C2, B);
            Lemma_F_Cong (K, Xor_N (C1, B), K, Xor_N (C2, B));
            pragma Assert
              (Chain_Spec (X1, Start, Steps, Pub_Seed, A) = F (K, Xor_N (C1, B)));
            pragma Assert
              (Chain_Spec (X2, Start, Steps, Pub_Seed, A) = F (K, Xor_N (C2, B)));
         end;
      end if;
   end Lemma_Chain_Input_Cong;

   --  The WOTS+ chain round-trip, per chain: if Sig_I is the partial chain
   --  WOTS_Sign produced (chain (Sk, 0, D)), then resuming it from D for the
   --  remaining W-1-D steps reaches chain (Sk, 0, W-1) -- the public key.
   --  Substitute the input (Input_Cong), then compose D and W-1-D (Compose).
   procedure Lemma_WOTS_Chain_RT
     (Sk, Pub_Seed, Sig_I : Byte_Array; D : Natural; A : ADRS)
     with Ghost,
          Pre  => Sk'Length = N and then Pub_Seed'Length = N
                  and then Sig_I'Length = N and then D <= W - 1
                  and then (for all K in 0 .. N - 1 =>
                              Sig_I (Sig_I'First + K)
                              = Chain_Spec (Sk, 0, D, Pub_Seed, A) (1 + K)),
          Post => Chain_Spec (Sig_I, D, W - 1 - D, Pub_Seed, A)
                  = Chain_Spec (Sk, 0, W - 1, Pub_Seed, A)
   is
   begin
      --  Sig_I (positionally) = chain (Sk, 0, D), so resuming over Sig_I =
      --  resuming over that chain ...
      Lemma_Chain_Input_Cong
        (Sig_I, Chain_Spec (Sk, 0, D, Pub_Seed, A), D, W - 1 - D, Pub_Seed, A);
      --  ... and chaining D then W-1-D more = chaining W-1 from the start.
      Lemma_Chain_Compose (Sk, 0, D, W - 1 - D, Pub_Seed, A);
   end Lemma_WOTS_Chain_RT;

   ---------------------------------------------------------------------------
   --  base_w and the WOTS+ message digits (length Len = 67)
   ---------------------------------------------------------------------------

   type Digit_Array is array (0 .. Len - 1) of Natural;

   --  Functional model of the Winternitz digits, so equal-content messages give
   --  equal digits (Compute_Digits is opaque to gnatprove -- it has only a
   --  bounding Post, so f(A)=f(B) does NOT follow from A=B; the model below is a
   --  transparent function of the bytes, hence congruent).  J-th nibble: high
   --  then low of byte J/2.
   function Nibble (M : Byte_Array; J : Natural) return Natural is
     (if J mod 2 = 0 then Natural (Shift_Right (M (M'First + J / 2), 4))
      else Natural (M (M'First + J / 2) and 16#0F#))
     with Ghost, Pre => M'Length = N and then J < Len1,
          Post => Nibble'Result <= 15;

   --  Partial Winternitz checksum sum_{K<J} (15 - nibble K).
   function Csum_Spec (M : Byte_Array; J : Natural) return Natural is
     (if J = 0 then 0 else Csum_Spec (M, J - 1) + (15 - Nibble (M, J - 1)))
     with Ghost, Subprogram_Variant => (Decreases => J),
          Pre  => M'Length = N and then J <= Len1,
          Post => Csum_Spec'Result <= J * 15;

   --  Equal-content messages have an equal partial checksum (induction on J).
   procedure Lemma_Csum_Cong (A, B : Byte_Array; J : Natural)
     with Ghost, Subprogram_Variant => (Decreases => J),
          Pre  => A'Length = N and then B'Length = N and then J <= Len1
                  and then (for all K in 0 .. N - 1 =>
                              A (A'First + K) = B (B'First + K)),
          Post => Csum_Spec (A, J) = Csum_Spec (B, J)
   is
   begin
      if J /= 0 then
         Lemma_Csum_Cong (A, B, J - 1);
      end if;
   end Lemma_Csum_Cong;

   --  Full digit model: 64 message nibbles then 3 checksum nibbles of (csum*16).
   function Digits_Spec (M : Byte_Array) return Digit_Array is
     ([for I in Digit_Array'Range =>
         (if I < Len1 then Nibble (M, I)
          elsif I = Len1 then
            Natural (Shift_Right
              (Byte (Shift_Right (Word (Csum_Spec (M, Len1) * 16), 8) and 16#FF#),
               4))
          elsif I = Len1 + 1 then
            Natural (Byte (Shift_Right (Word (Csum_Spec (M, Len1) * 16), 8)
                           and 16#FF#) and 16#0F#)
          else
            Natural (Shift_Right
              (Byte (Word (Csum_Spec (M, Len1) * 16) and 16#FF#), 4)))])
     with Ghost, Pre => M'Length = N;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Digits_Spec);

   --  The 64 message nibbles, the 3 checksum nibbles (w = 16).
   function Compute_Digits (M_Prime : Byte_Array) return Digit_Array
     with Pre  => M_Prime'Length = N,
          Post => (for all I in Digit_Array'Range => Compute_Digits'Result (I) <= 15)
                  and then Compute_Digits'Result = Digits_Spec (M_Prime)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Digits_Spec);
      D     : Digit_Array := (others => 0);
      Csum  : Natural := 0;
   begin
      --  message part: 64 nibbles, high nibble first (= Nibble; the running sum
      --  = Csum_Spec, so the result matches Digits_Spec).
      for J in 0 .. Len1 - 1 loop
         pragma Loop_Invariant (for all I in 0 .. J - 1 => D (I) <= 15);
         pragma Loop_Invariant
           (for all I in 0 .. J - 1 => D (I) = Nibble (M_Prime, I));
         pragma Loop_Invariant (Csum = Csum_Spec (M_Prime, J));
         pragma Loop_Invariant (Csum <= J * 15);
         declare
            B : constant Byte := M_Prime (M_Prime'First + J / 2);
            V : constant Natural :=
              (if J mod 2 = 0 then Natural (Shift_Right (B, 4))
               else Natural (B and 16#0F#));
         begin
            D (J) := V;
            Csum := Csum + (15 - V);
         end;
      end loop;
      --  checksum: shift left by 4, take 3 base-16 digits of the 2-byte value.
      Csum := Csum * 16;     --  << (8 - (Len2*4 mod 8)) = << 4
      declare
         C0 : constant Byte := Byte (Shift_Right (Word (Csum), 8) and 16#FF#);
         C1 : constant Byte := Byte (Word (Csum) and 16#FF#);
      begin
         D (Len1)     := Natural (Shift_Right (C0, 4));
         D (Len1 + 1) := Natural (C0 and 16#0F#);
         D (Len1 + 2) := Natural (Shift_Right (C1, 4));
      end;
      --  the digits equal the model element by element (Csum now = Csum_Spec
      --  (M_Prime, Len1) * 16, so the three checksum nibbles match too).
      pragma Assert
        (for all I in Digit_Array'Range => D (I) = Digits_Spec (M_Prime) (I));
      pragma Assert (D = Digits_Spec (M_Prime));
      return D;
   end Compute_Digits;

   --  Equal-content messages give equal Winternitz digits.  Compute_Digits is
   --  opaque, but its Post exposes Compute_Digits = Digits_Spec, and Digits_Spec
   --  is a transparent function of the bytes (Nibble / Csum_Spec), so equal
   --  content gives equal digits.  Sign / the round-trip call this to rewrite the
   --  signer's digest M_Pr to the verifier's H_Msg term in the WOTS blocks.
   procedure Lemma_Compute_Digits_Cong (A, B : N_Bytes)
     with Ghost,
          Pre  => (for all K in 1 .. N => A (K) = B (K)),
          Post => Compute_Digits (A) = Compute_Digits (B)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Digits_Spec);
   begin
      Lemma_Bytes_Eq (A, B);
      Lemma_Csum_Cong (A, B, Len1);
      pragma Assert
        (for all I in Digit_Array'Range =>
           Digits_Spec (A) (I) = Digits_Spec (B) (I));
      pragma Assert (Digits_Spec (A) = Digits_Spec (B));
   end Lemma_Compute_Digits_Cong;

   ---------------------------------------------------------------------------
   --  WOTS+ public key, signature, and public-key-from-signature
   ---------------------------------------------------------------------------

   --  Chain I's working address: A_OTS with the chain-address word (5) set to I.
   --  Used (non-ghost) to BUILD each chain's address, so the body's A IS this
   --  term -- the Posts speak of Chain_Spec over WOTS_Addr (A_OTS, I) and match
   --  definitionally (Chain_Spec, hidden, is not congruent over a mere ADRS "=").
   --  Returns constrained ADRS (0 .. 7), so it is secondary-stack-free (Muen).
   function WOTS_Addr (A_OTS : ADRS; I : Natural) return ADRS is
     (A_OTS with delta 5 => Word (I));

   --  ADRS for OTS chain I, derived secret element.
   --  The PRF_keygen address for chain I's secret key (chain I, hash 0, mask 0):
   --  a named term so WOTS_SK's Post and its seed-congruence share it exactly.
   function SK_Addr (A_OTS : ADRS; I : Natural) return ADRS is
     (A_OTS with delta 5 => Word (I), 6 => 0, 7 => 0)
     with Ghost;

   function WOTS_SK (SK_Seed, Pub_Seed : Byte_Array; A_OTS : ADRS; I : Natural)
      return N_Bytes
     with Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N and then I < Len,
          Post => WOTS_SK'Result = PRF_KG (SK_Seed, Pub_Seed, SK_Addr (A_OTS, I))
   is
      A : ADRS := A_OTS;
   begin
      A (5) := Word (I);   --  chain address
      A (6) := 0;          --  hash address
      A (7) := 0;          --  keyAndMask
      pragma Assert (A = SK_Addr (A_OTS, I));   --  the built address IS SK_Addr
      Lemma_ADRS_Cong (A, SK_Addr (A_OTS, I));
      Lemma_Bytes_Eq (PRF_KG_Buf (SK_Seed, Pub_Seed, A),
                      PRF_KG_Buf (SK_Seed, Pub_Seed, SK_Addr (A_OTS, I)));
      Lemma_Hash_Cong (PRF_KG_Buf (SK_Seed, Pub_Seed, A),
                       PRF_KG_Buf (SK_Seed, Pub_Seed, SK_Addr (A_OTS, I)));
      return PRF_KG (SK_Seed, Pub_Seed, A);
   end WOTS_SK;

   procedure WOTS_PK
     (SK_Seed, Pub_Seed : Byte_Array; A_OTS : ADRS; PK_Out : out Byte_Array)
     with Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then PK_Out'Length = Len * N,
          Post => (for all I in 0 .. Len - 1 =>
                     PK_Out (PK_Out'First + I * N
                             .. PK_Out'First + I * N + (N - 1))
                     = Chain_Spec (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, I),
                                   0, W - 1, Pub_Seed, WOTS_Addr (A_OTS, I)))
   is
      F0 : constant Natural := PK_Out'First;
   begin
      PK_Out := (others => 0);
      for I in 0 .. Len - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              PK_Out (F0 + J * N .. F0 + J * N + (N - 1))
              = Chain_Spec (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, J),
                            0, W - 1, Pub_Seed, WOTS_Addr (A_OTS, J)));
         declare
            --  A IS WOTS_Addr (A_OTS, I) -- the Post's address term, matched
            --  definitionally (Chain_Spec is hidden, not ADRS-"="-congruent).
            A : constant ADRS := WOTS_Addr (A_OTS, I);
            Sk : constant Byte_Array := WOTS_SK (SK_Seed, Pub_Seed, A_OTS, I);
         begin
            PK_Out (F0 + I * N .. F0 + I * N + (N - 1)) :=
              Chain (Sk, 0, W - 1, Pub_Seed, A);
         end;
      end loop;
   end WOTS_PK;

   procedure WOTS_Sign
     (SK_Seed, Pub_Seed : Byte_Array; A_OTS : ADRS; M_Prime : Byte_Array;
      Sig_Out : out Byte_Array)
     with Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then M_Prime'Length = N and then Sig_Out'Length = Len * N,
          Post => (for all I in 0 .. Len - 1 =>
                     Sig_Out (Sig_Out'First + I * N
                              .. Sig_Out'First + I * N + (N - 1))
                     = Chain_Spec (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, I),
                                   0, Compute_Digits (M_Prime) (I),
                                   Pub_Seed, WOTS_Addr (A_OTS, I)))
   is
      D  : constant Digit_Array := Compute_Digits (M_Prime);
      F0 : constant Natural := Sig_Out'First;
   begin
      Sig_Out := (others => 0);
      for I in 0 .. Len - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              Sig_Out (F0 + J * N .. F0 + J * N + (N - 1))
              = Chain_Spec (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, J),
                            0, D (J), Pub_Seed, WOTS_Addr (A_OTS, J)));
         declare
            A : constant ADRS := WOTS_Addr (A_OTS, I);
            Sk : constant Byte_Array := WOTS_SK (SK_Seed, Pub_Seed, A_OTS, I);
         begin
            Sig_Out (F0 + I * N .. F0 + I * N + (N - 1)) :=
              Chain (Sk, 0, D (I), Pub_Seed, A);
         end;
      end loop;
   end WOTS_Sign;

   procedure WOTS_PK_From_Sig
     (Sig : Byte_Array; Off : Natural; Pub_Seed : Byte_Array; A_OTS : ADRS;
      M_Prime : Byte_Array; PK_Out : out Byte_Array)
     with Pre  => Pub_Seed'Length = N and then M_Prime'Length = N
                  and then PK_Out'Length = Len * N
                  and then Sig'Length <= 2 ** 20
                  and then Off <= Sig'Length - Len * N,
          Post => (for all I in 0 .. Len - 1 =>
                     PK_Out (PK_Out'First + I * N
                             .. PK_Out'First + I * N + (N - 1))
                     = Chain_Spec
                         (Sig (Sig'First + Off + I * N
                               .. Sig'First + Off + I * N + (N - 1)),
                          Compute_Digits (M_Prime) (I),
                          W - 1 - Compute_Digits (M_Prime) (I),
                          Pub_Seed, WOTS_Addr (A_OTS, I)))
   is
      D  : constant Digit_Array := Compute_Digits (M_Prime);
      F0 : constant Natural := PK_Out'First;
   begin
      PK_Out := (others => 0);
      for I in 0 .. Len - 1 loop
         pragma Loop_Invariant (Off + I * N + N <= Sig'Length);
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              PK_Out (F0 + J * N .. F0 + J * N + (N - 1))
              = Chain_Spec
                  (Sig (Sig'First + Off + J * N
                        .. Sig'First + Off + J * N + (N - 1)),
                   D (J), W - 1 - D (J), Pub_Seed, WOTS_Addr (A_OTS, J)));
         declare
            A    : constant ADRS := WOTS_Addr (A_OTS, I);
            SOff : constant Natural := Sig'First + Off + I * N;
            Sig_I : constant Byte_Array := Sig (SOff .. SOff + (N - 1));
         begin
            PK_Out (F0 + I * N .. F0 + I * N + (N - 1)) :=
              Chain (Sig_I, D (I), W - 1 - D (I), Pub_Seed, A);
         end;
      end loop;
   end WOTS_PK_From_Sig;

   --  WOTS+ round-trip: given a signature Sig = WOTS_Sign (SK, A_OTS, m), the
   --  public key PK = WOTS_PK (SK, A_OTS), and the recomputed PKp =
   --  WOTS_PK_From_Sig (Sig, 0, A_OTS, m), every chain matches: PKp = PK.  Each
   --  chain resumes Sig's partial chain (Sk, 0, D(i)) for W-1-D(i) more steps,
   --  reaching (Sk, 0, W-1) = PK's chain (Lemma_WOTS_Chain_RT per chain).  The
   --  three hypotheses are exactly the three procedures' postconditions, so a
   --  caller discharges them verbatim from the calls.
   procedure Lemma_WOTS_Round_Trip
     (SK_Seed, Pub_Seed : Byte_Array; A_OTS : ADRS; M_Prime : Byte_Array;
      Sig, PK, PKp : Byte_Array)
     with Ghost,
          Pre  =>
            SK_Seed'Length = N and then Pub_Seed'Length = N
            and then M_Prime'Length = N
            and then Sig'Length = Len * N and then PK'Length = Len * N
            and then PKp'Length = Len * N
            and then (for all I in 0 .. Len - 1 =>
                        Sig (Sig'First + I * N .. Sig'First + I * N + (N - 1))
                        = Chain_Spec (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, I), 0,
                                      Compute_Digits (M_Prime) (I), Pub_Seed,
                                      WOTS_Addr (A_OTS, I)))
            and then (for all I in 0 .. Len - 1 =>
                        PK (PK'First + I * N .. PK'First + I * N + (N - 1))
                        = Chain_Spec (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, I), 0,
                                      W - 1, Pub_Seed, WOTS_Addr (A_OTS, I)))
            and then (for all I in 0 .. Len - 1 =>
                        PKp (PKp'First + I * N .. PKp'First + I * N + (N - 1))
                        = Chain_Spec
                            (Sig (Sig'First + I * N
                                  .. Sig'First + I * N + (N - 1)),
                             Compute_Digits (M_Prime) (I),
                             W - 1 - Compute_Digits (M_Prime) (I),
                             Pub_Seed, WOTS_Addr (A_OTS, I))),
          Post => (for all I in 0 .. Len - 1 =>
                     PKp (PKp'First + I * N .. PKp'First + I * N + (N - 1))
                     = PK (PK'First + I * N .. PK'First + I * N + (N - 1)))
   is
   begin
      for I in 0 .. Len - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              PKp (PKp'First + J * N .. PKp'First + J * N + (N - 1))
              = PK (PK'First + J * N .. PK'First + J * N + (N - 1)));
         --  Sig (slice I) is positionally chain (Sk, 0, D(I)); resume it to
         --  chain (Sk, 0, W-1) = PK (slice I).
         Lemma_WOTS_Chain_RT
           (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, I), Pub_Seed,
            Sig (Sig'First + I * N .. Sig'First + I * N + (N - 1)),
            Compute_Digits (M_Prime) (I), WOTS_Addr (A_OTS, I));
      end loop;
   end Lemma_WOTS_Round_Trip;

   ---------------------------------------------------------------------------
   --  L-tree: compress a WOTS+ public key (Len nodes) into one n-byte leaf.
   --  Functional model: one reduction level (LT_Step) hashes adjacent node
   --  pairs (carrying a lone odd node), and LTree_Spec recurses level by level
   --  to the single leaf.  The model is a deterministic function of the input
   --  nodes (Lemma_LTree_Input_Cong), so equal WOTS public keys -- the WOTS
   --  round-trip -- give equal leaves.
   ---------------------------------------------------------------------------

   --  L-tree working address for height Ht, pair index I (words 5/6).
   function LT_Addr (A_LT : ADRS; Ht : Word; I : Natural) return ADRS is
     (A_LT with delta 5 => Ht, 6 => Word (I));

   --  One reduction level: L nodes -> ceil(L/2) nodes.  Output block i (<L/2) is
   --  RAND_HASH of input blocks 2i, 2i+1; if L is odd, the last output block is
   --  the carried lone node (input block L-1).
   function LT_Step
     (Nodes : Byte_Array; L : Natural; Ht : Word; Pub_Seed : Byte_Array;
      A_LT : ADRS) return Byte_Array
   is
     ([for K in 1 .. ((L + 1) / 2) * N =>
         (if (K - 1) / N < L / 2 then
            Rand_Hash
              (Nodes (Nodes'First + 2 * ((K - 1) / N) * N
                      .. Nodes'First + 2 * ((K - 1) / N) * N + (N - 1)),
               Nodes (Nodes'First + (2 * ((K - 1) / N) + 1) * N
                      .. Nodes'First + (2 * ((K - 1) / N) + 1) * N + (N - 1)),
               Pub_Seed, LT_Addr (A_LT, Ht, (K - 1) / N)) (1 + (K - 1) mod N)
          else
            Nodes (Nodes'First + (L - 1) * N + (K - 1) mod N))])
     with Ghost,
          Pre  => L in 2 .. Len and then Nodes'Length = L * N
                  and then Pub_Seed'Length = N,
          Post => LT_Step'Result'Length = ((L + 1) / 2) * N
                  and then LT_Step'Result'First = 1;
   --  Hidden so a level's blocks are OPAQUE terms (the byte aggregate does not
   --  re-unfold under transitivity).  Block b's value is recovered, once, by
   --  Lemma_LT_Step_Block below; congruence then composes those opaque blocks.
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", LT_Step);

   --  Block b of a reduction level: RAND_HASH of input pair (b < L/2), or the
   --  carried lone node L-1 (b = L/2, odd L).  The ONLY place LT_Step unfolds.
   procedure Lemma_LT_Step_Block
     (Nodes : Byte_Array; L : Natural; Ht : Word; Pub_Seed : Byte_Array;
      A_LT : ADRS; B : Natural)
     with Ghost,
          Pre  => L in 2 .. Len and then Nodes'Length = L * N
                  and then Pub_Seed'Length = N and then B < (L + 1) / 2,
          Post =>
            (if B < L / 2 then
               (for all Q in 0 .. N - 1 =>
                  LT_Step (Nodes, L, Ht, Pub_Seed, A_LT) (1 + B * N + Q)
                  = Rand_Hash
                      (Nodes (Nodes'First + 2 * B * N
                              .. Nodes'First + 2 * B * N + (N - 1)),
                       Nodes (Nodes'First + (2 * B + 1) * N
                              .. Nodes'First + (2 * B + 1) * N + (N - 1)),
                       Pub_Seed, LT_Addr (A_LT, Ht, B)) (1 + Q))
             else
               (for all Q in 0 .. N - 1 =>
                  LT_Step (Nodes, L, Ht, Pub_Seed, A_LT) (1 + B * N + Q)
                  = Nodes (Nodes'First + (L - 1) * N + Q)))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", LT_Step);
   begin
      null;
   end Lemma_LT_Step_Block;

   --  The leaf: recurse the reduction until one node remains.
   function LTree_Spec
     (Nodes : Byte_Array; L : Natural; Ht : Word; Pub_Seed : Byte_Array;
      A_LT : ADRS) return N_Bytes
   is
     (if L <= 1 then Nodes (Nodes'First .. Nodes'First + (N - 1))
      else LTree_Spec (LT_Step (Nodes, L, Ht, Pub_Seed, A_LT),
                       (L + 1) / 2, Ht + 1, Pub_Seed, A_LT))
     with Ghost,
          Subprogram_Variant => (Decreases => L),
          Pre  => L in 1 .. Len and then Nodes'Length = L * N
                  and then Pub_Seed'Length = N,
          Post => LTree_Spec'Result'Length = N;

   --  One block of a reduction level is equal on equal-content inputs.  Heavy
   --  per-block reasoning confined to its own small context (the index-form
   --  bridges + RAND_HASH congruence would otherwise tip the caller's loop).
   procedure Lemma_LT_Step_Block_Eq
     (X1, X2 : Byte_Array; L : Natural; Ht : Word; Pub_Seed : Byte_Array;
      A_LT : ADRS; B : Natural)
     with Ghost,
          Pre  => L in 2 .. Len and then X1'Length = L * N
                  and then X2'Length = L * N and then Pub_Seed'Length = N
                  and then B < (L + 1) / 2
                  and then (for all K in 0 .. L * N - 1 =>
                              X1 (X1'First + K) = X2 (X2'First + K)),
          Post => (for all P in B * N .. (B + 1) * N - 1 =>
                     LT_Step (X1, L, Ht, Pub_Seed, A_LT) (1 + P)
                     = LT_Step (X2, L, Ht, Pub_Seed, A_LT) (1 + P))
   is
   begin
      Lemma_LT_Step_Block (X1, L, Ht, Pub_Seed, A_LT, B);
      Lemma_LT_Step_Block (X2, L, Ht, Pub_Seed, A_LT, B);
      if B < L / 2 then
         --  block B is RAND_HASH of input pair B; equal pair => equal block.
         --  Bridge the precondition index form "F + (k)" to the slice form
         --  "F + a + Q" by reflexivity (gnatprove does not re-associate indices).
         pragma Assert (2 * B + 1 < L);
         pragma Assert (for all Q in 0 .. N - 1 => 2 * B * N + Q < L * N);
         pragma Assert (for all Q in 0 .. N - 1 => (2 * B + 1) * N + Q < L * N);
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X1 (X1'First + (2 * B * N + Q)) = X2 (X2'First + (2 * B * N + Q)));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X1 (X1'First + 2 * B * N + Q) = X1 (X1'First + (2 * B * N + Q)));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X2 (X2'First + 2 * B * N + Q) = X2 (X2'First + (2 * B * N + Q)));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X1 (X1'First + 2 * B * N + Q) = X2 (X2'First + 2 * B * N + Q));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X1 (X1'First + ((2 * B + 1) * N + Q))
              = X2 (X2'First + ((2 * B + 1) * N + Q)));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X1 (X1'First + (2 * B + 1) * N + Q)
              = X1 (X1'First + ((2 * B + 1) * N + Q)));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X2 (X2'First + (2 * B + 1) * N + Q)
              = X2 (X2'First + ((2 * B + 1) * N + Q)));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X1 (X1'First + (2 * B + 1) * N + Q)
              = X2 (X2'First + (2 * B + 1) * N + Q));
         Lemma_Rand_Hash_Cong
           (X1 (X1'First + 2 * B * N .. X1'First + 2 * B * N + (N - 1)),
            X1 (X1'First + (2 * B + 1) * N
                .. X1'First + (2 * B + 1) * N + (N - 1)),
            X2 (X2'First + 2 * B * N .. X2'First + 2 * B * N + (N - 1)),
            X2 (X2'First + (2 * B + 1) * N
                .. X2'First + (2 * B + 1) * N + (N - 1)),
            Pub_Seed, LT_Addr (A_LT, Ht, B));
      else
         --  carry (odd L): block B = input block L-1, equal by the precondition
         --  (bridge the index form, then collapse to one no-paren equality).
         pragma Assert (for all Q in 0 .. N - 1 => (L - 1) * N + Q < L * N);
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X1 (X1'First + ((L - 1) * N + Q))
              = X2 (X2'First + ((L - 1) * N + Q)));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X1 (X1'First + (L - 1) * N + Q)
              = X1 (X1'First + ((L - 1) * N + Q)));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X2 (X2'First + (L - 1) * N + Q)
              = X2 (X2'First + ((L - 1) * N + Q)));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              X1 (X1'First + (L - 1) * N + Q)
              = X2 (X2'First + (L - 1) * N + Q));
      end if;
      --  block B matches at every offset Q (block lemma + the equalities above).
      pragma Assert
        (for all Q in 0 .. N - 1 =>
           LT_Step (X1, L, Ht, Pub_Seed, A_LT) (1 + B * N + Q)
           = LT_Step (X2, L, Ht, Pub_Seed, A_LT) (1 + B * N + Q));
      --  reindex Q -> P with a concrete loop: for each P its offset Q = P - B*N
      --  is concrete, so 1 + B*N + (P - B*N) = 1 + P and the match transfers
      --  (the quantified re-index alone is starved in the full-unit context).
      for P in B * N .. (B + 1) * N - 1 loop
         pragma Loop_Invariant
           (for all PP in B * N .. P - 1 =>
              LT_Step (X1, L, Ht, Pub_Seed, A_LT) (1 + PP)
              = LT_Step (X2, L, Ht, Pub_Seed, A_LT) (1 + PP));
         pragma Assert (P - B * N in 0 .. N - 1);          --  valid offset Q
         pragma Assert (1 + B * N + (P - B * N) = 1 + P);  --  index equality
         pragma Assert     --  Q-form at the concrete Q = P - B*N
           (LT_Step (X1, L, Ht, Pub_Seed, A_LT) (1 + B * N + (P - B * N))
            = LT_Step (X2, L, Ht, Pub_Seed, A_LT) (1 + B * N + (P - B * N)));
         pragma Assert     --  same selects, by the index equality above
           (LT_Step (X1, L, Ht, Pub_Seed, A_LT) (1 + P)
            = LT_Step (X2, L, Ht, Pub_Seed, A_LT) (1 + P));
      end loop;
   end Lemma_LT_Step_Block_Eq;

   --  The leaf is a function of the input nodes: equal-content node buffers
   --  compress to the same leaf.  Induction on L; one level (LT_Step) preserves
   --  equal content via Lemma_Rand_Hash_Cong on every node pair.
   procedure Lemma_LTree_Input_Cong
     (X1, X2 : Byte_Array; L : Natural; Ht : Word; Pub_Seed : Byte_Array;
      A_LT : ADRS)
     with Ghost,
          Subprogram_Variant => (Decreases => L),
          Pre  => L in 1 .. Len and then X1'Length = L * N
                  and then X2'Length = L * N and then Pub_Seed'Length = N
                  and then (for all K in 0 .. L * N - 1 =>
                              X1 (X1'First + K) = X2 (X2'First + K)),
          Post => LTree_Spec (X1, L, Ht, Pub_Seed, A_LT)
                  = LTree_Spec (X2, L, Ht, Pub_Seed, A_LT)
   is
   begin
      if L <= 1 then
         Lemma_Bytes_Eq (X1 (X1'First .. X1'First + (N - 1)),
                         X2 (X2'First .. X2'First + (N - 1)));
      else
         --  Show LT_Step(X1) = LT_Step(X2) block by block, then recurse on the
         --  ceil(L/2)-node next level.  LT_Step is opaque (hidden); each block's
         --  value comes from Lemma_LT_Step_Block, so the per-block equality
         --  composes those opaque blocks without re-unfolding the aggregate.
         for B in 0 .. (L + 1) / 2 - 1 loop
            Lemma_LT_Step_Block_Eq (X1, X2, L, Ht, Pub_Seed, A_LT, B);
            --  reindex the just-matched block B (Q -> P); the END invariant then
            --  records blocks 0..B done -- so after the loop it covers all
            --  ceil(L/2) blocks (a top invariant would miss the last block).
            pragma Assert
              (for all P in B * N .. (B + 1) * N - 1 =>
                 LT_Step (X1, L, Ht, Pub_Seed, A_LT) (1 + P)
                 = LT_Step (X2, L, Ht, Pub_Seed, A_LT) (1 + P));
            pragma Loop_Invariant
              (for all P in 0 .. (B + 1) * N - 1 =>
                 LT_Step (X1, L, Ht, Pub_Seed, A_LT) (1 + P)
                 = LT_Step (X2, L, Ht, Pub_Seed, A_LT) (1 + P));
         end loop;
         pragma Assert
           (for all P in 0 .. ((L + 1) / 2) * N - 1 =>
              LT_Step (X1, L, Ht, Pub_Seed, A_LT) (1 + P)
              = LT_Step (X2, L, Ht, Pub_Seed, A_LT) (1 + P));
         Lemma_LTree_Input_Cong
           (LT_Step (X1, L, Ht, Pub_Seed, A_LT),
            LT_Step (X2, L, Ht, Pub_Seed, A_LT),
            (L + 1) / 2, Ht + 1, Pub_Seed, A_LT);
      end if;
   end Lemma_LTree_Input_Cong;

   procedure LTree
     (PK : Byte_Array; Pub_Seed : Byte_Array; A_LT : ADRS; Leaf_Out : out Byte_Array)
     with Pre  => PK'Length = Len * N and then Pub_Seed'Length = N
                  and then Leaf_Out'Length = N,
          Post => Leaf_Out
                  = LTree_Spec (PK (PK'First .. PK'First + (Len * N - 1)),
                                Len, 0, Pub_Seed, A_LT)
   is
      F0     : constant Natural := PK'First;
      Nodes  : Byte_Array (1 .. Len * N) := PK (F0 .. F0 + (Len * N - 1));
      L      : Natural := Len;
      Height : Word := 0;
   begin
      --  base of the outer invariant: the initial Nodes (= PK) reduce to the leaf.
      Lemma_LTree_Input_Cong
        (Nodes (1 .. Len * N), PK (F0 .. F0 + (Len * N - 1)),
         Len, 0, Pub_Seed, A_LT);
      while L > 1 loop
         pragma Loop_Invariant (L in 1 .. Len);
         pragma Loop_Invariant
           (LTree_Spec (Nodes (1 .. L * N), L, Height, Pub_Seed, A_LT)
            = LTree_Spec (PK (F0 .. F0 + (Len * N - 1)), Len, 0, Pub_Seed, A_LT));
         pragma Loop_Variant (Decreases => L);
         declare
            L_Old : constant Natural := L with Ghost;
            Pairs : constant Natural := L / 2;
            --  Nodes at the start of this level (reads see these; in-place writes
            --  go to lower indices than the pairs they read).
            Entry_Nodes : constant Byte_Array (1 .. Len * N) := Nodes with Ghost;
         begin
            for I in 0 .. Pairs - 1 loop
               pragma Assert (2 * I + 1 < L);   --  pair indices in range
               --  the two source blocks (2I, 2I+1 >= I) are still the entry value
               --  (old region), so RAND_HASH over them = LT_Step block I.  A_LT's
               --  address is inlined as LT_Addr (.., I) (no non-scalar local, so
               --  the loop invariant may sit at the END for full-block coverage).
               pragma Assert
                 (for all Q in 0 .. N - 1 =>
                    Nodes (1 + 2 * I * N + Q) = Entry_Nodes (1 + 2 * I * N + Q));
               pragma Assert
                 (for all Q in 0 .. N - 1 =>
                    Nodes (1 + (2 * I + 1) * N + Q)
                    = Entry_Nodes (1 + (2 * I + 1) * N + Q));
               Lemma_LT_Step_Block
                 (Entry_Nodes (1 .. L * N), L, Height, Pub_Seed, A_LT, I);
               Lemma_Rand_Hash_Cong
                 (Nodes (1 + 2 * I * N .. 2 * I * N + N),
                  Nodes (1 + (2 * I + 1) * N .. (2 * I + 1) * N + N),
                  Entry_Nodes (1 + 2 * I * N .. 2 * I * N + N),
                  Entry_Nodes (1 + (2 * I + 1) * N .. (2 * I + 1) * N + N),
                  Pub_Seed, LT_Addr (A_LT, Height, I));
               Nodes (1 + I * N .. I * N + N) :=
                 Rand_Hash (Nodes (1 + 2 * I * N .. 2 * I * N + N),
                            Nodes (1 + (2 * I + 1) * N .. (2 * I + 1) * N + N),
                            Pub_Seed, LT_Addr (A_LT, Height, I));
               --  block I now equals LT_Step (Entry_Nodes, L) block I (Q-form).
               pragma Assert
                 (for all Q in 0 .. N - 1 =>
                    Nodes (1 + I * N + Q)
                    = LT_Step (Entry_Nodes (1 .. L * N), L, Height,
                               Pub_Seed, A_LT) (1 + I * N + Q));
               --  reindex block I (Q -> P) so the new-region invariant extends:
               --  for each concrete P its offset Q = P - I*N gives the block match,
               --  and 1 + I*N + (P - I*N) = 1 + P transfers it (select congruence).
               for P in I * N .. (I + 1) * N - 1 loop
                  pragma Loop_Invariant
                    (for all PP in I * N .. P - 1 =>
                       Nodes (1 + PP)
                       = LT_Step (Entry_Nodes (1 .. L * N), L, Height,
                                  Pub_Seed, A_LT) (1 + PP));
                  pragma Assert (1 + I * N + (P - I * N) = 1 + P);
                  pragma Assert
                    (Nodes (1 + I * N + (P - I * N))
                     = LT_Step (Entry_Nodes (1 .. L * N), L, Height,
                                Pub_Seed, A_LT) (1 + I * N + (P - I * N)));
                  pragma Assert
                    (Nodes (1 + P)
                     = LT_Step (Entry_Nodes (1 .. L * N), L, Height,
                                Pub_Seed, A_LT) (1 + P));
               end loop;
               --  END invariants: blocks 0..I reduced, blocks I+1..L-1 still entry.
               pragma Loop_Invariant
                 (for all P in 0 .. (I + 1) * N - 1 =>
                    Nodes (1 + P)
                    = LT_Step (Entry_Nodes (1 .. L * N), L, Height, Pub_Seed, A_LT)
                        (1 + P));
               pragma Loop_Invariant
                 (for all P in (I + 1) * N .. L * N - 1 =>
                    Nodes (1 + P) = Entry_Nodes (1 + P));
            end loop;
            --  after the pair loop: blocks 0..Pairs-1 reduced; carry the lone odd
            --  node (block L-1, unmodified) to block Pairs.
            if L mod 2 = 1 then
               --  the carried block L-1 lies in the untouched carry region
               --  Pairs*N .. L*N-1 (Pairs = L/2 <= L-1), so it is still the entry
               --  value -- the range hint lets the exit invariant reindex to it.
               pragma Assert (Pairs * N <= (L - 1) * N);
               pragma Assert
                 (for all Q in 0 .. N - 1 =>
                    Nodes (1 + (L - 1) * N + Q) = Entry_Nodes (1 + (L - 1) * N + Q));
               --  LT_Step's carry block (Pairs = L/2) is entry block L-1.
               Lemma_LT_Step_Block
                 (Entry_Nodes (1 .. L * N), L, Height, Pub_Seed, A_LT, Pairs);
               Nodes (1 + Pairs * N .. Pairs * N + N) :=
                 Nodes (1 + (L - 1) * N .. (L - 1) * N + N);
               --  block Pairs now equals LT_Step (Entry_Nodes, L) carry block
               --  (Q-form); reindex to P-form for the full-level assert below.
               pragma Assert
                 (for all Q in 0 .. N - 1 =>
                    Nodes (1 + Pairs * N + Q)
                    = LT_Step (Entry_Nodes (1 .. L * N), L, Height, Pub_Seed, A_LT)
                        (1 + Pairs * N + Q));
               for P in Pairs * N .. (Pairs + 1) * N - 1 loop
                  pragma Loop_Invariant
                    (for all PP in Pairs * N .. P - 1 =>
                       Nodes (1 + PP)
                       = LT_Step (Entry_Nodes (1 .. L * N), L, Height,
                                  Pub_Seed, A_LT) (1 + PP));
                  pragma Assert (1 + Pairs * N + (P - Pairs * N) = 1 + P);
                  pragma Assert
                    (Nodes (1 + Pairs * N + (P - Pairs * N))
                     = LT_Step (Entry_Nodes (1 .. L * N), L, Height,
                                Pub_Seed, A_LT) (1 + Pairs * N + (P - Pairs * N)));
                  pragma Assert
                    (Nodes (1 + P)
                     = LT_Step (Entry_Nodes (1 .. L * N), L, Height,
                                Pub_Seed, A_LT) (1 + P));
               end loop;
               L := Pairs + 1;
            else
               L := Pairs;
            end if;
            --  the new live prefix Nodes(1..L*N) IS LT_Step (Entry_Nodes, L_Old):
            --  blocks 0..Pairs-1 from the pair loop, the carry block (odd L_Old).
            pragma Assert
              (for all P in 0 .. L * N - 1 =>
                 Nodes (1 + P)
                 = LT_Step (Entry_Nodes (1 .. L_Old * N), L_Old, Height,
                            Pub_Seed, A_LT) (1 + P));
            --  fold one LTree_Spec level over Entry_Nodes (= old Nodes), then
            --  bridge the slice to the new prefix (Input_Cong), keeping the
            --  outer invariant: LTree_Spec(Nodes(1..L*N),L,Height+1) =
            --  LTree_Spec(Entry_Nodes(1..L_Old*N),L_Old,Height) = ... = pk root.
            Lemma_LTree_Input_Cong
              (Nodes (1 .. L * N),
               LT_Step (Entry_Nodes (1 .. L_Old * N), L_Old, Height, Pub_Seed, A_LT),
               L, Height + 1, Pub_Seed, A_LT);
         end;
         Height := Height + 1;
      end loop;
      Leaf_Out := Nodes (1 .. N);
   end LTree;

   ---------------------------------------------------------------------------
   --  Leaf computation and streaming tree-hash
   ---------------------------------------------------------------------------

   --  Byte model of the WOTS+ public key: Len chains, block i = chain(Sk_i,0,W-1)
   --  at address WOTS_Addr (A_OTS, i).  Hidden (opaque blocks); recovered once by
   --  Lemma_WOTS_PK_Block (the LT_Step idiom -- a visible byte aggregate would not
   --  compose under transitivity).
   function WOTS_PK_Spec (SK_Seed, Pub_Seed : Byte_Array; A_OTS : ADRS)
      return Byte_Array
   is
     ([for K in 1 .. Len * N =>
         Chain_Spec (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, (K - 1) / N),
                     0, W - 1, Pub_Seed, WOTS_Addr (A_OTS, (K - 1) / N))
                    (1 + (K - 1) mod N)])
     with Ghost,
          Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N,
          Post => WOTS_PK_Spec'Result'Length = Len * N
                  and then WOTS_PK_Spec'Result'First = 1;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", WOTS_PK_Spec);

   --  block B of the WOTS+ public-key model is chain (Sk_B, 0, W-1).
   procedure Lemma_WOTS_PK_Block
     (SK_Seed, Pub_Seed : Byte_Array; A_OTS : ADRS; B : Natural)
     with Ghost,
          Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then B < Len,
          Post => (for all Q in 0 .. N - 1 =>
                     WOTS_PK_Spec (SK_Seed, Pub_Seed, A_OTS) (1 + B * N + Q)
                     = Chain_Spec (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, B), 0, W - 1,
                                   Pub_Seed, WOTS_Addr (A_OTS, B)) (1 + Q))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", WOTS_PK_Spec);
   begin
      null;
   end Lemma_WOTS_PK_Block;

   --  A public key whose every chain block I is chain (Sk_I, 0, W-1) -- i.e. the
   --  WOTS_PK postcondition -- equals the WOTS_PK_Spec byte model, block by block.
   procedure Lemma_WOTS_PK_Eq_Spec
     (SK_Seed, Pub_Seed, PK : Byte_Array; A_OTS : ADRS)
     with Ghost,
          Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then PK'Length = Len * N
                  and then (for all I in 0 .. Len - 1 =>
                              PK (PK'First + I * N .. PK'First + I * N + (N - 1))
                              = Chain_Spec (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, I),
                                            0, W - 1, Pub_Seed,
                                            WOTS_Addr (A_OTS, I))),
          Post => (for all K in 0 .. Len * N - 1 =>
                     PK (PK'First + K)
                     = WOTS_PK_Spec (SK_Seed, Pub_Seed, A_OTS) (1 + K))
   is
   begin
      for B in 0 .. Len - 1 loop
         Lemma_WOTS_PK_Block (SK_Seed, Pub_Seed, A_OTS, B);
         --  block B: the per-chain slice (PK) and the model both equal chain B.
         for P in B * N .. (B + 1) * N - 1 loop
            pragma Loop_Invariant
              (for all PP in B * N .. P - 1 =>
                 PK (PK'First + PP)
                 = WOTS_PK_Spec (SK_Seed, Pub_Seed, A_OTS) (1 + PP));
            pragma Assert (1 + B * N + (P - B * N) = 1 + P);
            pragma Assert
              (PK (PK'First + B * N + (P - B * N))
               = Chain_Spec (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, B), 0, W - 1,
                             Pub_Seed, WOTS_Addr (A_OTS, B)) (1 + (P - B * N)));
            pragma Assert
              (PK (PK'First + P)
               = WOTS_PK_Spec (SK_Seed, Pub_Seed, A_OTS) (1 + P));
         end loop;
         pragma Loop_Invariant
           (for all K in 0 .. (B + 1) * N - 1 =>
              PK (PK'First + K)
              = WOTS_PK_Spec (SK_Seed, Pub_Seed, A_OTS) (1 + K));
      end loop;
   end Lemma_WOTS_PK_Eq_Spec;

   --  Byte model of the WOTS+ public key RECOMPUTED FROM A SIGNATURE: Len chains,
   --  block i resumes the signature's partial chain (Sig slice i, start D(i)) for
   --  W-1-D(i) more steps, at address WOTS_Addr (A_OTS, i) -- exactly the
   --  WOTS_PK_From_Sig postcondition.  Hidden like WOTS_PK_Spec (opaque blocks).
   function WOTS_PK_FS_Spec
     (Sig : Byte_Array; Off : Natural; Pub_Seed : Byte_Array; A_OTS : ADRS;
      M_Prime : Byte_Array) return Byte_Array
   is
     ([for K in 1 .. Len * N =>
         Chain_Spec
           (Sig (Sig'First + Off + ((K - 1) / N) * N
                 .. Sig'First + Off + ((K - 1) / N) * N + (N - 1)),
            Compute_Digits (M_Prime) ((K - 1) / N),
            W - 1 - Compute_Digits (M_Prime) ((K - 1) / N),
            Pub_Seed, WOTS_Addr (A_OTS, (K - 1) / N))
           (1 + (K - 1) mod N)])
     with Ghost,
          Pre  => Pub_Seed'Length = N and then M_Prime'Length = N
                  and then Sig'Length <= 2 ** 20
                  and then Off <= Sig'Length - Len * N,
          Post => WOTS_PK_FS_Spec'Result'Length = Len * N
                  and then WOTS_PK_FS_Spec'Result'First = 1;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", WOTS_PK_FS_Spec);

   --  block B of the from-signature model is chain (Sig slice B, D(B), W-1-D(B)).
   procedure Lemma_WOTS_PK_FS_Block
     (Sig : Byte_Array; Off : Natural; Pub_Seed : Byte_Array; A_OTS : ADRS;
      M_Prime : Byte_Array; B : Natural)
     with Ghost,
          Pre  => Pub_Seed'Length = N and then M_Prime'Length = N
                  and then Sig'Length <= 2 ** 20
                  and then Off <= Sig'Length - Len * N
                  and then B < Len,
          Post => (for all Q in 0 .. N - 1 =>
                     WOTS_PK_FS_Spec (Sig, Off, Pub_Seed, A_OTS, M_Prime)
                       (1 + B * N + Q)
                     = Chain_Spec
                         (Sig (Sig'First + Off + B * N
                               .. Sig'First + Off + B * N + (N - 1)),
                          Compute_Digits (M_Prime) (B),
                          W - 1 - Compute_Digits (M_Prime) (B),
                          Pub_Seed, WOTS_Addr (A_OTS, B)) (1 + Q))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", WOTS_PK_FS_Spec);
   begin
      null;
   end Lemma_WOTS_PK_FS_Block;

   --  A public key whose every chain block I resumes the signature's partial
   --  chain -- i.e. the WOTS_PK_From_Sig postcondition -- equals the
   --  WOTS_PK_FS_Spec byte model, block by block.
   procedure Lemma_WOTS_PK_FS_Eq_Spec
     (Sig : Byte_Array; Off : Natural; Pub_Seed : Byte_Array; A_OTS : ADRS;
      M_Prime : Byte_Array; PK : Byte_Array)
     with Ghost,
          Pre  => Pub_Seed'Length = N and then M_Prime'Length = N
                  and then Sig'Length <= 2 ** 20
                  and then Off <= Sig'Length - Len * N
                  and then PK'Length = Len * N
                  and then (for all I in 0 .. Len - 1 =>
                              PK (PK'First + I * N .. PK'First + I * N + (N - 1))
                              = Chain_Spec
                                  (Sig (Sig'First + Off + I * N
                                        .. Sig'First + Off + I * N + (N - 1)),
                                   Compute_Digits (M_Prime) (I),
                                   W - 1 - Compute_Digits (M_Prime) (I),
                                   Pub_Seed, WOTS_Addr (A_OTS, I))),
          Post => (for all K in 0 .. Len * N - 1 =>
                     PK (PK'First + K)
                     = WOTS_PK_FS_Spec (Sig, Off, Pub_Seed, A_OTS, M_Prime)
                         (1 + K))
   is
   begin
      for B in 0 .. Len - 1 loop
         Lemma_WOTS_PK_FS_Block (Sig, Off, Pub_Seed, A_OTS, M_Prime, B);
         for P in B * N .. (B + 1) * N - 1 loop
            pragma Loop_Invariant
              (for all PP in B * N .. P - 1 =>
                 PK (PK'First + PP)
                 = WOTS_PK_FS_Spec (Sig, Off, Pub_Seed, A_OTS, M_Prime) (1 + PP));
            pragma Assert (1 + B * N + (P - B * N) = 1 + P);
            pragma Assert
              (PK (PK'First + B * N + (P - B * N))
               = Chain_Spec
                   (Sig (Sig'First + Off + B * N
                         .. Sig'First + Off + B * N + (N - 1)),
                    Compute_Digits (M_Prime) (B),
                    W - 1 - Compute_Digits (M_Prime) (B),
                    Pub_Seed, WOTS_Addr (A_OTS, B)) (1 + (P - B * N)));
            pragma Assert
              (PK (PK'First + P)
               = WOTS_PK_FS_Spec (Sig, Off, Pub_Seed, A_OTS, M_Prime) (1 + P));
         end loop;
         pragma Loop_Invariant
           (for all K in 0 .. (B + 1) * N - 1 =>
              PK (PK'First + K)
              = WOTS_PK_FS_Spec (Sig, Off, Pub_Seed, A_OTS, M_Prime) (1 + K));
      end loop;
   end Lemma_WOTS_PK_FS_Eq_Spec;

   --  The OTS and L-tree base addresses of leaf Idx in tree (Layer, Tree).
   --  Non-ghost, so Gen_Leaf builds A_OTS/A_LT AS these terms (definitional).
   function OTS_Addr (Layer : Word; Tree : U64; Idx : Word) return ADRS is
     (Zero_ADRS with delta 0 => Layer, 1 => Hi32 (Tree), 2 => Lo32 (Tree),
                        3 => 0, 4 => Idx);

   function LT_Addr_Full (Layer : Word; Tree : U64; Idx : Word) return ADRS is
     (Zero_ADRS with delta 0 => Layer, 1 => Hi32 (Tree), 2 => Lo32 (Tree),
                        3 => 1, 4 => Idx);

   --  Functional model of a leaf: L-tree of the WOTS+ public key.
   function Gen_Leaf_Spec
     (SK_Seed, Pub_Seed : Byte_Array; Layer : Word; Tree : U64; Idx : Word)
      return N_Bytes
   is
     (LTree_Spec
        (WOTS_PK_Spec (SK_Seed, Pub_Seed, OTS_Addr (Layer, Tree, Idx)),
         Len, 0, Pub_Seed, LT_Addr_Full (Layer, Tree, Idx)))
     with Ghost, Pre => SK_Seed'Length = N and then Pub_Seed'Length = N;

   procedure Gen_Leaf
     (SK_Seed, Pub_Seed : Byte_Array; Layer : Word; Tree : U64; Idx : Word;
      Leaf_Out : out Byte_Array)
     with Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then Leaf_Out'Length = N,
          Post => Leaf_Out
                  = Gen_Leaf_Spec (SK_Seed, Pub_Seed, Layer, Tree, Idx)
   is
      A_OTS : constant ADRS := OTS_Addr (Layer, Tree, Idx);
      A_LT  : constant ADRS := LT_Addr_Full (Layer, Tree, Idx);
      PK    : Byte_Array (1 .. Len * N);
   begin
      WOTS_PK (SK_Seed, Pub_Seed, A_OTS, PK);
      --  PK (every chain) = WOTS_PK_Spec, so the L-tree of PK = L-tree of the
      --  model = Gen_Leaf_Spec (LTree's Post + the input-congruence).
      Lemma_WOTS_PK_Eq_Spec (SK_Seed, Pub_Seed, PK, A_OTS);
      LTree (PK, Pub_Seed, A_LT, Leaf_Out);
      Lemma_LTree_Input_Cong
        (PK (1 .. Len * N), WOTS_PK_Spec (SK_Seed, Pub_Seed, A_OTS),
         Len, 0, Pub_Seed, A_LT);
   end Gen_Leaf;

   --  Hash-tree (Merkle) internal-node address: type 2, height Ht, index Idx.
   function Tree_Node_Addr (Layer : Word; Tree : U64; Ht : Natural; Idx : Word)
      return ADRS
   is
     (Zero_ADRS with delta 0 => Layer, 1 => Hi32 (Tree), 2 => Lo32 (Tree),
                        3 => 2, 5 => Word (Ht), 6 => Idx)
     with Pre => Ht <= 20;

   --  Functional model of a subtree root: the leaf (Height 0) or RAND_HASH of
   --  the two half-subtrees (the node at height Height-1, index Start >> Height).
   function Subtree_Spec
     (SK_Seed, Pub_Seed : Byte_Array; Layer : Word; Tree : U64;
      Start : Word; Height : Natural) return N_Bytes
   is
     (if Height = 0 then Gen_Leaf_Spec (SK_Seed, Pub_Seed, Layer, Tree, Start)
      else Rand_Hash
             (Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree, Start, Height - 1),
              Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree,
                            Start + Shift_Left (Word (1), Height - 1), Height - 1),
              Pub_Seed,
              Tree_Node_Addr (Layer, Tree, Height - 1,
                              Shift_Right (Start, Height))))
     with Ghost, Subprogram_Variant => (Decreases => Height),
          Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then Height <= 20;

   --  Root of the subtree of the given height whose first leaf is Start, within
   --  the tree at (Layer, Tree_Addr).
   procedure Subtree_Root
     (SK_Seed, Pub_Seed : Byte_Array; Layer : Word; Tree_Addr : U64;
      Start : Word; Height : Natural; Root_Out : out Byte_Array)
     with Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then Height <= 20 and then Root_Out'Length = N,
          Post => Root_Out
                  = Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree_Addr,
                                  Start, Height),
          Subprogram_Variant => (Decreases => Height)
   is
   begin
      --  Recursive Merkle build (equivalent to the streaming stack tree-hash,
      --  byte-identical -- same RAND_HASH pairs and node addresses): the leaf at
      --  Height 0, else hash the two half-subtree roots at the node address.
      if Height = 0 then
         Gen_Leaf (SK_Seed, Pub_Seed, Layer, Tree_Addr, Start, Root_Out);
         pragma Assert
           (Root_Out = Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree_Addr,
                                     Start, Height));
      else
         declare
            Left  : Byte_Array (1 .. N);
            Right : Byte_Array (1 .. N);
         begin
            Subtree_Root (SK_Seed, Pub_Seed, Layer, Tree_Addr,
                          Start, Height - 1, Left);
            Subtree_Root (SK_Seed, Pub_Seed, Layer, Tree_Addr,
                          Start + Shift_Left (Word (1), Height - 1),
                          Height - 1, Right);
            Root_Out :=
              Rand_Hash (Left, Right, Pub_Seed,
                         Tree_Node_Addr (Layer, Tree_Addr, Height - 1,
                                         Shift_Right (Start, Height)));
            --  Left/Right are the two half-subtree models (recursive Posts); the
            --  RAND_HASH over them is the Subtree_Spec unfold -- bridge the
            --  congruence (array "=" of the children does not rewrite the hash).
            Lemma_Rand_Hash_Cong
              (Left, Right,
               Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree_Addr,
                             Start, Height - 1),
               Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree_Addr,
                             Start + Shift_Left (Word (1), Height - 1),
                             Height - 1),
               Pub_Seed,
               Tree_Node_Addr (Layer, Tree_Addr, Height - 1,
                               Shift_Right (Start, Height)));
            pragma Assert
              (Root_Out = Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree_Addr,
                                        Start, Height));
         end;
      end if;
   end Subtree_Root;

   --  Functional wrapper of Subtree_Root.  Sign's authentication-path loop reads
   --  each sibling root through THIS function (not the out-param procedure):
   --  a recursive out-param call in a loop body breaks gnatprove's post-loop
   --  universal materialisation (the auth-value invariant then cannot be used at
   --  exit), whereas a function result lets the exit universal discharge.
   function Subtree_Root_F
     (SK_Seed, Pub_Seed : Byte_Array; Layer : Word; Tree_Addr : U64;
      Start : Word; Height : Natural) return N_Bytes
     with Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then Height <= 20,
          Post => Subtree_Root_F'Result
                  = Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree_Addr,
                                  Start, Height)
   is
      R : Byte_Array (1 .. N);
   begin
      Subtree_Root (SK_Seed, Pub_Seed, Layer, Tree_Addr, Start, Height, R);
      return R;
   end Subtree_Root_F;

   --  The J-th N-byte block at byte offset Off in a signature/buffer, as a clean
   --  function-application term.  WOTS_Sign / Build_Auth_Path / Sign expose their
   --  per-block facts as block equalities (Sig_Block (..) = model): that
   --  application is an E-matching trigger which instantiates ACROSS a call
   --  boundary, where the byte-indexed form Buf (Buf'First + Off + J*N + Q) does
   --  not (the J*N index defeats the matcher).  Consumers index it back to bytes.
   function Sig_Block (Sig : Byte_Array; Off : Natural; J : Natural) return N_Bytes
     is (Sig (Sig'First + Off + J * N .. Sig'First + Off + J * N + (N - 1)))
     with Ghost,
          Pre => Sig'Length <= 2 ** 20 and then J <= 2 ** 15
                 and then Off <= 2 ** 20
                 and then Off + J * N + N <= Sig'Length;

   --  Build the authentication path (the H sibling subtree roots) into its OWN
   --  output buffer.  Confined to its own procedure so the auth-path loop and
   --  its quantified invariant discharge in a SMALL context (the scaling wall:
   --  in Sign's full Refined_Post context these starve).  Writing a separate
   --  out-buffer (not Sign's signature in-out) keeps Sign's prefix facts intact
   --  across the call.  Node = Idx throughout, so level K's sibling starts at
   --  (Idx >> K xor 1) << K.
   procedure Build_Auth_Path
     (SK_Seed, Pub_Seed : Byte_Array; Idx : Word; H_Full : Positive;
      Auth_Out : out Byte_Array)
     with Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then H_Full <= 20 and then Auth_Out'Length = H_Full * N,
          Post => (for all K in 0 .. H_Full - 1 =>
                     (for all Q in 0 .. N - 1 =>
                        Auth_Out (Auth_Out'First + K * N + Q)
                        = Subtree_Spec
                            (SK_Seed, Pub_Seed, 0, 0,
                             Shift_Left (Shift_Right (Idx, K) xor 1, K), K) (1 + Q)))
                  and then (for all K in 0 .. H_Full - 1 =>
                              Auth_Out (Auth_Out'First + K * N
                                        .. Auth_Out'First + K * N + (N - 1))
                              = Subtree_Spec
                                  (SK_Seed, Pub_Seed, 0, 0,
                                   Shift_Left (Shift_Right (Idx, K) xor 1, K), K))
   is
      F0 : constant Natural := Auth_Out'First;
   begin
      Auth_Out := (others => 0);
      for K in 0 .. H_Full - 1 loop
         --  Sib_Start is scalar (allowed before an END invariant); Auth is
         --  inlined as the Subtree_Root_F call written straight into Auth_Out
         --  (a non-scalar local before the END invariant is unsupported).
         Auth_Out (F0 + K * N .. F0 + K * N + (N - 1)) :=
           Subtree_Root_F (SK_Seed, Pub_Seed, 0, 0,
                           Shift_Left (Shift_Right (Idx, K) xor 1, K), K);
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              Auth_Out (F0 + K * N + Q)
              = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0,
                  Shift_Left (Shift_Right (Idx, K) xor 1, K), K) (1 + Q));
         --  the freshly-written block K IS Subtree_Root_F (..) = Subtree_Spec (..)
         pragma Assert
           (Auth_Out (F0 + K * N .. F0 + K * N + (N - 1))
            = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0,
                Shift_Left (Shift_Right (Idx, K) xor 1, K), K));
         --  END-placed invariant covering 0 .. K (the top form 0 .. K-1 misses
         --  the last node at exit, so the Post would not materialise).
         pragma Loop_Invariant
           (for all K2 in 0 .. K =>
              (for all Q in 0 .. N - 1 =>
                 Auth_Out (F0 + K2 * N + Q)
                 = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0,
                     Shift_Left (Shift_Right (Idx, K2) xor 1, K2), K2) (1 + Q)));
         pragma Loop_Invariant
           (for all K2 in 0 .. K =>
              Auth_Out (F0 + K2 * N .. F0 + K2 * N + (N - 1))
              = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0,
                  Shift_Left (Shift_Right (Idx, K2) xor 1, K2), K2));
      end loop;
   end Build_Auth_Path;

   ---------------------------------------------------------------------------
   --  Public-key / signature parse helpers.  Each returns its component as a
   --  1-based N_Bytes / Word so that Sign's and Verify's bodies and their
   --  Refined_Posts mention IDENTICAL terms (no 'First mismatch between a body
   --  copy and a public-key / signature slice).
   ---------------------------------------------------------------------------

   function V_Oid (PK : Byte_Array) return Word is
     (Shift_Left (Word (PK (PK'First)), 24)
      or Shift_Left (Word (PK (PK'First + 1)), 16)
      or Shift_Left (Word (PK (PK'First + 2)), 8)
      or Word (PK (PK'First + 3)))
     with Pre => PK'Length >= 4;

   function V_Root (PK : Byte_Array) return N_Bytes is
     (PK (PK'First + 4 .. PK'First + 4 + (N - 1)))
     with Pre => PK'Length >= 4 + N;

   function V_Pub_Seed (PK : Byte_Array) return N_Bytes is
     (PK (PK'First + 4 + N .. PK'First + 4 + N + (N - 1)))
     with Pre => PK'Length >= 4 + 2 * N;

   function V_Sig_Idx (Sig : Byte_Array) return Word is
     (Shift_Left (Word (Sig (Sig'First)), 24)
      or Shift_Left (Word (Sig (Sig'First + 1)), 16)
      or Shift_Left (Word (Sig (Sig'First + 2)), 8)
      or Word (Sig (Sig'First + 3)))
     with Pre => Sig'Length >= 4;

   function V_R (Sig : Byte_Array) return N_Bytes is
     (Sig (Sig'First + 4 .. Sig'First + 4 + (N - 1)))
     with Pre => Sig'Length >= 4 + N;

   --  toByte(idx, n): n-byte big-endian, idx in the low 4 bytes (matches the
   --  imperative build "(others => 0); (N-3 .. N) := U32_Bytes (Idx)").
   function V_Idx32 (Idx : Word) return N_Bytes is
     ([for J in 1 .. N =>
         (if J >= N - 3 then U32_Bytes (Idx) (J - (N - 4)) else 0)]);

   --  Rewrite the per-chain step counts of the WOTS blocks from one message
   --  digest (M1) to an equal-digit one (M2).  Confined to its own small context
   --  so the quantified rewrite discharges (in Sign's full Refined_Post context
   --  it starves -- the scaling wall); Sign uses it to re-express its WOTS blocks
   --  in the verifier's H_Msg digest term.
   procedure Lemma_Sign_WOTS_Cong
     (Sig : Byte_Array; SK_Seed, Pub_Seed : Byte_Array; A_OTS : ADRS;
      M1, M2 : N_Bytes)
     with Ghost,
          Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then Sig'Length <= 2 ** 20
                  and then 4 + N + Len * N <= Sig'Length
                  and then Compute_Digits (M1) = Compute_Digits (M2)
                  and then (for all I in 0 .. Len - 1 =>
                              (for all Q in 0 .. N - 1 =>
                                 Sig (Sig'First + 4 + N + I * N + Q)
                                 = Chain_Spec
                                     (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, I), 0,
                                      Compute_Digits (M1) (I), Pub_Seed,
                                      WOTS_Addr (A_OTS, I)) (1 + Q))),
          Post => (for all I in 0 .. Len - 1 =>
                     (for all Q in 0 .. N - 1 =>
                        Sig (Sig'First + 4 + N + I * N + Q)
                        = Chain_Spec
                            (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, I), 0,
                             Compute_Digits (M2) (I), Pub_Seed,
                             WOTS_Addr (A_OTS, I)) (1 + Q)))
   is
   begin
      null;  --  Compute_Digits(M1)(I) = Compute_Digits(M2)(I) (equal arrays);
             --  Chain_Spec depends on the step count only -> the blocks match.
   end Lemma_Sign_WOTS_Cong;

   ---------------------------------------------------------------------------
   --  Public operations
   ---------------------------------------------------------------------------

   procedure KeyGen
     (P : Parameter_Set; SK_Seed, SK_PRF, Pub_Seed : Byte_Array;
      SK : out Private_Key; Public_Key : out Byte_Array)
     with Refined_Post =>
       --  The private key holds exactly the inputs and a leaf index of 0; the
       --  public key parses to (oid for P, the Merkle root, the public seed).
       --  The verifier and the round-trip consume these through the V_* helpers.
       SK.Param = P and then SK.SK_Seed = SK_Seed and then SK.SK_PRF = SK_PRF
       and then SK.Pub_Seed = Pub_Seed and then SK.Idx = 0
       and then SK.Root = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0, 0, Tree_Height (P))
       and then V_Oid (Public_Key) = Word (Parameter_Set'Pos (P) + 1)
       and then V_Root (Public_Key)
                = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0, 0, Tree_Height (P))
       and then V_Pub_Seed (Public_Key) = Pub_Seed
       and then Public_Key (Public_Key'First + 4 .. Public_Key'First + 4 + (N - 1))
                = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0, 0, Tree_Height (P))
   is
      Root : Byte_Array (1 .. N);
      F0   : constant Natural := Public_Key'First;
   begin
      Subtree_Root (SK_Seed, Pub_Seed, 0, 0, 0, Tree_Height (P), Root);
      SK := (Param => P, SK_Seed => SK_Seed, SK_PRF => SK_PRF,
             Pub_Seed => Pub_Seed, Root => Root, Idx => 0);
      Public_Key := (others => 0);
      Public_Key (F0 .. F0 + 3) := U32_Bytes (Word (Parameter_Set'Pos (P) + 1));
      Public_Key (F0 + 4 .. F0 + 4 + (N - 1)) := Root;
      Public_Key (F0 + 4 + N .. F0 + 4 + N + (N - 1)) := Pub_Seed;
   end KeyGen;

   procedure Sign
     (SK : in out Private_Key; Message : Byte_Array;
      Signature : out Byte_Array; Ok : out Boolean)
     with Refined_Post =>
       SK.Param = SK.Param'Old and then SK.SK_Seed = SK.SK_Seed'Old
       and then SK.SK_PRF = SK.SK_PRF'Old and then SK.Pub_Seed = SK.Pub_Seed'Old
       and then SK.Root = SK.Root'Old
       and then Ok = (SK.Idx'Old
                      < Shift_Left (Word (1), Tree_Height (SK.Param'Old)))
       and then
         (if Ok then
            SK.Idx = SK.Idx'Old + 1
            --  idx parses back; the WOTS+ signature is each chain run start..D(i)
            --  from the leaf's secret key; the auth path is the sibling subtree
            --  roots (the half not containing the leaf at each level).
            and then V_Sig_Idx (Signature) = SK.Idx'Old
            and then
              (for all I in 0 .. Len - 1 =>
                 (for all Q in 0 .. N - 1 =>
                    Signature (Signature'First + 4 + N + I * N + Q)
                    = Chain_Spec
                        (WOTS_SK (SK.SK_Seed'Old, SK.Pub_Seed'Old,
                                  OTS_Addr (0, 0, SK.Idx'Old), I),
                         0,
                         Compute_Digits
                           (H_Msg (V_R (Signature), SK.Root'Old,
                                   V_Idx32 (SK.Idx'Old), Message)) (I),
                         SK.Pub_Seed'Old,
                         WOTS_Addr (OTS_Addr (0, 0, SK.Idx'Old), I)) (1 + Q)))
            and then
              (for all K in 0 .. Tree_Height (SK.Param'Old) - 1 =>
                 (for all Q in 0 .. N - 1 =>
                    Signature (Signature'First + 4 + N + Len * N + K * N + Q)
                    = Subtree_Spec
                        (SK.SK_Seed'Old, SK.Pub_Seed'Old, 0, 0,
                         Shift_Left (Shift_Right (SK.Idx'Old, K) xor 1, K), K)
                        (1 + Q)))
            --  block form (clean E-matching trigger across a call boundary):
            and then
              (for all I in 0 .. Len - 1 =>
                 Sig_Block (Signature, 4 + N, I)
                 = Chain_Spec
                     (WOTS_SK (SK.SK_Seed'Old, SK.Pub_Seed'Old,
                               OTS_Addr (0, 0, SK.Idx'Old), I),
                      0,
                      Compute_Digits
                        (H_Msg (V_R (Signature), SK.Root'Old,
                                V_Idx32 (SK.Idx'Old), Message)) (I),
                      SK.Pub_Seed'Old,
                      WOTS_Addr (OTS_Addr (0, 0, SK.Idx'Old), I)))
            --  seeds in (unchanged) field form, so the round-trip lemma can name
            --  them to bridge to its parameters (visible Subtree_Spec).
            and then
              (for all K in 0 .. Tree_Height (SK.Param'Old) - 1 =>
                 Sig_Block (Signature, 4 + N + Len * N, K)
                 = Subtree_Spec
                     (SK.SK_Seed, SK.Pub_Seed, 0, 0,
                      Shift_Left (Shift_Right (SK.Idx'Old, K) xor 1, K), K)))
   is
      H_Full : constant Positive := Tree_Height (SK.Param);
      F0     : constant Natural  := Signature'First;
      Idx    : constant Word := SK.Idx;
      Idx_B  : constant Word_Bytes := U32_Bytes (Idx);
      SKs    : constant Byte_Array (1 .. N) := SK.SK_Seed;
      PSk    : constant Byte_Array (1 .. N) := SK.Pub_Seed;
      Rt     : constant Byte_Array (1 .. N) := SK.Root;
      Idx32  : constant Byte_Array (1 .. N) := V_Idx32 (Idx);
      A_OTS  : constant ADRS := OTS_Addr (0, 0, Idx);
      R      : Byte_Array (1 .. N) := (others => 0);
      M_Pr   : Byte_Array (1 .. N) := (others => 0);
   begin
      Signature := (others => 0);
      Ok := False;
      if Idx >= Shift_Left (Word (1), H_Full) then
         return;                       --  exhausted
      end if;

      --  r = PRF(SK_PRF, toByte(idx, n)): build the 32-byte index block as the
      --  message and hash with the domain prefix.
      declare
         Buf : Byte_Array (1 .. 32 + N + N) := (others => 0);
      begin
         Buf (1 .. 32) := Domain_Prefix (3);
         Buf (33 .. 32 + N) := SK.SK_PRF;
         Buf (33 + N .. 32 + 2 * N) := Idx32;
         R := Hash (Buf);
      end;
      M_Pr := H_Msg (R, Rt, Idx32, Message);

      Signature (F0 .. F0 + 3) := Idx_B;
      Signature (F0 + 4 .. F0 + 4 + (N - 1)) := R;
      WOTS_Sign (SKs, PSk, A_OTS, M_Pr,
                 Signature (F0 + 4 + N .. F0 + 4 + N + (Len * N - 1)));

      --  The fixed prefix (idx || R || WOTS sig) is established now; carry it as
      --  loop invariants directly (the auth-path loop writes only the disjoint
      --  auth region, so each survives) -- pre-loop assertions do NOT persist
      --  past the loop, but invariants hold at exit.
      pragma Assert (V_Sig_Idx (Signature) = Idx);
      pragma Assert
        (for all M in 0 .. N - 1 => Signature (F0 + 4 + M) = R (R'First + M));
      pragma Assert
        (for all I in 0 .. Len - 1 =>
           (for all Q in 0 .. N - 1 =>
              Signature (F0 + 4 + N + I * N + Q)
              = Chain_Spec (WOTS_SK (SKs, PSk, A_OTS, I), 0,
                            Compute_Digits (M_Pr) (I), PSk,
                            WOTS_Addr (A_OTS, I)) (1 + Q)));
      --  WOTS blocks in block form: WOTS_Sign's post is the slice equality
      --  Signature (F0+4+N+I*N .. +N-1) = Chain_Spec (..), i.e. Sig_Block, so the
      --  block form holds directly (the Refined_Post then exposes a clean
      --  E-matching trigger for the round-trip lemma across the call boundary).
      pragma Assert
        (for all I in 0 .. Len - 1 =>
           Sig_Block (Signature, 4 + N, I)
           = Chain_Spec (WOTS_SK (SKs, PSk, A_OTS, I), 0, Compute_Digits (M_Pr) (I),
                         PSk, WOTS_Addr (A_OTS, I)));

      --  Authentication path: built by the confined Build_Auth_Path into its own
      --  buffer (its loop and quantified invariant discharge in a small context),
      --  then copied into the disjoint auth region.  Sign's signature prefix is
      --  never passed in, so the idx / R / WOTS facts above survive unchanged.
      --  Write the auth path straight into Signature's (disjoint) auth slice, so
      --  Build_Auth_Path's block post applies to Signature directly -- a copy via
      --  a separate buffer would break the per-block structure at a symbolic K.
      --  The idx / R / WOTS facts (disjoint region) survive the slice write.
      Build_Auth_Path
        (SKs, PSk, Idx, H_Full,
         Signature (F0 + 4 + N + Len * N
                    .. F0 + 4 + N + Len * N + (H_Full * N - 1)));
      pragma Assert
        (for all K in 0 .. H_Full - 1 =>
           Sig_Block (Signature, 4 + N + Len * N, K)
           = Subtree_Spec (SKs, PSk, 0, 0,
               Shift_Left (Shift_Right (Idx, K) xor 1, K), K));

      --  Re-express the WOTS message digest through the parse helpers (so the
      --  signing- and verifying-side digests are the same H_Msg term); the
      --  per-chain step counts are then equal as ONE digit-array equality (a
      --  focused step so the Refined_Post's WOTS blocks discharge -- restating
      --  the whole quantified block here starves at full scale).
      Lemma_H_Msg_Cong (R, V_R (Signature), Rt, Rt, Idx32, V_Idx32 (Idx), Message);
      pragma Assert
        (M_Pr = H_Msg (V_R (Signature), Rt, V_Idx32 (Idx), Message));
      Lemma_Compute_Digits_Cong
        (M_Pr, H_Msg (V_R (Signature), Rt, V_Idx32 (Idx), Message));
      Lemma_Sign_WOTS_Cong
        (Signature, SKs, PSk, A_OTS, M_Pr,
         H_Msg (V_R (Signature), Rt, V_Idx32 (Idx), Message));

      SK.Idx := Idx + 1;
      Ok := True;
   end Sign;

   --  Verify (single-tree) is defined further down, after the Merkle ascent
   --  model (Ascent_Spec / Tree_Root_From_Leaf) it consumes in its Refined_Post.

   ---------------------------------------------------------------------------
   --  XMSS^MT (multi-tree)
   ---------------------------------------------------------------------------

   --  Shifting right by A then by 1 = shifting right by A+1 (bitvector identity;
   --  gnatprove does not compose variable shift amounts automatically).  The B=1
   --  form (vs a symbolic second shift) is what the bitvector solver discharges
   --  in the full-unit context.
   procedure Lemma_SHR_Compose (X : Word; A : Natural)
     with Ghost,
          Pre  => A < 31,
          Post => Shift_Right (Shift_Right (X, A), 1) = Shift_Right (X, A + 1)
   is
   begin
      null;
   end Lemma_SHR_Compose;

   --  Functional model of the authentication-path ascent: fold the leaf up Lvl
   --  levels, at each level hashing with the sibling Sig (Auth_Off + level), the
   --  child order set by that level's bit of Leaf_Idx, at the node address
   --  (height level, index Leaf_Idx >> (level+1)).
   function Ascent_Spec
     (Leaf : Byte_Array; Leaf_Idx : Word; Layer : Word; Tree_Addr : U64;
      Sig : Byte_Array; Auth_Off : Natural; Pub_Seed : Byte_Array; Lvl : Natural)
      return N_Bytes
   is
     (if Lvl = 0 then Leaf (Leaf'First .. Leaf'First + (N - 1))
      elsif (Shift_Right (Leaf_Idx, Lvl - 1) and 1) = 0 then
        Rand_Hash
          (Ascent_Spec (Leaf, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                        Pub_Seed, Lvl - 1),
           Sig (Sig'First + Auth_Off + (Lvl - 1) * N
                .. Sig'First + Auth_Off + (Lvl - 1) * N + (N - 1)),
           Pub_Seed,
           Tree_Node_Addr (Layer, Tree_Addr, Lvl - 1,
                           Shift_Right (Shift_Right (Leaf_Idx, Lvl - 1), 1)))
      else
        Rand_Hash
          (Sig (Sig'First + Auth_Off + (Lvl - 1) * N
                .. Sig'First + Auth_Off + (Lvl - 1) * N + (N - 1)),
           Ascent_Spec (Leaf, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                        Pub_Seed, Lvl - 1),
           Pub_Seed,
           Tree_Node_Addr (Layer, Tree_Addr, Lvl - 1,
                           Shift_Right (Shift_Right (Leaf_Idx, Lvl - 1), 1))))
     with Ghost, Subprogram_Variant => (Decreases => Lvl),
          Pre  => Leaf'Length = N and then Pub_Seed'Length = N
                  and then Lvl <= 20 and then Sig'Length <= 2 ** 20
                  and then Auth_Off <= Sig'Length - Lvl * N;

   --  Walk from a leaf up to its tree root using the authentication path Auth.
   function Tree_Root_From_Leaf
     (Leaf : Byte_Array; Leaf_Idx : Word; Layer : Word; Tree_Addr : U64;
      Sub_H : Natural; Sig : Byte_Array; Auth_Off : Natural; Pub_Seed : Byte_Array)
      return N_Bytes
     with Pre  => Leaf'Length = N and then Pub_Seed'Length = N
                  and then Sub_H <= 20 and then Sig'Length <= 2 ** 20
                  and then Auth_Off <= Sig'Length - Sub_H * N,
          Post => Tree_Root_From_Leaf'Result
                  = Ascent_Spec (Leaf, Leaf_Idx, Layer, Tree_Addr, Sig,
                                 Auth_Off, Pub_Seed, Sub_H)
   is
      Node : Byte_Array (1 .. N) := Leaf;
      NIdx : Word := Leaf_Idx;
   begin
      for K in 0 .. Sub_H - 1 loop
         pragma Loop_Invariant (Auth_Off + Sub_H * N <= Sig'Length);
         pragma Loop_Invariant (NIdx = Shift_Right (Leaf_Idx, K));
         pragma Loop_Invariant
           (Node = Ascent_Spec (Leaf, Leaf_Idx, Layer, Tree_Addr, Sig,
                                Auth_Off, Pub_Seed, K));
         declare
            SOff : constant Natural := Sig'First + Auth_Off + K * N;
            Sib  : constant Byte_Array := Sig (SOff .. SOff + (N - 1));
            --  address and the running node model -- built AS the model terms
            --  so the per-step result matches the Ascent_Spec unfold.
            A    : constant ADRS :=
              Tree_Node_Addr (Layer, Tree_Addr, K, Shift_Right (NIdx, 1));
            Prev : constant Byte_Array (1 .. N) :=
              Ascent_Spec (Leaf, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                           Pub_Seed, K)
              with Ghost;
         begin
            if (NIdx and 1) = 0 then
               --  Node = Prev (invariant); bridge it under the hash.
               Lemma_Rand_Hash_Cong (Node, Sib, Prev, Sib, Pub_Seed, A);
               Node := Rand_Hash (Node, Sib, Pub_Seed, A);
            else
               Lemma_Rand_Hash_Cong (Sib, Node, Sib, Prev, Pub_Seed, A);
               Node := Rand_Hash (Sib, Node, Pub_Seed, A);
            end if;
            NIdx := Shift_Right (NIdx, 1);
            --  shift composition: (Leaf_Idx >> K) >> 1 = Leaf_Idx >> (K+1).
            Lemma_SHR_Compose (Leaf_Idx, K);
            pragma Assert (NIdx = Shift_Right (Leaf_Idx, K + 1));
            --  one more fold = Ascent_Spec at K+1 (the bit Leaf_Idx>>K, the same
            --  sibling and node address -- NIdx was Leaf_Idx>>K by the invariant).
            pragma Assert
              (Node = Ascent_Spec (Leaf, Leaf_Idx, Layer, Tree_Addr, Sig,
                                   Auth_Off, Pub_Seed, K + 1));
         end;
      end loop;
      return Node;
   end Tree_Root_From_Leaf;

   --  THE auth-path correctness (leaf index 0): ascending leaf 0 up the path
   --  whose level-K sibling is the subtree at (2^K, K) reconstructs the whole
   --  tree root Subtree_Spec(0, Lvl).  Induction on Lvl: index 0 is all
   --  left-folds, so each step is Subtree_Spec's own RAND_HASH over the
   --  left half (= leaf 0's subtree, by IH) and the right half (= the sibling).
   procedure Lemma_Ascent_0_Eq_Subtree
     (SK_Seed, Pub_Seed : Byte_Array; Layer : Word; Tree : U64;
      Sig : Byte_Array; Auth_Off : Natural; Lvl : Natural)
     with Ghost, Subprogram_Variant => (Decreases => Lvl),
          Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then Lvl <= 20 and then Sig'Length <= 2 ** 20
                  and then Auth_Off <= Sig'Length - Lvl * N
                  and then (for all K in 0 .. Lvl - 1 =>
                              (for all Q in 0 .. N - 1 =>
                                 Sig (Sig'First + Auth_Off + K * N + Q)
                                 = Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree,
                                                 Shift_Left (Word (1), K), K)
                                                (1 + Q))),
          Post => Ascent_Spec
                    (Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree, 0, 0),
                     0, Layer, Tree, Sig, Auth_Off, Pub_Seed, Lvl)
                  = Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree, 0, Lvl)
   is
   begin
      if Lvl /= 0 then
         Lemma_Ascent_0_Eq_Subtree
           (SK_Seed, Pub_Seed, Layer, Tree, Sig, Auth_Off, Lvl - 1);  -- IH
         --  bit (0 >> Lvl-1) and 1 = 0 -> left-fold; bridge IH (left = leaf 0's
         --  subtree) and the auth sibling (right = the (2^(Lvl-1), Lvl-1) subtree)
         --  into the node hash, which is exactly Subtree_Spec(0, Lvl)'s unfold.
         Lemma_Rand_Hash_Cong
           (Ascent_Spec (Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree, 0, 0),
                         0, Layer, Tree, Sig, Auth_Off, Pub_Seed, Lvl - 1),
            Sig (Sig'First + Auth_Off + (Lvl - 1) * N
                 .. Sig'First + Auth_Off + (Lvl - 1) * N + (N - 1)),
            Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree, 0, Lvl - 1),
            Subtree_Spec (SK_Seed, Pub_Seed, Layer, Tree,
                          Shift_Left (Word (1), Lvl - 1), Lvl - 1),
            Pub_Seed,
            Tree_Node_Addr (Layer, Tree, Lvl - 1,
                            Shift_Right (Shift_Right (Word (0), Lvl - 1), 1)));
      end if;
   end Lemma_Ascent_0_Eq_Subtree;

   --  Ascent_Spec depends on its leaf only through the leaf's bytes: two
   --  equal-content N-byte leaves ascend the same authentication path to the
   --  same root.  Verify recomputes the leaf as a runtime value, while
   --  XMSS_Recon names it as a model term; this bridges the two under the
   --  recursive, leaf-opaque Ascent_Spec.  Induction on Lvl, one RAND_HASH per
   --  level (the child order is set by Leaf_Idx's bit, identical on both sides).
   procedure Lemma_Ascent_Leaf_Cong
     (L1, L2 : Byte_Array; Leaf_Idx : Word; Layer : Word; Tree_Addr : U64;
      Sig : Byte_Array; Auth_Off : Natural; Pub_Seed : Byte_Array; Lvl : Natural)
     with Ghost, Subprogram_Variant => (Decreases => Lvl),
          Pre  => L1'Length = N and then L2'Length = N and then Pub_Seed'Length = N
                  and then Lvl <= 20 and then Sig'Length <= 2 ** 20
                  and then Auth_Off <= Sig'Length - Lvl * N
                  and then (for all Q in 0 .. N - 1 =>
                              L1 (L1'First + Q) = L2 (L2'First + Q)),
          Post => Ascent_Spec (L1, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                               Pub_Seed, Lvl)
                  = Ascent_Spec (L2, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                                 Pub_Seed, Lvl)
   is
   begin
      if Lvl = 0 then
         Lemma_Bytes_Eq (L1 (L1'First .. L1'First + (N - 1)),
                         L2 (L2'First .. L2'First + (N - 1)));
      else
         Lemma_Ascent_Leaf_Cong (L1, L2, Leaf_Idx, Layer, Tree_Addr, Sig,
                                 Auth_Off, Pub_Seed, Lvl - 1);  -- IH
         if (Shift_Right (Leaf_Idx, Lvl - 1) and 1) = 0 then
            Lemma_Rand_Hash_Cong
              (Ascent_Spec (L1, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                            Pub_Seed, Lvl - 1),
               Sig (Sig'First + Auth_Off + (Lvl - 1) * N
                    .. Sig'First + Auth_Off + (Lvl - 1) * N + (N - 1)),
               Ascent_Spec (L2, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                            Pub_Seed, Lvl - 1),
               Sig (Sig'First + Auth_Off + (Lvl - 1) * N
                    .. Sig'First + Auth_Off + (Lvl - 1) * N + (N - 1)),
               Pub_Seed,
               Tree_Node_Addr (Layer, Tree_Addr, Lvl - 1,
                               Shift_Right (Shift_Right (Leaf_Idx, Lvl - 1), 1)));
         else
            Lemma_Rand_Hash_Cong
              (Sig (Sig'First + Auth_Off + (Lvl - 1) * N
                    .. Sig'First + Auth_Off + (Lvl - 1) * N + (N - 1)),
               Ascent_Spec (L1, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                            Pub_Seed, Lvl - 1),
               Sig (Sig'First + Auth_Off + (Lvl - 1) * N
                    .. Sig'First + Auth_Off + (Lvl - 1) * N + (N - 1)),
               Ascent_Spec (L2, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                            Pub_Seed, Lvl - 1),
               Pub_Seed,
               Tree_Node_Addr (Layer, Tree_Addr, Lvl - 1,
                               Shift_Right (Shift_Right (Leaf_Idx, Lvl - 1), 1)));
         end if;
      end if;
   end Lemma_Ascent_Leaf_Cong;

   ---------------------------------------------------------------------------
   --  Single-tree Verify and its functional model.  The verifier parses the
   --  public key (oid, root, seed) and the signature (idx, randomiser R, WOTS+
   --  signature, authentication path) via the V_* helpers defined above the
   --  public operations, recomputes the WOTS+ public key from the signature,
   --  L-trees it to the leaf, and ascends the authentication path to a candidate
   --  root, accepting iff it equals the public-key root.
   ---------------------------------------------------------------------------

   --  Functional model of the verifier's recomputed root: ascend the leaf
   --  (= L-tree of the from-signature WOTS+ public key) up the authentication
   --  path.  The verifier accepts iff this equals the public-key root.
   function XMSS_Recon
     (Sig : Byte_Array; Pub_Seed : Byte_Array; Idx : Word; M_Pr : Byte_Array;
      Sub_H : Natural) return N_Bytes
   is
     (Ascent_Spec
        (LTree_Spec
           (WOTS_PK_FS_Spec (Sig, 4 + N, Pub_Seed, OTS_Addr (0, 0, Idx), M_Pr),
            Len, 0, Pub_Seed, LT_Addr_Full (0, 0, Idx)),
         Idx, 0, 0, Sig, 4 + N + Len * N, Pub_Seed, Sub_H))
     with Ghost,
          Pre => Pub_Seed'Length = N and then M_Pr'Length = N
                 and then Sub_H <= 20 and then Sig'Length <= 2 ** 20
                 and then 4 + N + Len * N + Sub_H * N <= Sig'Length;

   function Verify
     (Public_Key : Byte_Array; Message : Byte_Array; Signature : Byte_Array)
      return Boolean
     with Refined_Post =>
       (if V_Oid (Public_Key) in 1 .. 3
           and then Signature'Length
                    = XMSS_Signature_Length
                        (Parameter_Set'Val (V_Oid (Public_Key) - 1))
           and then V_Sig_Idx (Signature)
                    < Shift_Left
                        (Word (1),
                         Tree_Height (Parameter_Set'Val (V_Oid (Public_Key) - 1)))
        then
          Verify'Result =
            (XMSS_Recon
               (Signature, V_Pub_Seed (Public_Key), V_Sig_Idx (Signature),
                H_Msg (V_R (Signature), V_Root (Public_Key),
                       V_Idx32 (V_Sig_Idx (Signature)), Message),
                Tree_Height (Parameter_Set'Val (V_Oid (Public_Key) - 1)))
             = V_Root (Public_Key)))
   is
      Oid      : constant Word := V_Oid (Public_Key);
      P        : Parameter_Set;
      H_Full   : Positive;
      Root     : constant Byte_Array (1 .. N) := V_Root (Public_Key);
      Pub_Seed : constant Byte_Array (1 .. N) := V_Pub_Seed (Public_Key);
   begin
      if Oid in 1 .. 3 then
         P := Parameter_Set'Val (Oid - 1);
      else
         return False;
      end if;
      H_Full := Tree_Height (P);
      if Signature'Length /= XMSS_Signature_Length (P) then
         return False;
      end if;

      declare
         Idx    : constant Word := V_Sig_Idx (Signature);
         Idx32  : constant Byte_Array (1 .. N) := V_Idx32 (Idx);
         R      : constant Byte_Array (1 .. N) := V_R (Signature);
         M_Pr   : constant Byte_Array (1 .. N) := H_Msg (R, Root, Idx32, Message);
         A_OTS  : constant ADRS := OTS_Addr (0, 0, Idx);
         A_LT   : constant ADRS := LT_Addr_Full (0, 0, Idx);
         PK_OTS : Byte_Array (1 .. Len * N);
         Node   : Byte_Array (1 .. N);
         Path_F : constant Natural := 4 + N + Len * N;
         Leaf_M : N_Bytes with Ghost;
      begin
         if Idx >= Shift_Left (Word (1), H_Full) then
            return False;
         end if;

         WOTS_PK_From_Sig (Signature, 4 + N, Pub_Seed, A_OTS, M_Pr, PK_OTS);
         --  PK_OTS = WOTS_PK_FS_Spec (...) block by block.
         Lemma_WOTS_PK_FS_Eq_Spec (Signature, 4 + N, Pub_Seed, A_OTS, M_Pr, PK_OTS);

         LTree (PK_OTS, Pub_Seed, A_LT, Node);
         --  the leaf = L-tree of the from-signature model = XMSS_Recon's leaf.
         Lemma_LTree_Input_Cong
           (PK_OTS, WOTS_PK_FS_Spec (Signature, 4 + N, Pub_Seed, A_OTS, M_Pr),
            Len, 0, Pub_Seed, A_LT);
         Leaf_M :=
           LTree_Spec
             (WOTS_PK_FS_Spec (Signature, 4 + N, Pub_Seed, A_OTS, M_Pr),
              Len, 0, Pub_Seed, A_LT);
         pragma Assert (Node = Leaf_M);

         --  ascending the runtime leaf = ascending the model leaf Leaf_M
         --  (Ascent_Spec sees the leaf only through its bytes), and that is
         --  exactly XMSS_Recon's value -- established while Node still holds the
         --  leaf, before it is overwritten with the ascended root.
         Lemma_Ascent_Leaf_Cong
           (Node, Leaf_M, Idx, 0, 0, Signature, Path_F, Pub_Seed, H_Full);
         pragma Assert
           (Ascent_Spec (Node, Idx, 0, 0, Signature, Path_F, Pub_Seed, H_Full)
            = XMSS_Recon (Signature, Pub_Seed, Idx, M_Pr, H_Full));

         Node :=
           Tree_Root_From_Leaf (Node, Idx, 0, 0, H_Full, Signature, Path_F,
                                Pub_Seed);
         pragma Assert
           (Node = XMSS_Recon (Signature, Pub_Seed, Idx, M_Pr, H_Full));

         return Node = Root;
      end;
   end Verify;

   --  32-byte big-endian encoding toByte(idx, 32) (idx < 2**60 fits 8 bytes).
   function Idx_To_32 (Idx : U64) return N_Bytes
   is
      R : Byte_Array (1 .. N) := (others => 0);
   begin
      for J in 0 .. 7 loop
         R (N - 7 + J) := Byte (Shift_Right (Idx, (7 - J) * 8) and 16#FF#);
      end loop;
      return R;
   end Idx_To_32;

   procedure MT_KeyGen
     (P : MT_Parameter_Set; SK_Seed, SK_PRF, Pub_Seed : Byte_Array;
      SK : out MT_Private_Key; Public_Key : out Byte_Array)
   is
      Sub_H : constant Positive := MT_Sub_Height (P);
      D     : constant Positive := MT_Layers (P);
      Root  : Byte_Array (1 .. N);
      F0    : constant Natural := Public_Key'First;
   begin
      Subtree_Root (SK_Seed, Pub_Seed, Word (D - 1), 0, 0, Sub_H, Root);
      SK := (Param => P, SK_Seed => SK_Seed, SK_PRF => SK_PRF,
             Pub_Seed => Pub_Seed, Root => Root, Idx => 0);
      Public_Key := (others => 0);
      Public_Key (F0 .. F0 + 3) :=
        U32_Bytes (Word (MT_Parameter_Set'Pos (P) + 1));
      Public_Key (F0 + 4 .. F0 + 4 + (N - 1)) := Root;
      Public_Key (F0 + 4 + N .. F0 + 4 + N + (N - 1)) := Pub_Seed;
   end MT_KeyGen;

   procedure MT_Sign
     (SK : in out MT_Private_Key; Message : Byte_Array;
      Signature : out Byte_Array; Ok : out Boolean)
   is
      P     : constant MT_Parameter_Set := SK.Param;
      D     : constant Positive := MT_Layers (P);
      Sub_H : constant Positive := MT_Sub_Height (P);
      H     : constant Positive := MT_Total_Height (P);
      IdxB  : constant Positive := MT_Idx_Bytes (P);
      F0    : constant Natural := Signature'First;
      Idx   : constant U64 := SK.Idx;
      Idx32 : constant Byte_Array := Idx_To_32 (Idx);
      Per   : constant Natural := Len * N + Sub_H * N;
      Mask  : constant U64 := Shift_Left (U64 (1), Sub_H) - 1;
      R     : Byte_Array (1 .. N) := (others => 0);
      Prev  : Byte_Array (1 .. N) := (others => 0);
      Off   : Natural;
   begin
      Signature := (others => 0);
      Ok := False;
      if Idx >= Shift_Left (U64 (1), H) then
         return;
      end if;

      for J in 0 .. IdxB - 1 loop
         Signature (F0 + J) := Byte (Shift_Right (Idx, (IdxB - 1 - J) * 8) and 16#FF#);
      end loop;

      declare
         Buf : Byte_Array (1 .. 32 + N + N) := (others => 0);
      begin
         Buf (1 .. 32) := Domain_Prefix (3);
         Buf (33 .. 32 + N) := SK.SK_PRF;
         Buf (33 + N .. 32 + 2 * N) := Idx32;
         R := Hash (Buf);
      end;
      Signature (F0 + IdxB .. F0 + IdxB + (N - 1)) := R;
      Prev := H_Msg (R, SK.Root, Idx32, Message);

      Off := IdxB + N;
      for I in 0 .. D - 1 loop
         pragma Loop_Invariant (Off = IdxB + N + I * Per);
         pragma Assert ((I + 1) * Per <= D * Per);
         pragma Assert (Off + Per <= Signature'Length);
         declare
            Tree_I : constant U64 := Shift_Right (Idx, (I + 1) * Sub_H);
            Leaf_I : constant Word :=
              Word (Shift_Right (Idx, I * Sub_H) and Mask);
            A_OTS  : ADRS := Zero_ADRS;
            W_Off  : constant Natural := Off;
            A_Off  : constant Natural := Off + Len * N;
         begin
            A_OTS (0) := Word (I);
            A_OTS (1) := Hi32 (Tree_I);
            A_OTS (2) := Lo32 (Tree_I);
            A_OTS (3) := 0;
            A_OTS (4) := Leaf_I;
            WOTS_Sign (SK.SK_Seed, SK.Pub_Seed, A_OTS, Prev,
                       Signature (F0 + W_Off .. F0 + W_Off + (Len * N - 1)));
            for K in 0 .. Sub_H - 1 loop
               pragma Loop_Invariant (A_Off + Sub_H * N <= Signature'Length);
               declare
                  Sib_Start : constant Word :=
                    Shift_Left (Shift_Right (Leaf_I, K) xor 1, K);
                  AK   : constant Natural := A_Off + K * N;
                  Auth : Byte_Array (1 .. N);
               begin
                  Subtree_Root (SK.SK_Seed, SK.Pub_Seed, Word (I), Tree_I,
                                Sib_Start, K, Auth);
                  Signature (F0 + AK .. F0 + AK + (N - 1)) := Auth;
               end;
            end loop;
            if I < D - 1 then
               declare
                  R_I : Byte_Array (1 .. N);
               begin
                  Subtree_Root (SK.SK_Seed, SK.Pub_Seed, Word (I), Tree_I,
                                0, Sub_H, R_I);
                  Prev := R_I;
               end;
            end if;
            Off := Off + Per;
         end;
      end loop;

      SK.Idx := SK.Idx + 1;
      Ok := True;
   end MT_Sign;

   function MT_Verify
     (Public_Key : Byte_Array; Message : Byte_Array; Signature : Byte_Array)
      return Boolean
   is
      F0_PK : constant Natural := Public_Key'First;
      Oid   : constant Word := Shift_Left (Word (Public_Key (F0_PK)), 24)
        or Shift_Left (Word (Public_Key (F0_PK + 1)), 16)
        or Shift_Left (Word (Public_Key (F0_PK + 2)), 8)
        or Word (Public_Key (F0_PK + 3));
      Root     : constant Byte_Array := Public_Key (F0_PK + 4 .. F0_PK + 4 + (N - 1));
      Pub_Seed : constant Byte_Array :=
        Public_Key (F0_PK + 4 + N .. F0_PK + 4 + N + (N - 1));
      P : MT_Parameter_Set;
   begin
      if Oid in 1 .. 8 then
         P := MT_Parameter_Set'Val (Oid - 1);
      else
         return False;
      end if;
      if Signature'Length /= MT_Signature_Length (P) then
         return False;
      end if;

      declare
         D     : constant Positive := MT_Layers (P);
         Sub_H : constant Positive := MT_Sub_Height (P);
         H     : constant Positive := MT_Total_Height (P);
         IdxB  : constant Positive := MT_Idx_Bytes (P);
         F0    : constant Natural := Signature'First;
         Per   : constant Natural := Len * N + Sub_H * N;
         Mask  : constant U64 := Shift_Left (U64 (1), Sub_H) - 1;
         Idx   : U64 := 0;
         Prev  : Byte_Array (1 .. N) := (others => 0);
         Off   : Natural := IdxB + N;
      begin
         for J in 0 .. IdxB - 1 loop
            Idx := Shift_Left (Idx, 8) or U64 (Signature (F0 + J));
         end loop;
         if Idx >= Shift_Left (U64 (1), H) then
            return False;
         end if;
         declare
            Idx32 : constant Byte_Array := Idx_To_32 (Idx);
            R     : constant Byte_Array :=
              Signature (F0 + IdxB .. F0 + IdxB + (N - 1));
         begin
            Prev := H_Msg (R, Root, Idx32, Message);
         end;

         for I in 0 .. D - 1 loop
            pragma Loop_Invariant (Off = IdxB + N + I * Per);
            pragma Assert ((I + 1) * Per <= D * Per);
            pragma Assert (Off + Per <= Signature'Length);
            declare
               Tree_I : constant U64 := Shift_Right (Idx, (I + 1) * Sub_H);
               Leaf_I : constant Word :=
                 Word (Shift_Right (Idx, I * Sub_H) and Mask);
               A_OTS  : ADRS := Zero_ADRS;
               A_LT   : ADRS := Zero_ADRS;
               PK_OTS : Byte_Array (1 .. Len * N);
               Leaf   : Byte_Array (1 .. N);
            begin
               A_OTS (0) := Word (I);
               A_OTS (1) := Hi32 (Tree_I);
               A_OTS (2) := Lo32 (Tree_I);
               A_OTS (3) := 0;
               A_OTS (4) := Leaf_I;
               WOTS_PK_From_Sig (Signature, Off, Pub_Seed, A_OTS, Prev, PK_OTS);
               A_LT (0) := Word (I);
               A_LT (1) := Hi32 (Tree_I);
               A_LT (2) := Lo32 (Tree_I);
               A_LT (3) := 1;
               A_LT (4) := Leaf_I;
               LTree (PK_OTS, Pub_Seed, A_LT, Leaf);
               Prev := Tree_Root_From_Leaf
                 (Leaf, Leaf_I, Word (I), Tree_I, Sub_H,
                  Signature, Off + Len * N, Pub_Seed);
               Off := Off + Per;
            end;
         end loop;

         return Prev = Root;
      end;
   end MT_Verify;

   ---------------------------------------------------------------------------
   --  Single-tree round-trip: Verify (KeyGen.PK, m, Sign (KeyGen.SK, m)) = True
   ---------------------------------------------------------------------------

   --  The WOTS+ public key recomputed from a signature equals the key-generated
   --  one, when the signature's chains are that key's secret-key chains run
   --  start..D(i): each chain resumes Sig (Sk, 0, D(i)) for W-1-D(i) more steps,
   --  reaching (Sk, 0, W-1) = the public key's chain (Lemma_WOTS_Chain_RT).
   procedure Lemma_FS_Eq_PK_Spec
     (Sig : Byte_Array; Off : Natural; SK_Seed, Pub_Seed : Byte_Array;
      A_OTS : ADRS; M_Pr : Byte_Array)
     with Ghost,
          Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then M_Pr'Length = N and then Sig'Length <= 2 ** 20
                  and then Off <= Sig'Length - Len * N
                  and then (for all I in 0 .. Len - 1 =>
                              (for all Q in 0 .. N - 1 =>
                                 Sig (Sig'First + Off + I * N + Q)
                                 = Chain_Spec
                                     (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, I), 0,
                                      Compute_Digits (M_Pr) (I), Pub_Seed,
                                      WOTS_Addr (A_OTS, I)) (1 + Q))),
          Post => (for all K in 0 .. Len * N - 1 =>
                     WOTS_PK_FS_Spec (Sig, Off, Pub_Seed, A_OTS, M_Pr) (1 + K)
                     = WOTS_PK_Spec (SK_Seed, Pub_Seed, A_OTS) (1 + K))
   is
   begin
      for B in 0 .. Len - 1 loop
         Lemma_WOTS_PK_FS_Block (Sig, Off, Pub_Seed, A_OTS, M_Pr, B);
         Lemma_WOTS_PK_Block (SK_Seed, Pub_Seed, A_OTS, B);
         --  Sig block B is positionally chain (Sk_B, 0, D(B)); resume it.
         Lemma_WOTS_Chain_RT
           (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, B), Pub_Seed,
            Sig (Sig'First + Off + B * N .. Sig'First + Off + B * N + (N - 1)),
            Compute_Digits (M_Pr) (B), WOTS_Addr (A_OTS, B));
         for P in B * N .. (B + 1) * N - 1 loop
            pragma Loop_Invariant
              (for all PP in B * N .. P - 1 =>
                 WOTS_PK_FS_Spec (Sig, Off, Pub_Seed, A_OTS, M_Pr) (1 + PP)
                 = WOTS_PK_Spec (SK_Seed, Pub_Seed, A_OTS) (1 + PP));
            pragma Assert (1 + B * N + (P - B * N) = 1 + P);
            pragma Assert
              (WOTS_PK_FS_Spec (Sig, Off, Pub_Seed, A_OTS, M_Pr)
                 (1 + B * N + (P - B * N))
               = Chain_Spec
                   (Sig (Sig'First + Off + B * N
                         .. Sig'First + Off + B * N + (N - 1)),
                    Compute_Digits (M_Pr) (B),
                    W - 1 - Compute_Digits (M_Pr) (B), Pub_Seed,
                    WOTS_Addr (A_OTS, B)) (1 + (P - B * N)));
            pragma Assert
              (WOTS_PK_Spec (SK_Seed, Pub_Seed, A_OTS) (1 + B * N + (P - B * N))
               = Chain_Spec (WOTS_SK (SK_Seed, Pub_Seed, A_OTS, B), 0, W - 1,
                             Pub_Seed, WOTS_Addr (A_OTS, B)) (1 + (P - B * N)));
            pragma Assert
              (WOTS_PK_FS_Spec (Sig, Off, Pub_Seed, A_OTS, M_Pr) (1 + P)
               = WOTS_PK_Spec (SK_Seed, Pub_Seed, A_OTS) (1 + P));
         end loop;
         pragma Loop_Invariant
           (for all K in 0 .. (B + 1) * N - 1 =>
              WOTS_PK_FS_Spec (Sig, Off, Pub_Seed, A_OTS, M_Pr) (1 + K)
              = WOTS_PK_Spec (SK_Seed, Pub_Seed, A_OTS) (1 + K));
      end loop;
   end Lemma_FS_Eq_PK_Spec;

   --  The verifier's reconstructed root equals the key-generated tree root, given
   --  the structural facts a fresh (idx = 0) signature carries: its WOTS+ blocks
   --  are the leaf-0 secret key's chains (so the recomputed leaf = leaf 0 =
   --  Subtree_Spec(0,0)) and its auth path holds the sibling subtree roots
   --  Subtree_Spec(2^K, K) (so ascending leaf 0 rebuilds Subtree_Spec(0, H)).
   procedure Lemma_XMSS_RT_Recon
     (SK_Seed, Pub_Seed : Byte_Array; P : Parameter_Set; Sig : Byte_Array;
      M_Pr : Byte_Array)
     with Ghost,
          Pre  => SK_Seed'Length = N and then Pub_Seed'Length = N
                  and then M_Pr'Length = N
                  and then Sig'Length = XMSS_Signature_Length (P)
                  and then (for all I in 0 .. Len - 1 =>
                              (for all Q in 0 .. N - 1 =>
                                 Sig (Sig'First + 4 + N + I * N + Q)
                                 = Chain_Spec
                                     (WOTS_SK (SK_Seed, Pub_Seed,
                                               OTS_Addr (0, 0, 0), I), 0,
                                      Compute_Digits (M_Pr) (I), Pub_Seed,
                                      WOTS_Addr (OTS_Addr (0, 0, 0), I)) (1 + Q)))
                  and then (for all K in 0 .. Tree_Height (P) - 1 =>
                              (for all Q in 0 .. N - 1 =>
                                 Sig (Sig'First + 4 + N + Len * N + K * N + Q)
                                 = Subtree_Spec
                                     (SK_Seed, Pub_Seed, 0, 0,
                                      Shift_Left (Word (1), K), K) (1 + Q))),
          Post => XMSS_Recon (Sig, Pub_Seed, 0, M_Pr, Tree_Height (P))
                  = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0, 0, Tree_Height (P))
   is
      H    : constant Positive := Tree_Height (P);
      Leaf : constant N_Bytes :=
        LTree_Spec (WOTS_PK_FS_Spec (Sig, 4 + N, Pub_Seed, OTS_Addr (0, 0, 0),
                                     M_Pr), Len, 0, Pub_Seed,
                    LT_Addr_Full (0, 0, 0))
        with Ghost;
   begin
      --  leaf: from-signature WOTS pk = the key-generated one, so its L-tree
      --  (= the leaf) equals Gen_Leaf_Spec (0) = Subtree_Spec (0, 0).
      Lemma_FS_Eq_PK_Spec (Sig, 4 + N, SK_Seed, Pub_Seed, OTS_Addr (0, 0, 0), M_Pr);
      Lemma_LTree_Input_Cong
        (WOTS_PK_FS_Spec (Sig, 4 + N, Pub_Seed, OTS_Addr (0, 0, 0), M_Pr),
         WOTS_PK_Spec (SK_Seed, Pub_Seed, OTS_Addr (0, 0, 0)),
         Len, 0, Pub_Seed, LT_Addr_Full (0, 0, 0));
      pragma Assert (Leaf = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0, 0, 0));
      --  ascent: leaf 0 folds up the auth path to Subtree_Spec (0, H).
      Lemma_Ascent_0_Eq_Subtree (SK_Seed, Pub_Seed, 0, 0, Sig, 4 + N + Len * N, H);
      Lemma_Ascent_Leaf_Cong
        (Leaf, Subtree_Spec (SK_Seed, Pub_Seed, 0, 0, 0, 0),
         0, 0, 0, Sig, 4 + N + Len * N, Pub_Seed, H);
      pragma Assert
        (XMSS_Recon (Sig, Pub_Seed, 0, M_Pr, H)
         = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0, 0, H));
   end Lemma_XMSS_RT_Recon;

   ---------------------------------------------------------------------------
   --  Public-seed congruence chain (for the round-trip's V_Pub_Seed(PK) vs the
   --  key-generation input Pub_Seed bridge).  Each model function depends on the
   --  seed only through PRF; equal-content seeds give equal results.  Bottom-up:
   --  PRF/RH_M/Rand_Hash/Chain (above) -> LT_Step/LTree, WOTS_PK_FS, Ascent ->
   --  XMSS_Recon.
   ---------------------------------------------------------------------------

   --  L-tree one level: each block is a RAND_HASH (or a carry), so equal seeds
   --  give equal blocks (block-by-block, the LT_Step idiom).
   --  Block B of an L-tree level is seed-congruent.  Confined to its own small
   --  context (the heavy LT_Step block recovery + RAND_HASH-PS): inlined in the
   --  loop it tips at full scale and pollutes the executable LTree.
   procedure Lemma_LT_Step_PS_Block_Eff
     (Nodes : Byte_Array; L : Natural; Ht : Word; PS1, PS2 : Byte_Array;
      A_LT : ADRS; B : Natural)
     with Ghost,
          Pre  => L in 2 .. Len and then Nodes'Length = L * N
                  and then PS1'Length = N and then PS2'Length = N
                  and then B < (L + 1) / 2
                  and then (for all K in 0 .. N - 1 =>
                              PS1 (PS1'First + K) = PS2 (PS2'First + K)),
          Post => (for all Q in 0 .. N - 1 =>
                     LT_Step (Nodes, L, Ht, PS1, A_LT) (1 + B * N + Q)
                     = LT_Step (Nodes, L, Ht, PS2, A_LT) (1 + B * N + Q))
   is
   begin
      Lemma_LT_Step_Block (Nodes, L, Ht, PS1, A_LT, B);
      Lemma_LT_Step_Block (Nodes, L, Ht, PS2, A_LT, B);
      if B < L / 2 then
         Lemma_Rand_Hash_PS_Cong
           (Nodes (Nodes'First + 2 * B * N
                   .. Nodes'First + 2 * B * N + (N - 1)),
            Nodes (Nodes'First + (2 * B + 1) * N
                   .. Nodes'First + (2 * B + 1) * N + (N - 1)),
            PS1, PS2, LT_Addr (A_LT, Ht, B));
      end if;
   end Lemma_LT_Step_PS_Block_Eff;

   procedure Lemma_LT_Step_PS_Cong
     (Nodes : Byte_Array; L : Natural; Ht : Word; PS1, PS2 : Byte_Array;
      A_LT : ADRS)
     with Ghost,
          Pre  => L in 2 .. Len and then Nodes'Length = L * N
                  and then PS1'Length = N and then PS2'Length = N
                  and then (for all K in 0 .. N - 1 =>
                              PS1 (PS1'First + K) = PS2 (PS2'First + K)),
          Post => (for all K in 0 .. ((L + 1) / 2) * N - 1 =>
                     LT_Step (Nodes, L, Ht, PS1, A_LT) (1 + K)
                     = LT_Step (Nodes, L, Ht, PS2, A_LT) (1 + K))
   is
   begin
      for B in 0 .. (L + 1) / 2 - 1 loop
         Lemma_LT_Step_PS_Block_Eff (Nodes, L, Ht, PS1, PS2, A_LT, B);
         for P in B * N .. (B + 1) * N - 1 loop
            pragma Loop_Invariant
              (for all PP in B * N .. P - 1 =>
                 LT_Step (Nodes, L, Ht, PS1, A_LT) (1 + PP)
                 = LT_Step (Nodes, L, Ht, PS2, A_LT) (1 + PP));
            pragma Assert (1 + B * N + (P - B * N) = 1 + P);
            pragma Assert
              (LT_Step (Nodes, L, Ht, PS1, A_LT) (1 + P)
               = LT_Step (Nodes, L, Ht, PS2, A_LT) (1 + P));
         end loop;
         pragma Loop_Invariant
           (for all K in 0 .. (B + 1) * N - 1 =>
              LT_Step (Nodes, L, Ht, PS1, A_LT) (1 + K)
              = LT_Step (Nodes, L, Ht, PS2, A_LT) (1 + K));
      end loop;
   end Lemma_LT_Step_PS_Cong;

   --  L-tree (recursive on L): each level's LT_Step is seed-congruent, and the
   --  reduced level is L-tree'd under the same seed by the IH.
   procedure Lemma_LTree_PS_Cong
     (Nodes : Byte_Array; L : Natural; Ht : Word; PS1, PS2 : Byte_Array;
      A_LT : ADRS)
     with Ghost, Subprogram_Variant => (Decreases => L),
          Pre  => L in 1 .. Len and then Nodes'Length = L * N
                  and then PS1'Length = N and then PS2'Length = N
                  and then (for all K in 0 .. N - 1 =>
                              PS1 (PS1'First + K) = PS2 (PS2'First + K)),
          Post => LTree_Spec (Nodes, L, Ht, PS1, A_LT)
                  = LTree_Spec (Nodes, L, Ht, PS2, A_LT)
   is
   begin
      if L > 1 then
         Lemma_LT_Step_PS_Cong (Nodes, L, Ht, PS1, PS2, A_LT);
         Lemma_LTree_Input_Cong
           (LT_Step (Nodes, L, Ht, PS1, A_LT),
            LT_Step (Nodes, L, Ht, PS2, A_LT), (L + 1) / 2, Ht + 1, PS1, A_LT);
         Lemma_LTree_PS_Cong
           (LT_Step (Nodes, L, Ht, PS2, A_LT), (L + 1) / 2, Ht + 1,
            PS1, PS2, A_LT);
      end if;
   end Lemma_LTree_PS_Cong;

   --  From-signature WOTS pk: each block is a chain, so equal seeds give equal
   --  blocks (block-by-block, Lemma_Chain_PS_Cong).
   procedure Lemma_WOTS_PK_FS_PS_Cong
     (Sig : Byte_Array; Off : Natural; PS1, PS2 : Byte_Array; A_OTS : ADRS;
      M_Pr : Byte_Array)
     with Ghost,
          Pre  => PS1'Length = N and then PS2'Length = N and then M_Pr'Length = N
                  and then Sig'Length <= 2 ** 20
                  and then Off <= Sig'Length - Len * N
                  and then (for all K in 0 .. N - 1 =>
                              PS1 (PS1'First + K) = PS2 (PS2'First + K)),
          Post => (for all K in 0 .. Len * N - 1 =>
                     WOTS_PK_FS_Spec (Sig, Off, PS1, A_OTS, M_Pr) (1 + K)
                     = WOTS_PK_FS_Spec (Sig, Off, PS2, A_OTS, M_Pr) (1 + K))
   is
   begin
      for B in 0 .. Len - 1 loop
         Lemma_WOTS_PK_FS_Block (Sig, Off, PS1, A_OTS, M_Pr, B);
         Lemma_WOTS_PK_FS_Block (Sig, Off, PS2, A_OTS, M_Pr, B);
         Lemma_Chain_PS_Cong
           (Sig (Sig'First + Off + B * N .. Sig'First + Off + B * N + (N - 1)),
            Compute_Digits (M_Pr) (B), W - 1 - Compute_Digits (M_Pr) (B),
            PS1, PS2, WOTS_Addr (A_OTS, B));
         for P in B * N .. (B + 1) * N - 1 loop
            pragma Loop_Invariant
              (for all PP in B * N .. P - 1 =>
                 WOTS_PK_FS_Spec (Sig, Off, PS1, A_OTS, M_Pr) (1 + PP)
                 = WOTS_PK_FS_Spec (Sig, Off, PS2, A_OTS, M_Pr) (1 + PP));
            pragma Assert (1 + B * N + (P - B * N) = 1 + P);
            pragma Assert
              (WOTS_PK_FS_Spec (Sig, Off, PS1, A_OTS, M_Pr) (1 + P)
               = WOTS_PK_FS_Spec (Sig, Off, PS2, A_OTS, M_Pr) (1 + P));
         end loop;
         pragma Loop_Invariant
           (for all K in 0 .. (B + 1) * N - 1 =>
              WOTS_PK_FS_Spec (Sig, Off, PS1, A_OTS, M_Pr) (1 + K)
              = WOTS_PK_FS_Spec (Sig, Off, PS2, A_OTS, M_Pr) (1 + K));
      end loop;
   end Lemma_WOTS_PK_FS_PS_Cong;

   --  Authentication-path ascent (recursive on Lvl): each fold's RAND_HASH is
   --  seed-congruent (key) and its child is seed-congruent (the IH).
   procedure Lemma_Ascent_PS_Cong
     (Leaf : Byte_Array; Leaf_Idx : Word; Layer : Word; Tree_Addr : U64;
      Sig : Byte_Array; Auth_Off : Natural; PS1, PS2 : Byte_Array; Lvl : Natural)
     with Ghost, Subprogram_Variant => (Decreases => Lvl),
          Pre  => Leaf'Length = N and then PS1'Length = N and then PS2'Length = N
                  and then Lvl <= 20 and then Sig'Length <= 2 ** 20
                  and then Auth_Off <= Sig'Length - Lvl * N
                  and then (for all K in 0 .. N - 1 =>
                              PS1 (PS1'First + K) = PS2 (PS2'First + K)),
          Post => Ascent_Spec (Leaf, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                               PS1, Lvl)
                  = Ascent_Spec (Leaf, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                                 PS2, Lvl)
   is
   begin
      if Lvl /= 0 then
         Lemma_Ascent_PS_Cong (Leaf, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off,
                               PS1, PS2, Lvl - 1);  -- IH
         declare
            Sib : constant Byte_Array :=
              Sig (Sig'First + Auth_Off + (Lvl - 1) * N
                   .. Sig'First + Auth_Off + (Lvl - 1) * N + (N - 1));
            Pr1 : constant N_Bytes :=
              Ascent_Spec (Leaf, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off, PS1,
                           Lvl - 1);
            Pr2 : constant N_Bytes :=
              Ascent_Spec (Leaf, Leaf_Idx, Layer, Tree_Addr, Sig, Auth_Off, PS2,
                           Lvl - 1);
            A   : constant ADRS :=
              Tree_Node_Addr (Layer, Tree_Addr, Lvl - 1,
                              Shift_Right (Shift_Right (Leaf_Idx, Lvl - 1), 1));
         begin
            if (Shift_Right (Leaf_Idx, Lvl - 1) and 1) = 0 then
               Lemma_Rand_Hash_PS_Cong (Pr1, Sib, PS1, PS2, A);
               Lemma_Rand_Hash_Cong (Pr1, Sib, Pr2, Sib, PS2, A);
            else
               Lemma_Rand_Hash_PS_Cong (Sib, Pr1, PS1, PS2, A);
               Lemma_Rand_Hash_Cong (Sib, Pr1, Sib, Pr2, PS2, A);
            end if;
         end;
      end if;
   end Lemma_Ascent_PS_Cong;

   --  XMSS_Recon depends on the public seed only through its bytes: the
   --  from-signature WOTS pk, its L-tree leaf, and the ascent are each
   --  seed-congruent (chain above).  Bridges V_Pub_Seed(PK) to the keygen input.
   procedure Lemma_XMSS_Recon_PS_Cong
     (Sig, PS1, PS2 : Byte_Array; Idx : Word; M : Byte_Array; Sub_H : Natural)
     with Ghost,
          Pre  => PS1'Length = N and then PS2'Length = N and then M'Length = N
                  and then Sub_H <= 20 and then Sig'Length <= 2 ** 20
                  and then 4 + N + Len * N + Sub_H * N <= Sig'Length
                  and then (for all K in 0 .. N - 1 =>
                              PS1 (PS1'First + K) = PS2 (PS2'First + K)),
          Post => XMSS_Recon (Sig, PS1, Idx, M, Sub_H)
                  = XMSS_Recon (Sig, PS2, Idx, M, Sub_H)
   is
      A_OTS : constant ADRS := OTS_Addr (0, 0, Idx);
      A_LT  : constant ADRS := LT_Addr_Full (0, 0, Idx);
      W1    : constant Byte_Array :=
        WOTS_PK_FS_Spec (Sig, 4 + N, PS1, A_OTS, M) with Ghost;
      W2    : constant Byte_Array :=
        WOTS_PK_FS_Spec (Sig, 4 + N, PS2, A_OTS, M) with Ghost;
      Leaf1 : constant N_Bytes := LTree_Spec (W1, Len, 0, PS1, A_LT) with Ghost;
      Leaf2 : constant N_Bytes := LTree_Spec (W2, Len, 0, PS2, A_LT) with Ghost;
   begin
      --  leaf: from-sig WOTS pk is seed-congruent (W1 = W2), so its L-tree under
      --  PS1 = its L-tree under PS2 (input-cong then PS-cong) => Leaf1 = Leaf2.
      Lemma_WOTS_PK_FS_PS_Cong (Sig, 4 + N, PS1, PS2, A_OTS, M);
      Lemma_LTree_Input_Cong (W1, W2, Len, 0, PS1, A_LT);
      Lemma_LTree_PS_Cong (W2, Len, 0, PS1, PS2, A_LT);
      pragma Assert (Leaf1 = Leaf2);
      --  ascent: same leaf folds up the path the same way under either seed.
      Lemma_Ascent_PS_Cong (Leaf1, Idx, 0, 0, Sig, 4 + N + Len * N, PS1, PS2,
                            Sub_H);
      Lemma_Ascent_Leaf_Cong (Leaf1, Leaf2, Idx, 0, 0, Sig, 4 + N + Len * N, PS2,
                              Sub_H);
   end Lemma_XMSS_Recon_PS_Cong;

   --  WOTS secret-key seed congruence (block B): WOTS_SK = PRF_KG (seeds, addr)
   --  (its postcondition), and PRF_KG is seed-congruent, so equal seeds give an
   --  equal secret key (the addr depends only on A_OTS / B, not the seeds).
   procedure Lemma_WOTS_SK_Input_Cong
     (SK1, PS1, SK2, PS2 : Byte_Array; A_OTS : ADRS; B : Natural)
     with Ghost,
          Pre  => SK1'Length = N and then SK2'Length = N
                  and then PS1'Length = N and then PS2'Length = N and then B < Len
                  and then (for all M in 0 .. N - 1 =>
                              SK1 (SK1'First + M) = SK2 (SK2'First + M))
                  and then (for all M in 0 .. N - 1 =>
                              PS1 (PS1'First + M) = PS2 (PS2'First + M)),
          Post => (for all M in 0 .. N - 1 =>
                     WOTS_SK (SK1, PS1, A_OTS, B) (1 + M)
                     = WOTS_SK (SK2, PS2, A_OTS, B) (1 + M))
   is
   begin
      --  WOTS_SK (.) = PRF_KG (., SK_Addr) (its Post); PRF_KG seed-congruent.
      Lemma_PRF_KG_Input_Cong (SK1, PS1, SK2, PS2, SK_Addr (A_OTS, B));
      pragma Assert
        (WOTS_SK (SK1, PS1, A_OTS, B) = WOTS_SK (SK2, PS2, A_OTS, B));
   end Lemma_WOTS_SK_Input_Cong;

   --  One keygen WOTS pk block (B) is seed-congruent: its value is the chain over
   --  WOTS_SK (seed-congruent input) at the same address, with PS in the chain's
   --  bitmasks (PS congruence).  Confined to its own small context (the block
   --  lemma + chain input + PS congruence chain tips Lemma_WOTS_PK_Input_Cong).
   procedure Lemma_WOTS_PK_Block_Cong
     (SK1, PS1, SK2, PS2 : Byte_Array; A_OTS : ADRS; B : Natural)
     with Ghost,
          Pre  => SK1'Length = N and then SK2'Length = N
                  and then PS1'Length = N and then PS2'Length = N and then B < Len
                  and then (for all M in 0 .. N - 1 =>
                              SK1 (SK1'First + M) = SK2 (SK2'First + M))
                  and then (for all M in 0 .. N - 1 =>
                              PS1 (PS1'First + M) = PS2 (PS2'First + M)),
          Post => (for all Q in 0 .. N - 1 =>
                     WOTS_PK_Spec (SK1, PS1, A_OTS) (1 + B * N + Q)
                     = WOTS_PK_Spec (SK2, PS2, A_OTS) (1 + B * N + Q))
   is
   begin
      Lemma_WOTS_PK_Block (SK1, PS1, A_OTS, B);
      Lemma_WOTS_PK_Block (SK2, PS2, A_OTS, B);
      Lemma_WOTS_SK_Input_Cong (SK1, PS1, SK2, PS2, A_OTS, B);
      Lemma_Chain_Input_Cong
        (WOTS_SK (SK1, PS1, A_OTS, B), WOTS_SK (SK2, PS2, A_OTS, B),
         0, W - 1, PS1, WOTS_Addr (A_OTS, B));
      Lemma_Chain_PS_Cong
        (WOTS_SK (SK2, PS2, A_OTS, B), 0, W - 1, PS1, PS2, WOTS_Addr (A_OTS, B));
   end Lemma_WOTS_PK_Block_Cong;

   --  Keygen WOTS pk seed congruence, block by block (the hidden WOTS_PK_Spec's
   --  per-block value is a chain over WOTS_SK; equal seeds give an equal chain
   --  input and key).  Mirrors Lemma_WOTS_PK_FS_PS_Cong for the from-sig side.
   procedure Lemma_WOTS_PK_Input_Cong
     (SK1, PS1, SK2, PS2 : Byte_Array; A_OTS : ADRS)
     with Ghost,
          Pre  => SK1'Length = N and then SK2'Length = N
                  and then PS1'Length = N and then PS2'Length = N
                  and then (for all M in 0 .. N - 1 =>
                              SK1 (SK1'First + M) = SK2 (SK2'First + M))
                  and then (for all M in 0 .. N - 1 =>
                              PS1 (PS1'First + M) = PS2 (PS2'First + M)),
          Post => (for all K in 0 .. Len * N - 1 =>
                     WOTS_PK_Spec (SK1, PS1, A_OTS) (1 + K)
                     = WOTS_PK_Spec (SK2, PS2, A_OTS) (1 + K))
   is
   begin
      Lemma_Bytes_Eq (SK1, SK2);   --  WOTS_SK (SK1,PS1,..) = WOTS_SK (SK2,PS2,..)
      Lemma_Bytes_Eq (PS1, PS2);   --  by basic congruence (equal args)
      for B in 0 .. Len - 1 loop
         --  per-block congruence (block lemma + chain seed/PS congruence) confined
         --  to its own small context, then reindexed Q -> P.
         Lemma_WOTS_PK_Block_Cong (SK1, PS1, SK2, PS2, A_OTS, B);
         for P in B * N .. (B + 1) * N - 1 loop
            pragma Loop_Invariant
              (for all PP in B * N .. P - 1 =>
                 WOTS_PK_Spec (SK1, PS1, A_OTS) (1 + PP)
                 = WOTS_PK_Spec (SK2, PS2, A_OTS) (1 + PP));
            pragma Assert (1 + B * N + (P - B * N) = 1 + P);
            pragma Assert
              (WOTS_PK_Spec (SK1, PS1, A_OTS) (1 + P)
               = WOTS_PK_Spec (SK2, PS2, A_OTS) (1 + P));
         end loop;
         pragma Loop_Invariant
           (for all K in 0 .. (B + 1) * N - 1 =>
              WOTS_PK_Spec (SK1, PS1, A_OTS) (1 + K)
              = WOTS_PK_Spec (SK2, PS2, A_OTS) (1 + K));
      end loop;
   end Lemma_WOTS_PK_Input_Cong;

   --  Leaf (height-0 subtree) seed congruence, confined to its own small context
   --  (the hidden WOTS_PK_Spec seed congruence + the L-tree input/PS congruence
   --  over the equal pks starve in Lemma_Subtree_Input_Cong's full body).
   procedure Lemma_Gen_Leaf_Input_Cong
     (SK1, PS1, SK2, PS2 : Byte_Array; Layer : Word; Tree : U64; Start : Word)
     with Ghost,
          Pre  => SK1'Length = N and then SK2'Length = N
                  and then PS1'Length = N and then PS2'Length = N
                  and then (for all M in 0 .. N - 1 =>
                              SK1 (SK1'First + M) = SK2 (SK2'First + M))
                  and then (for all M in 0 .. N - 1 =>
                              PS1 (PS1'First + M) = PS2 (PS2'First + M)),
          Post => Gen_Leaf_Spec (SK1, PS1, Layer, Tree, Start)
                  = Gen_Leaf_Spec (SK2, PS2, Layer, Tree, Start)
   is
   begin
      --  the WOTS pks are equal (block-by-block), so the L-tree input + PS
      --  congruence over them gives the equal leaf.
      Lemma_WOTS_PK_Input_Cong (SK1, PS1, SK2, PS2, OTS_Addr (Layer, Tree, Start));
      Lemma_LTree_Input_Cong
        (WOTS_PK_Spec (SK1, PS1, OTS_Addr (Layer, Tree, Start)),
         WOTS_PK_Spec (SK2, PS2, OTS_Addr (Layer, Tree, Start)),
         Len, 0, PS1, LT_Addr_Full (Layer, Tree, Start));
      Lemma_LTree_PS_Cong
        (WOTS_PK_Spec (SK2, PS2, OTS_Addr (Layer, Tree, Start)),
         Len, 0, PS1, PS2, LT_Addr_Full (Layer, Tree, Start));
   end Lemma_Gen_Leaf_Input_Cong;

   --  Subtree_Spec depends on its seeds only through (hidden) WOTS_PK_Spec /
   --  Chain_Spec and PRF, so equal-content seeds give equal subtree roots.  As a
   --  VISIBLE recursive expression function its seed congruence does not fire from
   --  a plain array "=" (unlike the hidden models); this decomposes it by
   --  induction on the height, like Lemma_LTree_Input_Cong / _PS_Cong.
   procedure Lemma_Subtree_Input_Cong
     (SK1, PS1, SK2, PS2 : Byte_Array; Layer : Word; Tree : U64;
      Start : Word; Height : Natural)
     with Ghost, Subprogram_Variant => (Decreases => Height),
          Pre  => SK1'Length = N and then SK2'Length = N
                  and then PS1'Length = N and then PS2'Length = N
                  and then Height <= 20
                  and then (for all M in 0 .. N - 1 =>
                              SK1 (SK1'First + M) = SK2 (SK2'First + M))
                  and then (for all M in 0 .. N - 1 =>
                              PS1 (PS1'First + M) = PS2 (PS2'First + M)),
          Post => Subtree_Spec (SK1, PS1, Layer, Tree, Start, Height)
                  = Subtree_Spec (SK2, PS2, Layer, Tree, Start, Height)
   is
   begin
      if Height = 0 then
         --  Gen_Leaf_Spec = LTree_Spec (WOTS_PK_Spec (seeds), .., PS, ..).  The
         --  hidden WOTS_PK_Spec is seed-congruent (array "=" fires for hidden
         --  fns); then L-tree input + PS congruence give the equal leaf.
         Lemma_Gen_Leaf_Input_Cong (SK1, PS1, SK2, PS2, Layer, Tree, Start);
      else
         Lemma_Subtree_Input_Cong
           (SK1, PS1, SK2, PS2, Layer, Tree, Start, Height - 1);
         Lemma_Subtree_Input_Cong
           (SK1, PS1, SK2, PS2, Layer, Tree,
            Start + Shift_Left (Word (1), Height - 1), Height - 1);
         --  children equal by IH, seed equal: RAND_HASH congruent over both.
         Lemma_Rand_Hash_Cong
           (Subtree_Spec (SK1, PS1, Layer, Tree, Start, Height - 1),
            Subtree_Spec (SK1, PS1, Layer, Tree,
                          Start + Shift_Left (Word (1), Height - 1), Height - 1),
            Subtree_Spec (SK2, PS2, Layer, Tree, Start, Height - 1),
            Subtree_Spec (SK2, PS2, Layer, Tree,
                          Start + Shift_Left (Word (1), Height - 1), Height - 1),
            PS1,
            Tree_Node_Addr (Layer, Tree, Height - 1, Shift_Right (Start, Height)));
         Lemma_Rand_Hash_PS_Cong
           (Subtree_Spec (SK2, PS2, Layer, Tree, Start, Height - 1),
            Subtree_Spec (SK2, PS2, Layer, Tree,
                          Start + Shift_Left (Word (1), Height - 1), Height - 1),
            PS1, PS2,
            Tree_Node_Addr (Layer, Tree, Height - 1, Shift_Right (Start, Height)));
      end if;
   end Lemma_Subtree_Input_Cong;

   --  Sign an idx-0 fresh key and reconstruct: the signature Verify recomputes
   --  the public-key root from.  Signing under SK = (P, seeds, V_Root_arg, 0)
   --  makes SK.X'Old = the literal field, so Sign's Refined_Post holds over the
   --  concrete seeds and the digest H_Msg(.., V_Root_arg, ..) DEFINITIONALLY --
   --  and feeds Lemma_XMSS_RT_Recon WITHIN this body (so the deep quantified WOTS
   --  post never crosses a lemma boundary, where it would not instantiate).
   procedure Lemma_RT_Verify
     (P : Parameter_Set; SK_Seed, SK_PRF, Pub_Seed, Message, V_Root_arg : Byte_Array;
      Sig : out Byte_Array; Ok : out Boolean)
     with Ghost,
          Pre  => SK_Seed'First = 1 and then SK_Seed'Length = N
                  and then SK_PRF'First = 1 and then SK_PRF'Length = N
                  and then Pub_Seed'First = 1 and then Pub_Seed'Length = N
                  and then Message'Length <= Max_Message
                  and then V_Root_arg'First = 1 and then V_Root_arg'Length = N
                  and then V_Root_arg
                           = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0, 0,
                                           Tree_Height (P))
                  and then Sig'First = 1
                  and then Sig'Length = XMSS_Signature_Length (P),
          Post => Ok and then V_Sig_Idx (Sig) = 0
                  and then XMSS_Recon
                             (Sig, Pub_Seed, 0,
                              H_Msg (V_R (Sig), V_Root_arg, V_Idx32 (0), Message),
                              Tree_Height (P))
                           = V_Root_arg
   is
      H  : constant Positive := Tree_Height (P);
      SK : Private_Key :=
        (Param => P, SK_Seed => SK_Seed, SK_PRF => SK_PRF, Pub_Seed => Pub_Seed,
         Root  => V_Root_arg, Idx => 0);
   begin
      Sign (SK, Message, Sig, Ok);
      pragma Assert (Ok);
      --  Sign's block-form Refined_Post (Sig_Block (..) = model) instantiates
      --  here across the call boundary (clean function-application trigger).  Per
      --  block we pull it (using SK fresh: SK.X'Old = the literal seeds / V_Root /
      --  idx 0), then index the block back to the byte form Lemma_XMSS_RT_Recon
      --  needs -- the byte-indexed post would not have instantiated directly.
      pragma Assert (SK.SK_Seed = SK_Seed);    --  bridge SK.X'Old = the literals
      pragma Assert (SK.Pub_Seed = Pub_Seed);  --  (Subtree_Spec is visible, so the
      pragma Assert (SK.Idx = 1);              --  seed congruence needs the hint)
      --  auth path: (0 >> K) xor 1 = 1, so the sibling subtree starts at 2^K.
      for K in 0 .. H - 1 loop
         --  Sign's block post gives Sig_Block = Subtree_Spec (SK.fields, ..) (idx
         --  0, so the start is (0>>K)xor1 << K); the fields = the parameters, so
         --  bridge to parameter seeds (visible Subtree_Spec needs the explicit
         --  input-congruence lemma).
         pragma Assert
           (Sig_Block (Sig, 4 + N + Len * N, K)
            = Subtree_Spec (SK.SK_Seed, SK.Pub_Seed, 0, 0,
                Shift_Left (Shift_Right (Word (0), K) xor 1, K), K));
         Lemma_Subtree_Input_Cong
           (SK.SK_Seed, SK.Pub_Seed, SK_Seed, Pub_Seed, 0, 0,
            Shift_Left (Shift_Right (Word (0), K) xor 1, K), K);
         pragma Assert
           (Sig_Block (Sig, 4 + N + Len * N, K)
            = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0,
                Shift_Left (Shift_Right (Word (0), K) xor 1, K), K));
         pragma Assert
           (Shift_Left (Shift_Right (Word (0), K) xor 1, K)
            = Shift_Left (Word (1), K));
         pragma Assert
           (Sig_Block (Sig, 4 + N + Len * N, K)
            = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0, Shift_Left (Word (1), K), K));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              Sig (Sig'First + 4 + N + Len * N + K * N + Q)
              = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0,
                              Shift_Left (Word (1), K), K) (1 + Q));
         pragma Loop_Invariant
           (for all K2 in 0 .. K =>
              (for all Q in 0 .. N - 1 =>
                 Sig (Sig'First + 4 + N + Len * N + K2 * N + Q)
                 = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0,
                                 Shift_Left (Word (1), K2), K2) (1 + Q)));
      end loop;
      --  WOTS blocks: pull each block in block form, then index to bytes.
      for I in 0 .. Len - 1 loop
         pragma Assert
           (Sig_Block (Sig, 4 + N, I)
            = Chain_Spec
                (WOTS_SK (SK_Seed, Pub_Seed, OTS_Addr (0, 0, 0), I), 0,
                 Compute_Digits
                   (H_Msg (V_R (Sig), V_Root_arg, V_Idx32 (0), Message)) (I),
                 Pub_Seed, WOTS_Addr (OTS_Addr (0, 0, 0), I)));
         pragma Assert
           (for all Q in 0 .. N - 1 =>
              Sig (Sig'First + 4 + N + I * N + Q)
              = Chain_Spec
                  (WOTS_SK (SK_Seed, Pub_Seed, OTS_Addr (0, 0, 0), I), 0,
                   Compute_Digits
                     (H_Msg (V_R (Sig), V_Root_arg, V_Idx32 (0), Message)) (I),
                   Pub_Seed, WOTS_Addr (OTS_Addr (0, 0, 0), I)) (1 + Q));
         pragma Loop_Invariant
           (for all I2 in 0 .. I =>
              (for all Q in 0 .. N - 1 =>
                 Sig (Sig'First + 4 + N + I2 * N + Q)
                 = Chain_Spec
                     (WOTS_SK (SK_Seed, Pub_Seed, OTS_Addr (0, 0, 0), I2), 0,
                      Compute_Digits
                        (H_Msg (V_R (Sig), V_Root_arg, V_Idx32 (0), Message)) (I2),
                      Pub_Seed, WOTS_Addr (OTS_Addr (0, 0, 0), I2)) (1 + Q)));
      end loop;
      Lemma_XMSS_RT_Recon
        (SK_Seed, Pub_Seed, P, Sig,
         H_Msg (V_R (Sig), V_Root_arg, V_Idx32 (0), Message));
      pragma Assert (SK.Param = P);   --  read SK after the in-out sign call
   end Lemma_RT_Verify;

   --  THE single-tree XMSS round-trip: a freshly generated key, signing its
   --  first message (idx 0), produces a signature that Verify accepts.  Chains
   --  KeyGen's and Sign's Refined_Posts through Lemma_XMSS_RT_Recon (the recom-
   --  puted root = the public-key root) and Verify's Refined_Post.
   procedure Lemma_XMSS_Round_Trip
     (P : Parameter_Set; SK_Seed, SK_PRF, Pub_Seed, Message : Byte_Array)
     with Ghost,
          Pre => SK_Seed'First = 1 and then SK_Seed'Length = N
                 and then SK_PRF'First = 1 and then SK_PRF'Length = N
                 and then Pub_Seed'First = 1 and then Pub_Seed'Length = N
                 and then Message'Length <= Max_Message
   is
      SK  : Private_Key;
      PK  : Byte_Array (1 .. XMSS_Public_Key_Length);
      Sig : Byte_Array (1 .. XMSS_Signature_Length (P));
      Ok  : Boolean;
   begin
      --  Fresh key: PK from KeyGen; Lemma_RT_Verify signs idx 0 under the same
      --  key (root = V_Root(PK)) and reconstructs the verifier's root from the
      --  signature, equal to V_Root(PK).
      KeyGen (P, SK_Seed, SK_PRF, Pub_Seed, SK, PK);
      pragma Assert (V_Root (PK) = Subtree_Spec (SK_Seed, Pub_Seed, 0, 0, 0,
                                                 Tree_Height (P)));   --  KeyGen
      pragma Assert (V_Pub_Seed (PK) = Pub_Seed);
      Lemma_RT_Verify (P, SK_Seed, SK_PRF, Pub_Seed, Message, V_Root (PK), Sig, Ok);
      pragma Assert (V_Sig_Idx (Sig) = 0);
      --  Lemma_RT_Verify's Post: the recomputed root (verifier's digest, seed,
      --  idx) = V_Root(PK).  Bridge V_Pub_Seed(PK) = Pub_Seed for the verifier.
      pragma Assert
        (XMSS_Recon
           (Sig, Pub_Seed, 0,
            H_Msg (V_R (Sig), V_Root (PK), V_Idx32 (0), Message), Tree_Height (P))
         = V_Root (PK));
      Lemma_XMSS_Recon_PS_Cong
        (Sig, V_Pub_Seed (PK), Pub_Seed, 0,
         H_Msg (V_R (Sig), V_Root (PK), V_Idx32 (0), Message), Tree_Height (P));
      pragma Assert
        (XMSS_Recon
           (Sig, V_Pub_Seed (PK), 0,
            H_Msg (V_R (Sig), V_Root (PK), V_Idx32 (0), Message), Tree_Height (P))
         = V_Root (PK));

      --  Verify's Refined_Post: oid in 1..3, length matches, idx 0 < 2^H.
      pragma Assert (V_Oid (PK) = Word (Parameter_Set'Pos (P) + 1));
      pragma Assert (Parameter_Set'Val (V_Oid (PK) - 1) = P);
      pragma Assert (Verify (PK, Message, Sig));
   end Lemma_XMSS_Round_Trip;

end SPARK.Crypto.XMSS;

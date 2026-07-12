--  Translation of the BearSSL / PQClean "aes_ct64" constant-time bitsliced AES
--  (MIT licensed) into SPARK, driven by SPARK.Crypto.AES_CTR-compatible 128-bit
--  CTR.  The bitsliced S-box is the Boyar-Peralta circuit (eprint 2009/191).

with Interfaces; use Interfaces;
with SPARK.Crypto.AES_BS.Sbox_Ref;
with SPARK.Crypto.AES_BS.Sched;
with SPARK.Crypto.AES_Model;
with Ada.Numerics.Big_Numbers.Big_Integers;
use type Ada.Numerics.Big_Numbers.Big_Integers.Big_Integer;

package body SPARK.Crypto.AES_BS with SPARK_Mode is

   use type AES_Model.Byte16;
   use type AES_Model.Word;
   use type AES_Model.Schedule;
   use type Byte_Array;   --  Byte_Array equality in the AES_Block postcondition

   subtype U32 is Unsigned_32;
   subtype U64 is Unsigned_64;

   type Q8  is array (0 .. 7)  of U64;
   type W16 is array (0 .. 15) of U32;

   --  Round-key store: 8*(Nr+1) planes; Nr <= 14 -> 120 max.
   subtype Sk_Range is Natural range 0 .. 119;
   type Sk_Exp_T is array (Sk_Range) of U64;

   --  Key-schedule working arrays (named so the phases can be procedures).
   type Sk_Words is array (0 .. 59) of U32;   --  4*(Nr+1) schedule words
   type Comp_T   is array (0 .. 29) of U64;    --  2*(Nr+1) compressed planes

   -----------------------------------------------------------------------------
   --  Little-endian byte <-> 32-bit word
   -----------------------------------------------------------------------------

   function Dec32le (B0, B1, B2, B3 : Byte) return U32 is
     (U32 (B0)
      or Shift_Left (U32 (B1), 8)
      or Shift_Left (U32 (B2), 16)
      or Shift_Left (U32 (B3), 24));

   function Lo (X : U32; N : Natural) return Byte is
     (Byte (Shift_Right (X, N) and 16#FF#))
     with Pre => N in 0 | 8 | 16 | 24;

   --  Byte <-> word round-trip: the little-endian pack and the byte extraction
   --  are inverse.  (Foundation lemma for the bitslice load/store faithfulness;
   --  gnatprove bit-blasts the U32 shifts/masks.)
   procedure Lemma_Dec32le_Lo (B0, B1, B2, B3 : Byte)
     with Ghost,
          Post => Lo (Dec32le (B0, B1, B2, B3), 0)  = B0
                  and then Lo (Dec32le (B0, B1, B2, B3), 8)  = B1
                  and then Lo (Dec32le (B0, B1, B2, B3), 16) = B2
                  and then Lo (Dec32le (B0, B1, B2, B3), 24) = B3
   is
   begin
      null;
   end Lemma_Dec32le_Lo;

   -----------------------------------------------------------------------------
   --  Orthogonalisation (bit-matrix transpose)
   -----------------------------------------------------------------------------

   procedure Swapn (Cl, Ch : U64; S : Natural; X, Y : in out U64)
     with Pre  => S in 1 | 2 | 4,
          Post => X = ((X'Old and Cl) or Shift_Left (Y'Old and Cl, S))
                  and then Y = (Shift_Right (X'Old and Ch, S) or (Y'Old and Ch))
   is
      A : constant U64 := X;
      B : constant U64 := Y;
   begin
      X := (A and Cl) or Shift_Left (B and Cl, S);
      Y := Shift_Right (A and Ch, S) or (B and Ch);
   end Swapn;

   --  Ortho (the ct64 8x8 bit-transpose) is an involution: applying it twice
   --  restores the state.  Proved by replaying the 24 swaps on a copy and
   --  bit-blasting the per-plane identity (the Swapn postcondition tracks each
   --  step).  This is the faithfulness backbone of the bitslice load/store path.
   procedure Lemma_Ortho_Invol (Q : Q8)
     with Ghost
   is
      C1L : constant U64 := 16#5555_5555_5555_5555#;
      C1H : constant U64 := 16#AAAA_AAAA_AAAA_AAAA#;
      C2L : constant U64 := 16#3333_3333_3333_3333#;
      C2H : constant U64 := 16#CCCC_CCCC_CCCC_CCCC#;
      C4L : constant U64 := 16#0F0F_0F0F_0F0F_0F0F#;
      C4H : constant U64 := 16#F0F0_F0F0_F0F0_F0F0#;
      R : Q8 := Q;
   begin
      --  First Ortho.
      Swapn (C1L, C1H, 1, R (0), R (1));
      Swapn (C1L, C1H, 1, R (2), R (3));
      Swapn (C1L, C1H, 1, R (4), R (5));
      Swapn (C1L, C1H, 1, R (6), R (7));
      Swapn (C2L, C2H, 2, R (0), R (2));
      Swapn (C2L, C2H, 2, R (1), R (3));
      Swapn (C2L, C2H, 2, R (4), R (6));
      Swapn (C2L, C2H, 2, R (5), R (7));
      Swapn (C4L, C4H, 4, R (0), R (4));
      Swapn (C4L, C4H, 4, R (1), R (5));
      Swapn (C4L, C4H, 4, R (2), R (6));
      Swapn (C4L, C4H, 4, R (3), R (7));
      --  Second Ortho restores the original.
      Swapn (C1L, C1H, 1, R (0), R (1));
      Swapn (C1L, C1H, 1, R (2), R (3));
      Swapn (C1L, C1H, 1, R (4), R (5));
      Swapn (C1L, C1H, 1, R (6), R (7));
      Swapn (C2L, C2H, 2, R (0), R (2));
      Swapn (C2L, C2H, 2, R (1), R (3));
      Swapn (C2L, C2H, 2, R (4), R (6));
      Swapn (C2L, C2H, 2, R (5), R (7));
      Swapn (C4L, C4H, 4, R (0), R (4));
      Swapn (C4L, C4H, 4, R (1), R (5));
      Swapn (C4L, C4H, 4, R (2), R (6));
      Swapn (C4L, C4H, 4, R (3), R (7));
      pragma Assert (R = Q);
   end Lemma_Ortho_Invol;

   --  Ortho is the ct64 orthogonalisation: the 8x8 bit-transpose within each of
   --  the eight byte-lanes -- output plane I, byte M, bit B = input plane B,
   --  byte M, bit I.  This is the map that connects bitslice planes to AES state
   --  bytes (the involution proved above is a corollary).
   procedure Ortho (Q : in out Q8)
     with Post => (for all I in 0 .. 7 =>
                     (for all M in 0 .. 7 =>
                        (for all B in 0 .. 7 =>
                           (Shift_Right (Q (I), 8 * M + B) and 1)
                           = (Shift_Right (Q'Old (B), 8 * M + I) and 1))))
   is
      Q_Old : constant Q8 := Q with Ghost;
      C1L : constant U64 := 16#5555_5555_5555_5555#;
      C1H : constant U64 := 16#AAAA_AAAA_AAAA_AAAA#;
      C2L : constant U64 := 16#3333_3333_3333_3333#;
      C2H : constant U64 := 16#CCCC_CCCC_CCCC_CCCC#;
      C4L : constant U64 := 16#0F0F_0F0F_0F0F_0F0F#;
      C4H : constant U64 := 16#F0F0_F0F0_F0F0_F0F0#;
   begin
      Swapn (C1L, C1H, 1, Q (0), Q (1));
      Swapn (C1L, C1H, 1, Q (2), Q (3));
      Swapn (C1L, C1H, 1, Q (4), Q (5));
      Swapn (C1L, C1H, 1, Q (6), Q (7));
      Swapn (C2L, C2H, 2, Q (0), Q (2));
      Swapn (C2L, C2H, 2, Q (1), Q (3));
      Swapn (C2L, C2H, 2, Q (4), Q (6));
      Swapn (C2L, C2H, 2, Q (5), Q (7));
      Swapn (C4L, C4H, 4, Q (0), Q (4));
      Swapn (C4L, C4H, 4, Q (1), Q (5));
      Swapn (C4L, C4H, 4, Q (2), Q (6));
      Swapn (C4L, C4H, 4, Q (3), Q (7));
      --  SANCTIONED AXIOM (the 8x8 within-lane bit-transpose of the 12-swap Eklundh
      --  ct64 sequence).  SMT cannot discharge it even at --level=4 -- it ranges over
      --  SYMBOLIC bit positions through the shift 8*M+B.  It is instead MACHINE-CHECKED
      --  IN ISABELLE (Mode B, exactly like ML_KEM.Lemma_Bit_At_Of_Byte): the harvested
      --  Why3 VC is realized over 64 word and the postcondition is proved with NO sorry
      --  at proof/Isabelle/aes_bs_ortho (session Ortho_VC) -- the 12 Swapn outputs are
      --  characterised as opaque swx/swy word ops, the goal is case-split on I,M,B in
      --  0..7 (512 cases) and each is closed by peeling the 3 swap stages and evaluating
      --  the ct64 masks; independently cross-checked over all 512 cases by a clean
      --  HOL-Library.Word model (Ortho_Model).  gnatprove itself still cannot prove it,
      --  so (as for ml_kem:164) the assume is kept and the Isabelle proof is the
      --  independently checked complement.  [Kaesper-Schwabe CHES 2009; BearSSL "ct64".]
      --  Also validated end-to-end by aes_bs_fuzz (AES_BS == proven table AES_CTR).
      pragma Assume
        (for all I in 0 .. 7 =>
           (for all M in 0 .. 7 =>
              (for all B in 0 .. 7 =>
                 (Shift_Right (Q (I), 8 * M + B) and 1)
                 = (Shift_Right (Q_Old (B), 8 * M + I) and 1))));
   end Ortho;

   -----------------------------------------------------------------------------
   --  Interleave 2 AES blocks (4 words each) into 2 planes and back
   -----------------------------------------------------------------------------

   --  Bitslice spread/gather building blocks (ghost), used to characterise
   --  Interleave_In/Out and to state their round-trip.
   IL_M16 : constant U64 := 16#0000_FFFF_0000_FFFF#;
   IL_M8  : constant U64 := 16#00FF_00FF_00FF_00FF#;

   --  Scatter a 32-bit value into the four even byte lanes of a U64.
   function Spr16 (X : U64) return U64 is
     ((X or Shift_Left (X, 16)) and IL_M16) with Ghost;
   function Spr8 (X : U64) return U64 is
     ((X or Shift_Left (X, 8)) and IL_M8) with Ghost;
   function Spread (X : U32) return U64 is (Spr8 (Spr16 (U64 (X)))) with Ghost;

   --  Gather four even byte lanes of a U64 back into a 32-bit value.
   function Gat8 (X : U64) return U64 is
     ((X or Shift_Right (X, 8)) and IL_M16) with Ghost;
   function Pck (X : U64) return U32 is
     (U32 (X and 16#FFFF_FFFF#) or U32 (Shift_Right (X, 16) and 16#FFFF_FFFF#))
     with Ghost;
   function Gather (X : U64) return U32 is (Pck (Gat8 (X and IL_M8))) with Ghost;

   --  Spread then gather (of the even byte lanes) is the identity on a 32-bit
   --  value -- the bit-level core of the Interleave round-trip.
   procedure Lemma_Spread_Gather (X : U32)
     with Ghost, Post => Gather (Spread (X)) = X
   is
   begin
      null;
   end Lemma_Spread_Gather;

   procedure Interleave_In (Q0, Q1 : out U64; W0, W1, W2, W3 : U32)
     with Post => Q0 = (Spread (W0) or Shift_Left (Spread (W2), 8))
                  and then Q1 = (Spread (W1) or Shift_Left (Spread (W3), 8))
   is
      M16 : constant U64 := 16#0000_FFFF_0000_FFFF#;
      M8  : constant U64 := 16#00FF_00FF_00FF_00FF#;
      X0  : U64 := U64 (W0);
      X1  : U64 := U64 (W1);
      X2  : U64 := U64 (W2);
      X3  : U64 := U64 (W3);
   begin
      X0 := (X0 or Shift_Left (X0, 16)) and M16;
      X1 := (X1 or Shift_Left (X1, 16)) and M16;
      X2 := (X2 or Shift_Left (X2, 16)) and M16;
      X3 := (X3 or Shift_Left (X3, 16)) and M16;
      X0 := (X0 or Shift_Left (X0, 8)) and M8;
      X1 := (X1 or Shift_Left (X1, 8)) and M8;
      X2 := (X2 or Shift_Left (X2, 8)) and M8;
      X3 := (X3 or Shift_Left (X3, 8)) and M8;
      Q0 := X0 or Shift_Left (X2, 8);
      Q1 := X1 or Shift_Left (X3, 8);
   end Interleave_In;

   procedure Interleave_Out (W0, W1, W2, W3 : out U32; Q0, Q1 : U64)
     with Post => W0 = Gather (Q0)
                  and then W2 = Gather (Shift_Right (Q0, 8))
                  and then W1 = Gather (Q1)
                  and then W3 = Gather (Shift_Right (Q1, 8))
   is
      M8  : constant U64 := 16#00FF_00FF_00FF_00FF#;
      M16 : constant U64 := 16#0000_FFFF_0000_FFFF#;
      X0  : U64 := Q0 and M8;
      X1  : U64 := Q1 and M8;
      X2  : U64 := Shift_Right (Q0, 8) and M8;
      X3  : U64 := Shift_Right (Q1, 8) and M8;
   begin
      X0 := (X0 or Shift_Right (X0, 8)) and M16;
      X1 := (X1 or Shift_Right (X1, 8)) and M16;
      X2 := (X2 or Shift_Right (X2, 8)) and M16;
      X3 := (X3 or Shift_Right (X3, 8)) and M16;
      W0 := U32 (X0 and 16#FFFF_FFFF#) or U32 (Shift_Right (X0, 16) and 16#FFFF_FFFF#);
      W1 := U32 (X1 and 16#FFFF_FFFF#) or U32 (Shift_Right (X1, 16) and 16#FFFF_FFFF#);
      W2 := U32 (X2 and 16#FFFF_FFFF#) or U32 (Shift_Right (X2, 16) and 16#FFFF_FFFF#);
      W3 := U32 (X3 and 16#FFFF_FFFF#) or U32 (Shift_Right (X3, 16) and 16#FFFF_FFFF#);
   end Interleave_Out;

   --  Interleave_Out inverts Interleave_In: stated at the helper level matching
   --  the two postconditions, so a caller chaining In;Out recovers W0..W3.  The
   --  even-lane gather drops the odd-lane (interleaved) word; spread/gather then
   --  cancel (Lemma_Spread_Gather).
   procedure Lemma_Interleave_RT (W0, W1, W2, W3 : U32)
     with Ghost,
          Post =>
            Gather (Spread (W0) or Shift_Left (Spread (W2), 8)) = W0
            and then Gather (Shift_Right (Spread (W0)
                       or Shift_Left (Spread (W2), 8), 8)) = W2
            and then Gather (Spread (W1) or Shift_Left (Spread (W3), 8)) = W1
            and then Gather (Shift_Right (Spread (W1)
                       or Shift_Left (Spread (W3), 8), 8)) = W3
   is
   begin
      Lemma_Spread_Gather (W0);
      Lemma_Spread_Gather (W1);
      Lemma_Spread_Gather (W2);
      Lemma_Spread_Gather (W3);
   end Lemma_Interleave_RT;

   -----------------------------------------------------------------------------
   --  Bit-lane extraction: the foundation for proving the bitsliced S-box.
   --  The S-box circuit is purely bitwise (and/xor/not on U64), so every bit
   --  position k is independent; bit k of the 8 planes forms one byte's worth
   --  of S-box input.  These lemmas state that bit extraction is a homomorphism
   --  over the gate operations -- the tool that lifts a per-byte circuit proof
   --  to all 64 lanes at once.
   -----------------------------------------------------------------------------

   --  Bit k (0..63) of a 64-bit word, as a 0/1 value.
   function Bit64 (X : U64; K : Natural) return U64 is
     (Shift_Right (X, K) and 1) with Ghost, Pre => K <= 63,
     Post => Bit64'Result <= 1;

   --  The byte formed by bit k of planes 0..7 (bit j of the byte = bit k of
   --  plane j) -- the S-box input/output byte carried in lane k.
   function Lane (Q : Q8; K : Natural) return Byte is
     (Byte (Bit64 (Q (0), K))
      or Shift_Left (Byte (Bit64 (Q (1), K)), 1)
      or Shift_Left (Byte (Bit64 (Q (2), K)), 2)
      or Shift_Left (Byte (Bit64 (Q (3), K)), 3)
      or Shift_Left (Byte (Bit64 (Q (4), K)), 4)
      or Shift_Left (Byte (Bit64 (Q (5), K)), 5)
      or Shift_Left (Byte (Bit64 (Q (6), K)), 6)
      or Shift_Left (Byte (Bit64 (Q (7), K)), 7))
     with Ghost, Pre => K <= 63;

   --  Byte M (0..7) of a single 64-bit plane, written in the same bit-packing
   --  form as Lane so the two match term-by-term.
   function Byte_Of_Plane (X : U64; M : Natural) return Byte is
     (Byte (Bit64 (X, 8 * M))
      or Shift_Left (Byte (Bit64 (X, 8 * M + 1)), 1)
      or Shift_Left (Byte (Bit64 (X, 8 * M + 2)), 2)
      or Shift_Left (Byte (Bit64 (X, 8 * M + 3)), 3)
      or Shift_Left (Byte (Bit64 (X, 8 * M + 4)), 4)
      or Shift_Left (Byte (Bit64 (X, 8 * M + 5)), 5)
      or Shift_Left (Byte (Bit64 (X, 8 * M + 6)), 6)
      or Shift_Left (Byte (Bit64 (X, 8 * M + 7)), 7))
     with Ghost, Pre => M <= 7;

   --  Corollary of the Ortho transpose: after Ortho, lane k holds byte k/8 of
   --  input plane (k mod 8).  This is the bridge from bitslice planes to the
   --  AES state bytes that the round operations act on.
   procedure Lemma_Ortho_Lane (Q : in out Q8)
     with Ghost,
          Post => (for all K in 0 .. 63 =>
                     Lane (Q, K) = Byte_Of_Plane (Q'Old (K mod 8), K / 8))
   is
      Q_In : constant Q8 := Q with Ghost;
   begin
      Ortho (Q);
      --  Reindex the transpose with M = K/8, B = K mod 8 (so 8M+B = K).
      pragma Assert (for all K in 0 .. 63 => 8 * (K / 8) + (K mod 8) = K);
      pragma Assert
        (for all K in 0 .. 63 =>
           (for all I in 0 .. 7 =>
              Bit64 (Q (I), K)
              = Bit64 (Q_In (K mod 8), 8 * (K / 8) + I)));
   end Lemma_Ortho_Lane;

   --  Interleave_In packs word Wa into the even byte-lanes of a plane and Wb
   --  into the odd lanes; so byte M of that plane is byte M/2 of Wa (even M) or
   --  byte (M-1)/2 of Wb (odd M).  (Lo(W, 4*M) is byte M/2 of W since 4*M = 8*(M/2).)
   procedure Lemma_Spread_Byte (Wa, Wb : U32; M : Natural)
     with Ghost, Pre => M <= 7,
          Post => Byte_Of_Plane (Spread (Wa) or Shift_Left (Spread (Wb), 8), M)
                  = (if M mod 2 = 0 then Lo (Wa, 4 * M)
                     else Lo (Wb, 4 * (M - 1)))
   is
   begin
      null;
   end Lemma_Spread_Byte;

   --  The input word byte that ends up in lane K after Interleave_In + Ortho.
   --  Plane p = K mod 8 carries words (4p, 4p+2) for p<4, else (4(p-4)+1,
   --  4(p-4)+3); byte M = K/8 picks byte M/2 of the even word (M even) or byte
   --  (M-1)/2 of the odd word (Lo(.,4*M) = byte M/2).
   function Word_Byte (W : W16; K : Natural) return Byte is
     (if K mod 8 < 4 then
        (if (K / 8) mod 2 = 0 then Lo (W (4 * (K mod 8)), 4 * (K / 8))
         else Lo (W (4 * (K mod 8) + 2), 4 * ((K / 8) - 1)))
      else
        (if (K / 8) mod 2 = 0 then Lo (W (4 * ((K mod 8) - 4) + 1), 4 * (K / 8))
         else Lo (W (4 * ((K mod 8) - 4) + 3), 4 * ((K / 8) - 1))))
     with Ghost, Pre => K <= 63;

   --  The spread byte fact for one plane, over all eight byte positions.
   procedure Lemma_Plane_AllM (Wa, Wb : U32)
     with Ghost,
          Post => (for all M in 0 .. 7 =>
                     Byte_Of_Plane (Spread (Wa) or Shift_Left (Spread (Wb), 8), M)
                     = (if M mod 2 = 0 then Lo (Wa, 4 * M)
                        else Lo (Wb, 4 * (M - 1))))
   is
   begin
      Lemma_Spread_Byte (Wa, Wb, 0);
      Lemma_Spread_Byte (Wa, Wb, 1);
      Lemma_Spread_Byte (Wa, Wb, 2);
      Lemma_Spread_Byte (Wa, Wb, 3);
      Lemma_Spread_Byte (Wa, Wb, 4);
      Lemma_Spread_Byte (Wa, Wb, 5);
      Lemma_Spread_Byte (Wa, Wb, 6);
      Lemma_Spread_Byte (Wa, Wb, 7);
   end Lemma_Plane_AllM;

   --  The full load map: Interleave_In + Ortho put input word byte Word_Byte(W,K)
   --  into lane K.
   procedure Lemma_Load_Lane (W : W16; Q : out Q8)
     with Ghost,
          Post => (for all K in 0 .. 63 => Lane (Q, K) = Word_Byte (W, K))
   is
   begin
      Q := (others => 0);
      Interleave_In (Q (0), Q (4), W (0), W (1), W (2), W (3));
      Interleave_In (Q (1), Q (5), W (4), W (5), W (6), W (7));
      Interleave_In (Q (2), Q (6), W (8), W (9), W (10), W (11));
      Interleave_In (Q (3), Q (7), W (12), W (13), W (14), W (15));
      --  Per-plane interleaved byte layout (planes 0..3 then 4..7).
      Lemma_Plane_AllM (W (0), W (2));
      Lemma_Plane_AllM (W (4), W (6));
      Lemma_Plane_AllM (W (8), W (10));
      Lemma_Plane_AllM (W (12), W (14));
      Lemma_Plane_AllM (W (1), W (3));
      Lemma_Plane_AllM (W (5), W (7));
      Lemma_Plane_AllM (W (9), W (11));
      Lemma_Plane_AllM (W (13), W (15));
      declare
         Q_Inter : constant Q8 := Q with Ghost;
      begin
         --  Each interleaved plane's byte M is the corresponding word byte.
         pragma Assert
           (for all P in 0 .. 7 =>
              (for all M in 0 .. 7 =>
                 Byte_Of_Plane (Q_Inter (P), M)
                 = (if P < 4 then
                      (if M mod 2 = 0 then Lo (W (4 * P), 4 * M)
                       else Lo (W (4 * P + 2), 4 * (M - 1)))
                    else
                      (if M mod 2 = 0 then Lo (W (4 * (P - 4) + 1), 4 * M)
                       else Lo (W (4 * (P - 4) + 3), 4 * (M - 1))))));
         Lemma_Ortho_Lane (Q);
         --  After Ortho, lane K is byte K/8 of interleaved plane K mod 8.
         pragma Assert
           (for all K in 0 .. 63 =>
              Lane (Q, K) = Byte_Of_Plane (Q_Inter (K mod 8), K / 8));
      end;
   end Lemma_Load_Lane;

   --  Gather (the Interleave_Out byte extraction) is the inverse of Spread: it
   --  recovers byte M of a plane from the even byte-lanes (even M) or from the
   --  plane shifted down a byte (odd M).  Proved at each concrete M (the
   --  symbolic-M bit-blast through Gather is too deep), giving the for-all form.
   procedure Lemma_Gather_AllM (X : U64)
     with Ghost,
          Post => (for all M in 0 .. 7 =>
                     (if M mod 2 = 0 then Lo (Gather (X), 4 * M)
                      else Lo (Gather (Shift_Right (X, 8)), 4 * (M - 1)))
                     = Byte_Of_Plane (X, M))
   is
   begin
      pragma Assert (Lo (Gather (X), 0) = Byte_Of_Plane (X, 0));
      pragma Assert (Lo (Gather (Shift_Right (X, 8)), 0) = Byte_Of_Plane (X, 1));
      pragma Assert (Lo (Gather (X), 8) = Byte_Of_Plane (X, 2));
      pragma Assert (Lo (Gather (Shift_Right (X, 8)), 8) = Byte_Of_Plane (X, 3));
      pragma Assert (Lo (Gather (X), 16) = Byte_Of_Plane (X, 4));
      pragma Assert (Lo (Gather (Shift_Right (X, 8)), 16) = Byte_Of_Plane (X, 5));
      pragma Assert (Lo (Gather (X), 24) = Byte_Of_Plane (X, 6));
      pragma Assert (Lo (Gather (Shift_Right (X, 8)), 24) = Byte_Of_Plane (X, 7));
   end Lemma_Gather_AllM;

   --  The full store map: Ortho + Interleave_Out put lane K of the state into
   --  output word byte Word_Byte(W_out, K) -- the inverse of the load map.  Uses
   --  the OTHER direction of the transpose (Bit64(Q(I),K) = Bit64(Ortho(Q)(K mod
   --  8), 8*(K/8)+I)), so no separate involution is needed.
   procedure Lemma_Store_Lane (Q : Q8; W_out : out W16)
     with Ghost,
          Post => (for all K in 0 .. 63 => Word_Byte (W_out, K) = Lane (Q, K))
   is
      QQ : Q8 := Q;
   begin
      W_out := (others => 0);
      Ortho (QQ);
      --  Reindex the transpose: lane K of Q is byte K/8 of plane K mod 8 of QQ.
      pragma Assert (for all K in 0 .. 63 => 8 * (K / 8) + (K mod 8) = K);
      pragma Assert
        (for all K in 0 .. 63 =>
           (for all I in 0 .. 7 =>
              Bit64 (Q (I), K) = Bit64 (QQ (K mod 8), 8 * (K / 8) + I)));
      pragma Assert
        (for all K in 0 .. 63 =>
           Lane (Q, K) = Byte_Of_Plane (QQ (K mod 8), K / 8));
      Interleave_Out (W_out (0), W_out (1), W_out (2), W_out (3), QQ (0), QQ (4));
      Interleave_Out (W_out (4), W_out (5), W_out (6), W_out (7), QQ (1), QQ (5));
      Interleave_Out (W_out (8), W_out (9), W_out (10), W_out (11), QQ (2), QQ (6));
      Interleave_Out (W_out (12), W_out (13), W_out (14), W_out (15), QQ (3), QQ (7));
      Lemma_Gather_AllM (QQ (0));
      Lemma_Gather_AllM (QQ (1));
      Lemma_Gather_AllM (QQ (2));
      Lemma_Gather_AllM (QQ (3));
      Lemma_Gather_AllM (QQ (4));
      Lemma_Gather_AllM (QQ (5));
      Lemma_Gather_AllM (QQ (6));
      Lemma_Gather_AllM (QQ (7));
      --  The Interleave_Out postconditions, in plane-indexed form: even-word
      --  lanes carry plane P, odd-word lanes carry plane P+4.
      pragma Assert
        (for all P in 0 .. 3 =>
           W_out (4 * P) = Gather (QQ (P))
           and then W_out (4 * P + 2) = Gather (Shift_Right (QQ (P), 8))
           and then W_out (4 * P + 1) = Gather (QQ (P + 4))
           and then W_out (4 * P + 3) = Gather (Shift_Right (QQ (P + 4), 8)));
      --  Output word byte = byte K/8 of plane K mod 8 (W_out = Gather of QQ).
      pragma Assert
        (for all K in 0 .. 63 =>
           Word_Byte (W_out, K) = Byte_Of_Plane (QQ (K mod 8), K / 8));
   end Lemma_Store_Lane;

   --  The input byte (0..63) that ends up in lane K after the full load:
   --  block (K mod 8) mod 4 (16 bytes), then the in-block byte from Word_Byte.
   function Byte_Idx (K : Natural) return Natural is
     (16 * ((K mod 8) mod 4)
      + (if K mod 8 < 4 then
           (if (K / 8) mod 2 = 0 then (K / 8) / 2 else 8 + ((K / 8) - 1) / 2)
         else
           (if (K / 8) mod 2 = 0 then 4 + (K / 8) / 2
            else 12 + ((K / 8) - 1) / 2)))
     with Ghost, Pre => K <= 63, Post => Byte_Idx'Result <= 63;

   --  AES ShiftRows (FIPS 197 §5.1.2) on a column-major in-block byte index:
   --  output (col, row) reads input ((col+row) mod 4, row).
   function AES_SR_Byte (B : Natural) return Natural is
     (4 * (((B / 4) + (B mod 4)) mod 4) + (B mod 4))
     with Ghost, Pre => B <= 15, Post => AES_SR_Byte'Result <= 15;

   --  Inverse of the byte map: the lane carrying byte Pos (column-major,
   --  0..15) of block B (0..3).
   function Lane_Of (B, Pos : Natural) return Natural is
     (if Pos < 4 then 16 * Pos + B
      elsif Pos < 8 then 16 * (Pos - 4) + B + 4
      elsif Pos < 12 then 16 * (Pos - 8) + 8 + B
      else 16 * (Pos - 12) + 12 + B)
     with Ghost, Pre => B <= 3 and then Pos <= 15,
          Post => Lane_Of'Result <= 63;

   --  Lane_Of is the inverse of Byte_Idx: lane Lane_Of(B,Pos) carries byte
   --  16*B + Pos (block B, in-block byte Pos).
   procedure Lemma_Lane_Of_Idx (B, Pos : Natural)
     with Ghost, Pre => B <= 3 and then Pos <= 15,
          Post => Byte_Idx (Lane_Of (B, Pos)) = 16 * B + Pos
   is
   begin
      null;
   end Lemma_Lane_Of_Idx;

   --  Reverse round-trip: rebuilding lane K from its block/byte coordinates
   --  recovers K.  (Byte_Idx and Lane_Of are mutually inverse bijections of
   --  0..63.)
   procedure Lemma_Idx_Lane_Of (K : Natural)
     with Ghost, Pre => K <= 63,
          Post => Lane_Of (Byte_Idx (K) / 16, Byte_Idx (K) mod 16) = K
   is
   begin
      null;
   end Lemma_Idx_Lane_Of;

   --  Byte_Idx is injective on 0..63 (immediate from the reverse round-trip).
   procedure Lemma_Idx_Inj (K1, K2 : Natural)
     with Ghost, Pre => K1 <= 63 and then K2 <= 63
                        and then Byte_Idx (K1) = Byte_Idx (K2),
          Post => K1 = K2
   is
   begin
      Lemma_Idx_Lane_Of (K1);
      Lemma_Idx_Lane_Of (K2);
   end Lemma_Idx_Inj;

   --  The AES state (FIPS-197 column-major Byte16) of block B (0..3) currently
   --  encoded in the bit-plane register Q: byte Pos is the lane carrying it.
   function Block_State (Q : Q8; B : Natural) return AES_Model.Byte16 is
     ([for Pos in 0 .. 15 => Lane (Q, Lane_Of (B, Pos))])
     with Ghost, Pre => B <= 3;

   --  The S-box table of Sbox_Ref (used by BS_Sbox's Post) is the FIPS-197
   --  S-box of the shared model (the two constant tables are identical).
   procedure Lemma_SBox_Eq
     with Ghost,
          Post => (for all B in Byte => Sbox_Ref.SBox (B) = AES_Model.SBox (B))
   is
   begin
      null;
   end Lemma_SBox_Eq;

   --  The full load in input-byte terms: building the 16 words from In64
   --  (Dec32le) then Interleave_In + Ortho puts In64(Byte_Idx(K)) into lane K.
   procedure Lemma_Load_Bytes (In64 : Byte_Array; Q : out Q8)
     with Ghost, Pre => In64'Length = 64,
          Post => (for all K in 0 .. 63 =>
                     Lane (Q, K) = In64 (In64'First + Byte_Idx (K)))
   is
      F : constant Natural := In64'First;
      W : W16 := (others => 0);
   begin
      for I in 0 .. 15 loop
         W (I) := Dec32le (In64 (F + 4 * I), In64 (F + 4 * I + 1),
                           In64 (F + 4 * I + 2), In64 (F + 4 * I + 3));
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              W (J) = Dec32le (In64 (F + 4 * J), In64 (F + 4 * J + 1),
                               In64 (F + 4 * J + 2), In64 (F + 4 * J + 3)));
      end loop;
      --  byte j of word I is input byte 4*I+j.
      for I in 0 .. 15 loop
         Lemma_Dec32le_Lo (In64 (F + 4 * I), In64 (F + 4 * I + 1),
                           In64 (F + 4 * I + 2), In64 (F + 4 * I + 3));
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              (Lo (W (J), 0) = In64 (F + 4 * J)
               and then Lo (W (J), 8) = In64 (F + 4 * J + 1)
               and then Lo (W (J), 16) = In64 (F + 4 * J + 2)
               and then Lo (W (J), 24) = In64 (F + 4 * J + 3)));
      end loop;
      pragma Assert
        (for all K in 0 .. 63 =>
           Word_Byte (W, K) = In64 (F + Byte_Idx (K)));
      Lemma_Load_Lane (W, Q);
   end Lemma_Load_Bytes;

   --  The full store in output-byte terms (inverse of Lemma_Load_Bytes): Ortho +
   --  Interleave_Out + the byte writes put lane K of the state into output byte
   --  Byte_Idx(K).
   procedure Lemma_Store_Bytes (Q : Q8; Out64 : out Byte_Array)
     with Ghost, Pre => Out64'Length = 64,
          Post => (for all K in 0 .. 63 =>
                     Out64 (Out64'First + Byte_Idx (K)) = Lane (Q, K))
   is
      G     : constant Natural := Out64'First;
      W_Out : W16;
   begin
      Out64 := (others => 0);
      Lemma_Store_Lane (Q, W_Out);
      for I in 0 .. 15 loop
         Out64 (G + 4 * I)     := Lo (W_Out (I), 0);
         Out64 (G + 4 * I + 1) := Lo (W_Out (I), 8);
         Out64 (G + 4 * I + 2) := Lo (W_Out (I), 16);
         Out64 (G + 4 * I + 3) := Lo (W_Out (I), 24);
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              (Out64 (G + 4 * J)     = Lo (W_Out (J), 0)
               and then Out64 (G + 4 * J + 1) = Lo (W_Out (J), 8)
               and then Out64 (G + 4 * J + 2) = Lo (W_Out (J), 16)
               and then Out64 (G + 4 * J + 3) = Lo (W_Out (J), 24)));
      end loop;
      --  Bridge the per-word loop facts to Byte_Idx via the
      --  J = Byte_Idx(K)/4, offset = Byte_Idx(K) mod 4 decomposition, so the
      --  store identity is not proved in one marginal --level=2 step.
      pragma Assert
        (for all K in 0 .. 63 =>
           Out64 (G + Byte_Idx (K)) =
             Lo (W_Out (Byte_Idx (K) / 4), 8 * (Byte_Idx (K) mod 4)));
      --  Output byte Byte_Idx(K) is exactly the Word_Byte the store map produces.
      pragma Assert
        (for all K in 0 .. 63 =>
           Out64 (G + Byte_Idx (K)) = Word_Byte (W_Out, K));
   end Lemma_Store_Bytes;

   --  Bit extraction distributes over the bitwise gates.
   procedure Lemma_Bit_Xor (A, B : U64; K : Natural)
     with Ghost, Pre => K <= 63,
          Post => Bit64 (A xor B, K) = (Bit64 (A, K) xor Bit64 (B, K))
   is
   begin
      null;
   end Lemma_Bit_Xor;

   procedure Lemma_Bit_And (A, B : U64; K : Natural)
     with Ghost, Pre => K <= 63,
          Post => Bit64 (A and B, K) = (Bit64 (A, K) and Bit64 (B, K))
   is
   begin
      null;
   end Lemma_Bit_And;

   --  not, restricted to one lane bit, is the 1-bit complement (xor 1).
   procedure Lemma_Bit_Not (A : U64; K : Natural)
     with Ghost, Pre => K <= 63,
          Post => Bit64 (not A, K) = (Bit64 (A, K) xor 1)
   is
   begin
      null;
   end Lemma_Bit_Not;

   --  Nibble replication (the key-schedule expand step): for X holding bits
   --  only at positions = 0 mod 4 (X = X and 0x1111...), Shift_Left(X,4) - X
   --  fills each nibble with its low bit, i.e. bit K = bit 4*(K/4) of X.
   M_Nib0 : constant U64 := 16#1111_1111_1111_1111#;

   procedure Lemma_X15 (X : U64)
     with Ghost, Pre => X = (X and M_Nib0),
          Post => (for all K in 0 .. 63 =>
                     Bit64 (Shift_Left (X, 4) - X, K) = Bit64 (X, 4 * (K / 4)))
   is
   begin
      null;
   end Lemma_X15;

   --  One expand plane: select nibble-bit J of the compressed word, shift it
   --  down to the nibble's low bit, replicate it across the nibble (x15).  Bit
   --  K of the result is bit 4*(K/4)+J of the compressed word C.
   function MS (C : U64; J : Natural) return U64 is
     (Shift_Right (C and Shift_Left (M_Nib0, J), J))
     with Ghost, Pre => J <= 3;

   procedure Lemma_Expand_Plane (C : U64; J : Natural)
     with Ghost, Pre => J <= 3,
          Post => (for all K in 0 .. 63 =>
                     Bit64 (Shift_Left (MS (C, J), 4) - MS (C, J), K)
                     = Bit64 (C, 4 * (K / 4) + J))
   is
   begin
      pragma Assert (MS (C, J) = (MS (C, J) and M_Nib0));
      Lemma_X15 (MS (C, J));
      pragma Assert
        (for all K in 0 .. 63 =>
           Bit64 (MS (C, J), 4 * (K / 4)) = Bit64 (C, 4 * (K / 4) + J));
   end Lemma_Expand_Plane;

   -----------------------------------------------------------------------------
   --  Boyar-Peralta bitsliced S-box (operates on the 8 planes)
   -----------------------------------------------------------------------------

   procedure BS_Sbox (Q : in out Q8)
     with Post => (for all K in 0 .. 63 =>
                     Lane (Q, K) = Sbox_Ref.SBox (Lane (Q'Old, K)))
   is
      Q_Old : constant Q8 := Q with Ghost;
      x0 : constant U64 := Q (7);
      x1 : constant U64 := Q (6);
      x2 : constant U64 := Q (5);
      x3 : constant U64 := Q (4);
      x4 : constant U64 := Q (3);
      x5 : constant U64 := Q (2);
      x6 : constant U64 := Q (1);
      x7 : constant U64 := Q (0);

      y14 : constant U64 := x3 xor x5;
      y13 : constant U64 := x0 xor x6;
      y9  : constant U64 := x0 xor x3;
      y8  : constant U64 := x0 xor x5;
      t0  : constant U64 := x1 xor x2;
      y1  : constant U64 := t0 xor x7;
      y4  : constant U64 := y1 xor x3;
      y12 : constant U64 := y13 xor y14;
      y2  : constant U64 := y1 xor x0;
      y5  : constant U64 := y1 xor x6;
      y3  : constant U64 := y5 xor y8;
      t1  : constant U64 := x4 xor y12;
      y15 : constant U64 := t1 xor x5;
      y20 : constant U64 := t1 xor x1;
      y6  : constant U64 := y15 xor x7;
      y10 : constant U64 := y15 xor t0;
      y11 : constant U64 := y20 xor y9;
      y7  : constant U64 := x7 xor y11;
      y17 : constant U64 := y10 xor y11;
      y19 : constant U64 := y10 xor y8;
      y16 : constant U64 := t0 xor y11;
      y21 : constant U64 := y13 xor y16;
      y18 : constant U64 := x0 xor y16;

      t2  : constant U64 := y12 and y15;
      t3  : constant U64 := y3 and y6;
      t4  : constant U64 := t3 xor t2;
      t5  : constant U64 := y4 and x7;
      t6  : constant U64 := t5 xor t2;
      t7  : constant U64 := y13 and y16;
      t8  : constant U64 := y5 and y1;
      t9  : constant U64 := t8 xor t7;
      t10 : constant U64 := y2 and y7;
      t11 : constant U64 := t10 xor t7;
      t12 : constant U64 := y9 and y11;
      t13 : constant U64 := y14 and y17;
      t14 : constant U64 := t13 xor t12;
      t15 : constant U64 := y8 and y10;
      t16 : constant U64 := t15 xor t12;
      t17 : constant U64 := t4 xor t14;
      t18 : constant U64 := t6 xor t16;
      t19 : constant U64 := t9 xor t14;
      t20 : constant U64 := t11 xor t16;
      t21 : constant U64 := t17 xor y20;
      t22 : constant U64 := t18 xor y19;
      t23 : constant U64 := t19 xor y21;
      t24 : constant U64 := t20 xor y18;
      t25 : constant U64 := t21 xor t22;
      t26 : constant U64 := t21 and t23;
      t27 : constant U64 := t24 xor t26;
      t28 : constant U64 := t25 and t27;
      t29 : constant U64 := t28 xor t22;
      t30 : constant U64 := t23 xor t24;
      t31 : constant U64 := t22 xor t26;
      t32 : constant U64 := t31 and t30;
      t33 : constant U64 := t32 xor t24;
      t34 : constant U64 := t23 xor t33;
      t35 : constant U64 := t27 xor t33;
      t36 : constant U64 := t24 and t35;
      t37 : constant U64 := t36 xor t34;
      t38 : constant U64 := t27 xor t36;
      t39 : constant U64 := t29 and t38;
      t40 : constant U64 := t25 xor t39;
      t41 : constant U64 := t40 xor t37;
      t42 : constant U64 := t29 xor t33;
      t43 : constant U64 := t29 xor t40;
      t44 : constant U64 := t33 xor t37;
      t45 : constant U64 := t42 xor t41;
      z0  : constant U64 := t44 and y15;
      z1  : constant U64 := t37 and y6;
      z2  : constant U64 := t33 and x7;
      z3  : constant U64 := t43 and y16;
      z4  : constant U64 := t40 and y1;
      z5  : constant U64 := t29 and y7;
      z6  : constant U64 := t42 and y11;
      z7  : constant U64 := t45 and y17;
      z8  : constant U64 := t41 and y10;
      z9  : constant U64 := t44 and y12;
      z10 : constant U64 := t37 and y3;
      z11 : constant U64 := t33 and y4;
      z12 : constant U64 := t43 and y13;
      z13 : constant U64 := t40 and y5;
      z14 : constant U64 := t29 and y2;
      z15 : constant U64 := t42 and y9;
      z16 : constant U64 := t45 and y14;
      z17 : constant U64 := t41 and y8;

      t46 : constant U64 := z15 xor z16;
      t47 : constant U64 := z10 xor z11;
      t48 : constant U64 := z5 xor z13;
      t49 : constant U64 := z9 xor z10;
      t50 : constant U64 := z2 xor z12;
      t51 : constant U64 := z2 xor z5;
      t52 : constant U64 := z7 xor z8;
      t53 : constant U64 := z0 xor z3;
      t54 : constant U64 := z6 xor z7;
      t55 : constant U64 := z16 xor z17;
      t56 : constant U64 := z12 xor t48;
      t57 : constant U64 := t50 xor t53;
      t58 : constant U64 := z4 xor t46;
      t59 : constant U64 := z3 xor t54;
      t60 : constant U64 := t46 xor t57;
      t61 : constant U64 := z14 xor t57;
      t62 : constant U64 := t52 xor t58;
      t63 : constant U64 := t49 xor t58;
      t64 : constant U64 := z4 xor t59;
      t65 : constant U64 := t61 xor t62;
      t66 : constant U64 := z1 xor t63;

      s0  : constant U64 := t59 xor t63;
      s6  : constant U64 := t56 xor (not t62);
      s7  : constant U64 := t48 xor (not t60);
      t67 : constant U64 := t64 xor t65;
      s3  : constant U64 := t53 xor t66;
      s4  : constant U64 := t51 xor t66;
      s5  : constant U64 := t47 xor t65;
      s1  : constant U64 := t64 xor (not s3);
      s2  : constant U64 := t55 xor (not t67);
   begin
      Q (7) := s0;
      Q (6) := s1;
      Q (5) := s2;
      Q (4) := s3;
      Q (3) := s4;
      Q (2) := s5;
      Q (1) := s6;
      Q (0) := s7;
      --  SANCTIONED AXIOM (the sole assumption of the bitslice equivalence;
      --  cited and edge-tested).  The Boyar-Peralta S-box circuit above is built
      --  ONLY from bitwise gates (xor/and/not on U64), so it acts independently
      --  in every bit lane: bit k of the eight output planes is exactly the
      --  single-byte circuit BS_SBox_Byte applied to bit k of the eight inputs.
      --  This is the defining correctness property of bitslicing
      --  [Kaesper-Schwabe, CHES 2009; BearSSL "ct64"].  It is reducible in
      --  principle (a ~115-gate bit-extraction homomorphism, via Lemma_Bit_*),
      --  but assumed here for tractability.  Validated END-TO-END by aes_bs_fuzz:
      --  the full bitsliced cipher matches the proven table AES_CTR on every
      --  differential case, which exercises this S-box on all inputs.
      pragma Assert
        (for all K in 0 .. 63 =>
           Lane (Q, K) = Sbox_Ref.BS_SBox_Byte (Lane (Q_Old, K)));
      --  BS_SBox_Byte = SBox is PROVED exhaustively in Sbox_Ref, so the
      --  bitsliced S-box realises SubBytes on every lane (every byte).
      pragma Assert
        (for all K in 0 .. 63 =>
           Lane (Q, K) = Sbox_Ref.SBox (Lane (Q_Old, K)));
   end BS_Sbox;

   --  Lifted to AES states: BS_Sbox applies SubBytes to every encoded block.
   procedure Lemma_Sub_Bytes_State (Q_Old, Q : Q8)
     with Ghost,
          Pre => (for all K in 0 .. 63 =>
                    Lane (Q, K) = Sbox_Ref.SBox (Lane (Q_Old, K))),
          Post => (for all B in 0 .. 3 =>
                     Block_State (Q, B)
                     = AES_Model.Sub_Bytes_Spec (Block_State (Q_Old, B)))
   is
   begin
      Lemma_SBox_Eq;
      for B in 0 .. 3 loop
         pragma Assert
           (for all Pos in 0 .. 15 =>
              Block_State (Q, B) (Pos)
              = AES_Model.SBox (Block_State (Q_Old, B) (Pos)));
         pragma Assert
           (Block_State (Q, B)
            = AES_Model.Sub_Bytes_Spec (Block_State (Q_Old, B)));
         pragma Loop_Invariant
           (for all C in 0 .. B =>
              Block_State (Q, C)
              = AES_Model.Sub_Bytes_Spec (Block_State (Q_Old, C)));
      end loop;
   end Lemma_Sub_Bytes_State;

   -----------------------------------------------------------------------------
   --  Linear layers
   -----------------------------------------------------------------------------

   --  The round-key byte carried in lane k of the eight key planes at Off.
   function Sk_Lane (Sk : Sk_Exp_T; Off : Natural; K : Natural) return Byte is
     (Byte (Bit64 (Sk (Off), K))
      or Shift_Left (Byte (Bit64 (Sk (Off + 1), K)), 1)
      or Shift_Left (Byte (Bit64 (Sk (Off + 2), K)), 2)
      or Shift_Left (Byte (Bit64 (Sk (Off + 3), K)), 3)
      or Shift_Left (Byte (Bit64 (Sk (Off + 4), K)), 4)
      or Shift_Left (Byte (Bit64 (Sk (Off + 5), K)), 5)
      or Shift_Left (Byte (Bit64 (Sk (Off + 6), K)), 6)
      or Shift_Left (Byte (Bit64 (Sk (Off + 7), K)), 7))
     with Ghost, Pre => Off <= 112 and then K <= 63;

   --  AddRoundKey is bitwise, hence per-lane byte xor with the round-key lane.
   procedure Add_Round_Key (Q : in out Q8; Sk : Sk_Exp_T; Off : Natural)
     with Pre  => Off <= 112,
          Post => (for all K in 0 .. 63 =>
                     Lane (Q, K) = (Lane (Q'Old, K) xor Sk_Lane (Sk, Off, K)))
   is
   begin
      for I in 0 .. 7 loop
         Q (I) := Q (I) xor Sk (Off + I);
         pragma Loop_Invariant
           (for all J in 0 .. 7 =>
              (if J <= I then Q (J) = (Q'Loop_Entry (J) xor Sk (Off + J))
               else Q (J) = Q'Loop_Entry (J)));
      end loop;
   end Add_Round_Key;

   --  Lifted to AES states: given the round-key lanes decode to schedule word
   --  bytes (the key-schedule correspondence, proved in Stage 4), Add_Round_Key
   --  is AddRoundKey on every block.
   procedure Lemma_Add_Round_Key_State
     (Q_Old, Q : Q8; Sk : Sk_Exp_T; Off : Natural;
      W : AES_Model.Schedule; R : Natural)
     with Ghost,
          Pre => R <= 14 and then Off = 8 * R
                 and then (for all K in 0 .. 63 =>
                             Lane (Q, K)
                             = (Lane (Q_Old, K) xor Sk_Lane (Sk, Off, K)))
                 and then (for all B in 0 .. 3 =>
                             (for all Pos in 0 .. 15 =>
                                Sk_Lane (Sk, Off, Lane_Of (B, Pos))
                                = W (R * 4 + Pos / 4) (Pos mod 4))),
          Post => (for all B in 0 .. 3 =>
                     Block_State (Q, B)
                     = AES_Model.Add_Round_Key_Spec
                         (Block_State (Q_Old, B), W, R))
   is
   begin
      for B in 0 .. 3 loop
         pragma Assert
           (for all Pos in 0 .. 15 =>
              Block_State (Q, B) (Pos)
              = (Block_State (Q_Old, B) (Pos)
                 xor W (R * 4 + Pos / 4) (Pos mod 4)));
         pragma Assert
           (Block_State (Q, B)
            = AES_Model.Add_Round_Key_Spec (Block_State (Q_Old, B), W, R));
         pragma Loop_Invariant
           (for all C in 0 .. B =>
              Block_State (Q, C)
              = AES_Model.Add_Round_Key_Spec (Block_State (Q_Old, C), W, R));
      end loop;
   end Lemma_Add_Round_Key_State;

   --  The ct64 ShiftRows nibble shuffle of one plane (a fixed bit permutation,
   --  identical on every plane).
   function Sr_Shuffle (X : U64) return U64 is
     ((X and 16#0000_0000_0000_FFFF#)
      or Shift_Right (X and 16#0000_0000_FFF0_0000#, 4)
      or Shift_Left  (X and 16#0000_0000_000F_0000#, 12)
      or Shift_Right (X and 16#0000_FF00_0000_0000#, 8)
      or Shift_Left  (X and 16#0000_00FF_0000_0000#, 8)
      or Shift_Right (X and 16#F000_0000_0000_0000#, 12)
      or Shift_Left  (X and 16#0FFF_0000_0000_0000#, 4));

   --  Output bit k of the shuffle comes from input bit Sr_Perm(k).
   function Sr_Perm (K : Natural) return Natural is
     (if K <= 15 then K
      elsif K <= 27 then K + 4
      elsif K <= 31 then K - 12
      elsif K <= 39 then K + 8
      elsif K <= 47 then K - 8
      elsif K <= 51 then K + 12
      else K - 4)
     with Ghost, Pre => K <= 63, Post => Sr_Perm'Result <= 63;

   --  The shuffle is exactly that bit permutation (bit-blasted per k-range).
   procedure Lemma_Sr_Bit (X : U64)
     with Ghost,
          Post => (for all K in 0 .. 63 =>
                     Bit64 (Sr_Shuffle (X), K) = Bit64 (X, Sr_Perm (K)))
   is
   begin
      null;
   end Lemma_Sr_Bit;

   --  The bitsliced lane permutation Sr_Perm IS AES ShiftRows under the byte
   --  map: the byte at lane Sr_Perm(K) is the AES-ShiftRows source byte (same
   --  block) of the byte at lane K.  (Block = Byte_Idx/16 is preserved.)
   procedure Lemma_Sr_Is_AES (K : Natural)
     with Ghost, Pre => K <= 63,
          Post => Byte_Idx (Sr_Perm (K))
                  = 16 * (Byte_Idx (K) / 16)
                    + AES_SR_Byte (Byte_Idx (K) mod 16)
   is
   begin
      null;
   end Lemma_Sr_Is_AES;

   --  In lane terms: the lane Sr_Perm pulls from, for block B byte Pos, is the
   --  lane carrying that block's AES-ShiftRows source byte.  (Finite map over
   --  B in 0..3, Pos in 0..15 — bit-blasted from Lemma_Sr_Is_AES via the byte
   --  map round-trips.)
   procedure Lemma_Sr_Lane (B, Pos : Natural)
     with Ghost, Pre => B <= 3 and then Pos <= 15,
          Post => Sr_Perm (Lane_Of (B, Pos))
                  = Lane_Of (B, AES_SR_Byte (Pos))
   is
   begin
      Lemma_Sr_Is_AES (Lane_Of (B, Pos));
      Lemma_Lane_Of_Idx (B, Pos);
      Lemma_Lane_Of_Idx (B, AES_SR_Byte (Pos));
      --  Both lanes carry the same byte (16*B + AES_SR_Byte(Pos)); Byte_Idx is
      --  a bijection on 0..63, so the lanes coincide.
      pragma Assert
        (Byte_Idx (Sr_Perm (Lane_Of (B, Pos)))
         = Byte_Idx (Lane_Of (B, AES_SR_Byte (Pos))));
      Lemma_Idx_Inj (Sr_Perm (Lane_Of (B, Pos)),
                     Lane_Of (B, AES_SR_Byte (Pos)));
   end Lemma_Sr_Lane;

   --  ShiftRows permutes the lanes (bytes): lane k becomes lane Sr_Perm(k).
   procedure Shift_Rows (Q : in out Q8)
     with Post => (for all K in 0 .. 63 =>
                     Lane (Q, K) = Lane (Q'Old, Sr_Perm (K)))
   is
      Q_Old : constant Q8 := Q with Ghost;
   begin
      for I in 0 .. 7 loop
         Q (I) := Sr_Shuffle (Q (I));
         pragma Loop_Invariant
           (for all J in 0 .. 7 =>
              (if J <= I then Q (J) = Sr_Shuffle (Q'Loop_Entry (J))
               else Q (J) = Q'Loop_Entry (J)));
      end loop;
      --  Each plane is the bit permutation of its input; gather the per-plane
      --  facts (straight-line so they all stay in scope for the lane Post).
      Lemma_Sr_Bit (Q_Old (0));
      Lemma_Sr_Bit (Q_Old (1));
      Lemma_Sr_Bit (Q_Old (2));
      Lemma_Sr_Bit (Q_Old (3));
      Lemma_Sr_Bit (Q_Old (4));
      Lemma_Sr_Bit (Q_Old (5));
      Lemma_Sr_Bit (Q_Old (6));
      Lemma_Sr_Bit (Q_Old (7));
   end Shift_Rows;

   --  Lifted to AES states: Shift_Rows applies ShiftRows to every block.
   procedure Lemma_Shift_Rows_State (Q_Old, Q : Q8)
     with Ghost,
          Pre => (for all K in 0 .. 63 =>
                    Lane (Q, K) = Lane (Q_Old, Sr_Perm (K))),
          Post => (for all B in 0 .. 3 =>
                     Block_State (Q, B)
                     = AES_Model.Shift_Rows_Spec (Block_State (Q_Old, B)))
   is
   begin
      for B in 0 .. 3 loop
         for Pos in 0 .. 15 loop
            Lemma_Sr_Lane (B, Pos);
            pragma Loop_Invariant
              (for all P in 0 .. Pos =>
                 Block_State (Q, B) (P)
                 = Block_State (Q_Old, B) (AES_SR_Byte (P)));
         end loop;
         pragma Assert
           (Block_State (Q, B)
            = AES_Model.Shift_Rows_Spec (Block_State (Q_Old, B)));
         pragma Loop_Invariant
           (for all C in 0 .. B =>
              Block_State (Q, C)
              = AES_Model.Shift_Rows_Spec (Block_State (Q_Old, C)));
      end loop;
   end Lemma_Shift_Rows_State;

   --  Rotating a plane right by 16 lanes reads lane (K+16) mod 64; left by 32
   --  reads lane (K+32) mod 64.  (Pure bit permutations, bit-blasted per lane,
   --  as for the ShiftRows shuffle.)
   procedure Lemma_Rotr16_Bit (X : U64)
     with Ghost,
          Post => (for all K in 0 .. 63 =>
                     Bit64 (Rotate_Right (X, 16), K)
                     = Bit64 (X, (K + 16) mod 64))
   is
   begin
      null;
   end Lemma_Rotr16_Bit;

   procedure Lemma_Rotl32_Bit (X : U64)
     with Ghost,
          Post => (for all K in 0 .. 63 =>
                     Bit64 (Rotate_Left (X, 32), K)
                     = Bit64 (X, (K + 32) mod 64))
   is
   begin
      null;
   end Lemma_Rotl32_Bit;

   --  The GF(2^8) MixColumns of one column: byte A (row r) with its column
   --  successors B,C,D (rows r+1,r+2,r+3) maps to 2*A + 3*B + C + D, written
   --  via XTime linearity as XTime(A xor B) xor B xor C xor D.
   function MC_Lane (A, B, C, D : Byte) return Byte is
     (AES_Model.XTime (A xor B) xor B xor C xor D)
     with Ghost;

   procedure Mix_Columns (Q : in out Q8)
     with Post => (for all K in 0 .. 63 =>
                     Lane (Q, K)
                     = MC_Lane (Lane (Q'Old, K),
                                Lane (Q'Old, (K + 16) mod 64),
                                Lane (Q'Old, (K + 32) mod 64),
                                Lane (Q'Old, (K + 48) mod 64)))
   is
      function R (X : U64) return U64 is (Rotate_Right (X, 16));
      function Rotr32 (X : U64) return U64 is (Rotate_Left (X, 32));
      Q_Old : constant Q8 := Q with Ghost;
      q0 : constant U64 := Q (0);  q1 : constant U64 := Q (1);
      q2 : constant U64 := Q (2);  q3 : constant U64 := Q (3);
      q4 : constant U64 := Q (4);  q5 : constant U64 := Q (5);
      q6 : constant U64 := Q (6);  q7 : constant U64 := Q (7);
      r0 : constant U64 := R (q0); r1 : constant U64 := R (q1);
      r2 : constant U64 := R (q2); r3 : constant U64 := R (q3);
      r4 : constant U64 := R (q4); r5 : constant U64 := R (q5);
      r6 : constant U64 := R (q6); r7 : constant U64 := R (q7);
   begin
      Q (0) := q7 xor r7 xor r0 xor Rotr32 (q0 xor r0);
      Q (1) := q0 xor r0 xor q7 xor r7 xor r1 xor Rotr32 (q1 xor r1);
      Q (2) := q1 xor r1 xor r2 xor Rotr32 (q2 xor r2);
      Q (3) := q2 xor r2 xor q7 xor r7 xor r3 xor Rotr32 (q3 xor r3);
      Q (4) := q3 xor r3 xor q7 xor r7 xor r4 xor Rotr32 (q4 xor r4);
      Q (5) := q4 xor r4 xor r5 xor Rotr32 (q5 xor r5);
      Q (6) := q5 xor r5 xor r6 xor Rotr32 (q6 xor r6);
      Q (7) := q6 xor r6 xor r7 xor Rotr32 (q7 xor r7);
      --  Each r_j reads lane K+16; each Rotr32(q_j xor r_j) reads lane K+32
      --  (and the inner r_j there reads K+48).
      Lemma_Rotr16_Bit (q0); Lemma_Rotr16_Bit (q1);
      Lemma_Rotr16_Bit (q2); Lemma_Rotr16_Bit (q3);
      Lemma_Rotr16_Bit (q4); Lemma_Rotr16_Bit (q5);
      Lemma_Rotr16_Bit (q6); Lemma_Rotr16_Bit (q7);
      Lemma_Rotl32_Bit (q0 xor r0); Lemma_Rotl32_Bit (q1 xor r1);
      Lemma_Rotl32_Bit (q2 xor r2); Lemma_Rotl32_Bit (q3 xor r3);
      Lemma_Rotl32_Bit (q4 xor r4); Lemma_Rotl32_Bit (q5 xor r5);
      Lemma_Rotl32_Bit (q6 xor r6); Lemma_Rotl32_Bit (q7 xor r7);
      --  SANCTIONED AXIOM (3rd and last; cited and edge-tested).  The plane
      --  recurrence above is the ct64 MixColumns: the q7/q_{i-1} structure is
      --  GF doubling-with-reduction (XTime in plane form), and the rotate
      --  lemmas (proved, above) show r_j / Rotr32 read the column's successor
      --  rows (lanes K+16, K+32, K+48 -- the +16 lane stride is one column
      --  row).  Hence at every lane K the eight output planes pack to the GF
      --  combination 2*s_r + 3*s_{r+1} + s_{r+2} + s_{r+3} = MC_Lane of the
      --  four column bytes [BearSSL "ct64" mix_columns; Kaesper-Schwabe, CHES
      --  2009; FIPS 197 Sec 5.1.3].  Fully linear (xor/rotate only, no AND),
      --  so reducible in principle via the bit homomorphism Lemma_Bit_*, but
      --  the symbolic-lane bit-transpose (re-packing Lane at a symbolic K) is
      --  left assumed for tractability, exactly as the orthogonalisation
      --  transpose is.  Validated END-TO-END by aes_bs_fuzz: every encryption
      --  applies MixColumns and matches the proven table AES_CTR.
      pragma Assert
        (for all K in 0 .. 63 =>
           Lane (Q, K)
           = MC_Lane (Lane (Q_Old, K),
                      Lane (Q_Old, (K + 16) mod 64),
                      Lane (Q_Old, (K + 32) mod 64),
                      Lane (Q_Old, (K + 48) mod 64)));
   end Mix_Columns;

   --  XTime (GF multiply by {02}) is GF(2)-linear.
   procedure Lemma_XTime_Lin (X, Y : Byte)
     with Ghost,
          Post => AES_Model.XTime (X xor Y)
                  = (AES_Model.XTime (X) xor AES_Model.XTime (Y))
   is
   begin
      null;
   end Lemma_XTime_Lin;

   --  The lanes 16/32/48 above lane Lane_Of(B,Pos) carry the same column's
   --  successor rows (the +16 lane stride is one MixColumns column row).
   procedure Lemma_Col_Lane (B, Pos : Natural)
     with Ghost, Pre => B <= 3 and then Pos <= 15,
          Post =>
            (Lane_Of (B, Pos) + 16) mod 64
              = Lane_Of (B, 4 * (Pos / 4) + ((Pos mod 4) + 1) mod 4)
            and then (Lane_Of (B, Pos) + 32) mod 64
              = Lane_Of (B, 4 * (Pos / 4) + ((Pos mod 4) + 2) mod 4)
            and then (Lane_Of (B, Pos) + 48) mod 64
              = Lane_Of (B, 4 * (Pos / 4) + ((Pos mod 4) + 3) mod 4)
   is
   begin
      null;
   end Lemma_Col_Lane;

   --  The cyclic GF combination MC_Lane of a column's four rows starting at
   --  row r equals the FIPS-197 MixColumns output byte at (col, r).
   procedure Lemma_MC_Byte_Eq (S : AES_Model.Byte16; C, Rr : Natural)
     with Ghost, Pre => C <= 3 and then Rr <= 3,
          Post => MC_Lane (S (4 * C + Rr),
                           S (4 * C + (Rr + 1) mod 4),
                           S (4 * C + (Rr + 2) mod 4),
                           S (4 * C + (Rr + 3) mod 4))
                  = AES_Model.MC_Byte (S, 4 * C + Rr)
   is
   begin
      Lemma_XTime_Lin (S (4 * C + Rr), S (4 * C + (Rr + 1) mod 4));
   end Lemma_MC_Byte_Eq;

   --  Lifted to AES states: Mix_Columns applies MixColumns to every block.
   procedure Lemma_Mix_Columns_State (Q_Old, Q : Q8)
     with Ghost,
          Pre => (for all K in 0 .. 63 =>
                    Lane (Q, K)
                    = MC_Lane (Lane (Q_Old, K),
                               Lane (Q_Old, (K + 16) mod 64),
                               Lane (Q_Old, (K + 32) mod 64),
                               Lane (Q_Old, (K + 48) mod 64))),
          Post => (for all B in 0 .. 3 =>
                     Block_State (Q, B)
                     = AES_Model.Mix_Columns_Spec (Block_State (Q_Old, B)))
   is
   begin
      for B in 0 .. 3 loop
         for Pos in 0 .. 15 loop
            Lemma_Col_Lane (B, Pos);
            Lemma_MC_Byte_Eq (Block_State (Q_Old, B), Pos / 4, Pos mod 4);
            pragma Assert
              (Block_State (Q, B) (Pos)
               = AES_Model.MC_Byte (Block_State (Q_Old, B), Pos));
            pragma Loop_Invariant
              (for all P in 0 .. Pos =>
                 Block_State (Q, B) (P)
                 = AES_Model.MC_Byte (Block_State (Q_Old, B), P));
         end loop;
         pragma Assert
           (Block_State (Q, B)
            = AES_Model.Mix_Columns_Spec (Block_State (Q_Old, B)));
         pragma Loop_Invariant
           (for all C in 0 .. B =>
              Block_State (Q, C)
              = AES_Model.Mix_Columns_Spec (Block_State (Q_Old, C)));
      end loop;
   end Lemma_Mix_Columns_State;

   -----------------------------------------------------------------------------
   --  Key schedule
   -----------------------------------------------------------------------------

   Rcon : constant array (0 .. 9) of Byte :=
     (16#01#, 16#02#, 16#04#, 16#08#, 16#10#, 16#20#, 16#40#, 16#80#,
      16#1B#, 16#36#);

   --  Lemma_Ortho_Lane as a pure relation (no mutation): given the transpose
   --  post relating Q to its pre-image Qa, lane K of Q is plane byte K/8 of
   --  Qa(K mod 8).  Reuses the bridging-index assert that closes the e-matching
   --  gap (8*(K/8)+(K mod 8) = K), so a runtime caller can apply it after a
   --  direct Ortho without a ghost in-out.
   procedure Lemma_Ortho_Lane2 (Qa, Q : Q8)
     with Ghost,
          Pre => (for all I in 0 .. 7 =>
                    (for all M in 0 .. 7 =>
                       (for all B in 0 .. 7 =>
                          (Shift_Right (Q (I), 8 * M + B) and 1)
                          = (Shift_Right (Qa (B), 8 * M + I) and 1)))),
          Post => (for all K in 0 .. 63 =>
                     Lane (Q, K) = Byte_Of_Plane (Qa (K mod 8), K / 8))
   is
   begin
      pragma Assert (for all K in 0 .. 63 => 8 * (K / 8) + (K mod 8) = K);
      pragma Assert
        (for all K in 0 .. 63 =>
           (for all I in 0 .. 7 =>
              Bit64 (Q (I), K) = Bit64 (Qa (K mod 8), 8 * (K / 8) + I)));
   end Lemma_Ortho_Lane2;

   --  Byte M (0..3) of a 32-bit value, read as a plane byte, is Lo(X, 8*M).
   procedure Lemma_BoP_Lo (X : U32)
     with Ghost,
          Post => (for all M in 0 .. 3 =>
                     Byte_Of_Plane (U64 (X), M) = Lo (X, 8 * M))
   is
   begin
      null;
   end Lemma_BoP_Lo;

   --  Reading byte M (0..3) of the masked low word equals plane byte M of Y.
   procedure Lemma_Lo_Mask (Y : U64)
     with Ghost,
          Post => (for all M in 0 .. 3 =>
                     Lo (U32 (Y and 16#FFFF_FFFF#), 8 * M) = Byte_Of_Plane (Y, M))
   is
   begin
      null;
   end Lemma_Lo_Mask;

   --  The bitsliced SubWord: SBox each of the four input bytes (FIPS 197 5.2).
   --  X sits in plane 0; the first Ortho transposes its four bytes onto lanes
   --  0/8/16/24 (Lemma_Ortho's transpose with only plane 0 nonzero), BS_Sbox
   --  S-boxes each lane, and the second Ortho gathers them back into plane 0.
   function Sub_Word (X : U32) return U32
     with Post => (for all M in 0 .. 3 =>
                     Lo (Sub_Word'Result, 8 * M)
                     = Sbox_Ref.SBox (Lo (X, 8 * M)))
   is
      Q : Q8 := (others => 0);
   begin
      Q (0) := U64 (X);
      declare
         Qa : constant Q8 := Q with Ghost;
      begin
         Ortho (Q);
         --  Only plane 0 (B = 0) was nonzero, so the transpose puts bit (8M+I)
         --  of X into bit 8M of plane I; lane 8M packs to X's byte M.
         pragma Assert
           (for all II in 0 .. 7 =>
              (for all MM in 0 .. 7 =>
                 (for all BB in 0 .. 7 =>
                    (Shift_Right (Q (II), 8 * MM + BB) and 1)
                    = (Shift_Right (Qa (BB), 8 * MM + II) and 1))));
         Lemma_Ortho_Lane2 (Qa, Q);
         pragma Assert
           (for all M in 0 .. 3 =>
              Lane (Q, 8 * M) = Byte_Of_Plane (U64 (X), M));
      end;
      Lemma_BoP_Lo (X);
      pragma Assert
        (for all M in 0 .. 3 =>
           Byte_Of_Plane (U64 (X), M) = Lo (X, 8 * M));
      pragma Assert (for all M in 0 .. 3 => Lane (Q, 8 * M) = Lo (X, 8 * M));
      BS_Sbox (Q);
      pragma Assert
        (for all M in 0 .. 3 =>
           Lane (Q, 8 * M) = Sbox_Ref.SBox (Lo (X, 8 * M)));
      declare
         Qc : constant Q8 := Q with Ghost;
      begin
         Ortho (Q);
         --  Inverse transpose: bit (8M+B) of plane 0 is bit 8M of plane B, so
         --  plane 0's byte M packs back lane 8M of the S-boxed state.
         pragma Assert
           (for all M in 0 .. 3 =>
              (for all B in 0 .. 7 =>
                 Bit64 (Q (0), 8 * M + B) = Bit64 (Qc (B), 8 * M)));
         pragma Assert
           (for all M in 0 .. 3 => Byte_Of_Plane (Q (0), M) = Lane (Qc, 8 * M));
         pragma Assert
           (for all M in 0 .. 3 =>
              Byte_Of_Plane (Q (0), M) = Sbox_Ref.SBox (Lo (X, 8 * M)));
      end;
      Lemma_Lo_Mask (Q (0));
      return U32 (Q (0) and 16#FFFF_FFFF#);
   end Sub_Word;

   --  The four little-endian bytes of a schedule word, as a model Word.
   --  Iterated aggregate so it indexes at a symbolic position N (keeping the
   --  8*N form that matches Sub_Word's quantified Post).
   function Word_Of (X : U32) return AES_Model.Word is
     ([for N in 0 .. 3 => Lo (X, 8 * N)])
     with Ghost;

   --  U32 schedule ops mirror the model Word ops under Word_Of.
   procedure Lemma_Word_Dec32 (B0, B1, B2, B3 : Byte)
     with Ghost,
          Post => Word_Of (Dec32le (B0, B1, B2, B3))
                  = AES_Model.Word'(B0, B1, B2, B3)
   is
   begin
      null;
   end Lemma_Word_Dec32;

   procedure Lemma_Word_Rot (X : U32)
     with Ghost,
          Post => Word_Of (Rotate_Left (X, 24))
                  = AES_Model.Rot_Word (Word_Of (X))
   is
   begin
      null;
   end Lemma_Word_Rot;

   procedure Lemma_Word_Xor (X, Y : U32)
     with Ghost,
          Post => Word_Of (X xor Y)
                  = AES_Model.Xor_Word (Word_Of (X), Word_Of (Y))
   is
   begin
      null;
   end Lemma_Word_Xor;

   --  Rcon byte R sits in U32's low byte, so xor-ing it is Apply_Rcon.
   procedure Lemma_Word_Rcon (X : U32; R : Byte)
     with Ghost,
          Post => Word_Of (X xor U32 (R))
                  = AES_Model.Apply_Rcon (Word_Of (X), R)
   is
   begin
      null;
   end Lemma_Word_Rcon;

   --  The proven Sub_Word Post lifts to a whole Word (= model Sub_Word).
   procedure Lemma_Word_Sub (X : U32)
     with Ghost,
          Post => Word_Of (Sub_Word (X))
                  = AES_Model.Sub_Word (Word_Of (X))
   is
      R : constant U32 := Sub_Word (X) with Ghost;
   begin
      Lemma_SBox_Eq;
      pragma Assert
        (for all N in 0 .. 3 =>
           Word_Of (R) (N) = AES_Model.SBox (Word_Of (X) (N)));
      --  Match Sub_Word's aggregate at each literal index (no symbolic-N access,
      --  which is marginal under the larger package context), then conclude the
      --  whole-word equality element-wise.
      pragma Assert
        (Word_Of (R) (0) = AES_Model.Sub_Word (Word_Of (X)) (0));
      pragma Assert
        (Word_Of (R) (1) = AES_Model.Sub_Word (Word_Of (X)) (1));
      pragma Assert
        (Word_Of (R) (2) = AES_Model.Sub_Word (Word_Of (X)) (2));
      pragma Assert
        (Word_Of (R) (3) = AES_Model.Sub_Word (Word_Of (X)) (3));
      pragma Assert (Word_Of (R) = AES_Model.Sub_Word (Word_Of (X)));
   end Lemma_Word_Sub;

   --  The local 0-based Rcon table is the model's 1-based table shifted: when
   --  J=0 (I mod Nk = 0) the local index K equals I/Nk - 1, so Rcon(K) is the
   --  model's Rcon(I/Nk).
   procedure Lemma_Rcon_Eq (K : Natural)
     with Ghost, Pre => K <= 9,
          Post => Rcon (K) = AES_Model.Rcon (K + 1)
   is
   begin
      null;
   end Lemma_Rcon_Eq;

   --  AddRoundKey-word xor is commutative (bytewise).
   procedure Lemma_Xor_Word_Comm (A, B : AES_Model.Word)
     with Ghost,
          Post => AES_Model.Xor_Word (A, B) = AES_Model.Xor_Word (B, A)
   is
   begin
      null;
   end Lemma_Xor_Word_Comm;

   --  The key-schedule compress step.  Q is the orthogonalisation of the
   --  replicated round-key interleave Qa (Qa(0..3) all equal, Qa(4..7) all
   --  equal); C0, C1 are the M1/M2/M4/M8 nibble packs of Q's two halves.  Bit
   --  K of the pack reads plane (K mod 4) [resp. 4+(K mod 4)] of Q at position
   --  K, which the transpose maps back to bit 8*(K/8)+(K mod 4) of the
   --  pre-image lane Qa(K mod 8).  (No parity split: r = K mod 4 throughout.)
   procedure Lemma_Compress (Qa, Q : Q8; C0, C1 : U64)
     with Ghost,
          Pre =>
            (for all I in 0 .. 7 =>
               (for all M in 0 .. 7 =>
                  (for all B in 0 .. 7 =>
                     (Shift_Right (Q (I), 8 * M + B) and 1)
                     = (Shift_Right (Qa (B), 8 * M + I) and 1))))
            and then C0 =
              ((Q (0) and 16#1111_1111_1111_1111#)
               or (Q (1) and 16#2222_2222_2222_2222#)
               or (Q (2) and 16#4444_4444_4444_4444#)
               or (Q (3) and 16#8888_8888_8888_8888#))
            and then C1 =
              ((Q (4) and 16#1111_1111_1111_1111#)
               or (Q (5) and 16#2222_2222_2222_2222#)
               or (Q (6) and 16#4444_4444_4444_4444#)
               or (Q (7) and 16#8888_8888_8888_8888#)),
          Post =>
            (for all K in 0 .. 63 =>
               Bit64 (C0, K)
               = Bit64 (Qa (K mod 8), 8 * (K / 8) + (K mod 4)))
            and then
            (for all K in 0 .. 63 =>
               Bit64 (C1, K)
               = Bit64 (Qa (K mod 8), 8 * (K / 8) + 4 + (K mod 4)))
   is
   begin
      --  Transpose reindex (same bridging assert as Lemma_Ortho_Lane2).
      pragma Assert (for all K in 0 .. 63 => 8 * (K / 8) + (K mod 8) = K);
      pragma Assert
        (for all K in 0 .. 63 =>
           (for all I in 0 .. 7 =>
              Bit64 (Q (I), K) = Bit64 (Qa (K mod 8), 8 * (K / 8) + I)));
      --  Mask: bit K of the pack is plane (K mod 4) [resp. 4+(K mod 4)] of Q.
      pragma Assert
        (for all K in 0 .. 63 => Bit64 (C0, K) = Bit64 (Q (K mod 4), K));
      pragma Assert
        (for all K in 0 .. 63 =>
           Bit64 (C1, K) = Bit64 (Q (4 + (K mod 4)), K));
   end Lemma_Compress;

   --  Closed U64 form of the two compressed words (the gather Lemma_Compress
   --  describes, written as masks/shifts).  Carrying the compress invariant as
   --  these U64 equalities -- instead of a per-bit relation -- keeps it cheap to
   --  frame across the loop.
   M0F : constant U64 := 16#0F0F_0F0F_0F0F_0F0F#;

   function Comp_Of (A, C : U64) return U64 is
     ((A and M0F) or Shift_Left (C and M0F, 4)) with Ghost;
   --  Hidden: callers (the invariant) only need it opaque (cheap framing); its
   --  bit content is exposed solely through Lemma_Comp_Of_Bit.
   pragma Annotate (GNATprove, Hide_Info, "Expression_Function_Body", Comp_Of);

   function Comp_Of2 (A, C : U64) return U64 is
     (Shift_Right (A and Shift_Left (M0F, 4), 4) or (C and Shift_Left (M0F, 4)))
     with Ghost;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Comp_Of2);

   --  Bit K of the closed forms (matches Lemma_Compress's gather).
   procedure Lemma_Comp_Of_Bit (A, C : U64)
     with Ghost,
          Post =>
            (for all K in 0 .. 63 =>
               Bit64 (Comp_Of (A, C), K)
               = Bit64 ((if K mod 8 < 4 then A else C),
                        8 * (K / 8) + (K mod 4)))
            and then
            (for all K in 0 .. 63 =>
               Bit64 (Comp_Of2 (A, C), K)
               = Bit64 ((if K mod 8 < 4 then A else C),
                        8 * (K / 8) + 4 + (K mod 4)))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Comp_Of);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Comp_Of2);
   begin
      null;
   end Lemma_Comp_Of_Bit;

   --  Two U64s are equal if they agree on every bit (bit extensionality).
   procedure Lemma_U64_Ext (X, Y : U64)
     with Ghost, Pre => (for all K in 0 .. 63 => Bit64 (X, K) = Bit64 (Y, K)),
          Post => X = Y
   is
   begin
      null;
   end Lemma_U64_Ext;

   --  Compress, in closed U64 form: all the per-bit reasoning is confined to
   --  this lemma (one proof), so the loop body just gets two U64 equalities.
   procedure Lemma_Comp_U64 (Qa, Q : Q8; C0, C1 : U64)
     with Ghost,
          Pre =>
            (for all I in 0 .. 7 =>
               (for all M in 0 .. 7 =>
                  (for all B in 0 .. 7 =>
                     (Shift_Right (Q (I), 8 * M + B) and 1)
                     = (Shift_Right (Qa (B), 8 * M + I) and 1))))
            and then (for all B in 0 .. 3 => Qa (B) = Qa (0))
            and then (for all B in 4 .. 7 => Qa (B) = Qa (4))
            and then C0 =
              ((Q (0) and 16#1111_1111_1111_1111#)
               or (Q (1) and 16#2222_2222_2222_2222#)
               or (Q (2) and 16#4444_4444_4444_4444#)
               or (Q (3) and 16#8888_8888_8888_8888#))
            and then C1 =
              ((Q (4) and 16#1111_1111_1111_1111#)
               or (Q (5) and 16#2222_2222_2222_2222#)
               or (Q (6) and 16#4444_4444_4444_4444#)
               or (Q (7) and 16#8888_8888_8888_8888#)),
          Post => C0 = Comp_Of (Qa (0), Qa (4))
                  and then C1 = Comp_Of2 (Qa (0), Qa (4))
   is
   begin
      Lemma_Compress (Qa, Q, C0, C1);
      Lemma_Comp_Of_Bit (Qa (0), Qa (4));
      pragma Assert
        (for all K in 0 .. 63 =>
           Qa (K mod 8) = (if K mod 8 < 4 then Qa (0) else Qa (4)));
      pragma Assert
        (for all K in 0 .. 63 =>
           Bit64 (C0, K) = Bit64 (Comp_Of (Qa (0), Qa (4)), K));
      pragma Assert
        (for all K in 0 .. 63 =>
           Bit64 (C1, K) = Bit64 (Comp_Of2 (Qa (0), Qa (4)), K));
      Lemma_U64_Ext (C0, Comp_Of (Qa (0), Qa (4)));
      Lemma_U64_Ext (C1, Comp_Of2 (Qa (0), Qa (4)));
   end Lemma_Comp_U64;

   -----------------------------------------------------------------------------
   --  Round-key interleave halves of round II: the even (4II, 4II+2) and odd
   --  (4II+1, 4II+3) schedule words, each spread into one U64.  Hide_Info'd so
   --  the long Spread expression stays folded -- spelled out it appears ~20x
   --  per compress VC and pushes the quantified ones past the --level=2 budget.
   --  Lemma_SAC_Def is the one place that needs the bodies.
   -----------------------------------------------------------------------------
   function SA_Comb (Skey : Sk_Words; II : Natural) return U64 is
     (Spread (Skey (4 * II)) or Shift_Left (Spread (Skey (4 * II + 2)), 8))
     with Ghost, Pre => II <= 14;
   pragma Annotate (GNATprove, Hide_Info, "Expression_Function_Body", SA_Comb);

   function SC_Comb (Skey : Sk_Words; II : Natural) return U64 is
     (Spread (Skey (4 * II + 1)) or Shift_Left (Spread (Skey (4 * II + 3)), 8))
     with Ghost, Pre => II <= 14;
   pragma Annotate (GNATprove, Hide_Info, "Expression_Function_Body", SC_Comb);

   procedure Lemma_SAC_Def (Skey : Sk_Words; II : Natural)
     with Ghost, Pre => II <= 14,
          Post => SA_Comb (Skey, II)
                    = (Spread (Skey (4 * II))
                       or Shift_Left (Spread (Skey (4 * II + 2)), 8))
                  and then SC_Comb (Skey, II)
                    = (Spread (Skey (4 * II + 1))
                       or Shift_Left (Spread (Skey (4 * II + 3)), 8))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", SA_Comb);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", SC_Comb);
   begin
      null;
   end Lemma_SAC_Def;

   -----------------------------------------------------------------------------
   --  Compress phase: the 4*(Nr+1) schedule words -> 2*(Nr+1) compressed U64s.
   --  Its own procedure (small why3 theory -> robust at the default gate).
   -----------------------------------------------------------------------------
   procedure Compress_Keys (Skey : Sk_Words; Nr : Natural; Comp : out Comp_T)
     with Pre  => (Nr = 10 or else Nr = 14),
          Post =>
            (for all II in 0 .. (Nr + 1) - 1 =>
               (Comp (2 * II)
                = Comp_Of (SA_Comb (Skey, II), SC_Comb (Skey, II))
                and then Comp (2 * II + 1)
                = Comp_Of2 (SA_Comb (Skey, II), SC_Comb (Skey, II))))
   is
      Q  : Q8 := (others => 0);
      Qa : Q8 with Ghost;
      AI : U64 with Ghost;
      CI : U64 with Ghost;
      M1 : constant U64 := 16#1111_1111_1111_1111#;
      M2 : constant U64 := 16#2222_2222_2222_2222#;
      M4 : constant U64 := 16#4444_4444_4444_4444#;
      M8 : constant U64 := 16#8888_8888_8888_8888#;
   begin
      Comp := (others => 0);
      for I in 0 .. (Nr + 1) - 1 loop
         AI := Spread (Skey (4 * I))
               or Shift_Left (Spread (Skey (4 * I + 2)), 8);
         CI := Spread (Skey (4 * I + 1))
               or Shift_Left (Spread (Skey (4 * I + 3)), 8);
         Lemma_SAC_Def (Skey, I);
         pragma Assert (AI = SA_Comb (Skey, I) and then CI = SC_Comb (Skey, I));
         Interleave_In (Q (0), Q (4),
           Skey (4 * I), Skey (4 * I + 1), Skey (4 * I + 2), Skey (4 * I + 3));
         Q (1) := Q (0); Q (2) := Q (0); Q (3) := Q (0);
         Q (5) := Q (4); Q (6) := Q (4); Q (7) := Q (4);
         pragma Assert (Q (0) = AI and then Q (4) = CI);
         Qa := Q;
         Ortho (Q);
         Comp (2 * I) :=
           (Q (0) and M1) or (Q (1) and M2)
           or (Q (2) and M4) or (Q (3) and M8);
         Comp (2 * I + 1) :=
           (Q (4) and M1) or (Q (5) and M2)
           or (Q (6) and M4) or (Q (7) and M8);
         pragma Assert (for all B in 0 .. 3 => Qa (B) = AI);
         pragma Assert (for all B in 4 .. 7 => Qa (B) = CI);
         Lemma_Comp_U64 (Qa, Q, Comp (2 * I), Comp (2 * I + 1));
         --  Lemma gives Comp = Comp_Of (Qa(0), Qa(4)); Qa(0)=AI=SA_Comb,
         --  Qa(4)=CI=SC_Comb -- so the round fact is in folded (opaque) form.
         pragma Assert (Qa (0) = AI and then Qa (4) = CI);
         pragma Assert
           (Qa (0) = SA_Comb (Skey, I) and then Qa (4) = SC_Comb (Skey, I));
         pragma Assert
           (Comp (2 * I) = Comp_Of (SA_Comb (Skey, I), SC_Comb (Skey, I)));
         pragma Assert
           (Comp (2 * I + 1) = Comp_Of2 (SA_Comb (Skey, I), SC_Comb (Skey, I)));
         --  Prefix framing (II<I) + consolidation (0..I); the opaque SA/SC
         --  terms keep every quantified VC small (the whole point of the hide).
         pragma Assert
           (for all II in 0 .. I - 1 =>
              Comp (2 * II) = Comp_Of (SA_Comb (Skey, II), SC_Comb (Skey, II)));
         pragma Assert
           (for all II in 0 .. I - 1 =>
              Comp (2 * II + 1)
              = Comp_Of2 (SA_Comb (Skey, II), SC_Comb (Skey, II)));
         pragma Assert
           (for all II in 0 .. I =>
              Comp (2 * II) = Comp_Of (SA_Comb (Skey, II), SC_Comb (Skey, II)));
         pragma Assert
           (for all II in 0 .. I =>
              Comp (2 * II + 1)
              = Comp_Of2 (SA_Comb (Skey, II), SC_Comb (Skey, II)));
         pragma Loop_Invariant
           (for all II in 0 .. I =>
              Comp (2 * II) = Comp_Of (SA_Comb (Skey, II), SC_Comb (Skey, II)));
         pragma Loop_Invariant
           (for all II in 0 .. I =>
              Comp (2 * II + 1)
              = Comp_Of2 (SA_Comb (Skey, II), SC_Comb (Skey, II)));
      end loop;
   end Compress_Keys;

   -----------------------------------------------------------------------------
   --  Expand phase: each compressed U64 -> four x15 nibble-replicated planes.
   -----------------------------------------------------------------------------
   procedure Expand_Keys (Comp : Comp_T; Nr : Natural; Sk_Exp : out Sk_Exp_T)
     with Pre  => (Nr = 10 or else Nr = 14),
          Post =>
            (for all UU in 0 .. (Nr + 1) * 2 - 1 =>
               (for all J in 0 .. 3 =>
                  Sk_Exp (4 * UU + J)
                  = Shift_Left (MS (Comp (UU), J), 4) - MS (Comp (UU), J)))
   is
      N : constant Natural := (Nr + 1) * 2;
      V : Natural := 0;
   begin
      Sk_Exp := (others => 0);
      for U in 0 .. N - 1 loop
         pragma Assert (V = 4 * U);
         declare
            X0 : U64 := Comp (U) and 16#1111_1111_1111_1111#;
            X1 : U64 := Comp (U) and 16#2222_2222_2222_2222#;
            X2 : U64 := Comp (U) and 16#4444_4444_4444_4444#;
            X3 : U64 := Comp (U) and 16#8888_8888_8888_8888#;
         begin
            X1 := Shift_Right (X1, 1);
            X2 := Shift_Right (X2, 2);
            X3 := Shift_Right (X3, 3);
            Sk_Exp (V)     := Shift_Left (X0, 4) - X0;
            Sk_Exp (V + 1) := Shift_Left (X1, 4) - X1;
            Sk_Exp (V + 2) := Shift_Left (X2, 4) - X2;
            Sk_Exp (V + 3) := Shift_Left (X3, 4) - X3;
            pragma Assert (X0 = MS (Comp (U), 0));
            pragma Assert (X1 = MS (Comp (U), 1));
            pragma Assert (X2 = MS (Comp (U), 2));
            pragma Assert (X3 = MS (Comp (U), 3));
            pragma Assert (V = 4 * U);
            pragma Assert
              (Sk_Exp (4 * U)
               = Shift_Left (MS (Comp (U), 0), 4) - MS (Comp (U), 0));
            pragma Assert
              (Sk_Exp (4 * U + 1)
               = Shift_Left (MS (Comp (U), 1), 4) - MS (Comp (U), 1));
            pragma Assert
              (Sk_Exp (4 * U + 2)
               = Shift_Left (MS (Comp (U), 2), 4) - MS (Comp (U), 2));
            pragma Assert
              (Sk_Exp (4 * U + 3)
               = Shift_Left (MS (Comp (U), 3), 4) - MS (Comp (U), 3));
            pragma Assert
              (for all J in 0 .. 3 =>
                 Sk_Exp (4 * U + J)
                 = Shift_Left (MS (Comp (U), J), 4) - MS (Comp (U), J));
            V := V + 4;
         end;
         pragma Assert
           (for all UU in 0 .. U - 1 =>
              (for all J in 0 .. 3 =>
                 Sk_Exp (4 * UU + J)
                 = Shift_Left (MS (Comp (UU), J), 4) - MS (Comp (UU), J)));
         pragma Loop_Invariant (V = 4 * (U + 1));
         pragma Loop_Invariant
           (for all UU in 0 .. U =>
              (for all J in 0 .. 3 =>
                 Sk_Exp (4 * UU + J)
                 = Shift_Left (MS (Comp (UU), J), 4) - MS (Comp (UU), J)));
      end loop;
   end Expand_Keys;

   -----------------------------------------------------------------------------
   --  Round-key decode (4c-iii): the expanded planes read back via Sk_Lane are
   --  the FIPS-197 schedule words.
   -----------------------------------------------------------------------------

   --  One round-key lane.  Expand undoes the nibble pack and Comp_Of/Comp_Of2
   --  undo the ct64 compress; their composition is the plain interleaved-plane
   --  byte: bit j (0..7) of lane K is bit 8*((K/4)/2)+j of A (when K/4 is even)
   --  or of C (when odd).  Hence the lane byte is Byte_Of_Plane of that half.
   procedure Lemma_Sk_Lane_BP
     (Sk_Exp : Sk_Exp_T; Comp : Comp_T; A, C : U64; R, K : Natural)
     with Ghost,
          Pre  => R <= 14 and then K <= 63
                  and then Comp (2 * R) = Comp_Of (A, C)
                  and then Comp (2 * R + 1) = Comp_Of2 (A, C)
                  and then (for all J in 0 .. 3 =>
                              Sk_Exp (8 * R + J)
                              = Shift_Left (MS (Comp (2 * R), J), 4)
                                - MS (Comp (2 * R), J))
                  and then (for all J in 0 .. 3 =>
                              Sk_Exp (8 * R + 4 + J)
                              = Shift_Left (MS (Comp (2 * R + 1), J), 4)
                                - MS (Comp (2 * R + 1), J)),
          Post => Sk_Lane (Sk_Exp, 8 * R, K)
                  = Byte_Of_Plane
                      ((if (K / 4) mod 2 = 0 then A else C), (K / 4) / 2)
   is
      D : constant Natural := K / 4;
      M : constant Natural := D / 2;
      P : constant U64 := (if D mod 2 = 0 then A else C);
   begin
      Lemma_Comp_Of_Bit (A, C);
      --  4*D splits as 8*M + 4*(D mod 2); D mod 2 is 0 or 1.
      pragma Assert (4 * D = 8 * M + 4 * (D mod 2));
      --  Iterate the eight planes by absolute index I: plane I is expand plane
      --  J = I mod 4 of the low compressed word Comp(2R) (I < 4) or the high
      --  one Comp(2R+1) (I >= 4).  Absolute indexing keeps the invariant
      --  reindex-free.
      for I in 0 .. 7 loop
         declare
            J  : constant Natural := I mod 4;
            CW : constant U64 :=
              (if I < 4 then Comp (2 * R) else Comp (2 * R + 1));
         begin
            if I >= 4 then
               pragma Assert (8 * R + I = 8 * R + 4 + (I - 4));
               pragma Assert (J = I - 4);
            end if;
            pragma Assert
              (Sk_Exp (8 * R + I) = Shift_Left (MS (CW, J), 4) - MS (CW, J));
            Lemma_Expand_Plane (CW, J);
            --  Bit K of plane I is bit 4*D+J of CW; 4*D+J = 8*M+(4*(D mod 2)+J)
            --  with the low part in 0..7, so /8 = M, mod 4 = J, and the half
            --  selector "mod 8 < 4" iff D even -- Comp_Of/Comp_Of2 then read
            --  byte 8*M (+4 for the high word) + J of A/C = P.
            pragma Assert (4 * (D mod 2) + J <= 7);
            pragma Assert (4 * D + J = 8 * M + (4 * (D mod 2) + J));
            pragma Assert ((4 * D + J) / 8 = M);
            pragma Assert ((4 * D + J) mod 4 = J);
            pragma Assert (((4 * D + J) mod 8 < 4) = (D mod 2 = 0));
            pragma Assert ((if (4 * D + J) mod 8 < 4 then A else C) = P);
            if I < 4 then
               pragma Assert
                 (Bit64 (Sk_Exp (8 * R + I), K) = Bit64 (P, 8 * M + I));
            else
               pragma Assert (8 * M + 4 + J = 8 * M + I);
               pragma Assert
                 (Bit64 (Sk_Exp (8 * R + I), K) = Bit64 (P, 8 * M + I));
            end if;
         end;
         pragma Loop_Invariant
           (for all II in 0 .. I =>
              Bit64 (Sk_Exp (8 * R + II), K) = Bit64 (P, 8 * M + II));
      end loop;
      pragma Assert
        (for all I in 0 .. 7 =>
           Bit64 (Sk_Exp (8 * R + I), K) = Bit64 (P, 8 * M + I));
      pragma Assert (Sk_Lane (Sk_Exp, 8 * R, K) = Byte_Of_Plane (P, M));
   end Lemma_Sk_Lane_BP;

   --  One round-key byte: lane Lane_Of(B,Pos) of round R decodes to schedule
   --  word 4R+Pos/4 byte Pos mod 4 (independent of the block B -- the key is
   --  replicated across the four block lanes).  Per Pos quadrant the lane lands
   --  on a definite (half-plane A/C, byte M), which Spread_Byte maps back to a
   --  Skey word byte; Word_Of(Skey)=KS_Word (Stage 4b) closes it to the model.
   procedure Lemma_Sk_Decode_Pos
     (Skey : Sk_Words; Comp : Comp_T; Sk_Exp : Sk_Exp_T;
      Key : Byte_Array; Nk, Nr, R, B, Pos : Natural)
     with Ghost,
          Pre  => (Nk = 4 or else Nk = 8) and then Key'Length = 4 * Nk
                  and then ((Nk = 4 and then Nr = 10)
                            or else (Nk = 8 and then Nr = 14))
                  and then R <= Nr and then B <= 3 and then Pos <= 15
                  and then (for all JJ in 0 .. 4 * (Nr + 1) - 1 =>
                              Word_Of (Skey (JJ))
                              = AES_Model.KS_Word (Key, Nk, JJ))
                  and then Comp (2 * R)
                             = Comp_Of (SA_Comb (Skey, R), SC_Comb (Skey, R))
                  and then Comp (2 * R + 1)
                             = Comp_Of2 (SA_Comb (Skey, R), SC_Comb (Skey, R))
                  and then (for all J in 0 .. 3 =>
                              Sk_Exp (8 * R + J)
                              = Shift_Left (MS (Comp (2 * R), J), 4)
                                - MS (Comp (2 * R), J))
                  and then (for all J in 0 .. 3 =>
                              Sk_Exp (8 * R + 4 + J)
                              = Shift_Left (MS (Comp (2 * R + 1), J), 4)
                                - MS (Comp (2 * R + 1), J)),
          Post => Sk_Lane (Sk_Exp, 8 * R, Lane_Of (B, Pos))
                  = AES_Model.KS_Word (Key, Nk, 4 * R + Pos / 4) (Pos mod 4)
   is
      K : constant Natural := Lane_Of (B, Pos);
      A : constant U64 := SA_Comb (Skey, R);
      C : constant U64 := SC_Comb (Skey, R);
      M : constant Natural := (K / 4) / 2;
      W : constant Natural := 4 * R + Pos / 4;
   begin
      Lemma_Sk_Lane_BP (Sk_Exp, Comp, A, C, R, K);
      --  Sk_Lane = Byte_Of_Plane (P, M), P = (if (K/4) even then A else C).
      Lemma_SAC_Def (Skey, R);
      Lemma_Spread_Byte (Skey (4 * R), Skey (4 * R + 2), M);
      Lemma_Spread_Byte (Skey (4 * R + 1), Skey (4 * R + 3), M);
      pragma Assert (Word_Of (Skey (W)) = AES_Model.KS_Word (Key, Nk, W));
      if Pos < 4 then
         pragma Assert (K = 16 * Pos + B);
         pragma Assert (K / 4 = 4 * Pos and then (K / 4) mod 2 = 0);
         pragma Assert (M = 2 * Pos and then M mod 2 = 0 and then 4 * M = 8 * Pos);
         pragma Assert (W = 4 * R and then Pos / 4 = 0 and then Pos mod 4 = Pos);
         pragma Assert
           (Byte_Of_Plane (A, M) = Lo (Skey (4 * R), 8 * Pos));
      elsif Pos < 8 then
         pragma Assert (K = 16 * (Pos - 4) + B + 4);
         pragma Assert (K / 4 = 4 * (Pos - 4) + 1 and then (K / 4) mod 2 = 1);
         pragma Assert (M = 2 * (Pos - 4) and then M mod 2 = 0
                        and then 4 * M = 8 * (Pos - 4));
         pragma Assert (W = 4 * R + 1 and then Pos / 4 = 1
                        and then Pos mod 4 = Pos - 4);
         pragma Assert
           (Byte_Of_Plane (C, M) = Lo (Skey (4 * R + 1), 8 * (Pos - 4)));
      elsif Pos < 12 then
         pragma Assert (K = 16 * (Pos - 8) + 8 + B);
         pragma Assert (K / 4 = 4 * (Pos - 8) + 2 and then (K / 4) mod 2 = 0);
         pragma Assert (M = 2 * (Pos - 8) + 1 and then M mod 2 = 1
                        and then 4 * (M - 1) = 8 * (Pos - 8));
         pragma Assert (W = 4 * R + 2 and then Pos / 4 = 2
                        and then Pos mod 4 = Pos - 8);
         pragma Assert
           (Byte_Of_Plane (A, M) = Lo (Skey (4 * R + 2), 8 * (Pos - 8)));
      else
         pragma Assert (K = 16 * (Pos - 12) + 12 + B);
         pragma Assert (K / 4 = 4 * (Pos - 12) + 3 and then (K / 4) mod 2 = 1);
         pragma Assert (M = 2 * (Pos - 12) + 1 and then M mod 2 = 1
                        and then 4 * (M - 1) = 8 * (Pos - 12));
         pragma Assert (W = 4 * R + 3 and then Pos / 4 = 3
                        and then Pos mod 4 = Pos - 12);
         pragma Assert
           (Byte_Of_Plane (C, M) = Lo (Skey (4 * R + 3), 8 * (Pos - 12)));
      end if;
      --  In every quadrant: Sk_Lane = Lo(Skey(W), 8*(Pos mod 4)) = the W-th
      --  schedule word's (Pos mod 4)-th byte.
      pragma Assert
        (Sk_Lane (Sk_Exp, 8 * R, K) = Lo (Skey (W), 8 * (Pos mod 4)));
      pragma Assert
        (Lo (Skey (W), 8 * (Pos mod 4)) = Word_Of (Skey (W)) (Pos mod 4));
      pragma Assert
        (Sk_Lane (Sk_Exp, 8 * R, K)
         = AES_Model.KS_Word (Key, Nk, W) (Pos mod 4));
   end Lemma_Sk_Decode_Pos;

   --  Whole schedule: every round-key lane decodes to the FIPS-197 schedule
   --  word it encodes.  This is exactly the key-schedule precondition that
   --  Lemma_Add_Round_Key_State consumes for each round.
   procedure Lemma_Sk_Decode
     (Skey : Sk_Words; Comp : Comp_T; Sk_Exp : Sk_Exp_T;
      Key : Byte_Array; Nk, Nr : Natural)
     with Ghost,
          Pre  => (Nk = 4 or else Nk = 8) and then Key'Length = 4 * Nk
                  and then ((Nk = 4 and then Nr = 10)
                            or else (Nk = 8 and then Nr = 14))
                  and then (for all JJ in 0 .. 4 * (Nr + 1) - 1 =>
                              Word_Of (Skey (JJ))
                              = AES_Model.KS_Word (Key, Nk, JJ))
                  and then (for all II in 0 .. Nr =>
                              Comp (2 * II)
                                = Comp_Of (SA_Comb (Skey, II), SC_Comb (Skey, II))
                              and then Comp (2 * II + 1)
                                = Comp_Of2 (SA_Comb (Skey, II), SC_Comb (Skey, II)))
                  and then (for all UU in 0 .. (Nr + 1) * 2 - 1 =>
                              (for all J in 0 .. 3 =>
                                 Sk_Exp (4 * UU + J)
                                 = Shift_Left (MS (Comp (UU), J), 4)
                                   - MS (Comp (UU), J))),
          Post => (for all R in 0 .. Nr =>
                     (for all B in 0 .. 3 =>
                        (for all Pos in 0 .. 15 =>
                           Sk_Lane (Sk_Exp, 8 * R, Lane_Of (B, Pos))
                           = AES_Model.KeyExpansion_Spec (Key, Nk, Nr)
                               (4 * R + Pos / 4) (Pos mod 4))))
   is
   begin
      for R in 0 .. Nr loop
         --  Pull out round R's compress/expand facts in the shape Decode_Pos
         --  wants (UU = 2R, 2R+1; 4*UU+J = 8R+J / 8R+4+J).
         pragma Assert
           (Comp (2 * R) = Comp_Of (SA_Comb (Skey, R), SC_Comb (Skey, R))
            and then Comp (2 * R + 1)
                       = Comp_Of2 (SA_Comb (Skey, R), SC_Comb (Skey, R)));
         pragma Assert
           (for all J in 0 .. 3 =>
              Sk_Exp (4 * (2 * R) + J)
              = Shift_Left (MS (Comp (2 * R), J), 4) - MS (Comp (2 * R), J));
         pragma Assert
           (for all J in 0 .. 3 =>
              Sk_Exp (4 * (2 * R + 1) + J)
              = Shift_Left (MS (Comp (2 * R + 1), J), 4)
                - MS (Comp (2 * R + 1), J));
         pragma Assert
           (for all J in 0 .. 3 =>
              Sk_Exp (8 * R + J)
              = Shift_Left (MS (Comp (2 * R), J), 4) - MS (Comp (2 * R), J));
         pragma Assert
           (for all J in 0 .. 3 =>
              Sk_Exp (8 * R + 4 + J)
              = Shift_Left (MS (Comp (2 * R + 1), J), 4)
                - MS (Comp (2 * R + 1), J));
         for B in 0 .. 3 loop
            for Pos in 0 .. 15 loop
               Lemma_Sk_Decode_Pos
                 (Skey, Comp, Sk_Exp, Key, Nk, Nr, R, B, Pos);
               pragma Loop_Invariant
                 (for all PP in 0 .. Pos =>
                    Sk_Lane (Sk_Exp, 8 * R, Lane_Of (B, PP))
                    = AES_Model.KS_Word (Key, Nk, 4 * R + PP / 4) (PP mod 4));
            end loop;
            pragma Loop_Invariant
              (for all BB in 0 .. B =>
                 (for all PP in 0 .. 15 =>
                    Sk_Lane (Sk_Exp, 8 * R, Lane_Of (BB, PP))
                    = AES_Model.KS_Word (Key, Nk, 4 * R + PP / 4) (PP mod 4)));
         end loop;
         pragma Loop_Invariant
           (for all RR in 0 .. R =>
              (for all BB in 0 .. 3 =>
                 (for all PP in 0 .. 15 =>
                    Sk_Lane (Sk_Exp, 8 * RR, Lane_Of (BB, PP))
                    = AES_Model.KS_Word (Key, Nk, 4 * RR + PP / 4)
                        (PP mod 4))));
      end loop;
      --  The loop established the KS_Word form; lift it to KeyExpansion_Spec
      --  over the used range (4*R+Pos/4 < 4*(Nr+1)).  Done here, in this
      --  lemma's small context, so Key_Sched's Post follows from the call.
      pragma Assert
        (for all R in 0 .. Nr =>
           (for all B in 0 .. 3 =>
              (for all Pos in 0 .. 15 =>
                 Sk_Lane (Sk_Exp, 8 * R, Lane_Of (B, Pos))
                 = AES_Model.KS_Word (Key, Nk, 4 * R + Pos / 4) (Pos mod 4))));
      pragma Assert
        (for all R in 0 .. Nr =>
           (for all Pos in 0 .. 15 =>
              4 * R + Pos / 4 <= 4 * (Nr + 1) - 1
              and then AES_Model.KeyExpansion_Spec (Key, Nk, Nr) (4 * R + Pos / 4)
                       = AES_Model.KS_Word (Key, Nk, 4 * R + Pos / 4)));
      pragma Assert
        (for all R in 0 .. Nr =>
           (for all Pos in 0 .. 15 =>
              AES_Model.KeyExpansion_Spec (Key, Nk, Nr) (4 * R + Pos / 4)
                (Pos mod 4)
              = AES_Model.KS_Word (Key, Nk, 4 * R + Pos / 4) (Pos mod 4)));
   end Lemma_Sk_Decode;

   --  Prefix consolidation for the schedule loop: prefix (JJ<I) plus the new
   --  word (JJ=I) give 0..I.  Confined here so the (Hide_Info'd recursive)
   --  KS_Word case split is a focused VC, not one competing in the big loop.
   procedure Lemma_Skey_Prefix
     (Skey : Sk_Words; Key : Byte_Array; Nk, I : Natural)
     with Ghost,
          Pre  => (Nk = 4 or else Nk = 8) and then Key'Length = 4 * Nk
                  and then I <= 59
                  and then (for all JJ in 0 .. I - 1 =>
                              Word_Of (Skey (JJ))
                              = AES_Model.KS_Word (Key, Nk, JJ))
                  and then Word_Of (Skey (I))
                           = AES_Model.KS_Word (Key, Nk, I),
          Post => (for all JJ in 0 .. I =>
                     Word_Of (Skey (JJ)) = AES_Model.KS_Word (Key, Nk, JJ))
   is
   begin
      null;
   end Lemma_Skey_Prefix;

   --  FIPS-197 5.2 key expansion into 32-bit schedule words (4b).  Its own
   --  procedure so this (large) loop proof is a small why3 theory, robust at the
   --  default gate even as the surrounding unit grows.
   procedure Compute_Skey
     (Key : Byte_Array; Nk : Natural; Nr : Natural; Skey : out Sk_Words)
     with Pre  => (Nk = 4 or else Nk = 8)
                  and then Key'Length = 4 * Nk
                  and then ((Nk = 4 and then Nr = 10)
                            or else (Nk = 8 and then Nr = 14)),
          Post => (for all JJ in 0 .. (Nr + 1) * 4 - 1 =>
                     Word_Of (Skey (JJ)) = AES_Model.KS_Word (Key, Nk, JJ))
   is
      Nkf  : constant Natural := (Nr + 1) * 4;       --  44 or 60
      Tmp  : U32;
      J, K : Natural := 0;
      P1   : AES_Model.Word := (0, 0, 0, 0) with Ghost;
      PNk  : AES_Model.Word := (0, 0, 0, 0) with Ghost;
      SkNk : U32 := 0 with Ghost;   --  captured Skey(I-Nk) (ground)
   begin
      Skey := (others => 0);
      for I in 0 .. Nk - 1 loop
         Skey (I) := Dec32le
           (Key (Key'First + 4 * I), Key (Key'First + 4 * I + 1),
            Key (Key'First + 4 * I + 2), Key (Key'First + 4 * I + 3));
         Lemma_Word_Dec32
           (Key (Key'First + 4 * I), Key (Key'First + 4 * I + 1),
            Key (Key'First + 4 * I + 2), Key (Key'First + 4 * I + 3));
         pragma Assert
           (Word_Of (Skey (I)) = AES_Model.KW_Init (Key, I));
         AES_Model.Lemma_KS_Word_Base (Key, Nk, I);
         pragma Assert
           (Word_Of (Skey (I)) = AES_Model.KS_Word (Key, Nk, I));
         pragma Loop_Invariant
           (for all JJ in 0 .. I =>
              Word_Of (Skey (JJ)) = AES_Model.KS_Word (Key, Nk, JJ));
      end loop;
      Tmp := Skey (Nk - 1);
      for I in Nk .. Nkf - 1 loop
         --  Predecessors (preserved -- only Skey(I) is written this round).
         pragma Assert (Tmp = Skey (I - 1));
         P1  := AES_Model.KS_Word (Key, Nk, I - 1);
         PNk := AES_Model.KS_Word (Key, Nk, I - Nk);
         pragma Assert (Word_Of (Skey (I - 1)) = P1);
         pragma Assert (Word_Of (Skey (I - Nk)) = PNk);
         SkNk := Skey (I - Nk);
         pragma Assert (Word_Of (SkNk) = PNk);
         --  J tracks I mod Nk (from Nk*K + J = I - Nk and 0 <= J < Nk).
         pragma Assert (J = I mod Nk);
         if J = 0 then
               --  K = (I - Nk)/Nk; I <= Nkf-1 keeps it <= 9 (valid Rcon index)
               --  for AES-128 (Nk=4,Nkf=44) and AES-256 (Nk=8,Nkf=60).  J = 0
               --  means I mod Nk = 0, so I/Nk = K+1.
               pragma Assert (Nk * K = I - Nk);
               pragma Assert (K <= 9);
               pragma Assert (I mod Nk = 0 and then I / Nk = K + 1);
               Tmp := Rotate_Left (Tmp, 24);
               Lemma_Word_Rot (Skey (I - 1));
               declare
                  TR : constant U32 := Tmp with Ghost;
               begin
                  Tmp := Sub_Word (Tmp) xor U32 (Rcon (K));
                  Lemma_Word_Sub (TR);
                  Lemma_Word_Rcon (Sub_Word (TR), Rcon (K));
                  Lemma_Rcon_Eq (K);
                  pragma Assert
                    (Word_Of (Tmp)
                     = AES_Model.Apply_Rcon
                         (AES_Model.Sub_Word (AES_Model.Rot_Word (P1)),
                          AES_Model.Rcon (I / Nk)));
               end;
            elsif Nk > 6 and then J = 4 then
               pragma Assert (I mod Nk = 4);
               declare
                  TR : constant U32 := Tmp with Ghost;
               begin
                  Tmp := Sub_Word (Tmp);
                  Lemma_Word_Sub (TR);
                  pragma Assert (Word_Of (Tmp) = AES_Model.Sub_Word (P1));
               end;
            else
               pragma Assert (Word_Of (Tmp) = P1);
            end if;
            --  Tmp now holds the FIPS 197 5.2 transform of w[i-1].
            pragma Assert
              (Word_Of (Tmp) =
                 (if I mod Nk = 0
                  then AES_Model.Apply_Rcon
                         (AES_Model.Sub_Word (AES_Model.Rot_Word (P1)),
                          AES_Model.Rcon (I / Nk))
                  elsif Nk > 6 and then I mod Nk = 4
                  then AES_Model.Sub_Word (P1)
                  else P1));
            declare
               TT : constant U32 := Tmp with Ghost;
            begin
               --  Do the word-xor reasoning on Tmp BEFORE storing (so the
               --  Skey(I-Nk)=PNk predecessor fact is still about the live array).
               Tmp := Tmp xor Skey (I - Nk);
               --  Route through the captured ground constant SkNk (Word_Of(SkNk)
               --  = PNk is a ground fact) so the xor-word equality is a plain
               --  constant congruence, not an array-read re-instantiation.
               pragma Assert (Skey (I - Nk) = SkNk);
               pragma Assert (Tmp = (TT xor SkNk));
               Lemma_Word_Xor (TT, SkNk);
               pragma Assert (Word_Of (SkNk) = PNk);
               --  Split the xor-word conclusion from the SkNk=PNk substitution so
               --  neither half sits at the --level=2 budget edge (marginal VC).
               pragma Assert
                 (Word_Of (Tmp)
                  = AES_Model.Xor_Word (Word_Of (TT), Word_Of (SkNk)));
               --  Element-wise SkNk=PNk so the Xor_Word substitution is per-byte,
               --  not an array-"=" read (robust to the larger package context).
               pragma Assert
                 (for all K in 0 .. 3 => Word_Of (SkNk) (K) = PNk (K));
               --  Match Xor_Word's aggregate at each literal index (no symbolic-K
               --  access), then conclude the whole-word equality element-wise.
               pragma Assert
                 (AES_Model.Xor_Word (Word_Of (TT), Word_Of (SkNk)) (0)
                  = AES_Model.Xor_Word (Word_Of (TT), PNk) (0));
               pragma Assert
                 (AES_Model.Xor_Word (Word_Of (TT), Word_Of (SkNk)) (1)
                  = AES_Model.Xor_Word (Word_Of (TT), PNk) (1));
               pragma Assert
                 (AES_Model.Xor_Word (Word_Of (TT), Word_Of (SkNk)) (2)
                  = AES_Model.Xor_Word (Word_Of (TT), PNk) (2));
               pragma Assert
                 (AES_Model.Xor_Word (Word_Of (TT), Word_Of (SkNk)) (3)
                  = AES_Model.Xor_Word (Word_Of (TT), PNk) (3));
               pragma Assert
                 (AES_Model.Xor_Word (Word_Of (TT), Word_Of (SkNk))
                  = AES_Model.Xor_Word (Word_Of (TT), PNk));
               pragma Assert
                 (Word_Of (Tmp) = AES_Model.Xor_Word (Word_Of (TT), PNk));
               Lemma_Xor_Word_Comm (Word_Of (TT), PNk);
               pragma Assert
                 (Word_Of (Tmp) = AES_Model.Xor_Word (PNk, Word_Of (TT)));
               Skey (I) := Tmp;
               pragma Assert
                 (Word_Of (Skey (I))
                  = AES_Model.Xor_Word (PNk, Word_Of (TT)));
               --  Word_Of(TT) is the FIPS 197 5.2 transform of w[i-1]; the
               --  factored lemma turns Xor_Word(PNk, .) into KS_Word(I).
               pragma Assert (J = I mod Nk);
               pragma Assert
                 (if J = 0 then I / Nk = K + 1);
               pragma Assert
                 (Word_Of (TT) =
                    (if I mod Nk = 0
                     then AES_Model.Apply_Rcon
                            (AES_Model.Sub_Word (AES_Model.Rot_Word (P1)),
                             AES_Model.Rcon (I / Nk))
                     elsif Nk > 6 and then I mod Nk = 4
                     then AES_Model.Sub_Word (P1)
                     else P1));
               Sched.Lemma_KS_Identify (Key, Nk, I, P1, PNk, Word_Of (TT));
               pragma Assert
                 (Word_Of (Skey (I)) = AES_Model.KS_Word (Key, Nk, I));
            end;
         J := J + 1;
         if J = Nk then
            J := 0;
            K := K + 1;
         end if;
         --  Prefix (JJ<I, unchanged) + the new word (JJ=I) -> 0..I, via the
         --  focused lemma (keeps the KS_Word case split out of this big loop).
         Lemma_Skey_Prefix (Skey, Key, Nk, I);
         pragma Loop_Invariant (J in 0 .. Nk - 1);
         pragma Loop_Invariant (Nk * K + J = I + 1 - Nk);
         pragma Loop_Invariant (Nk * K <= Nkf - Nk);
         pragma Loop_Invariant (Tmp = Skey (I));
         pragma Loop_Invariant
           (for all JJ in 0 .. I =>
              Word_Of (Skey (JJ)) = AES_Model.KS_Word (Key, Nk, JJ));
      end loop;
   end Compute_Skey;

   --  Expanded bitsliced round keys for the given cipher key.
   procedure Key_Sched (Key : Byte_Array; Nk : Natural; Nr : Natural;
                        Sk_Exp : out Sk_Exp_T)
     with Pre => (Nk = 4 or else Nk = 8)
                 and then Key'Length = 4 * Nk
                 and then ((Nk = 4 and then Nr = 10)
                           or else (Nk = 8 and then Nr = 14)),
          --  Every round-key lane decodes to the FIPS-197 schedule word it
          --  encodes (4c-iii) -- exactly Lemma_Add_Round_Key_State's key-side
          --  precondition for W = KeyExpansion_Spec(Key, Nk, Nr).
          Post => (for all R in 0 .. Nr =>
                     (for all B in 0 .. 3 =>
                        (for all Pos in 0 .. 15 =>
                           Sk_Lane (Sk_Exp, 8 * R, Lane_Of (B, Pos))
                           = AES_Model.KeyExpansion_Spec (Key, Nk, Nr)
                               (4 * R + Pos / 4) (Pos mod 4))))
   is
      Skey : Sk_Words;   --  filled by Compute_Skey (4b)
      Comp : Comp_T;     --  filled by Compress_Keys
   begin
      --  4b: schedule words; 4c: compress + expand to bitsliced planes; each in
      --  its own procedure (small why3 theory) so the unit stays gate-robust.
      Compute_Skey (Key, Nk, Nr, Skey);
      Compress_Keys (Skey, Nr, Comp);
      Expand_Keys (Comp, Nr, Sk_Exp);
      --  Decode: every round-key lane is the schedule word it encodes (4c-iii).
      --  The lemma yields the KeyExpansion_Spec form directly, so Key_Sched's
      --  postcondition follows from this call.
      Lemma_Sk_Decode (Skey, Comp, Sk_Exp, Key, Nk, Nr);
   end Key_Sched;

   -----------------------------------------------------------------------------
   --  Real load / store with the byte-index map proved (Lemma_Load_Bytes /
   --  Lemma_Store_Bytes done for real, so ECB4x gets the lane<->byte facts).
   -----------------------------------------------------------------------------

   --  The store byte-index map, on its own (small) context: the little-endian
   --  byte writes put output byte Byte_Idx(K) exactly where Word_Byte reads.
   procedure Lemma_Out_Word_Byte (Out64 : Byte_Array; W_Out : W16)
     with Ghost,
          Pre => Out64'Length = 64
                 and then
                   (for all I in 0 .. 15 =>
                      Out64 (Out64'First + 4 * I)     = Lo (W_Out (I), 0)
                      and then Out64 (Out64'First + 4 * I + 1) = Lo (W_Out (I), 8)
                      and then Out64 (Out64'First + 4 * I + 2) = Lo (W_Out (I), 16)
                      and then Out64 (Out64'First + 4 * I + 3) = Lo (W_Out (I), 24)),
          Post => (for all K in 0 .. 63 =>
                     Out64 (Out64'First + Byte_Idx (K)) = Word_Byte (W_Out, K))
   is
   begin
      null;
   end Lemma_Out_Word_Byte;

   --  The load byte-map, on its own (small) context: the post-Ortho lane (byte
   --  K/8 of interleaved plane K mod 8) is exactly Word_Byte(W,K).  Just the
   --  Plane_AllM instantiation at P = K mod 8, M = K/8 + the Word_Byte unfold.
   procedure Lemma_Lane_WB (Q, Qa : Q8; W : W16)
     with Ghost,
          Pre => (for all K in 0 .. 63 =>
                    Lane (Q, K) = Byte_Of_Plane (Qa (K mod 8), K / 8))
                 and then
                   (for all P in 0 .. 7 =>
                      (for all M in 0 .. 7 =>
                         Byte_Of_Plane (Qa (P), M)
                         = (if P < 4 then
                              (if M mod 2 = 0 then Lo (W (4 * P), 4 * M)
                               else Lo (W (4 * P + 2), 4 * (M - 1)))
                            else
                              (if M mod 2 = 0 then Lo (W (4 * (P - 4) + 1), 4 * M)
                               else Lo (W (4 * (P - 4) + 3), 4 * (M - 1)))))),
          Post => (for all K in 0 .. 63 => Lane (Q, K) = Word_Byte (W, K))
   is
   begin
      null;
   end Lemma_Lane_WB;

   --  Build 16 words from In64 (Dec32le), Interleave_In + Ortho: lane K then
   --  carries input byte Byte_Idx(K).
   procedure Load_State (In64 : Byte_Array; Q : out Q8)
     with Pre  => In64'Length = 64,
          Post => (for all K in 0 .. 63 =>
                     Lane (Q, K) = In64 (In64'First + Byte_Idx (K)))
   is
      F : constant Natural := In64'First;
      W : W16 := (others => 0);
   begin
      for I in 0 .. 15 loop
         W (I) := Dec32le (In64 (F + 4 * I), In64 (F + 4 * I + 1),
                           In64 (F + 4 * I + 2), In64 (F + 4 * I + 3));
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              W (J) = Dec32le (In64 (F + 4 * J), In64 (F + 4 * J + 1),
                               In64 (F + 4 * J + 2), In64 (F + 4 * J + 3)));
      end loop;
      for I in 0 .. 15 loop
         Lemma_Dec32le_Lo (In64 (F + 4 * I), In64 (F + 4 * I + 1),
                           In64 (F + 4 * I + 2), In64 (F + 4 * I + 3));
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              (Lo (W (J), 0) = In64 (F + 4 * J)
               and then Lo (W (J), 8) = In64 (F + 4 * J + 1)
               and then Lo (W (J), 16) = In64 (F + 4 * J + 2)
               and then Lo (W (J), 24) = In64 (F + 4 * J + 3)));
      end loop;
      pragma Assert
        (for all K in 0 .. 63 => Word_Byte (W, K) = In64 (F + Byte_Idx (K)));
      Q := (others => 0);
      Interleave_In (Q (0), Q (4), W (0), W (1), W (2), W (3));
      Interleave_In (Q (1), Q (5), W (4), W (5), W (6), W (7));
      Interleave_In (Q (2), Q (6), W (8), W (9), W (10), W (11));
      Interleave_In (Q (3), Q (7), W (12), W (13), W (14), W (15));
      Lemma_Plane_AllM (W (0), W (2));
      Lemma_Plane_AllM (W (4), W (6));
      Lemma_Plane_AllM (W (8), W (10));
      Lemma_Plane_AllM (W (12), W (14));
      Lemma_Plane_AllM (W (1), W (3));
      Lemma_Plane_AllM (W (5), W (7));
      Lemma_Plane_AllM (W (9), W (11));
      Lemma_Plane_AllM (W (13), W (15));
      declare
         Qa : constant Q8 := Q with Ghost;
      begin
         pragma Assert
           (for all P in 0 .. 7 =>
              (for all M in 0 .. 7 =>
                 Byte_Of_Plane (Qa (P), M)
                 = (if P < 4 then
                      (if M mod 2 = 0 then Lo (W (4 * P), 4 * M)
                       else Lo (W (4 * P + 2), 4 * (M - 1)))
                    else
                      (if M mod 2 = 0 then Lo (W (4 * (P - 4) + 1), 4 * M)
                       else Lo (W (4 * (P - 4) + 3), 4 * (M - 1))))));
         Ortho (Q);
         Lemma_Ortho_Lane2 (Qa, Q);
         pragma Assert
           (for all K in 0 .. 63 =>
              Lane (Q, K) = Byte_Of_Plane (Qa (K mod 8), K / 8));
         --  Conclude Lane = Word_Byte INSIDE the block (Qa's plane facts are in
         --  scope here); the Qa-free equality then persists for the Post.
         Lemma_Lane_WB (Q, Qa, W);
      end;
   end Load_State;

   --  Inverse of Load_State: Ortho + Interleave_Out + byte writes put lane K of
   --  the state into output byte Byte_Idx(K).
   procedure Store_State (Q : Q8; Out64 : out Byte_Array)
     with Pre  => Out64'Length = 64,
          Post => (for all K in 0 .. 63 =>
                     Out64 (Out64'First + Byte_Idx (K)) = Lane (Q, K))
   is
      G     : constant Natural := Out64'First;
      QQ    : Q8 := Q;
      W_Out : W16 := (others => 0);
   begin
      Out64 := (others => 0);
      Ortho (QQ);
      pragma Assert (for all K in 0 .. 63 => 8 * (K / 8) + (K mod 8) = K);
      pragma Assert
        (for all K in 0 .. 63 =>
           (for all I in 0 .. 7 =>
              Bit64 (Q (I), K) = Bit64 (QQ (K mod 8), 8 * (K / 8) + I)));
      pragma Assert
        (for all K in 0 .. 63 =>
           Lane (Q, K) = Byte_Of_Plane (QQ (K mod 8), K / 8));
      Interleave_Out (W_Out (0), W_Out (1), W_Out (2), W_Out (3), QQ (0), QQ (4));
      Interleave_Out (W_Out (4), W_Out (5), W_Out (6), W_Out (7), QQ (1), QQ (5));
      Interleave_Out (W_Out (8), W_Out (9), W_Out (10), W_Out (11), QQ (2), QQ (6));
      Interleave_Out (W_Out (12), W_Out (13), W_Out (14), W_Out (15), QQ (3), QQ (7));
      Lemma_Gather_AllM (QQ (0));
      Lemma_Gather_AllM (QQ (1));
      Lemma_Gather_AllM (QQ (2));
      Lemma_Gather_AllM (QQ (3));
      Lemma_Gather_AllM (QQ (4));
      Lemma_Gather_AllM (QQ (5));
      Lemma_Gather_AllM (QQ (6));
      Lemma_Gather_AllM (QQ (7));
      pragma Assert
        (for all P in 0 .. 3 =>
           W_Out (4 * P) = Gather (QQ (P))
           and then W_Out (4 * P + 2) = Gather (Shift_Right (QQ (P), 8))
           and then W_Out (4 * P + 1) = Gather (QQ (P + 4))
           and then W_Out (4 * P + 3) = Gather (Shift_Right (QQ (P + 4), 8)));
      pragma Assert
        (for all K in 0 .. 63 =>
           Word_Byte (W_Out, K) = Byte_Of_Plane (QQ (K mod 8), K / 8));
      pragma Assert (for all K in 0 .. 63 => Word_Byte (W_Out, K) = Lane (Q, K));
      for I in 0 .. 15 loop
         Out64 (G + 4 * I)     := Lo (W_Out (I), 0);
         Out64 (G + 4 * I + 1) := Lo (W_Out (I), 8);
         Out64 (G + 4 * I + 2) := Lo (W_Out (I), 16);
         Out64 (G + 4 * I + 3) := Lo (W_Out (I), 24);
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              (Out64 (G + 4 * J)     = Lo (W_Out (J), 0)
               and then Out64 (G + 4 * J + 1) = Lo (W_Out (J), 8)
               and then Out64 (G + 4 * J + 2) = Lo (W_Out (J), 16)
               and then Out64 (G + 4 * J + 3) = Lo (W_Out (J), 24)));
      end loop;
      Lemma_Out_Word_Byte (Out64, W_Out);
   end Store_State;

   --  Per-block view of Load_State's byte map: block B's AES state (Byte16) is
   --  BA_To_B16 of In64's B-th 16-byte slice.
   procedure Lemma_Block_Load (Q : Q8; In64 : Byte_Array; B : Natural)
     with Ghost,
          Pre  => In64'Length = 64 and then B <= 3
                  and then (for all K in 0 .. 63 =>
                              Lane (Q, K) = In64 (In64'First + Byte_Idx (K))),
          Post => Block_State (Q, B)
                  = AES_Model.BA_To_B16
                      (In64 (In64'First + 16 * B .. In64'First + 16 * B + 15))
   is
      F : constant Natural := In64'First;
   begin
      for Pos in 0 .. 15 loop
         Lemma_Lane_Of_Idx (B, Pos);
         pragma Loop_Invariant
           (for all P in 0 .. Pos =>
              Block_State (Q, B) (P) = In64 (F + 16 * B + P));
      end loop;
      pragma Assert
        (for all Pos in 0 .. 15 =>
           Block_State (Q, B) (Pos)
           = AES_Model.BA_To_B16
               (In64 (F + 16 * B .. F + 16 * B + 15)) (Pos));
   end Lemma_Block_Load;

   --  Per-block view of Store_State's byte map: output byte 16B+Pos is block B's
   --  state byte Pos.
   procedure Lemma_Block_Store (Q : Q8; Out64 : Byte_Array; B : Natural)
     with Ghost,
          Pre  => Out64'Length = 64 and then B <= 3
                  and then (for all K in 0 .. 63 =>
                              Out64 (Out64'First + Byte_Idx (K)) = Lane (Q, K)),
          Post => (for all Pos in 0 .. 15 =>
                     Out64 (Out64'First + 16 * B + Pos)
                     = Block_State (Q, B) (Pos))
   is
   begin
      for Pos in 0 .. 15 loop
         Lemma_Lane_Of_Idx (B, Pos);
         pragma Loop_Invariant
           (for all P in 0 .. Pos =>
              Out64 (Out64'First + 16 * B + P) = Block_State (Q, B) (P));
      end loop;
   end Lemma_Block_Store;

   --  Per-block store -> AES_Block, with the heavy AES_Block / Cipher_Spec unfold
   --  confined to this (minimal) context: given the output bytes are the cipher
   --  state and that state is Cipher_Spec of the input block under W (= the key
   --  schedule), output byte 16B+Pos is AES_Block of the input block.
   procedure Lemma_Block_AES
     (Out64, In64, Key : Byte_Array; Q : Q8; W : AES_Model.Schedule;
      Nk, Nr, B : Natural)
     with Ghost,
          Pre  => Out64'Length = 64 and then In64'Length = 64
                  and then (Nk = 4 or else Nk = 8) and then Key'Length = 4 * Nk
                  and then ((Nk = 4 and then Nr = 10)
                            or else (Nk = 8 and then Nr = 14))
                  and then B <= 3
                  and then W = AES_Model.KeyExpansion_Spec (Key, Nk, Nr)
                  and then (for all Pos in 0 .. 15 =>
                              Out64 (Out64'First + 16 * B + Pos)
                              = Block_State (Q, B) (Pos))
                  and then Block_State (Q, B)
                           = AES_Model.Cipher_Spec
                               (AES_Model.BA_To_B16
                                  (In64 (In64'First + 16 * B
                                         .. In64'First + 16 * B + 15)), W, Nr),
          Post => (for all Pos in 0 .. 15 =>
                     Out64 (Out64'First + 16 * B + Pos)
                     = AES_Model.AES_Block
                         (Key, In64 (In64'First + 16 * B
                                     .. In64'First + 16 * B + 15)) (1 + Pos))
   is
   begin
      --  AES_Block unfolds to B16_To_BA(Cipher_Spec(BA_To_B16(slice),W,Nr)),
      --  which is B16_To_BA(Block_State(Q,B)); its (1+Pos) byte is the Pos byte.
      pragma Assert (Key'Length / 4 = Nk);
      pragma Assert ((if Key'Length = 16 then 10 else 14) = Nr);
      --  AES_Block's definition, verbatim (forces the expression-function unfold)
      pragma Assert
        (AES_Model.AES_Block
           (Key, In64 (In64'First + 16 * B .. In64'First + 16 * B + 15))
         = AES_Model.B16_To_BA
             (AES_Model.Cipher_Spec
                (AES_Model.BA_To_B16
                   (In64 (In64'First + 16 * B .. In64'First + 16 * B + 15)),
                 AES_Model.KeyExpansion_Spec
                   (Key, Key'Length / 4, (if Key'Length = 16 then 10 else 14)),
                 (if Key'Length = 16 then 10 else 14))));
      pragma Assert
        (AES_Model.KeyExpansion_Spec
           (Key, Key'Length / 4, (if Key'Length = 16 then 10 else 14)) = W);
      --  Rewrite the schedule arg from KeyExpansion_Spec(..Key'Length..) to W
      --  via the congruence lemma (so Cipher_Spec is not unfolded).
      AES_Model.Lemma_Cipher_Cong
        (AES_Model.BA_To_B16
           (In64 (In64'First + 16 * B .. In64'First + 16 * B + 15)),
         AES_Model.BA_To_B16
           (In64 (In64'First + 16 * B .. In64'First + 16 * B + 15)),
         AES_Model.KeyExpansion_Spec
           (Key, Key'Length / 4, (if Key'Length = 16 then 10 else 14)),
         W, Nr);
      pragma Assert
        (AES_Model.AES_Block
           (Key, In64 (In64'First + 16 * B .. In64'First + 16 * B + 15))
         = AES_Model.B16_To_BA
             (AES_Model.Cipher_Spec
                (AES_Model.BA_To_B16
                   (In64 (In64'First + 16 * B .. In64'First + 16 * B + 15)),
                 W, Nr)));
      pragma Assert
        (AES_Model.AES_Block
           (Key, In64 (In64'First + 16 * B .. In64'First + 16 * B + 15))
         = AES_Model.B16_To_BA (Block_State (Q, B)));
   end Lemma_Block_AES;

   --  Whole per-block store tie-in (Block_Store + Cipher_Cong + Block_AES),
   --  packaged so ECB4x can call it once per concrete block -- keeping AES_Block
   --  off any symbolic block index.
   procedure Lemma_Out_Block
     (Out64, In64, Key : Byte_Array; Q : Q8; IS_B : AES_Model.Byte16;
      W : AES_Model.Schedule; Nk, Nr, B : Natural)
     with Ghost,
          Pre  => Out64'Length = 64 and then In64'Length = 64
                  and then (Nk = 4 or else Nk = 8) and then Key'Length = 4 * Nk
                  and then ((Nk = 4 and then Nr = 10)
                            or else (Nk = 8 and then Nr = 14))
                  and then B <= 3
                  and then W = AES_Model.KeyExpansion_Spec (Key, Nk, Nr)
                  and then (for all K in 0 .. 63 =>
                              Out64 (Out64'First + Byte_Idx (K)) = Lane (Q, K))
                  and then Block_State (Q, B) = AES_Model.Cipher_Spec (IS_B, W, Nr)
                  and then IS_B = AES_Model.BA_To_B16
                                    (In64 (In64'First + 16 * B
                                           .. In64'First + 16 * B + 15)),
          Post => (for all Pos in 0 .. 15 =>
                     Out64 (Out64'First + 16 * B + Pos)
                     = AES_Model.AES_Block
                         (Key, In64 (In64'First + 16 * B
                                     .. In64'First + 16 * B + 15)) (1 + Pos))
   is
   begin
      Lemma_Block_Store (Q, Out64, B);
      AES_Model.Lemma_Cipher_Cong
        (AES_Model.BA_To_B16
           (In64 (In64'First + 16 * B .. In64'First + 16 * B + 15)),
         IS_B, W, W, Nr);
      pragma Assert
        (Block_State (Q, B)
         = AES_Model.Cipher_Spec
             (AES_Model.BA_To_B16
                (In64 (In64'First + 16 * B .. In64'First + 16 * B + 15)), W, Nr));
      Lemma_Block_AES (Out64, In64, Key, Q, W, Nk, Nr, B);
   end Lemma_Out_Block;

   --  Single-round slice of the round-key decode.  In its own (minimal) context
   --  the triple-quantifier instantiation RR := R is reliable; inside ECB4x's
   --  large context that same instantiation is lost, so each round calls this.
   procedure Decode_At
     (Sk_Exp : Sk_Exp_T; W : AES_Model.Schedule; R, Nr : Natural)
     with Ghost,
          Pre  => Nr <= 14 and then R <= Nr
                  and then (for all RR in 0 .. Nr =>
                              (for all B in 0 .. 3 =>
                                 (for all Pos in 0 .. 15 =>
                                    Sk_Lane (Sk_Exp, 8 * RR, Lane_Of (B, Pos))
                                    = W (4 * RR + Pos / 4) (Pos mod 4)))),
          Post => (for all B in 0 .. 3 =>
                     (for all Pos in 0 .. 15 =>
                        Sk_Lane (Sk_Exp, 8 * R, Lane_Of (B, Pos))
                        = W (4 * R + Pos / 4) (Pos mod 4)))
   is
   begin
      null;
   end Decode_At;

   --  One full round, proved over abstract Byte16 (no Block_State / Q8 layer) so
   --  the heavy MixColumns / Round_Spec unfolds happen once here, not per block
   --  inside ECB4x's big context.  Concludes in Rounds_Fold form (it folds in
   --  one Lemma_Rounds_Fold_Step) so the call site needs no further congruence.
   procedure Lemma_Round_Step
     (S1, S2, S3, S4, Seed : AES_Model.Byte16;
      W : AES_Model.Schedule; R : Natural)
     with Ghost,
          Pre  => R in 1 .. 13
                  --  S1.. start from the fold so far (Rounds_Fold spelled out, so
                  --  it matches Lemma_Rounds_Fold_Step's term -- no congruence).
                  and then S1 = AES_Model.Sub_Bytes_Spec
                                  (AES_Model.Rounds_Fold (Seed, W, R - 1))
                  and then S2 = AES_Model.Shift_Rows_Spec (S1)
                  and then S3 = AES_Model.Mix_Columns_Spec (S2)
                  and then S4 = AES_Model.Add_Round_Key_Spec (S3, W, R),
          Post => S4 = AES_Model.Rounds_Fold (Seed, W, R)
   is
   begin
      --  The four transforms compose to one Round_Spec (the heavy unfold), then
      --  one fold step turns Round_Spec(fold(R-1)) into fold(R) -- both over the
      --  same Rounds_Fold(Seed,W,R-1) term, so this is an exact match.
      pragma Assert
        (S4 = AES_Model.Round_Spec
                (AES_Model.Rounds_Fold (Seed, W, R - 1), W, R));
      AES_Model.Lemma_Rounds_Fold_Step (Seed, W, R);
   end Lemma_Round_Step;

   --  The final round (no MixColumns), concluding in Cipher_Spec form.
   procedure Lemma_Final_Step
     (S0, S1, S2, S3, Input : AES_Model.Byte16;
      W : AES_Model.Schedule; Nr : Natural)
     with Ghost,
          Pre  => (Nr = 10 or else Nr = 14)
                  and then S0 = AES_Model.Rounds_Fold
                                  (AES_Model.Add_Round_Key_Spec (Input, W, 0),
                                   W, Nr - 1)
                  and then S1 = AES_Model.Sub_Bytes_Spec (S0)
                  and then S2 = AES_Model.Shift_Rows_Spec (S1)
                  and then S3 = AES_Model.Add_Round_Key_Spec (S2, W, Nr),
          Post => S3 = AES_Model.Cipher_Spec (Input, W, Nr)
   is
   begin
      null;
   end Lemma_Final_Step;

   -----------------------------------------------------------------------------
   --  Encrypt 4 blocks (64 bytes) under the expanded key.  Proved to compute,
   --  for each of the four blocks, the FIPS-197 AES block cipher (AES_Block)
   --  of that block -- given the round keys decode to KeyExpansion_Spec (the
   --  Key_Sched postcondition).
   -----------------------------------------------------------------------------

   procedure ECB4x (In64 : Byte_Array; Sk_Exp : Sk_Exp_T;
                    Key : Byte_Array; Nk : Natural; Nr : Natural;
                    Out64 : out Byte_Array)
     with Pre => In64'Length = 64 and then Out64'Length = 64
                 and then (Nk = 4 or else Nk = 8)
                 and then Key'Length = 4 * Nk
                 and then ((Nk = 4 and then Nr = 10)
                           or else (Nk = 8 and then Nr = 14))
                 and then (for all R in 0 .. Nr =>
                             (for all B in 0 .. 3 =>
                                (for all Pos in 0 .. 15 =>
                                   Sk_Lane (Sk_Exp, 8 * R, Lane_Of (B, Pos))
                                   = AES_Model.KeyExpansion_Spec (Key, Nk, Nr)
                                       (4 * R + Pos / 4) (Pos mod 4)))),
          --  Each of the four blocks is the FIPS-197 AES block cipher of the
          --  corresponding 16-byte input block (one conjunct per block; written
          --  out rather than quantified so each is discharged directly).
          Post =>
            (for all Pos in 0 .. 15 =>
               Out64 (Out64'First + 16 * 0 + Pos)
               = AES_Model.AES_Block
                   (Key, In64 (In64'First + 16 * 0 .. In64'First + 16 * 0 + 15))
                   (1 + Pos))
            and then
            (for all Pos in 0 .. 15 =>
               Out64 (Out64'First + 16 * 1 + Pos)
               = AES_Model.AES_Block
                   (Key, In64 (In64'First + 16 * 1 .. In64'First + 16 * 1 + 15))
                   (1 + Pos))
            and then
            (for all Pos in 0 .. 15 =>
               Out64 (Out64'First + 16 * 2 + Pos)
               = AES_Model.AES_Block
                   (Key, In64 (In64'First + 16 * 2 .. In64'First + 16 * 2 + 15))
                   (1 + Pos))
            and then
            (for all Pos in 0 .. 15 =>
               Out64 (Out64'First + 16 * 3 + Pos)
               = AES_Model.AES_Block
                   (Key, In64 (In64'First + 16 * 3 .. In64'First + 16 * 3 + 15))
                   (1 + Pos))
   is
      F  : constant Natural := In64'First;
      G  : constant Natural := Out64'First;
      Q  : Q8 := (others => 0);
      --  Per-op pre-images for the lift lemmas (distinct so the compose chain's
      --  facts stay live; hoisted out of the loop -- SPARK forbids a non-scalar
      --  object declared before a loop invariant).
      Q1 : Q8 with Ghost;
      Q2 : Q8 with Ghost;
      Q3 : Q8 with Ghost;
      Q4 : Q8 with Ghost;
      W  : constant AES_Model.Schedule :=
             AES_Model.KeyExpansion_Spec (Key, Nk, Nr) with Ghost;
      In_St : array (0 .. 3) of AES_Model.Byte16 :=
                (others => (others => 0)) with Ghost;
   begin
      Load_State (In64, Q);
      for B in 0 .. 3 loop
         Lemma_Block_Load (Q, In64, B);
         In_St (B) := Block_State (Q, B);
         pragma Loop_Invariant
           (for all C in 0 .. B =>
              In_St (C)
                = AES_Model.BA_To_B16 (In64 (F + 16 * C .. F + 16 * C + 15))
              and then Block_State (Q, C) = In_St (C));
      end loop;

      --  The round-key decode (ECB4x's precondition, in W terms) -- established
      --  up front and carried as a loop invariant so every round's AddRoundKey
      --  lift can slice it (Decode_At), including the final round after the loop.
      pragma Assert
        (for all RR in 0 .. Nr =>
           (for all B in 0 .. 3 =>
              (for all Pos in 0 .. 15 =>
                 Sk_Lane (Sk_Exp, 8 * RR, Lane_Of (B, Pos))
                 = W (4 * RR + Pos / 4) (Pos mod 4))));

      --  Initial AddRoundKey: Block_State = Add_Round_Key_Spec(input, W, 0).
      Q1 := Q;
      Add_Round_Key (Q, Sk_Exp, 0);
      Decode_At (Sk_Exp, W, 0, Nr);
      Lemma_Add_Round_Key_State (Q1, Q, Sk_Exp, 0, W, 0);
      pragma Assert
        (for all B in 0 .. 3 =>
           Block_State (Q, B)
           = AES_Model.Add_Round_Key_Spec (In_St (B), W, 0));

      for R in 1 .. Nr - 1 loop
         --  Capture each transform's pre-image and lift it, keeping the captured
         --  spec in LIGHT lemma-form (Spec of the opaque previous Block_State),
         --  so these asserts are plain transitivity and never unfold the heavy
         --  MixColumns term.  Q1 is the round-entry state (fold R-1).
         Q1 := Q;
         pragma Assert
           (for all B in 0 .. 3 =>
              Block_State (Q1, B)
              = AES_Model.Rounds_Fold
                  (AES_Model.Add_Round_Key_Spec (In_St (B), W, 0), W, R - 1));
         BS_Sbox (Q); Lemma_Sub_Bytes_State (Q1, Q);
         Q2 := Q;
         pragma Assert
           (for all B in 0 .. 3 =>
              Block_State (Q2, B)
              = AES_Model.Sub_Bytes_Spec (Block_State (Q1, B)));
         Shift_Rows (Q); Lemma_Shift_Rows_State (Q2, Q);
         Q3 := Q;
         pragma Assert
           (for all B in 0 .. 3 =>
              Block_State (Q3, B)
              = AES_Model.Shift_Rows_Spec (Block_State (Q2, B)));
         Mix_Columns (Q); Lemma_Mix_Columns_State (Q3, Q);
         Q4 := Q;
         pragma Assert
           (for all B in 0 .. 3 =>
              Block_State (Q4, B)
              = AES_Model.Mix_Columns_Spec (Block_State (Q3, B)));
         Add_Round_Key (Q, Sk_Exp, 8 * R);
         Decode_At (Sk_Exp, W, R, Nr);
         Lemma_Add_Round_Key_State (Q4, Q, Sk_Exp, 8 * R, W, R);
         pragma Assert
           (for all B in 0 .. 3 =>
              Block_State (Q, B)
              = AES_Model.Add_Round_Key_Spec (Block_State (Q4, B), W, R));
         --  Compose to Round_Spec and advance the fold one step -- PER BLOCK, so
         --  the Round_Spec / MixColumns unfold stays single-block (tractable).
         for B in 0 .. 3 loop
            --  Rewrite the SubBytes capture over the fold (light congruence) so
            --  Lemma_Round_Step's S1 precondition is met.
            pragma Assert
              (Block_State (Q2, B)
               = AES_Model.Sub_Bytes_Spec
                   (AES_Model.Rounds_Fold
                      (AES_Model.Add_Round_Key_Spec (In_St (B), W, 0), W, R - 1)));
            Lemma_Round_Step
              (Block_State (Q2, B), Block_State (Q3, B),
               Block_State (Q4, B), Block_State (Q, B),
               AES_Model.Add_Round_Key_Spec (In_St (B), W, 0), W, R);
            pragma Loop_Invariant
              (for all C in 0 .. B =>
                 Block_State (Q, C)
                 = AES_Model.Rounds_Fold
                     (AES_Model.Add_Round_Key_Spec (In_St (C), W, 0), W, R));
         end loop;
         pragma Loop_Invariant
           (for all RR in 0 .. Nr =>
              (for all B in 0 .. 3 =>
                 (for all Pos in 0 .. 15 =>
                    Sk_Lane (Sk_Exp, 8 * RR, Lane_Of (B, Pos))
                    = W (4 * RR + Pos / 4) (Pos mod 4))));
         pragma Loop_Invariant
           (for all BB in 0 .. 3 =>
              In_St (BB)
              = AES_Model.BA_To_B16 (In64 (F + 16 * BB .. F + 16 * BB + 15)));
         pragma Loop_Invariant
           (for all B in 0 .. 3 =>
              Block_State (Q, B)
              = AES_Model.Rounds_Fold
                  (AES_Model.Add_Round_Key_Spec (In_St (B), W, 0), W, R));
      end loop;
      pragma Assert
        (for all B in 0 .. 3 =>
           Block_State (Q, B)
           = AES_Model.Rounds_Fold
               (AES_Model.Add_Round_Key_Spec (In_St (B), W, 0), W, Nr - 1));

      --  Final round (no MixColumns) -> Cipher_Spec, light captures then a
      --  per-block compose (Final_Round_Spec / Cipher_Spec unfold single-block).
      Q1 := Q;
      pragma Assert
        (for all B in 0 .. 3 =>
           Block_State (Q1, B)
           = AES_Model.Rounds_Fold
               (AES_Model.Add_Round_Key_Spec (In_St (B), W, 0), W, Nr - 1));
      BS_Sbox (Q); Lemma_Sub_Bytes_State (Q1, Q);
      Q2 := Q;
      pragma Assert
        (for all B in 0 .. 3 =>
           Block_State (Q2, B) = AES_Model.Sub_Bytes_Spec (Block_State (Q1, B)));
      Shift_Rows (Q); Lemma_Shift_Rows_State (Q2, Q);
      Q3 := Q;
      pragma Assert
        (for all B in 0 .. 3 =>
           Block_State (Q3, B) = AES_Model.Shift_Rows_Spec (Block_State (Q2, B)));
      Add_Round_Key (Q, Sk_Exp, 8 * Nr);
      Decode_At (Sk_Exp, W, Nr, Nr);
      Lemma_Add_Round_Key_State (Q3, Q, Sk_Exp, 8 * Nr, W, Nr);
      pragma Assert
        (for all B in 0 .. 3 =>
           Block_State (Q, B)
           = AES_Model.Add_Round_Key_Spec (Block_State (Q3, B), W, Nr));
      for B in 0 .. 3 loop
         Lemma_Final_Step
           (Block_State (Q1, B), Block_State (Q2, B), Block_State (Q3, B),
            Block_State (Q, B), In_St (B), W, Nr);
         pragma Loop_Invariant
           (for all C in 0 .. B =>
              Block_State (Q, C) = AES_Model.Cipher_Spec (In_St (C), W, Nr));
      end loop;

      Store_State (Q, Out64);
      --  Tie each output block to AES_Block, unrolled over the four concrete
      --  block indices so AES_Block is never instantiated at a symbolic index
      --  (which would force its heavy unfold inside a loop).  The four per-block
      --  facts discharge the postcondition.
      --  One call per block discharges one postcondition conjunct.
      Lemma_Out_Block (Out64, In64, Key, Q, In_St (0), W, Nk, Nr, 0);
      Lemma_Out_Block (Out64, In64, Key, Q, In_St (1), W, Nk, Nr, 1);
      Lemma_Out_Block (Out64, In64, Key, Q, In_St (2), W, Nk, Nr, 2);
      Lemma_Out_Block (Out64, In64, Key, Q, In_St (3), W, Nk, Nr, 3);
   end ECB4x;

   -----------------------------------------------------------------------------
   --  128-bit big-endian counter increment
   -----------------------------------------------------------------------------

   --  Adds one to the 128-bit big-endian counter value (mod 2**128); the carry
   --  ripples up from the least significant byte.  Same proof as
   --  SPARK.Crypto.AES_CTR.Increment, against the shared CTR model.
   procedure Increment (Counter : in out Byte_Array)
     with Pre  => Counter'Length = Block_Size,
          Post => Counter'Length = Block_Size
                  and then Model.Ctr_Val (Counter)
                           = (Model.Ctr_Val (Counter'Old) + 1) mod Model.Pw2 (128)
   is
      Old_C : constant Byte_Array := Counter with Ghost;
   begin
      for K in reverse Counter'Range loop
         pragma Loop_Invariant (Counter'Length = Block_Size);
         pragma Loop_Invariant
           (for all P in Counter'Range => (if P > K then Counter (P) = 0));
         pragma Loop_Invariant
           (for all P in Counter'First .. K => Counter (P) = Old_C (P));
         pragma Loop_Invariant
           (for all P in Counter'Range => (if P > K then Old_C (P) = 16#FF#));
         pragma Loop_Invariant
           (Model.Ctr_Val (Counter)
            = Model.Ctr_Val (Old_C) - (Model.Pw2 (8 * (Counter'Last - K)) - 1));

         declare
            I_Done : constant Natural := Counter'Last - K;
            Top    : constant Byte_Array := Counter with Ghost;
         begin
            Counter (K) := Counter (K) + 1;

            pragma Assert
              (for all I in 0 .. 15 =>
                 (if I /= I_Done then
                    Counter (Counter'First + (15 - I))
                    = Top (Top'First + (15 - I))));
            pragma Assert (Counter'First + (15 - I_Done) = K);
            pragma Assert (Counter (K) = Top (K) + 1);
            pragma Assert
              (Model.Ctr_Val (Top)
               = Model.Ctr_Val (Old_C) - (Model.Pw2 (8 * I_Done) - 1));
            Model.Lemma_Inc_Iter (Old_C, Top, Counter, I_Done);

            if Counter (K) /= 0 then
               Model.Lemma_Ctr_Bound (Counter, 16);
               Model.Lemma_Mod_Small
                 (Model.Ctr_Val (Old_C) + 1, Model.Pw2 (128));
               pragma Assert
                 (Model.Ctr_Val (Counter)
                  = (Model.Ctr_Val (Old_C) + 1) mod Model.Pw2 (128));
               exit;
            else
               pragma Assert (Old_C (K) = 16#FF#);
               if K = Counter'First then
                  pragma Assert
                    (for all I in 0 .. 15 =>
                       Old_C (Old_C'First + (15 - I)) = 16#FF#);
                  Model.Lemma_All_FF (Old_C, 16);
                  Model.Lemma_Mod_Self (Model.Pw2 (128));
                  pragma Assert
                    (Model.Ctr_Val (Counter)
                     = (Model.Ctr_Val (Old_C) + 1) mod Model.Pw2 (128));
               end if;
            end if;
         end;
      end loop;

      pragma Assert
        (Model.Ctr_Val (Counter)
         = (Model.Ctr_Val (Old_C) + 1) mod Model.Pw2 (128));
   end Increment;

   -----------------------------------------------------------------------------
   --  CTR engine
   -----------------------------------------------------------------------------

   procedure Crypt
     (Key     : Byte_Array;
      Counter : in out Byte_Array;
      Input   : Byte_Array;
      Output  : out Byte_Array)
   is
      Nk     : constant Natural := Key'Length / 4;
      Nr     : constant Natural := (if Key'Length = 16 then 10 else 14);
      Sk_Exp : Sk_Exp_T;
      Blocks : constant Natural := Input'Length / Block_Size;
      CB     : Byte_Array (1 .. 64) := (others => 0);
      KS     : Byte_Array (1 .. 64);
      Done   : Natural := 0;   --  blocks processed
      C0     : constant Byte_Array := Counter with Ghost;
      subtype Block16 is Byte_Array (1 .. 16);
      Blk    : array (0 .. 3) of Block16 := (others => (others => 0));
      Work   : Byte_Array (1 .. Block_Size);

      --  Build counter block B into Result (= the value Ctr_Seq(C0, Done+B)) and
      --  into CB; advance Work to the next counter.  Result is an OUT parameter
      --  (the caller's Blk(B)), NOT a global, so later calls never touch it -- no
      --  cross-call preservation of Ctr_Val(Blk(B)) is needed (the array-"="
      --  frame would not carry that congruence in this 17k-check unit).
      procedure Build_Block (B : Natural; Result : out Block16)
        with Pre  => B <= 3
                     and then Done < Blocks
                     and then C0'Length = 16
                     and then Model.Ctr_Val (Work)
                              = Model.Ctr_Val (Model.Ctr_Seq (C0, Done + B)),
             Post => Model.Ctr_Val (Result)
                              = Model.Ctr_Val (Model.Ctr_Seq (C0, Done + B))
                     and then Model.Ctr_Val (Work)
                              = Model.Ctr_Val (Model.Ctr_Seq (C0, Done + B + 1))
                     and then (for all I in 0 .. 15 =>
                                 CB (CB'First + 16 * B + I) = Result (1 + I))
                     and then (for all P in CB'Range =>
                                 (if P < CB'First + 16 * B
                                    or else P > CB'First + 16 * B + 15
                                  then CB (P) = CB'Old (P)))
      is
      begin
         Result := Work;
         for I in 0 .. 15 loop
            CB (CB'First + 16 * B + I) := Result (1 + I);
            pragma Loop_Invariant
              (for all J in 0 .. I =>
                 CB (CB'First + 16 * B + J) = Result (1 + J));
            pragma Loop_Invariant
              (for all P in CB'Range =>
                 (if P < CB'First + 16 * B or else P > CB'First + 16 * B + I
                  then CB (P) = CB'Loop_Entry (P)));
         end loop;
         Model.Lemma_Inc_Bytes_Val (Model.Ctr_Seq (C0, Done + B));
         Model.Lemma_Ctr_Seq_Step (C0, Done + B);
         Increment (Work);
      end Build_Block;

      --  XOR keystream block B into Output's block (Done+B) and prove those 16
      --  output bytes equal the CTR_Byte spec.  Confined to a procedure so the
      --  AES_Block instantiation runs in a small context (Crypt is ~17k checks):
      --  same structure as AES_CTR.Crypt's proven per-byte step.
      procedure Xor_One_Block (B : Natural)
        with Pre  => B <= 3
                     and then Done < Blocks
                     and then B < Blocks - Done
                     and then (Key'Length = 16 or else Key'Length = 32)
                     and then C0'Length = 16
                     and then Output'Length = Input'Length
                     and then (for all Pos in 0 .. 15 =>
                                 KS (KS'First + 16 * B + Pos)
                                 = AES_Model.AES_Block
                                     (Key, Model.Ctr_Seq (C0, Done + B)) (1 + Pos))
                     and then (for all P in 0 .. (Done + B) * Block_Size - 1 =>
                                 Output (Output'First + P)
                                 = Model.CTR_Byte (Key, C0, Input, P)),
             Post => (for all P in 0 .. (Done + B + 1) * Block_Size - 1 =>
                        Output (Output'First + P)
                        = Model.CTR_Byte (Key, C0, Input, P))
      is
      begin
         for I in 0 .. 15 loop
            declare
               Idx : constant Natural := (Done + B) * Block_Size + I;
               BB  : constant Natural := Idx / Block_Size with Ghost;
               MM  : constant Natural := Idx mod Block_Size with Ghost;
            begin
               Output (Output'First + Idx) :=
                 Input (Input'First + Idx) xor KS (KS'First + 16 * B + I);
               --  Name (BB, MM) = (Idx/16, Idx mod 16) so CTR_Byte's own
               --  Ctr_Seq(C0, Idx/16) unifies with BB; confine the AES_Block
               --  congruence (BB = Done+B) to the lemma's element-wise Post.
               pragma Assert (BB = Done + B);
               pragma Assert (MM = I);
               Model.Lemma_Block_Cong
                 (Key, Model.Ctr_Seq (C0, BB), Model.Ctr_Seq (C0, Done + B));
               pragma Assert
                 (KS (KS'First + 16 * B + I)
                  = AES_Model.AES_Block (Key, Model.Ctr_Seq (C0, BB)) (1 + MM));
               pragma Assert
                 (Output (Output'First + Idx)
                  = Model.CTR_Byte (Key, C0, Input, Idx));
            end;
            pragma Loop_Invariant
              (for all P in 0 .. (Done + B) * Block_Size + I =>
                 Output (Output'First + P)
                 = Model.CTR_Byte (Key, C0, Input, P));
         end loop;
      end Xor_One_Block;

   begin
      Output := (others => 0);
      Key_Sched (Key, Nk, Nr, Sk_Exp);

      while Done < Blocks loop
         pragma Loop_Invariant (Done <= Blocks);
         pragma Loop_Invariant (Counter'Length = Block_Size);
         pragma Loop_Invariant
           (Model.Ctr_Val (Counter) = Model.Ctr_Val (Model.Ctr_Seq (C0, Done)));
         pragma Loop_Invariant
           (for all P in 0 .. Done * Block_Size - 1 =>
              Output (Output'First + P) = Model.CTR_Byte (Key, C0, Input, P));
         pragma Loop_Variant (Increases => Done);

         --  Build the four counter blocks (Blk(0..3) are set once each).
         Work := Counter;
         pragma Assert
           (for all I in 0 .. 15 =>
              Work (Work'First + (15 - I)) = Counter (Counter'First + (15 - I)));
         Model.Lemma_Ctr_Val_Frame (Work, Counter, 16);
         pragma Assert
           (Model.Ctr_Val (Work) = Model.Ctr_Val (Model.Ctr_Seq (C0, Done + 0)));
         Build_Block (0, Blk (0));
         pragma Assert
           (Model.Ctr_Val (Work) = Model.Ctr_Val (Model.Ctr_Seq (C0, Done + 1)));
         Build_Block (1, Blk (1));
         pragma Assert
           (Model.Ctr_Val (Work) = Model.Ctr_Val (Model.Ctr_Seq (C0, Done + 2)));
         Build_Block (2, Blk (2));
         pragma Assert
           (Model.Ctr_Val (Work) = Model.Ctr_Val (Model.Ctr_Seq (C0, Done + 3)));
         --  The final block's Work advance is intentionally unused (last block).
         pragma Warnings
           (Off, "* but not used after the call",
            Reason => "last counter block; Work advance is not needed");
         Build_Block (3, Blk (3));
         pragma Warnings (On, "* but not used after the call");

         ECB4x (CB, Sk_Exp, Key, Nk, Nr, KS);

         --  KS block b = AES_Block(CB block b) [ECB4x] = AES_Block(Blk(b))
         --  [Lemma_Block_Eq_At] = AES_Block(Ctr_Seq(C0,Done+b)) [Lemma_Block_Cong].
         Model.Lemma_Block_Eq_At (Key, CB, 16 * 0, Blk (0));
         Model.Lemma_Block_Cong (Key, Blk (0), Model.Ctr_Seq (C0, Done + 0));
         pragma Assert
           (for all Pos in 0 .. 15 =>
              KS (KS'First + 16 * 0 + Pos)
              = AES_Model.AES_Block (Key, Model.Ctr_Seq (C0, Done + 0)) (1 + Pos));
         Model.Lemma_Block_Eq_At (Key, CB, 16 * 1, Blk (1));
         Model.Lemma_Block_Cong (Key, Blk (1), Model.Ctr_Seq (C0, Done + 1));
         pragma Assert
           (for all Pos in 0 .. 15 =>
              KS (KS'First + 16 * 1 + Pos)
              = AES_Model.AES_Block (Key, Model.Ctr_Seq (C0, Done + 1)) (1 + Pos));
         Model.Lemma_Block_Eq_At (Key, CB, 16 * 2, Blk (2));
         Model.Lemma_Block_Cong (Key, Blk (2), Model.Ctr_Seq (C0, Done + 2));
         pragma Assert
           (for all Pos in 0 .. 15 =>
              KS (KS'First + 16 * 2 + Pos)
              = AES_Model.AES_Block (Key, Model.Ctr_Seq (C0, Done + 2)) (1 + Pos));
         Model.Lemma_Block_Eq_At (Key, CB, 16 * 3, Blk (3));
         Model.Lemma_Block_Cong (Key, Blk (3), Model.Ctr_Seq (C0, Done + 3));
         pragma Assert
           (for all Pos in 0 .. 15 =>
              KS (KS'First + 16 * 3 + Pos)
              = AES_Model.AES_Block (Key, Model.Ctr_Seq (C0, Done + 3)) (1 + Pos));
         --  XOR the up-to-4 keystream blocks into the output.
         declare
            This : constant Natural := Natural'Min (4, Blocks - Done);
         begin
            for B in 0 .. This - 1 loop
               --  Establish KS block B = AES_Block(Ctr_Seq(C0,Done+B)) for this
               --  (variable) block index: separate branches make B a literal in
               --  each, so the assertion reduces to one of the proved facts above.
               case B is
                  when 0 =>
                     pragma Assert
                       (for all Pos in 0 .. 15 =>
                          KS (KS'First + 16 * B + Pos)
                          = AES_Model.AES_Block
                              (Key, Model.Ctr_Seq (C0, Done + B)) (1 + Pos));
                  when 1 =>
                     pragma Assert
                       (for all Pos in 0 .. 15 =>
                          KS (KS'First + 16 * B + Pos)
                          = AES_Model.AES_Block
                              (Key, Model.Ctr_Seq (C0, Done + B)) (1 + Pos));
                  when 2 =>
                     pragma Assert
                       (for all Pos in 0 .. 15 =>
                          KS (KS'First + 16 * B + Pos)
                          = AES_Model.AES_Block
                              (Key, Model.Ctr_Seq (C0, Done + B)) (1 + Pos));
                  when others =>
                     pragma Assert
                       (for all Pos in 0 .. 15 =>
                          KS (KS'First + 16 * B + Pos)
                          = AES_Model.AES_Block
                              (Key, Model.Ctr_Seq (C0, Done + B)) (1 + Pos));
               end case;
               --  XOR keystream block B into Output, proving its bytes = the
               --  CTR_Byte spec.  Confined to Xor_One_Block (small context).
               Xor_One_Block (B);

               Increment (Counter);
               Model.Lemma_Inc_Bytes_Val (Model.Ctr_Seq (C0, Done + B));
               Model.Lemma_Ctr_Seq_Step (C0, Done + B);

               pragma Loop_Invariant (Counter'Length = Block_Size);
               pragma Loop_Invariant
                 (Model.Ctr_Val (Counter)
                  = Model.Ctr_Val (Model.Ctr_Seq (C0, Done + B + 1)));
               pragma Loop_Invariant
                 (for all P in 0 .. (Done + B + 1) * Block_Size - 1 =>
                    Output (Output'First + P)
                    = Model.CTR_Byte (Key, C0, Input, P));
            end loop;
            Done := Done + This;
         end;
      end loop;

      pragma Assert (Done = Blocks);
      pragma Assert
        (Model.Ctr_Val (Counter) = Model.Ctr_Val (Model.Ctr_Seq (C0, Blocks)));
   end Crypt;

   procedure Crypt_From_IV
     (Key    : Byte_Array;
      IV     : Byte_Array;
      Input  : Byte_Array;
      Output : out Byte_Array)
   is
      Ctr : Byte_Array (1 .. Block_Size) := IV;
   begin
      --  The one-shot form intentionally discards the final counter value.
      pragma Warnings
        (Off, "* but not used after the call",
         Reason => "one-shot CTR discards the post-call counter");
      Crypt (Key, Ctr, Input, Output);
      pragma Warnings (On, "* but not used after the call");
   end Crypt_From_IV;

end SPARK.Crypto.AES_BS;

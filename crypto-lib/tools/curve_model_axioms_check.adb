--  Numerically validate the axioms of the Curve25519 field/curve model over
--  random + structured edge-case inputs (user policy: any stated axiom must be
--  cited AND edge-tested).
--
--  Two layers:
--   (1) Lemma_Euclid -- the Euclidean-division identity X = (X/p)*p + (X mod p)
--       [Ada RM A.5.6], the sole trusted axiom of the Stage 1/2 field-refinement
--       proof; gnatprove's Big_Integers does not expose it.  We also spot-check
--       the derived modular-multiplicativity fact.
--   (2) Curve axioms (Stage 3) -- the elliptic-curve facts the ladder-=-scalar-
--       multiplication proof rests on, validated against an independent affine
--       Montgomery group law over GF(p):
--         * X25519(k,9) = x([clamp k]*G)   (the library realises EC scalar mult);
--         * Costello-Smith xDBL / xADD projective formulas agree with the affine
--           group law (the differential-addition identities; Bernstein, Curve25519
--           PKC 2006; Costello-Smith, "Montgomery curves and their arithmetic"
--           2018);
--         * X25519 is a Diffie-Hellman map: X25519(a,X25519(b,9))
--           = X25519(b,X25519(a,9)).
--  Exit status 1 on any violation.

pragma Ada_2022;
with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use Interfaces;
with Ada.Numerics.Big_Numbers.Big_Integers;
use  Ada.Numerics.Big_Numbers.Big_Integers;
with SPARK.Crypto.X25519;

procedure Curve_Model_Axioms_Check is

   package X renames SPARK.Crypto.X25519;
   use type X.Byte_Array;
   subtype Key is X.Byte_Array (1 .. 32);

   Zero : constant Big_Integer := To_Big_Integer (0);
   One  : constant Big_Integer := To_Big_Integer (1);
   Two  : constant Big_Integer := To_Big_Integer (2);

   --  p = 2**255 - 19.
   P : constant Big_Integer := From_String
     ("57896044618658097711785492504343953926634992332820282019728792003956564819949");

   --  Montgomery curve  y^2 = x^3 + A x^2 + x  (B = 1), A = 486662, base x = 9.
   A_M : constant Big_Integer := To_Big_Integer (486662);
   G_X : constant Big_Integer := To_Big_Integer (9);
   G_Y : constant Big_Integer := From_String
     ("14781619447589544791020593568409986887264606134616475288964881837755586237401");

   Fails : Natural := 0;

   procedure Fail (Label : String) is
   begin
      Fails := Fails + 1;
      if Fails <= 12 then Put_Line ("FAIL: " & Label); end if;
   end Fail;

   ----------------------------------------------------------------------------
   --  (1) The Euclidean-division axiom and its derived modular fact.
   ----------------------------------------------------------------------------

   procedure Check_Euclid (V : Big_Integer; Label : String) is
      R : constant Big_Integer := V mod P;
   begin
      if V /= ((V - R) / P) * P + R or else R < Zero or else R >= P then
         Fail ("Euclid: " & Label);
      end if;
   end Check_Euclid;

   procedure Check_Mod_Mul (Aa, Bb : Big_Integer; Label : String) is
   begin
      if (Aa * Bb) mod P /= ((Aa mod P) * (Bb mod P)) mod P then
         Fail ("ModMul: " & Label);
      end if;
   end Check_Mod_Mul;

   ----------------------------------------------------------------------------
   --  Field arithmetic mod p.
   ----------------------------------------------------------------------------

   function FMul (Aa, Bb : Big_Integer) return Big_Integer is ((Aa * Bb) mod P);
   function FSub (Aa, Bb : Big_Integer) return Big_Integer is ((Aa - Bb) mod P);
   function FAdd (Aa, Bb : Big_Integer) return Big_Integer is ((Aa + Bb) mod P);

   function FPow (Base, Exp : Big_Integer) return Big_Integer is
      R : Big_Integer := One;
      B : Big_Integer := Base mod P;
      E : Big_Integer := Exp;
   begin
      while E > Zero loop
         if (E mod Two) = One then R := (R * B) mod P; end if;
         B := (B * B) mod P;
         E := E / Two;
      end loop;
      return R;
   end FPow;

   --  Modular inverse via Fermat: a^(p-2) mod p.
   function FInv (Aa : Big_Integer) return Big_Integer is
     (FPow (Aa mod P, P - Two));

   ----------------------------------------------------------------------------
   --  Affine Montgomery group law (independent reference for the ladder).
   ----------------------------------------------------------------------------

   type Point is record
      Inf  : Boolean;
      X, Y : Big_Integer;
   end record;

   Infinity : constant Point := (Inf => True, X => Zero, Y => Zero);

   function On_Curve (Pt : Point) return Boolean is
     (Pt.Inf
      or else FMul (Pt.Y, Pt.Y)
              = FAdd (FAdd (FMul (FMul (Pt.X, Pt.X), Pt.X),
                            FMul (A_M, FMul (Pt.X, Pt.X))),
                      Pt.X));

   --  Affine addition (handles O, negation, doubling and the generic case).
   function PAdd (P1, P2 : Point) return Point is
      L, X3, Y3 : Big_Integer;
   begin
      if P1.Inf then return P2; end if;
      if P2.Inf then return P1; end if;

      if P1.X = P2.X then
         if FAdd (P1.Y, P2.Y) = Zero then
            return Infinity;                       --  P2 = -P1
         end if;
         --  Doubling: L = (3x^2 + 2Ax + 1) / (2y).
         L := FMul (FAdd (FAdd (FMul (To_Big_Integer (3), FMul (P1.X, P1.X)),
                                FMul (FMul (Two, A_M), P1.X)),
                          One),
                    FInv (FMul (Two, P1.Y)));
         X3 := FSub (FSub (FSub (FMul (L, L), A_M), P1.X), P1.X);
      else
         --  General: L = (y2 - y1) / (x2 - x1).
         L := FMul (FSub (P2.Y, P1.Y), FInv (FSub (P2.X, P1.X)));
         X3 := FSub (FSub (FSub (FMul (L, L), A_M), P1.X), P2.X);
      end if;
      Y3 := FSub (FMul (L, FSub (P1.X, X3)), P1.Y);
      return (Inf => False, X => X3, Y => Y3);
   end PAdd;

   --  Scalar multiplication [k]Pt by double-and-add (k >= 0).
   function PMul (K : Big_Integer; Pt : Point) return Point is
      R : Point := Infinity;
      B : Point := Pt;
      E : Big_Integer := K;
   begin
      while E > Zero loop
         if (E mod Two) = One then R := PAdd (R, B); end if;
         B := PAdd (B, B);
         E := E / Two;
      end loop;
      return R;
   end PMul;

   G : constant Point := (Inf => False, X => G_X, Y => G_Y);

   ----------------------------------------------------------------------------
   --  Costello-Smith projective xDBL / xADD (the ladder's field formulas).
   ----------------------------------------------------------------------------

   A24 : constant Big_Integer := To_Big_Integer (121666);   --  (A+2)/4

   --  x([2]P) from x(P) = U (affine, Z = 1).
   function X_Dbl (U : Big_Integer) return Big_Integer is
      XpZ : constant Big_Integer := FAdd (U, One);
      XmZ : constant Big_Integer := FSub (U, One);
      S   : constant Big_Integer := FMul (XpZ, XpZ);
      D   : constant Big_Integer := FMul (XmZ, XmZ);
      X2  : constant Big_Integer := FMul (S, D);
      T   : constant Big_Integer := FSub (S, D);             --  4 X Z
      Z2  : constant Big_Integer := FMul (T, FAdd (D, FMul (A24, T)));
   begin
      return FMul (X2, FInv (Z2));
   end X_Dbl;

   --  x(P+Q) from x(P)=U2, x(Q)=U3 and x(P-Q)=U1 (all affine, Z = 1).
   function X_Add (U2, U3, U1 : Big_Integer) return Big_Integer is
      Da : constant Big_Integer := FMul (FSub (U2, One), FAdd (U3, One));
      Cb : constant Big_Integer := FMul (FAdd (U2, One), FSub (U3, One));
      Xr : constant Big_Integer := FMul (FAdd (Da, Cb), FAdd (Da, Cb));
      Zr : constant Big_Integer :=
        FMul (U1, FMul (FSub (Da, Cb), FSub (Da, Cb)));
   begin
      return FMul (Xr, FInv (Zr));
   end X_Add;

   ----------------------------------------------------------------------------
   --  Byte <-> Big helpers and the scalar clamp (RFC 7748 §5).
   ----------------------------------------------------------------------------

   function LE_To_Big (B : X.Byte_Array) return Big_Integer is
      R : Big_Integer := Zero;
      M : Big_Integer := One;
   begin
      for I in B'Range loop
         R := R + To_Big_Integer (Integer (B (I))) * M;
         M := M * To_Big_Integer (256);
      end loop;
      return R;
   end LE_To_Big;

   function Big_To_LE32 (N : Big_Integer) return X.Byte_Array is
      R : X.Byte_Array (1 .. 32);
      E : Big_Integer := N mod P;
   begin
      for I in R'Range loop
         R (I) := X.Byte (To_Integer (E mod To_Big_Integer (256)));
         E := E / To_Big_Integer (256);
      end loop;
      return R;
   end Big_To_LE32;

   --  clamp(k) as an integer: clear bits 0..2 of byte 0, clear bit 255, set 254.
   function Clamp (K : X.Byte_Array) return Big_Integer is
      C : X.Byte_Array (1 .. 32);
   begin
      for I in C'Range loop C (I) := K (K'First + (I - 1)); end loop;
      C (1)  := C (1) and 248;
      C (32) := (C (32) and 127) or 64;
      return LE_To_Big (C);
   end Clamp;

   Base9 : constant X.Byte_Array (1 .. 32) := (1 => 9, others => 0);

   ----------------------------------------------------------------------------
   --  PRNG (xorshift64, seedable from argv for reproducibility).
   ----------------------------------------------------------------------------

   State : Unsigned_64 :=
     (if Argument_Count >= 1 then Unsigned_64'Value (Argument (1))
      else 16#9E3779B97F4A7C15#);
   function Rnd return Unsigned_64 is
   begin
      State := State xor Shift_Left  (State, 13);
      State := State xor Shift_Right (State, 7);
      State := State xor Shift_Left  (State, 17);
      return State;
   end Rnd;

   function Rand_Scalar return X.Byte_Array is
      R : X.Byte_Array (1 .. 32);
   begin
      for I in R'Range loop R (I) := X.Byte (Rnd and 16#FF#); end loop;
      return R;
   end Rand_Scalar;

   function Rand_Big (Words : Positive) return Big_Integer is
      M : constant Big_Integer := To_Big_Integer (2 ** 30) * Two;   --  2^31
      R : Big_Integer := Zero;
   begin
      for I in 1 .. Words loop
         R := R * M + To_Big_Integer (Integer (Rnd and 16#7FFF_FFFF#));
      end loop;
      return R;
   end Rand_Big;

   ----------------------------------------------------------------------------
   --  Curve checks.
   ----------------------------------------------------------------------------

   --  X25519(k, 9) = x([clamp k] G), computed via the affine group law.
   procedure Check_Scalar_Mult (K : X.Byte_Array; Label : String) is
      Got : X.Byte_Array (1 .. 32);
      Ref : constant Point := PMul (Clamp (K), G);
   begin
      X.X25519 (K, Base9, Got);
      if Ref.Inf then
         if LE_To_Big (Got) /= Zero then Fail ("scalarmult inf: " & Label); end if;
      elsif Got /= Big_To_LE32 (Ref.X) then
         Fail ("scalarmult: " & Label);
      end if;
   end Check_Scalar_Mult;

   --  X25519 is a DH map: X25519(a, X25519(b,9)) = X25519(b, X25519(a,9)).
   procedure Check_DH (Ka, Kb : X.Byte_Array; Label : String) is
      Pa, Pb, S1, S2 : X.Byte_Array (1 .. 32);
   begin
      X.X25519 (Ka, Base9, Pa);
      X.X25519 (Kb, Base9, Pb);
      X.X25519 (Ka, Pb, S1);
      X.X25519 (Kb, Pa, S2);
      if S1 /= S2 then Fail ("DH symmetry: " & Label); end if;
   end Check_DH;

   --  xDBL / xADD projective formulas vs the affine group law, at a random
   --  on-curve point R = [r]G (so no modular square root is needed).
   procedure Check_Diff_Add (R : Big_Integer; Label : String) is
      Pt  : constant Point := PMul (R, G);                 --  [r]G
      Qt  : constant Point := PMul (R + One, G);           --  [r+1]G
      D2  : constant Point := PAdd (Pt, Pt);               --  [2r]G
      Sum : constant Point := PAdd (Pt, Qt);               --  [2r+1]G  (diff = G)
   begin
      if Pt.Inf or else Qt.Inf then return; end if;        --  skip degenerate
      if not On_Curve (Pt) then Fail ("on-curve: " & Label); end if;
      if not D2.Inf and then X_Dbl (Pt.X) /= D2.X then
         Fail ("xDBL: " & Label);
      end if;
      --  x(P+Q) with x(P-Q) = x(G) = 9.
      if not Sum.Inf and then X_Add (Pt.X, Qt.X, G_X) /= Sum.X then
         Fail ("xADD: " & Label);
      end if;
   end Check_Diff_Add;

   Iters : constant Positive :=
     (if Argument_Count >= 2 then Positive'Value (Argument (2)) else 100_000);
   Curve_Iters : constant Positive :=
     (if Argument_Count >= 3 then Positive'Value (Argument (3)) else 32);

begin
   ---------------------------------------------------------------------------
   --  Sanity: the hard-coded base point is on the curve.
   ---------------------------------------------------------------------------
   if not On_Curve (G) then Fail ("base point off curve"); end if;

   ---------------------------------------------------------------------------
   --  (1) Euclidean-division axiom: structured edge cases + random sweep.
   ---------------------------------------------------------------------------
   Check_Euclid (Zero, "0");
   Check_Euclid (One, "1");
   Check_Euclid (P - One, "p-1");
   Check_Euclid (P, "p");
   Check_Euclid (P + One, "p+1");
   Check_Euclid (Two * P, "2p");
   Check_Euclid (-One, "-1");
   Check_Euclid (-P, "-p");
   Check_Euclid (P * P, "p*p");
   Check_Mod_Mul (Zero, P + To_Big_Integer (3), "0 * (p+3)");
   Check_Mod_Mul (P - One, P - One, "(p-1)^2");

   for I in 1 .. Iters loop
      declare
         Sa : constant Boolean := (Rnd and 1) = 1;
         Sb : constant Boolean := (Rnd and 1) = 1;
         Aa : constant Big_Integer :=
           (if Sa then -Rand_Big (8) else Rand_Big (8));
         Bb : constant Big_Integer :=
           (if Sb then -Rand_Big (8) else Rand_Big (8));
      begin
         Check_Euclid (Aa, "rand");
         Check_Euclid (Aa * Bb, "rand-product");
         Check_Mod_Mul (Aa, Bb, "rand");
      end;
   end loop;

   ---------------------------------------------------------------------------
   --  (2) Curve axioms: structured edge cases.
   ---------------------------------------------------------------------------
   Check_Scalar_Mult (Key'(1 => 1, others => 0), "k=1");
   Check_Scalar_Mult (Key'(others => 0), "k=0");
   Check_Scalar_Mult (Key'(others => 16#FF#), "k=all-ones");
   declare
      K254 : X.Byte_Array (1 .. 32) := (others => 0);
   begin
      K254 (32) := 16#40#;                       --  bit 254 set
      Check_Scalar_Mult (K254, "k=2^254");
   end;
   Check_Diff_Add (To_Big_Integer (1), "r=1");
   Check_Diff_Add (To_Big_Integer (2), "r=2");
   Check_Diff_Add (To_Big_Integer (123456789), "r=big");

   --  Random curve sweep (expensive: affine scalar mults), modest count.
   for I in 1 .. Curve_Iters loop
      declare
         Ka : constant X.Byte_Array := Rand_Scalar;
         Kb : constant X.Byte_Array := Rand_Scalar;
      begin
         Check_Scalar_Mult (Ka, "rand-k");
         Check_DH (Ka, Kb, "rand-dh");
         Check_Diff_Add (Rand_Big (4) + One, "rand-r");
      end;
   end loop;

   if Fails = 0 then
      Put_Line ("ok - all curve-model axioms hold on edge + random cases");
   else
      Put_Line ("not ok - axiom violations:" & Natural'Image (Fails));
      Set_Exit_Status (Failure);
   end if;
end Curve_Model_Axioms_Check;

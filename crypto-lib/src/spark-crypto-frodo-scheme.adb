with Interfaces;
with SPARK.Crypto.SHA3;
with SPARK.Crypto.AES;
with SPARK.Crypto.Random;

package body SPARK.Crypto.Frodo.Scheme
  with SPARK_Mode => On
is
   use type Interfaces.Unsigned_8;
   use type Interfaces.Unsigned_16;

   subtype Coefficient is U16 range 0 .. U16 (Q - 1);

   type Matrix_N_Nbar is
     array (Natural range 0 .. N - 1, Natural range 0 .. N_Bar - 1) of Coefficient;
   type Matrix_N_N is
     array (Natural range 0 .. N - 1, Natural range 0 .. N - 1) of Coefficient;
   type Matrix_Nbar_N is
     array (Natural range 0 .. N_Bar - 1, Natural range 0 .. N - 1) of Coefficient;
   type Matrix_Nbar_Nbar is
     array (Natural range 0 .. N_Bar - 1, Natural range 0 .. N_Bar - 1) of Coefficient;

   type Signed_Nbar_N is
     array (Natural range 0 .. N_Bar - 1, Natural range 0 .. N - 1) of I16;
   type Signed_N_Nbar is
     array (Natural range 0 .. N - 1, Natural range 0 .. N_Bar - 1) of I16;
   type Signed_Nbar_Nbar is
     array (Natural range 0 .. N_Bar - 1, Natural range 0 .. N_Bar - 1) of I16;

   subtype Packed_B is Byte_Array (0 .. (D * N * N_Bar) / 8 - 1);
   subtype Packed_C is Byte_Array (0 .. (D * N_Bar * N_Bar) / 8 - 1);
   subtype Seed_A_Bytes is Byte_Array (0 .. Len_A - 1);
   subtype Seed_SE_Bytes is Byte_Array (0 .. Len_SE - 1);

   Keygen_Random_Bytes : constant Positive := 2 * (2 * N * N_Bar);
   Encaps_Random_Bytes : constant Positive := 2 * (2 * N_Bar * N + N_Bar * N_Bar);

   --  FrodoKEM uses SHAKE128 as the PRF/KDF for the 640 parameter set and
   --  SHAKE256 for 976 and 1344 (independent of the matrix-A method).
   Use_SHAKE256 : constant Boolean := (N /= 640);

   ---------------------------------------------------------------------------
   --  Native crypto through a 1-based view.
   --
   --  SPARK.Crypto.Frodo.Byte_Array is 0-based; the verified SPARK.Crypto SHA-3
   --  / AES / Random primitives work on the library's 1-based Byte_Array.  These
   --  helpers copy across the index bases -- the component type is identical
   --  (Interfaces.Unsigned_8), so each element converts trivially -- and call the
   --  native routine.  No foreign code, no address overlay.
   ---------------------------------------------------------------------------

   --  The native SHA-3 / Random primitives cap input (and SHAKE output) at
   --  SPARK.Crypto.SHA3.Max_Length -- the Keccak absorb bound.  FrodoKEM's
   --  fixed buffers are all far below it, so the length preconditions below
   --  are discharged at every (concrete-sized) call site.
   Max_Len : constant := SPARK.Crypto.SHA3.Max_Length;

   --  Out parameter (not a Byte_Array return): a non-ghost function returning
   --  an unconstrained Byte_Array needs the secondary stack Muen lacks.  R's
   --  bounds (1 .. X'Length) are established by each caller's local buffer.
   procedure To_1_Based (X : Byte_Array; R : out SPARK.Crypto.Byte_Array)
     with Pre => X'Length <= Max_Len
                 and then R'First = 1
                 and then R'Length = X'Length
   is
   begin
      R := (others => 0);
      for I in R'Range loop
         R (I) := SPARK.Crypto.Byte (X (X'First + (I - 1)));
      end loop;
   end To_1_Based;

   procedure Store_0_Based (Src : SPARK.Crypto.Byte_Array; Dst : out Byte_Array)
     with Pre => Src'First = 1 and then Src'Length = Dst'Length
   is
   begin
      Dst := (others => 0);
      for I in Src'Range loop
         Dst (Dst'First + (I - 1)) := Byte (Src (I));
      end loop;
   end Store_0_Based;

   procedure Native_SHAKE128 (Input : Byte_Array; Output : out Byte_Array)
     with Pre => Input'Length <= Max_Len and then Output'Length <= Max_Len
   is
      In1  : SPARK.Crypto.Byte_Array (1 .. Input'Length)  := (others => 0);
      Out1 : SPARK.Crypto.Byte_Array (1 .. Output'Length) := (others => 0);
   begin
      To_1_Based (Input, In1);
      SPARK.Crypto.SHA3.SHAKE128 (In1, Out1);
      Store_0_Based (Out1, Output);
   end Native_SHAKE128;

   procedure Native_SHAKE256 (Input : Byte_Array; Output : out Byte_Array)
     with Pre => Input'Length <= Max_Len and then Output'Length <= Max_Len
   is
      In1  : SPARK.Crypto.Byte_Array (1 .. Input'Length)  := (others => 0);
      Out1 : SPARK.Crypto.Byte_Array (1 .. Output'Length) := (others => 0);
   begin
      To_1_Based (Input, In1);
      SPARK.Crypto.SHA3.SHAKE256 (In1, Out1);
      Store_0_Based (Out1, Output);
   end Native_SHAKE256;

   procedure Native_AES128_ECB
     (Key : Byte_Array; Input : Byte_Array; Output : out Byte_Array)
     with Pre => Key'Length = 16 and then Input'Length = 16 and then Output'Length = 16
   is
      Key1 : SPARK.Crypto.Byte_Array (1 .. 16) := (others => 0);
      In1  : SPARK.Crypto.Byte_Array (1 .. 16) := (others => 0);
      Out1 : SPARK.Crypto.Byte_Array (1 .. 16) := (others => 0);
   begin
      To_1_Based (Key, Key1);
      To_1_Based (Input, In1);
      SPARK.Crypto.AES.AES128_ECB (Key1, In1, Out1);
      Store_0_Based (Out1, Output);
   end Native_AES128_ECB;

   procedure Native_Random_Bytes (Output : out Byte_Array)
     with Pre => Output'Length <= Max_Len
   is
      Out1 : SPARK.Crypto.Byte_Array (1 .. Output'Length) := (others => 0);
   begin
      SPARK.Crypto.Random.Random_Bytes (Out1);
      Store_0_Based (Out1, Output);
   end Native_Random_Bytes;

   ---------------------------------------------------------------------------
   --  Small byte/word helpers.
   ---------------------------------------------------------------------------

   procedure XOF (Input : Byte_Array; Output : out Byte_Array)
     with Pre => Input'Length <= Max_Len and then Output'Length <= Max_Len
   is
   begin
      if Use_SHAKE256 then
         Native_SHAKE256 (Input, Output);
      else
         Native_SHAKE128 (Input, Output);
      end if;
   end XOF;

   procedure Copy (From : Byte_Array; To : out Byte_Array)
     with Pre => From'First <= From'Last
                 and then To'First <= To'Last
                 and then From'Last - From'First = To'Last - To'First
   is
   begin
      To := From;
   end Copy;

   function LE16 (Bytes : Byte_Array; Offset : Natural) return Interfaces.Unsigned_16
     with Pre => Offset <= Secret_Key_Bytes - 2
                 and then Bytes'First <= Natural'Last - Offset
                 and then Bytes'First + Offset <= Natural'Last - 1
                 and then Bytes'First + Offset + 1 <= Bytes'Last
   is
   begin
      return Interfaces.Unsigned_16 (Bytes (Bytes'First + Offset)) or
        Interfaces.Shift_Left
          (Interfaces.Unsigned_16 (Bytes (Bytes'First + Offset + 1)), 8);
   end LE16;

   procedure Store_LE16
     (Value : Interfaces.Unsigned_16; Output : in out Byte_Array; Offset : Natural)
     with Pre => Offset <= Secret_Key_Bytes - 2
                 and then Output'First <= Natural'Last - Offset
                 and then Output'First + Offset <= Natural'Last - 1
                 and then Output'First + Offset + 1 <= Output'Last
   is
   begin
      Output (Output'First + Offset) := Byte (Value and 16#00FF#);
      Output (Output'First + Offset + 1) := Byte (Interfaces.Shift_Right (Value, 8));
   end Store_LE16;

   procedure Store_Signed_LE16 (Value : I16; Output : in out Byte_Array; Offset : Natural)
     with Pre => Offset <= Secret_Key_Bytes - 2
                 and then Output'First <= Natural'Last - Offset
                 and then Output'First + Offset <= Natural'Last - 1
                 and then Output'First + Offset + 1 <= Output'Last
   is
      Encoded : Interfaces.Unsigned_16;
   begin
      if Value < 0 then
         Encoded := Interfaces.Unsigned_16 (65_536 + Value);
      else
         Encoded := Interfaces.Unsigned_16 (Value);
      end if;
      Store_LE16 (Encoded, Output, Offset);
   end Store_Signed_LE16;

   function Load_Signed_LE16 (Input : Byte_Array; Offset : Natural) return I16
     with Pre => Offset <= Secret_Key_Bytes - 2
                 and then Input'First <= Natural'Last - Offset
                 and then Input'First + Offset <= Natural'Last - 1
                 and then Input'First + Offset + 1 <= Input'Last
   is
      Raw : constant Interfaces.Unsigned_16 := LE16 (Input, Offset);
   begin
      if Raw >= 16#8000# then
         return I16 (Integer (Raw) - 65_536);
      else
         return I16 (Raw);
      end if;
   end Load_Signed_LE16;

   ---------------------------------------------------------------------------
   --  Sampling (Section 7.5/7.6).
   ---------------------------------------------------------------------------

   function Sample (R : U16) return I16 is
      T : constant U16 := Interfaces.Shift_Right (R, 1);
      E : Natural range 0 .. CDF'Last := 0;
   begin
      --  Inversion sampling with the parameter-set CDF table.
      for I in 0 .. CDF'Last - 1 loop
         pragma Loop_Invariant (E <= I);
         if T > CDF (I) then
            E := E + 1;
         end if;
      end loop;

      if (R and 1) = 1 then
         return I16 (-E);
      else
         return I16 (E);
      end if;
   end Sample;

   function Sample_LE16 (Random : Byte_Array; K : Natural) return U16
     with Pre => K <= 2 * N_Bar * N - 2
                 and then Random'First <= Natural'Last - (K + 1)
                 and then Random'First + K + 1 <= Random'Last
   is
      Lo : constant U16 := U16 (Random (Random'First + K));
      Hi : constant U16 :=
        Interfaces.Shift_Left (U16 (Random (Random'First + K + 1)), 8);
   begin
      return Lo or Hi;
   end Sample_LE16;

   procedure Sample_Nbar_N (Random : Byte_Array; M : out Signed_Nbar_N)
     with Pre => Random'First <= Natural'Last - (2 * N_Bar * N - 1)
                 and then Random'Last = Random'First + (2 * N_Bar * N - 1)
   is
      P : Natural;
   begin
      for I in 0 .. N_Bar - 1 loop
         for J in 0 .. N - 1 loop
            P := 2 * (I * N + J);
            M (I, J) := Sample (Sample_LE16 (Random, P));
         end loop;
      end loop;
   end Sample_Nbar_N;

   procedure Sample_N_Nbar (Random : Byte_Array; M : out Signed_N_Nbar)
     with Pre => Random'First <= Natural'Last - (2 * N * N_Bar - 1)
                 and then Random'Last = Random'First + (2 * N * N_Bar - 1)
   is
      P : Natural;
   begin
      for I in 0 .. N - 1 loop
         for J in 0 .. N_Bar - 1 loop
            P := 2 * (I * N_Bar + J);
            M (I, J) := Sample (Sample_LE16 (Random, P));
         end loop;
      end loop;
   end Sample_N_Nbar;

   procedure Sample_Nbar_Nbar (Random : Byte_Array; M : out Signed_Nbar_Nbar)
     with Pre => Random'First <= Natural'Last - (2 * N_Bar * N_Bar - 1)
                 and then Random'Last = Random'First + (2 * N_Bar * N_Bar - 1)
   is
      P : Natural;
   begin
      for I in 0 .. N_Bar - 1 loop
         for J in 0 .. N_Bar - 1 loop
            P := 2 * (I * N_Bar + J);
            M (I, J) := Sample (Sample_LE16 (Random, P));
         end loop;
      end loop;
   end Sample_Nbar_Nbar;

   ---------------------------------------------------------------------------
   --  Packing (Section 7.4).
   ---------------------------------------------------------------------------

   Max_Packed_Bits : constant Natural := D * N * N_Bar;

   procedure Clear (Output : out Byte_Array) is
   begin
      for I in Output'Range loop
         Output (I) := 0;
      end loop;
   end Clear;

   function Bit_Of (V : U16; Pos : Natural) return Boolean is
   begin
      return (Interfaces.Shift_Right (V, Pos) and 1) = 1;
   end Bit_Of;

   procedure Set_Pack_Bit (Output : in out Byte_Array; Bit_Pos : Natural; One : Boolean)
     with Pre => Bit_Pos <= Max_Packed_Bits - 1
                 and then Output'First <= Natural'Last - (Bit_Pos / 8)
                 and then Output'First + (Bit_Pos / 8) <= Output'Last
   is
      Byte_Offset : constant Natural := Bit_Pos / 8;
      Bit_Offset  : constant Natural := 7 - (Bit_Pos mod 8);
      Mask        : constant Byte := Interfaces.Shift_Left (Byte (1), Bit_Offset);
      --  Constant-time: in decaps the packed value is secret, so OR a masked
      --  value rather than branch on the bit.
      Sel         : constant Byte := Mask and (Byte (0) - Byte (Boolean'Pos (One)));
   begin
      Output (Output'First + Byte_Offset) :=
        Output (Output'First + Byte_Offset) or Sel;
   end Set_Pack_Bit;

   function Get_Pack_Bit (Input : Byte_Array; Bit_Pos : Natural) return Boolean
     with Pre => Bit_Pos <= Max_Packed_Bits - 1
                 and then Input'First <= Natural'Last - (Bit_Pos / 8)
                 and then Input'First + (Bit_Pos / 8) <= Input'Last
   is
      Byte_Offset : constant Natural := Bit_Pos / 8;
      Bit_Offset  : constant Natural := 7 - (Bit_Pos mod 8);
      Mask        : constant Byte := Interfaces.Shift_Left (Byte (1), Bit_Offset);
   begin
      return (Input (Input'First + Byte_Offset) and Mask) /= 0;
   end Get_Pack_Bit;

   procedure Pack_Coefficient
     (Value : Coefficient; Output : in out Byte_Array; Pos : in out Natural)
     with Pre => Pos <= Max_Packed_Bits - D
                 and then Output'First <= Natural'Last - ((Pos + D - 1) / 8)
                 and then Output'First + ((Pos + D - 1) / 8) <= Output'Last,
          Post => Pos = Pos'Old + D
   is
   begin
      for K in 0 .. D - 1 loop
         pragma Loop_Invariant (Pos = Pos'Loop_Entry + K);
         Set_Pack_Bit (Output, Pos, Bit_Of (Value, D - 1 - K));
         Pos := Pos + 1;
      end loop;
   end Pack_Coefficient;

   procedure Unpack_Coefficient
     (Input : Byte_Array; Pos : in out Natural; Value : out Coefficient)
     with Pre => Pos <= Max_Packed_Bits - D
                 and then Input'First <= Natural'Last - ((Pos + D - 1) / 8)
                 and then Input'First + ((Pos + D - 1) / 8) <= Input'Last,
          Post => Pos = Pos'Old + D and Value <= Coefficient'Last
   is
      Acc : U16 := 0;
   begin
      for K in 0 .. D - 1 loop
         pragma Loop_Invariant (Pos = Pos'Loop_Entry + K);
         pragma Loop_Invariant (Acc <= Coefficient'Last);
         --  Constant-time: branch-free OR of the (secret) input bit.
         declare
            B : constant U16 := U16 (Boolean'Pos (Get_Pack_Bit (Input, Pos)));
         begin
            Acc := Acc or Interfaces.Shift_Left (B, D - 1 - K);
         end;
         Pos := Pos + 1;
      end loop;
      Value := Coefficient (Acc);
   end Unpack_Coefficient;

   procedure Pack_N_Nbar (M : Matrix_N_Nbar; Output : out Byte_Array)
     with Pre => Output'First <= Natural'Last - ((D * N * N_Bar) / 8 - 1)
                 and then Output'Last = Output'First + ((D * N * N_Bar) / 8 - 1)
   is
      Pos : Natural := 0;
   begin
      Clear (Output);
      for I in 0 .. N - 1 loop
         pragma Loop_Invariant (Pos = D * I * N_Bar);
         for J in 0 .. N_Bar - 1 loop
            pragma Loop_Invariant (Pos = D * (I * N_Bar + J));
            Pack_Coefficient (M (I, J), Output, Pos);
         end loop;
      end loop;
   end Pack_N_Nbar;

   procedure Pack_Nbar_N (M : Matrix_Nbar_N; Output : out Byte_Array)
     with Pre => Output'First <= Natural'Last - ((D * N_Bar * N) / 8 - 1)
                 and then Output'Last = Output'First + ((D * N_Bar * N) / 8 - 1)
   is
      Pos : Natural := 0;
   begin
      Clear (Output);
      for I in 0 .. N_Bar - 1 loop
         pragma Loop_Invariant (Pos = D * I * N);
         for J in 0 .. N - 1 loop
            pragma Loop_Invariant (Pos = D * (I * N + J));
            Pack_Coefficient (M (I, J), Output, Pos);
         end loop;
      end loop;
   end Pack_Nbar_N;

   procedure Pack_Nbar_Nbar (M : Matrix_Nbar_Nbar; Output : out Byte_Array)
     with Pre => Output'First <= Natural'Last - ((D * N_Bar * N_Bar) / 8 - 1)
                 and then Output'Last = Output'First + ((D * N_Bar * N_Bar) / 8 - 1)
   is
      Pos : Natural := 0;
   begin
      Clear (Output);
      for I in 0 .. N_Bar - 1 loop
         pragma Loop_Invariant (Pos = D * I * N_Bar);
         for J in 0 .. N_Bar - 1 loop
            pragma Loop_Invariant (Pos = D * (I * N_Bar + J));
            Pack_Coefficient (M (I, J), Output, Pos);
         end loop;
      end loop;
   end Pack_Nbar_Nbar;

   procedure Unpack_N_Nbar (Input : Byte_Array; M : out Matrix_N_Nbar)
     with Pre => Input'First <= Natural'Last - ((D * N * N_Bar) / 8 - 1)
                 and then Input'Last = Input'First + ((D * N * N_Bar) / 8 - 1)
   is
      Pos : Natural := 0;
   begin
      for I in 0 .. N - 1 loop
         pragma Loop_Invariant (Pos = D * I * N_Bar);
         for J in 0 .. N_Bar - 1 loop
            pragma Loop_Invariant (Pos = D * (I * N_Bar + J));
            Unpack_Coefficient (Input, Pos, M (I, J));
         end loop;
      end loop;
   end Unpack_N_Nbar;

   procedure Unpack_Nbar_N (Input : Byte_Array; M : out Matrix_Nbar_N)
     with Pre => Input'First <= Natural'Last - ((D * N_Bar * N) / 8 - 1)
                 and then Input'Last = Input'First + ((D * N_Bar * N) / 8 - 1)
   is
      Pos : Natural := 0;
   begin
      for I in 0 .. N_Bar - 1 loop
         pragma Loop_Invariant (Pos = D * I * N);
         for J in 0 .. N - 1 loop
            pragma Loop_Invariant (Pos = D * (I * N + J));
            Unpack_Coefficient (Input, Pos, M (I, J));
         end loop;
      end loop;
   end Unpack_Nbar_N;

   procedure Unpack_Nbar_Nbar (Input : Byte_Array; M : out Matrix_Nbar_Nbar)
     with Pre => Input'First <= Natural'Last - ((D * N_Bar * N_Bar) / 8 - 1)
                 and then Input'Last = Input'First + ((D * N_Bar * N_Bar) / 8 - 1)
   is
      Pos : Natural := 0;
   begin
      for I in 0 .. N_Bar - 1 loop
         pragma Loop_Invariant (Pos = D * I * N_Bar);
         for J in 0 .. N_Bar - 1 loop
            pragma Loop_Invariant (Pos = D * (I * N_Bar + J));
            Unpack_Coefficient (Input, Pos, M (I, J));
         end loop;
      end loop;
   end Unpack_Nbar_Nbar;

   ---------------------------------------------------------------------------
   --  Message encoding/decoding (Section 7.3).
   ---------------------------------------------------------------------------

   function Get_LE_Bit (Input : Byte_Array; Bit_Pos : Natural) return Boolean
     with Pre => Bit_Pos <= Len_Sec * 8 - 1
                 and then Input'First <= Natural'Last - (Bit_Pos / 8)
                 and then Input'First + (Bit_Pos / 8) <= Input'Last
   is
      Byte_Offset : constant Natural := Bit_Pos / 8;
      Bit_Offset  : constant Natural := Bit_Pos mod 8;
      Mask        : constant Byte := Interfaces.Shift_Left (Byte (1), Bit_Offset);
   begin
      return (Input (Input'First + Byte_Offset) and Mask) /= 0;
   end Get_LE_Bit;

   procedure Set_LE_Bit (Output : in out Byte_Array; Bit_Pos : Natural; One : Boolean)
     with Pre => Bit_Pos <= Len_Sec * 8 - 1
                 and then Output'First <= Natural'Last - (Bit_Pos / 8)
                 and then Output'First + (Bit_Pos / 8) <= Output'Last
   is
      Byte_Offset : constant Natural := Bit_Pos / 8;
      Bit_Offset  : constant Natural := Bit_Pos mod 8;
      Mask        : constant Byte := Interfaces.Shift_Left (Byte (1), Bit_Offset);
      --  Constant-time: the bit being set is secret (the recovered message in
      --  decaps), so OR a masked value rather than branch on it.
      Sel         : constant Byte := Mask and (Byte (0) - Byte (Boolean'Pos (One)));
   begin
      Output (Output'First + Byte_Offset) :=
        Output (Output'First + Byte_Offset) or Sel;
   end Set_LE_Bit;

   procedure Encode (Input : Byte_Array; M : out Matrix_Nbar_Nbar)
     with Pre => Input'First <= Natural'Last - (Len_Sec - 1)
                 and then Input'Last = Input'First + (Len_Sec - 1)
   is
   begin
      for I in 0 .. N_Bar - 1 loop
         for J in 0 .. N_Bar - 1 loop
            --  Build the B message bits MSB-first into the top of a D-bit word
            --  (the remaining D-B shifts append zeros), i.e. exactly
            --  (sum_k bit_k 2^k) * 2^(D-B).  The Pow2-table invariant (the
            --  BitRev idiom) bounds V < Pow2(KK), so after D shifts
            --  V < Pow2(D) = Q -- a valid Coefficient, proved deterministically.
            declare
               V : Natural := 0;
            begin
               for KK in 0 .. D - 1 loop
                  pragma Loop_Invariant (V < Pow2 (KK));
                  V := 2 * V;
                  if KK < B
                    and then Get_LE_Bit (Input, B * (I * N_Bar + J) + (B - 1 - KK))
                  then
                     V := V + 1;
                  end if;
               end loop;
               pragma Assert (V < Q);   --  Pow2(D) = Q for every parameter set
               M (I, J) := Coefficient (V);
            end;
         end loop;
      end loop;
   end Encode;

   procedure Decode (M : Matrix_Nbar_Nbar; Output : out Byte_Array)
     with Pre => Output'First <= Natural'Last - (Len_Sec - 1)
                 and then Output'Last = Output'First + (Len_Sec - 1)
   is
      Value : U16;
   begin
      Clear (Output);
      for I in 0 .. N_Bar - 1 loop
         for J in 0 .. N_Bar - 1 loop
            Value := U16 ((Integer (M (I, J)) + 2 ** (D - B - 1)) / (2 ** (D - B)));
            Value := Value and (2 ** B - 1);
            for K in 0 .. B - 1 loop
               Set_LE_Bit
                 (Output,
                  B * (I * N_Bar + J) + K,
                  (Value and Interfaces.Shift_Left (U16 (1), K)) /= 0);
            end loop;
         end loop;
      end loop;
   end Decode;

   ---------------------------------------------------------------------------
   --  Constant-time comparison and selection (Section 8.3).
   ---------------------------------------------------------------------------

   Packed_B_Bytes : constant Natural := (D * N_Bar * N) / 8;
   Packed_C_Bytes : constant Natural := (D * N_Bar * N_Bar) / 8;

   function Equal_Packed_B (Left, Right : Byte_Array) return Boolean
     with Pre => Left'First <= Natural'Last - (Packed_B_Bytes - 1)
                 and then Right'First <= Natural'Last - (Packed_B_Bytes - 1)
                 and then Left'Last = Left'First + (Packed_B_Bytes - 1)
                 and then Right'Last = Right'First + (Packed_B_Bytes - 1)
   is
      Diff : Byte := 0;
   begin
      for I in 0 .. Packed_B_Bytes - 1 loop
         Diff := Diff or (Left (Left'First + I) xor Right (Right'First + I));
      end loop;
      return Diff = 0;
   end Equal_Packed_B;

   function Equal_Packed_C (Left, Right : Byte_Array) return Boolean
     with Pre => Left'First <= Natural'Last - (Packed_C_Bytes - 1)
                 and then Right'First <= Natural'Last - (Packed_C_Bytes - 1)
                 and then Left'Last = Left'First + (Packed_C_Bytes - 1)
                 and then Right'Last = Right'First + (Packed_C_Bytes - 1)
   is
      Diff : Byte := 0;
   begin
      for I in 0 .. Packed_C_Bytes - 1 loop
         Diff := Diff or (Left (Left'First + I) xor Right (Right'First + I));
      end loop;
      return Diff = 0;
   end Equal_Packed_C;

   procedure Select_Key
     (Good     : Boolean;
      Good_Key : Shared_Key;
      Bad_Key  : Shared_Key;
      Result   : out Shared_Key)
   is
      Mask : constant Byte := (if Good then 16#FF# else 0);
   begin
      Result := (others => 0);
      for I in 0 .. Len_Sec - 1 loop
         Result (Result'First + I) :=
           (Good_Key (Good_Key'First + I) and Mask) or
           (Bad_Key (Bad_Key'First + I) and not Mask);
      end loop;
   end Select_Key;

   ---------------------------------------------------------------------------
   --  Matrix multiplications (Sections 8.1-8.3).
   ---------------------------------------------------------------------------

   function Mod_Q (X : Long_Long_Integer) return Coefficient is
   begin
      return Coefficient (X mod Long_Long_Integer (Q));
   end Mod_Q;

   procedure Mul_A_Splus_E
     (A      : Matrix_N_N;
      ST     : Signed_Nbar_N;
      E      : Signed_N_Nbar;
      Result : out Matrix_N_Nbar)
   is
      Acc : Long_Long_Integer;
   begin
      --  B = A*S + E.  ST = S^T, so column J of S is row J of ST.
      for I in 0 .. N - 1 loop
         for J in 0 .. N_Bar - 1 loop
            Acc := Long_Long_Integer (E (I, J));
            for K in 0 .. N - 1 loop
               pragma Loop_Invariant
                 (Acc in -32_768 - Long_Long_Integer (K + 1) * 2_147_483_648 ..
                         32_768 + Long_Long_Integer (K + 1) * 2_147_483_648);
               Acc := Acc + Long_Long_Integer (A (I, K)) * Long_Long_Integer (ST (J, K));
            end loop;
            Result (I, J) := Mod_Q (Acc);
         end loop;
      end loop;
   end Mul_A_Splus_E;

   procedure Mul_S_Aplus_E
     (S      : Signed_Nbar_N;
      A      : Matrix_N_N;
      E      : Signed_Nbar_N;
      Result : out Matrix_Nbar_N)
   is
      Acc : Long_Long_Integer;
   begin
      --  B' = S'*A + E'.
      for I in 0 .. N_Bar - 1 loop
         for J in 0 .. N - 1 loop
            Acc := Long_Long_Integer (E (I, J));
            for K in 0 .. N - 1 loop
               pragma Loop_Invariant
                 (Acc in -32_768 - Long_Long_Integer (K + 1) * 2_147_483_648 ..
                         32_768 + Long_Long_Integer (K + 1) * 2_147_483_648);
               Acc := Acc + Long_Long_Integer (S (I, K)) * Long_Long_Integer (A (K, J));
            end loop;
            Result (I, J) := Mod_Q (Acc);
         end loop;
      end loop;
   end Mul_S_Aplus_E;

   procedure Mul_S_Bplus_E
     (S      : Signed_Nbar_N;
      B_In   : Matrix_N_Nbar;
      E      : Signed_Nbar_Nbar;
      Result : out Matrix_Nbar_Nbar)
   is
      Acc : Long_Long_Integer;
   begin
      --  V = S'*B + E''.
      for I in 0 .. N_Bar - 1 loop
         for J in 0 .. N_Bar - 1 loop
            Acc := Long_Long_Integer (E (I, J));
            for K in 0 .. N - 1 loop
               pragma Loop_Invariant
                 (Acc in -32_768 - Long_Long_Integer (K + 1) * 2_147_483_648 ..
                         32_768 + Long_Long_Integer (K + 1) * 2_147_483_648);
               Acc := Acc + Long_Long_Integer (S (I, K)) * Long_Long_Integer (B_In (K, J));
            end loop;
            Result (I, J) := Mod_Q (Acc);
         end loop;
      end loop;
   end Mul_S_Bplus_E;

   procedure Mul_Bp_S
     (BP     : Matrix_Nbar_N;
      ST     : Signed_Nbar_N;
      Result : out Matrix_Nbar_Nbar)
   is
      Acc : Long_Long_Integer;
   begin
      --  C - B'*S.  ST stores the secret matrix transposed.
      for I in 0 .. N_Bar - 1 loop
         for J in 0 .. N_Bar - 1 loop
            Acc := 0;
            for K in 0 .. N - 1 loop
               pragma Loop_Invariant
                 (Acc in -32_768 - Long_Long_Integer (K + 1) * 2_147_483_648 ..
                         32_768 + Long_Long_Integer (K + 1) * 2_147_483_648);
               Acc := Acc + Long_Long_Integer (BP (I, K)) * Long_Long_Integer (ST (J, K));
            end loop;
            Result (I, J) := Mod_Q (Acc);
         end loop;
      end loop;
   end Mul_Bp_S;

   ---------------------------------------------------------------------------
   --  Matrix A expansion (Section 7.7), branching on the static A_Method.
   ---------------------------------------------------------------------------

   procedure Generate_A_AES (Seed_A : Seed_A_Bytes; A : out Matrix_N_N)
     with Pre => A_Method = Gen_A_AES128
   is
      Input : Byte_Array (0 .. 15) := (others => 0);
      Block : Byte_Array (0 .. 15) := (others => 0);
      Raw   : Interfaces.Unsigned_16;
      Col   : Natural;
   begin
      A := (others => (others => 0));
      --  Section 7.7.1: A = AES128_seedA(i || j || 0...), i and j as 16-bit
      --  little-endian integers, eight coefficients per block.
      for I in 0 .. N - 1 loop
         Store_LE16 (Interfaces.Unsigned_16 (I), Input, 0);
         for J_Block in 0 .. (N / 8) - 1 loop
            Col := J_Block * 8;
            Store_LE16 (Interfaces.Unsigned_16 (Col), Input, 2);
            Native_AES128_ECB (Seed_A, Input, Block);
            for K in 0 .. 7 loop
               Raw := LE16 (Block, 2 * K);
               A (I, Col + K) := Coefficient (Integer (Raw) mod Q);
            end loop;
         end loop;
      end loop;
   end Generate_A_AES;

   procedure Generate_A_SHAKE (Seed_A : Seed_A_Bytes; A : out Matrix_N_N)
     with Pre => A_Method = Gen_A_SHAKE128
   is
      Input : Byte_Array (0 .. Len_A + 1) := (others => 0);
      Row   : Byte_Array (0 .. 2 * N - 1) := (others => 0);
      Raw   : Interfaces.Unsigned_16;
   begin
      A := (others => (others => 0));
      --  Section 7.7.2: row i is SHAKE128(i || seedA, 16*n bits), with i in
      --  16-bit little-endian form and coefficients interpreted little-endian.
      for I in 0 .. N - 1 loop
         Store_LE16 (Interfaces.Unsigned_16 (I), Input, 0);
         Copy (Seed_A, Input (2 .. Input'Last));
         Native_SHAKE128 (Input, Row);
         for J in 0 .. N - 1 loop
            Raw := LE16 (Row, 2 * J);
            A (I, J) := Coefficient (Integer (Raw) mod Q);
         end loop;
      end loop;
   end Generate_A_SHAKE;

   procedure Generate_A (Seed_A : Seed_A_Bytes; A : out Matrix_N_N) is
   begin
      case A_Method is
         when Gen_A_AES128   => Generate_A_AES (Seed_A, A);
         when Gen_A_SHAKE128 => Generate_A_SHAKE (Seed_A, A);
      end case;
   end Generate_A;

   procedure Hash_PK (PK : Public_Key; PKH : out Shared_Key) is
   begin
      --  Section 8.1 step 9 and Section 8.2 step 2.
      XOF (PK, PKH);
   end Hash_PK;

   ---------------------------------------------------------------------------
   --  KEM orchestration (Sections 8.1-8.3).
   ---------------------------------------------------------------------------

   procedure Keygen_Deterministic
     (Seed : Keygen_Seed; PK : out Public_Key; SK : out Secret_Key)
   is
      S        : Byte_Array (0 .. Len_Sec - 1) := (others => 0);
      Seed_SE  : Seed_SE_Bytes := (others => 0);
      Z        : Seed_A_Bytes := (others => 0);
      Seed_A   : Seed_A_Bytes := (others => 0);
      A        : Matrix_N_N := (others => (others => 0));
      R_Input  : Byte_Array (0 .. Len_SE) := (others => 0);
      R        : Byte_Array (0 .. Keygen_Random_Bytes - 1) := (others => 0);
      R_ST     : Byte_Array (0 .. 2 * N_Bar * N - 1) := (others => 0);
      R_E      : Byte_Array (0 .. 2 * N * N_Bar - 1) := (others => 0);
      ST       : Signed_Nbar_N := (others => (others => 0));
      E        : Signed_N_Nbar := (others => (others => 0));
      B_Mat    : Matrix_N_Nbar := (others => (others => 0));
      B_Packed : Packed_B := (others => 0);
      PKH      : Shared_Key := (others => 0);
      Off      : Natural;
   begin
      PK := (others => 0);
      SK := (others => 0);
      --  Section 8.1, step 1: deterministic entry point supplies s, seedSE, z.
      Copy (Seed (0 .. Len_Sec - 1), S);
      Copy (Seed (Len_Sec .. Len_Sec + Len_SE - 1), Seed_SE);
      Copy (Seed (Len_Sec + Len_SE .. Seed'Last), Z);

      --  Section 8.1, steps 2-8.
      XOF (Z, Seed_A);
      Generate_A (Seed_A, A);
      R_Input (0) := 16#5F#;
      Copy (Seed_SE, R_Input (1 .. R_Input'Last));
      XOF (R_Input, R);
      Copy (R (0 .. R_ST'Length - 1), R_ST);
      Copy (R (R_ST'Length .. R'Last), R_E);
      Sample_Nbar_N (R_ST, ST);
      Sample_N_Nbar (R_E, E);
      Mul_A_Splus_E (A, ST, E, B_Mat);
      Pack_N_Nbar (B_Mat, B_Packed);

      Copy (Seed_A, PK (0 .. Len_A - 1));
      Copy (B_Packed, PK (Len_A .. PK'Last));
      Hash_PK (PK, PKH);

      --  Section 8.1, step 10: sk = s || seedA || b || ST || pkh.
      Copy (S, SK (0 .. Len_Sec - 1));
      Copy (PK, SK (Len_Sec .. Len_Sec + Public_Key_Bytes - 1));
      Off := Len_Sec + Public_Key_Bytes;
      for I in 0 .. N_Bar - 1 loop
         pragma Loop_Invariant (Off = Len_Sec + Public_Key_Bytes + 2 * I * N);
         for J in 0 .. N - 1 loop
            pragma Loop_Invariant
              (Off = Len_Sec + Public_Key_Bytes + 2 * (I * N + J));
            Store_Signed_LE16 (ST (I, J), SK, Off);
            Off := Off + 2;
         end loop;
      end loop;
      Copy (PKH, SK (Off .. SK'Last));
   end Keygen_Deterministic;

   procedure Keygen (PK : out Public_Key; SK : out Secret_Key) is
      Seed : Keygen_Seed;
   begin
      Native_Random_Bytes (Seed);
      Keygen_Deterministic (Seed, PK, SK);
   end Keygen;

   procedure Encaps_Deterministic
     (Seed : Encaps_Seed; PK : Public_Key; CT : out Ciphertext; SS : out Shared_Key)
   is
      U          : Byte_Array (0 .. Len_Sec - 1) := (others => 0);
      Salt       : Byte_Array (0 .. Len_Salt - 1) := (others => 0);
      PKH        : Shared_Key := (others => 0);
      SeedK_In   : Byte_Array (0 .. Len_Sec + Len_Sec + Len_Salt - 1) := (others => 0);
      SeedK_Out  : Byte_Array (0 .. Len_SE + Len_Sec - 1) := (others => 0);
      Seed_SE    : Seed_SE_Bytes := (others => 0);
      K          : Shared_Key := (others => 0);
      R_Input    : Byte_Array (0 .. Len_SE) := (others => 0);
      R          : Byte_Array (0 .. Encaps_Random_Bytes - 1) := (others => 0);
      R_S        : Byte_Array (0 .. 2 * N_Bar * N - 1) := (others => 0);
      R_E        : Byte_Array (0 .. 2 * N_Bar * N - 1) := (others => 0);
      R_Epp      : Byte_Array (0 .. 2 * N_Bar * N_Bar - 1) := (others => 0);
      Seed_A     : Seed_A_Bytes := (others => 0);
      A          : Matrix_N_N := (others => (others => 0));
      S_Prime    : Signed_Nbar_N := (others => (others => 0));
      E_Prime    : Signed_Nbar_N := (others => (others => 0));
      Epp        : Signed_Nbar_Nbar := (others => (others => 0));
      BP         : Matrix_Nbar_N := (others => (others => 0));
      C_Mat      : Matrix_Nbar_Nbar := (others => (others => 0));
      B_Mat      : Matrix_N_Nbar := (others => (others => 0));
      V          : Matrix_Nbar_Nbar := (others => (others => 0));
      Enc_U      : Matrix_Nbar_Nbar := (others => (others => 0));
      C1         : Packed_B := (others => 0);
      C2         : Packed_C := (others => 0);
      SS_Input   : Byte_Array (0 .. Ciphertext_Bytes + Len_Sec - 1) := (others => 0);
   begin
      CT := (others => 0);
      SS := (others => 0);
      Copy (Seed (0 .. Len_Sec - 1), U);
      Copy (Seed (Len_Sec .. Seed'Last), Salt);
      Hash_PK (PK, PKH);

      --  Section 8.2, step 3: seedSE || k = SHAKE(pkh || u || salt).
      Copy (PKH, SeedK_In (0 .. Len_Sec - 1));
      Copy (U, SeedK_In (Len_Sec .. 2 * Len_Sec - 1));
      Copy (Salt, SeedK_In (2 * Len_Sec .. SeedK_In'Last));
      XOF (SeedK_In, SeedK_Out);
      Copy (SeedK_Out (0 .. Len_SE - 1), Seed_SE);
      Copy (SeedK_Out (Len_SE .. SeedK_Out'Last), K);

      --  Section 8.2, steps 4-14.
      R_Input (0) := 16#96#;
      Copy (Seed_SE, R_Input (1 .. R_Input'Last));
      XOF (R_Input, R);
      Copy (R (0 .. R_S'Length - 1), R_S);
      Copy (R (R_S'Length .. R_S'Length + R_E'Length - 1), R_E);
      Copy (R (R_S'Length + R_E'Length .. R'Last), R_Epp);
      Sample_Nbar_N (R_S, S_Prime);
      Sample_Nbar_N (R_E, E_Prime);
      Sample_Nbar_Nbar (R_Epp, Epp);
      Copy (PK (0 .. Len_A - 1), Seed_A);
      Generate_A (Seed_A, A);
      Mul_S_Aplus_E (S_Prime, A, E_Prime, BP);
      Pack_Nbar_N (BP, C1);
      Unpack_N_Nbar (PK (Len_A .. PK'Last), B_Mat);
      Mul_S_Bplus_E (S_Prime, B_Mat, Epp, V);
      Encode (U, Enc_U);
      for I in 0 .. N_Bar - 1 loop
         for J in 0 .. N_Bar - 1 loop
            C_Mat (I, J) :=
              Coefficient ((Integer (V (I, J)) + Integer (Enc_U (I, J))) mod Q);
         end loop;
      end loop;
      Pack_Nbar_Nbar (C_Mat, C2);
      Copy (C1, CT (0 .. C1'Length - 1));
      Copy (C2, CT (C1'Length .. C1'Length + C2'Length - 1));
      Copy (Salt, CT (C1'Length + C2'Length .. CT'Last));

      --  Section 8.2, step 15.
      Copy (CT, SS_Input (0 .. Ciphertext_Bytes - 1));
      Copy (K, SS_Input (Ciphertext_Bytes .. SS_Input'Last));
      XOF (SS_Input, SS);
   end Encaps_Deterministic;

   procedure Encaps (PK : Public_Key; CT : out Ciphertext; SS : out Shared_Key) is
      Seed : Encaps_Seed;
   begin
      Native_Random_Bytes (Seed);
      Encaps_Deterministic (Seed, PK, CT, SS);
   end Encaps;

   procedure Decaps (CT : Ciphertext; SK : Secret_Key; SS : out Shared_Key) is
      S          : Shared_Key := (others => 0);
      PK         : Public_Key := (others => 0);
      Seed_A     : Seed_A_Bytes := (others => 0);
      B_Packed   : Packed_B := (others => 0);
      PKH        : Shared_Key := (others => 0);
      ST         : Signed_Nbar_N := (others => (others => 0));
      BP         : Matrix_Nbar_N := (others => (others => 0));
      C_Mat      : Matrix_Nbar_Nbar := (others => (others => 0));
      BS         : Matrix_Nbar_Nbar := (others => (others => 0));
      M          : Matrix_Nbar_Nbar := (others => (others => 0));
      U_Prime    : Shared_Key := (others => 0);
      Salt       : Byte_Array (0 .. Len_Salt - 1) := (others => 0);
      SeedK_In   : Byte_Array (0 .. Len_Sec + Len_Sec + Len_Salt - 1) := (others => 0);
      SeedK_Out  : Byte_Array (0 .. Len_SE + Len_Sec - 1) := (others => 0);
      Seed_SE    : Seed_SE_Bytes := (others => 0);
      K_Prime    : Shared_Key := (others => 0);
      R_Input    : Byte_Array (0 .. Len_SE) := (others => 0);
      R          : Byte_Array (0 .. Encaps_Random_Bytes - 1) := (others => 0);
      R_S        : Byte_Array (0 .. 2 * N_Bar * N - 1) := (others => 0);
      R_E        : Byte_Array (0 .. 2 * N_Bar * N - 1) := (others => 0);
      R_Epp      : Byte_Array (0 .. 2 * N_Bar * N_Bar - 1) := (others => 0);
      A          : Matrix_N_N := (others => (others => 0));
      S_Prime    : Signed_Nbar_N := (others => (others => 0));
      E_Prime    : Signed_Nbar_N := (others => (others => 0));
      Epp        : Signed_Nbar_Nbar := (others => (others => 0));
      BP_Check   : Matrix_Nbar_N := (others => (others => 0));
      B_Mat      : Matrix_N_Nbar := (others => (others => 0));
      V          : Matrix_Nbar_Nbar := (others => (others => 0));
      Enc_U      : Matrix_Nbar_Nbar := (others => (others => 0));
      C_Check    : Matrix_Nbar_Nbar := (others => (others => 0));
      C1_Check   : Packed_B := (others => 0);
      C2_Check   : Packed_C := (others => 0);
      K_Bar      : Shared_Key := (others => 0);
      SS_Input   : Byte_Array (0 .. Ciphertext_Bytes + Len_Sec - 1) := (others => 0);
      Good       : Boolean;
      Off        : Natural;
   begin
      SS := (others => 0);
      --  Section 8.3, steps 1-4.
      Copy (SK (0 .. Len_Sec - 1), S);
      Copy (SK (Len_Sec .. Len_Sec + Public_Key_Bytes - 1), PK);
      Copy (PK (0 .. Len_A - 1), Seed_A);
      Copy (PK (Len_A .. PK'Last), B_Packed);
      Off := Len_Sec + Public_Key_Bytes;
      for I in 0 .. N_Bar - 1 loop
         pragma Loop_Invariant (Off = Len_Sec + Public_Key_Bytes + 2 * I * N);
         for J in 0 .. N - 1 loop
            pragma Loop_Invariant
              (Off = Len_Sec + Public_Key_Bytes + 2 * (I * N + J));
            ST (I, J) := Load_Signed_LE16 (SK, Off);
            Off := Off + 2;
         end loop;
      end loop;
      Copy (SK (Off .. SK'Last), PKH);

      Unpack_Nbar_N (CT (0 .. Packed_B'Length - 1), BP);
      Unpack_Nbar_Nbar
        (CT (Packed_B'Length .. Packed_B'Length + Packed_C'Length - 1), C_Mat);
      Mul_Bp_S (BP, ST, BS);
      for I in 0 .. N_Bar - 1 loop
         for J in 0 .. N_Bar - 1 loop
            M (I, J) :=
              Coefficient ((Integer (C_Mat (I, J)) - Integer (BS (I, J))) mod Q);
         end loop;
      end loop;
      Decode (M, U_Prime);

      --  Section 8.3, steps 5-14: recompute the ciphertext from u'.
      Copy (CT (Ciphertext_Bytes - Len_Salt .. CT'Last), Salt);
      Copy (PKH, SeedK_In (0 .. Len_Sec - 1));
      Copy (U_Prime, SeedK_In (Len_Sec .. 2 * Len_Sec - 1));
      Copy (Salt, SeedK_In (2 * Len_Sec .. SeedK_In'Last));
      XOF (SeedK_In, SeedK_Out);
      Copy (SeedK_Out (0 .. Len_SE - 1), Seed_SE);
      Copy (SeedK_Out (Len_SE .. SeedK_Out'Last), K_Prime);

      R_Input (0) := 16#96#;
      Copy (Seed_SE, R_Input (1 .. R_Input'Last));
      XOF (R_Input, R);
      Copy (R (0 .. R_S'Length - 1), R_S);
      Copy (R (R_S'Length .. R_S'Length + R_E'Length - 1), R_E);
      Copy (R (R_S'Length + R_E'Length .. R'Last), R_Epp);
      Sample_Nbar_N (R_S, S_Prime);
      Sample_Nbar_N (R_E, E_Prime);
      Sample_Nbar_Nbar (R_Epp, Epp);
      Generate_A (Seed_A, A);
      Mul_S_Aplus_E (S_Prime, A, E_Prime, BP_Check);
      Unpack_N_Nbar (B_Packed, B_Mat);
      Mul_S_Bplus_E (S_Prime, B_Mat, Epp, V);
      Encode (U_Prime, Enc_U);
      for I in 0 .. N_Bar - 1 loop
         for J in 0 .. N_Bar - 1 loop
            C_Check (I, J) :=
              Coefficient ((Integer (V (I, J)) + Integer (Enc_U (I, J))) mod Q);
         end loop;
      end loop;
      Pack_Nbar_N (BP_Check, C1_Check);
      Pack_Nbar_Nbar (C_Check, C2_Check);

      Good := Equal_Packed_B (CT (0 .. Packed_B'Length - 1), C1_Check) and
        Equal_Packed_C
          (CT (Packed_B'Length .. Packed_B'Length + Packed_C'Length - 1), C2_Check);
      Select_Key (Good, K_Prime, S, K_Bar);

      --  Section 8.3, steps 15-16: ss = SHAKE(c1 || c2 || salt || selected key).
      Copy (CT, SS_Input (0 .. Ciphertext_Bytes - 1));
      Copy (K_Bar, SS_Input (Ciphertext_Bytes .. SS_Input'Last));
      XOF (SS_Input, SS);
   end Decaps;

end SPARK.Crypto.Frodo.Scheme;

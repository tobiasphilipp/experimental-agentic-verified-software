--  Empirical probe: does Curve25519.Pack ever see a limb outside [0, 2**16)
--  after its carry sequence?  Pack carries a temporary raise Program_Error guard;
--  this driver hammers it with (a) uniform random limbs over the full Pack input
--  domain [-Bin, Bin], and (b) targeted residues near 0 and near p (incl.
--  perturbed representations with negative limbs), where the negative-limb-0
--  case would arise if it ever does.  Exit 1 (with the raised message) on a hit.

pragma Ada_2022;
with Ada.Command_Line;       use Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;
with Ada.Exceptions;         use Ada.Exceptions;
with Interfaces;             use Interfaces;
with SPARK.Crypto.Curve25519; use SPARK.Crypto.Curve25519;
with SPARK.Crypto.Backend;

procedure Pack_Probe is
   package C renames SPARK.Crypto.Curve25519;

   subtype Byte_Array is SPARK.Crypto.Backend.Byte_Array;

   State : Unsigned_64 :=
     (if Argument_Count >= 1 then Unsigned_64'Value (Argument (1))
      else 16#243F6A8885A308D3#);
   function Rnd return Unsigned_64 is
   begin
      State := State xor Shift_Left (State, 13);
      State := State xor Shift_Right (State, 7);
      State := State xor Shift_Left (State, 17);
      return State;
   end Rnd;

   Bin : constant := 2 ** 20;   --  Pack input tolerance (matches the spec).
   Hits : Natural := 0;

   procedure Try (G : C.GF; Label : String) is
      O : Byte_Array (1 .. 32);
   begin
      C.Pack (O, G);
   exception
      when E : others =>
         Hits := Hits + 1;
         if Hits <= 12 then
            Put_Line ("HIT [" & Label & "]: " & Exception_Message (E));
         end if;
   end Try;

   --  Canonical radix-2**16 digits of p = 2**255 - 19.
   P_Limb : constant array (0 .. 15) of I64 :=
     (0 => 16#FFED#, 15 => 16#7FFF#, others => 16#FFFF#);

   Iters : constant Positive :=
     (if Argument_Count >= 2 then Positive'Value (Argument (2)) else 2_000_000);
begin
   --  (a) Uniform random limbs over [-Bin, Bin].
   for I in 1 .. Iters loop
      declare
         G : C.GF;
      begin
         for K in G'Range loop
            G (K) := I64 (Rnd mod (2 * Bin + 1)) - Bin;
         end loop;
         Try (G, "rand");
      end;
   end loop;

   --  (b) Targeted residues near 0 and near p, canonical and perturbed.
   for K in 0 .. 64 loop
      declare
         Gp : C.GF;   --  p - K  (canonical)
         Gk : C.GF;   --  K      (canonical, low limb)
         Bo : I64;
      begin
         --  K (small): single low limb.
         Gk := (others => 0);
         Gk (0) := I64 (K);
         Try (Gk, "k=" & K'Image);

         --  p - K canonical: borrow K out of limb 0.
         Gp := (for J in 0 .. 15 => P_Limb (J));
         if I64 (K) <= Gp (0) then
            Gp (0) := Gp (0) - I64 (K);
         else
            Gp (0) := Gp (0) - I64 (K) + 65536;
            Gp (1) := Gp (1) - 1;
         end if;
         Try (Gp, "p-" & K'Image);

         --  Perturbed: drive limb 0 negative by lending 2**16 down from limb 1.
         Gp (0) := Gp (0) - 65536;
         Gp (1) := Gp (1) + 1;
         Try (Gp, "p-" & K'Image & " perturbed");

         --  Perturbed K: negative low limb compensated by limb 1.
         Gk (0) := I64 (K) - 65536;
         Gk (1) := 1;
         Bo := Gk (0);   --  (silence "could be constant" noise)
         pragma Assert (Bo < 0);
         Try (Gk, "k=" & K'Image & " perturbed");
      end;
   end loop;

   if Hits = 0 then
      Put_Line ("ok - no Pack limb left [0,2**16) over"
                & Iters'Image & " random + targeted cases");
   else
      Put_Line ("not ok - Pack limb out of range:" & Hits'Image & " hits");
      Set_Exit_Status (Failure);
   end if;
end Pack_Probe;

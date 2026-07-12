--  Functional self-test for SPARK.Crypto.XMSS: keygen -> sign -> verify
--  round-trips, tamper / wrong-message rejection, and determinism (a fixed seed
--  yields a fixed root).  RFC 8391 ships no embedded KATs and XMSS verification
--  is independent of the keygen PRF, so this is the validation backbone.

with Ada.Command_Line; use Ada.Command_Line;
with Ada.Text_IO;      use Ada.Text_IO;
with Interfaces;       use type Interfaces.Unsigned_8;
with SPARK.Crypto.XMSS;

procedure XMSS_KAT is
   package X renames SPARK.Crypto.XMSS;
   use type X.Byte;
   use type X.Byte_Array;

   Failures : Natural := 0;

   procedure Roundtrip (Name : String; P : X.Parameter_Set) is
      SK_Seed  : constant X.Byte_Array (1 .. 32) := (others => 16#11#);
      SK_PRF   : constant X.Byte_Array (1 .. 32) := (others => 16#22#);
      Pub_Seed : constant X.Byte_Array (1 .. 32) := (others => 16#33#);
      Msg      : constant X.Byte_Array (1 .. 9) :=
        (16#58#, 16#4d#, 16#53#, 16#53#, 16#20#, 16#74#, 16#65#, 16#73#, 16#74#);
      SK, SK2  : X.Private_Key;
      PK, PK2  : X.Byte_Array (1 .. X.XMSS_Public_Key_Length);
      Sig      : X.Byte_Array (1 .. X.XMSS_Signature_Length (P));
      Ok       : Boolean;
   begin
      X.KeyGen (P, SK_Seed, SK_PRF, Pub_Seed, SK, PK);

      --  Determinism: regenerate, expect identical public key.
      X.KeyGen (P, SK_Seed, SK_PRF, Pub_Seed, SK2, PK2);
      if PK = PK2 then
         Put_Line ("ok - " & Name & " keygen deterministic");
      else
         Put_Line ("not ok - " & Name & " keygen not deterministic");
         Failures := Failures + 1;
      end if;

      X.Sign (SK, Msg, Sig, Ok);
      if Ok and then X.Verify (PK, Msg, Sig) then
         Put_Line ("ok - " & Name & " keygen/sign/verify round-trip");
      else
         Put_Line ("not ok - " & Name & " round-trip");
         Failures := Failures + 1;
      end if;

      declare
         Bad : X.Byte_Array := Sig;
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;
         if X.Verify (PK, Msg, Bad) then
            Put_Line ("not ok - " & Name & " accepted tampered signature");
            Failures := Failures + 1;
         else
            Put_Line ("ok - " & Name & " rejects tampered signature");
         end if;
      end;

      declare
         Other : constant X.Byte_Array (1 .. 9) := (others => 0);
      begin
         if X.Verify (PK, Other, Sig) then
            Put_Line ("not ok - " & Name & " accepted wrong message");
            Failures := Failures + 1;
         else
            Put_Line ("ok - " & Name & " rejects wrong message");
         end if;
      end;

      X.Sign (SK, Msg, Sig, Ok);
      if Ok and then X.Verify (PK, Msg, Sig) then
         Put_Line ("ok - " & Name & " second signature (idx advanced) verifies");
      else
         Put_Line ("not ok - " & Name & " second signature");
         Failures := Failures + 1;
      end if;
   end Roundtrip;
   procedure MT_Roundtrip (Name : String; P : X.MT_Parameter_Set) is
      SK_Seed  : constant X.Byte_Array (1 .. 32) := (others => 16#44#);
      SK_PRF   : constant X.Byte_Array (1 .. 32) := (others => 16#55#);
      Pub_Seed : constant X.Byte_Array (1 .. 32) := (others => 16#66#);
      Msg      : constant X.Byte_Array (1 .. 6) :=
        (16#4d#, 16#54#, 16#20#, 16#6d#, 16#73#, 16#67#);
      SK       : X.MT_Private_Key;
      PK       : X.Byte_Array (1 .. X.MT_Public_Key_Length);
      Sig      : X.Byte_Array (1 .. X.MT_Signature_Length (P));
      Ok       : Boolean;
   begin
      X.MT_KeyGen (P, SK_Seed, SK_PRF, Pub_Seed, SK, PK);
      X.MT_Sign (SK, Msg, Sig, Ok);
      if Ok and then X.MT_Verify (PK, Msg, Sig) then
         Put_Line ("ok - " & Name & " MT keygen/sign/verify round-trip");
      else
         Put_Line ("not ok - " & Name & " MT round-trip");
         Failures := Failures + 1;
      end if;
      declare
         Bad : X.Byte_Array := Sig;
      begin
         Bad (Bad'Last) := Bad (Bad'Last) xor 1;
         if X.MT_Verify (PK, Msg, Bad) then
            Put_Line ("not ok - " & Name & " MT accepted tampered signature");
            Failures := Failures + 1;
         else
            Put_Line ("ok - " & Name & " MT rejects tampered signature");
         end if;
      end;
      X.MT_Sign (SK, Msg, Sig, Ok);
      if Ok and then X.MT_Verify (PK, Msg, Sig) then
         Put_Line ("ok - " & Name & " MT second signature verifies");
      else
         Put_Line ("not ok - " & Name & " MT second signature");
         Failures := Failures + 1;
      end if;
   end MT_Roundtrip;

   --  Verify the CASE/SCHEME/PK/MSG/SIG triples harvested from xmss-reference.
   type Holder is access X.Byte_Array;

   function Nibble (C : Character) return X.Byte is
   begin
      case C is
         when '0' .. '9' => return X.Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return X.Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when others     => raise Constraint_Error;
      end case;
   end Nibble;

   function From_Hex (H : String) return X.Byte_Array is
      R : X.Byte_Array (1 .. H'Length / 2);
      P : Natural := H'First;
   begin
      for I in R'Range loop
         R (I) := 16 * Nibble (H (P)) + Nibble (H (P + 1));
         P := P + 2;
      end loop;
      return R;
   end From_Hex;

   procedure Check_Ref_File (Ref_Path : String) is
      F   : File_Type;
      Ln  : String (1 .. 20000);
      L2  : Natural;
      Scheme : String (1 .. 4) := (others => ' ');
      SchemeL : Natural := 0;
      Name : String (1 .. 64) := (others => ' ');
      NL   : Natural := 0;
      PK, MSG : Holder;

      procedure Verify_Triple (Sig_Bytes : X.Byte_Array) is
         Is_MT : constant Boolean := SchemeL = 2 and then Scheme (1 .. 2) = "mt";
         Good  : Boolean;
      begin
         if Is_MT then Good := X.MT_Verify (PK.all, MSG.all, Sig_Bytes);
         else Good := X.Verify (PK.all, MSG.all, Sig_Bytes); end if;
         if Good then
            Put_Line ("ok - xmss-reference " & Name (1 .. NL) & " verifies");
         else
            Put_Line ("not ok - xmss-reference " & Name (1 .. NL) & " failed");
            Failures := Failures + 1;
         end if;
         declare
            Bad : X.Byte_Array := Sig_Bytes;
         begin
            Bad (Bad'Last) := Bad (Bad'Last) xor 1;
            if Is_MT then Good := X.MT_Verify (PK.all, MSG.all, Bad);
            else Good := X.Verify (PK.all, MSG.all, Bad); end if;
            if Good then
               Put_Line ("not ok - xmss-reference " & Name (1 .. NL) & " tamper accepted");
               Failures := Failures + 1;
            else
               Put_Line ("ok - xmss-reference " & Name (1 .. NL) & " rejects tamper");
            end if;
         end;
      end Verify_Triple;
   begin
      begin
         Open (F, In_File, Ref_Path);
      exception
         when others =>
            Put_Line ("note: " & Ref_Path & " absent; skipping reference KATs");
            return;
      end;
      while not End_Of_File (F) loop
         Get_Line (F, Ln, L2);
         if L2 > 0 and then Ln (1) /= '#' then
            declare
               Sp : Natural := 0;
            begin
               for I in 1 .. L2 loop
                  if Ln (I) = ' ' then Sp := I; exit; end if;
               end loop;
               if Sp > 0 then
                  declare
                     Tag : constant String := Ln (1 .. Sp - 1);
                     Val : constant String := Ln (Sp + 1 .. L2);
                  begin
                     if Tag = "CASE" then NL := Val'Length; Name (1 .. NL) := Val;
                     elsif Tag = "SCHEME" then SchemeL := Val'Length; Scheme (1 .. SchemeL) := Val;
                     elsif Tag = "PK" then PK := new X.Byte_Array'(From_Hex (Val));
                     elsif Tag = "MSG" then MSG := new X.Byte_Array'(From_Hex (Val));
                     elsif Tag = "SIG" and then PK /= null and then MSG /= null then
                        Verify_Triple (From_Hex (Val));
                     end if;
                  end;
               end if;
            end;
         end if;
      end loop;
      Close (F);
   end Check_Ref_File;
begin
   Roundtrip ("XMSS-SHA2_10_256", X.XMSS_SHA2_10_256);
   MT_Roundtrip ("XMSSMT-SHA2_20/4_256", X.XMSSMT_SHA2_20_4_256);
   MT_Roundtrip ("XMSSMT-SHA2_20/2_256", X.XMSSMT_SHA2_20_2_256);

   if Argument_Count >= 1 then
      Check_Ref_File (Argument (1));
   end if;

   if Failures = 0 then
      Put_Line ("ok - all XMSS self-tests passed");
   else
      Put_Line ("not ok - XMSS failures:" & Natural'Image (Failures));
      Set_Exit_Status (Failure);
   end if;
end XMSS_KAT;

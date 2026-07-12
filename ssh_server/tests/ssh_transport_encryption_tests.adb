with AUnit.Assertions;
use AUnit.Assertions;
with Ada.Streams;
use Ada.Streams;
with AUnit.Test_Cases.Registration;

package body Ssh_Transport_Encryption_Tests is

   procedure Register_Tests (T : in out Test_Case) is
      use AUnit.Test_Cases.Registration;
   begin
      Register_Routine (T, Test_Compute_MAC'Access, "Test HMAC computation");
      Register_Routine (T, Test_Ed25519_Signature'Access, "Test Ed25519 signature verification");
   end Register_Tests;

   function Name (T : Test_Case) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SSH Encryption Tests");
   end Name;

   procedure Test_Ed25519_Signature (Test : in out AUnit.Test_Cases.Test_Case'Class) is
      use SSH.Crypto;
      -- Captured from previous successful run
      Data : constant Stream_Element_Array (1 .. 148) := [
         16#00#, 16#00#, 16#00#, 16#20#, 16#12#, 16#C7#, 16#64#, 16#57#, 16#F0#, 16#4B#, 16#D9#, 16#27#, 16#1A#, 16#F1#, 16#58#, 16#BB#, 16#D7#, 16#1A#, 16#8C#, 16#3E#, 16#F2#, 16#FA#, 16#91#, 16#9A#, 16#65#, 16#0A#, 16#30#, 16#07#, 16#D4#, 16#D9#, 16#F9#, 16#00#, 16#BA#, 16#55#, 16#0D#, 16#4C#, 16#32#, 16#00#, 16#00#, 16#00#, 16#04#, 16#72#, 16#6F#, 16#6F#, 16#74#, 16#00#, 16#00#, 16#00#, 16#0E#, 16#73#, 16#73#, 16#68#, 16#2D#, 16#63#, 16#6F#, 16#6E#, 16#6E#, 16#65#, 16#63#, 16#74#, 16#69#, 16#6F#, 16#6E#, 16#00#, 16#00#, 16#00#, 16#09#, 16#70#, 16#75#, 16#62#, 16#6C#, 16#69#, 16#63#, 16#6B#, 16#65#, 16#79#, 16#01#, 16#00#, 16#00#, 16#00#, 16#0B#, 16#73#, 16#73#, 16#68#, 16#2D#, 16#65#, 16#64#, 16#32#, 16#35#, 16#35#, 16#31#, 16#39#, 16#00#, 16#00#, 16#00#, 16#33#, 16#00#, 16#00#, 16#00#, 16#0B#, 16#73#, 16#73#, 16#68#, 16#2D#, 16#65#, 16#64#, 16#32#, 16#35#, 16#35#, 16#31#, 16#39#, 16#00#, 16#00#, 16#00#, 16#20#, 16#E5#, 16#40#, 16#C7#, 16#75#, 16#54#, 16#65#, 16#95#, 16#E5#, 16#46#, 16#1B#, 16#57#, 16#72#, 16#84#, 16#25#, 16#B6#, 16#44#, 16#4B#, 16#5F#, 16#AA#, 16#FF#, 16#17#, 16#82#, 16#5E#, 16#3E#, 16#16#, 16#F0#, 16#05#, 16#66#, 16#26#, 16#71#, 16#26#, 16#F3#];
      
      -- Extracted from the previous session (as raw bytes, not hex)
      -- This was in the logs: 33 25 9 43 127 251 37 150 113 193 94 12 130 219 155 240 69 211 170 21 135 76 1 128 68 242 122 211 163 44 159 22 125 14 208 227 14 112 188 5 204 221 33 224 122 118 129 27 53 90 109 45 156 116 250 224 151 5 137 46 108 186 193 4
      Sig : constant Signature_64 := [16#21#, 16#19#, 16#09#, 16#2B#, 16#7F#, 16#FB#, 16#25#, 16#96#, 16#71#, 16#C1#, 16#5E#, 16#0C#, 16#82#, 16#DB#, 16#9B#, 16#F0#, 16#45#, 16#D3#, 16#AA#, 16#15#, 16#87#, 16#4C#, 16#01#, 16#80#, 16#44#, 16#F2#, 16#7A#, 16#D3#, 16#A3#, 16#2C#, 16#9F#, 16#16#, 16#7D#, 16#0E#, 16#D0#, 16#E3#, 16#0E#, 16#70#, 16#BC#, 16#05#, 16#CC#, 16#DD#, 16#21#, 16#E0#, 16#7A#, 16#76#, 16#81#, 16#1B#, 16#35#, 16#5A#, 16#6D#, 16#2D#, 16#9C#, 16#74#, 16#FA#, 16#E0#, 16#97#, 16#05#, 16#89#, 16#2E#, 16#6C#, 16#BA#, 16#C1#, 16#04#];
      
      PubKey : constant Key_32 := [16#E5#, 16#40#, 16#C7#, 16#75#, 16#54#, 16#65#, 16#95#, 16#E5#, 16#46#, 16#1B#, 16#57#, 16#72#, 16#84#, 16#25#, 16#B6#, 16#44#, 16#4B#, 16#5F#, 16#AA#, 16#FF#, 16#17#, 16#82#, 16#5E#, 16#3E#, 16#16#, 16#F0#, 16#05#, 16#66#, 16#26#, 16#71#, 16#26#, 16#F3#];
      
      PK_Ctx : System.Address;
      Res    : Interfaces.C.int;
   begin
      PK_Ctx := Load_Public_Key (PubKey);
      Assert (PK_Ctx /= System.Null_Address, "Failed to load public key");
      
      Verify_Signature (PK_Ctx, Data, Sig, Res);
      
      Free_Key (PK_Ctx);
      
      Assert (Res = 1, "Signature verification failed with result" & Res'Img);
   end Test_Ed25519_Signature;

end Ssh_Transport_Encryption_Tests;

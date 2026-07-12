with AUnit.Assertions;
use AUnit.Assertions;
with Ada.Streams;
use Ada.Streams;
with SSH.Transport.Encryption;
with SSH.Transport.Protocol;

package body Decryption_Test is

   overriding
   function Name (T : Test_Case) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("Decryption Test");
   end Name;

   overriding
   procedure Register_Tests (T : in out Test_Case) is
      use AUnit.Test_Cases.Registration;
   begin
      Register_Routine (T, Test_Decryption'Access, "Test Decryption");
   end Register_Tests;

   procedure Test_Decryption (Test : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (Test);
      
      -- Known Key and IV for testing (AES-256-CTR)
      Key : constant Stream_Element_Array (1 .. 32) := [others => 16#AA#];
      IV  : constant Stream_Element_Array (1 .. 16) := [others => 16#00#];
      
      Keys : SSH.Transport.Protocol.Session_Keys;
      
      -- Encrypted packet (Length + PaddingLen + Payload + Padding + MAC)
      -- For simplicity, let's just encrypt a known block and try to decrypt it.
      Data : constant Stream_Element_Array (1 .. 16) := [16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#, 16#08#, 16#09#, 16#0A#, 16#0B#, 16#0C#, 16#0D#, 16#0E#, 16#0F#, 16#10#];
      Encrypted : Stream_Element_Array (1 .. 16);
      Decrypted : Stream_Element_Array (1 .. 16);
   begin
      -- Initialize both directions with the same key/IV so the S2C "encrypt"
      -- and the C2S "decrypt" use matching CTR keystreams.
      Keys.Key_S2C := Key;
      Keys.Key_C2S := Key;
      Keys.IV_S2C  := IV;
      Keys.IV_C2S  := IV;

      SSH.Transport.Encryption.Init_Encryption_Context (Keys);

      -- Encrypt with the S2C counter, decrypt with the (fresh) C2S counter.
      SSH.Transport.Encryption.Process_Cipher
        (Keys.Key_S2C, Keys.Ctr_S2C, Data, Encrypted);
      SSH.Transport.Encryption.Process_Cipher
        (Keys.Key_C2S, Keys.Ctr_C2S, Encrypted, Decrypted);

      -- Assert
      for I in Data'Range loop
         Assert (Data (I) = Decrypted (I), "Decryption failed at byte " & I'Image);
      end loop;
   end Test_Decryption;

   function Suite return Access_Test_Suite is
      S : constant Access_Test_Suite := New_Suite;
      T : constant access Test_Case := new Test_Case;
   begin
      Add_Test (S, T);
      return S;
   end Suite;

end Decryption_Test;

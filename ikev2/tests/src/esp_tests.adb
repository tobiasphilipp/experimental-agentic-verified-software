with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with IKEv2.Types;  use IKEv2.Types;
with IKEv2.Crypto; use IKEv2.Crypto;
with IKEv2.ESP;    use IKEv2.ESP;

package body ESP_Tests is
   use type Octet;
   use type U32;
   use type Byte_Buffer;

   subtype ESP_Pkt is Byte_Buffer (1 .. Max_ESP_Pkt);
   subtype Pay     is Byte_Buffer (1 .. Max_Payload);

   --  ESP-GCM encapsulate -> decapsulate recovers the payload, and a tampered
   --  packet fails the integrity check.
   procedure Test_ESP_Roundtrip
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      SK_E : constant Byte_Buffer (1 .. SK_E_Len) := (others => 16#2C#);
      SPI  : constant Byte_Buffer (1 .. 4) := (16#AB#, 16#CD#, 16#EF#, 16#01#);
      IV   : constant Byte_Buffer (1 .. 8) := (1, 2, 3, 4, 5, 6, 7, 8);
      Payload : constant Byte_Buffer (1 .. 100) := (others => 16#69#);
      Pkt  : ESP_Pkt := (others => 0);
      PLen : Natural;
      Ok   : Boolean;

      Got      : Pay := (others => 0);
      Got_Len  : Payload_Index;
      NH       : Octet;
      Seq_Out  : U32;
      Valid    : Boolean;
   begin
      Encap (SK_E, SPI, 1, 4, Payload, IV, Pkt, PLen, Ok);
      Assert (Ok and PLen > 0, "ESP encap ok");
      --  SPI(4)+Seq(4)+IV(8)+ciphertext(>=100+pad+2)+ICV(16).
      Assert (PLen >= 8 + 8 + 100 + 2 + 16, "ESP packet length plausible");

      Decap (SK_E, SPI, Pkt (1 .. PLen), Got, Got_Len, NH, Seq_Out, Valid);
      Assert (Valid, "ESP decap validates");
      Assert (Got_Len = 100, "payload length recovered");
      Assert (Got (1 .. 100) = Payload, "payload recovered");
      Assert (NH = 4 and Seq_Out = 1, "next header and sequence recovered");

      --  Tamper a ciphertext octet (offset 20 is inside the encrypted body).
      declare
         Bad : ESP_Pkt := Pkt;
      begin
         Bad (20) := Bad (20) xor 16#FF#;
         Decap (SK_E, SPI, Bad (1 .. PLen), Got, Got_Len, NH, Seq_Out, Valid);
         Assert (not Valid, "ESP rejects a tampered packet");
      end;

      --  Wrong SPI is rejected.
      declare
         Other : constant Byte_Buffer (1 .. 4) := (0, 0, 0, 0);
      begin
         Decap (SK_E, Other, Pkt (1 .. PLen), Got, Got_Len, NH, Seq_Out, Valid);
         Assert (not Valid, "ESP rejects a wrong SPI");
      end;
   end Test_ESP_Roundtrip;

   --  CHILD KEYMAT derivation (RFC 7296 §2.17) is deterministic and the two
   --  directional keys differ.
   procedure Test_Child_Keys
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      SK_d : constant Byte_Buffer (1 .. PRF_Len) := (others => 16#5D#);
      Ni   : constant Byte_Buffer (1 .. 32) := (others => 16#01#);
      Nr   : constant Byte_Buffer (1 .. 32) := (others => 16#02#);
      I1, R1, I2, R2 : Byte_Buffer (1 .. SK_E_Len);
   begin
      Derive_Child_Keys (SK_d, Ni, Nr, I1, R1);
      Derive_Child_Keys (SK_d, Ni, Nr, I2, R2);
      Assert (I1 = I2 and R1 = R2, "child key derivation deterministic");
      Assert (I1 /= R1, "the two directional ESP keys differ");
   end Test_Child_Keys;

   --  An end-to-end mini data plane: derive CHILD keys, then send a packet
   --  initiator -> responder using the matching directional keys.
   procedure Test_ESP_With_Child_Keys
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      SK_d : constant Byte_Buffer (1 .. PRF_Len) := (others => 16#7A#);
      Ni   : constant Byte_Buffer (1 .. 32) := (others => 16#11#);
      Nr   : constant Byte_Buffer (1 .. 32) := (others => 16#22#);
      SK_I, SK_R : Byte_Buffer (1 .. SK_E_Len);
      SPI  : constant Byte_Buffer (1 .. 4) := (16#11#, 16#22#, 16#33#, 16#44#);
      IV   : constant Byte_Buffer (1 .. 8) := (others => 16#5A#);
      Payload : constant Byte_Buffer (1 .. 60) := (others => 16#C3#);
      Pkt  : ESP_Pkt := (others => 0);
      PLen : Natural;
      Ok   : Boolean;
      Got  : Pay := (others => 0);
      GL   : Payload_Index;
      NH   : Octet;
      SQ   : U32;
      Valid : Boolean;
   begin
      Derive_Child_Keys (SK_d, Ni, Nr, SK_I, SK_R);
      --  Initiator encrypts with SK_I; responder decrypts with SK_I.
      Encap (SK_I, SPI, 1, 4, Payload, IV, Pkt, PLen, Ok);
      Assert (Ok, "child-keyed ESP encap ok");
      Decap (SK_I, SPI, Pkt (1 .. PLen), Got, GL, NH, SQ, Valid);
      Assert (Valid and GL = 60 and Got (1 .. 60) = Payload,
              "child-keyed ESP round-trip");
   end Test_ESP_With_Child_Keys;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("IKEv2.ESP (userspace data plane)");
   end Name;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_ESP_Roundtrip'Access, "ESP-GCM round-trip");
      Register_Routine (T, Test_Child_Keys'Access, "CHILD KEYMAT derivation");
      Register_Routine (T, Test_ESP_With_Child_Keys'Access, "ESP with child keys");
   end Register_Tests;

end ESP_Tests;

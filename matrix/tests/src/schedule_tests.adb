--  RFC 8448 §3 "Simple 1-RTT Handshake" key-schedule known-answer tests
--  (cipher suite TLS_AES_128_GCM_SHA256, group x25519), plus transcript hash
--  checks.  Every value below is quoted from RFC 8448.
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types;      use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Schedule;   use SPARK.Network.TLS.Schedule;
with SPARK.Network.TLS.Transcript; use SPARK.Network.TLS.Transcript;
with Test_Support; use Test_Support;

package body Schedule_Tests is
   use type Byte_Buffer;

   --  Fixed RFC 8448 values.
   ECDHE : constant Byte_Buffer := From_Hex
     ("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
   TH_SH : constant Byte_Buffer := From_Hex   --  Transcript-Hash(CH..SH)
     ("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
   TH_SF : constant Byte_Buffer := From_Hex   --  Transcript-Hash(CH..server Finished)
     ("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.Network.TLS.Schedule (RFC 8448 KAT)");
   end Name;

   procedure Test_Ladder (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Early, HS, Master : Hash_Output;
      C_HS, S_HS, C_AP, S_AP : Hash_Output;
   begin
      Early_Secret (Early);
      Assert (Byte_Buffer (Early) = From_Hex
        ("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"),
        "Early Secret: " & To_Hex (Early));

      Handshake_Secret (Early, ECDHE, HS);
      Assert (Byte_Buffer (HS) = From_Hex
        ("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"),
        "Handshake Secret: " & To_Hex (HS));

      Client_HS_Traffic (HS, Hash_Output (TH_SH), C_HS);
      Assert (Byte_Buffer (C_HS) = From_Hex
        ("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"),
        "c hs traffic: " & To_Hex (C_HS));

      Server_HS_Traffic (HS, Hash_Output (TH_SH), S_HS);
      Assert (Byte_Buffer (S_HS) = From_Hex
        ("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"),
        "s hs traffic: " & To_Hex (S_HS));

      Master_Secret (HS, Master);
      Assert (Byte_Buffer (Master) = From_Hex
        ("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"),
        "Master Secret: " & To_Hex (Master));

      Client_AP_Traffic (Master, Hash_Output (TH_SF), C_AP);
      Assert (Byte_Buffer (C_AP) = From_Hex
        ("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"),
        "c ap traffic: " & To_Hex (C_AP));

      Server_AP_Traffic (Master, Hash_Output (TH_SF), S_AP);
      Assert (Byte_Buffer (S_AP) = From_Hex
        ("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"),
        "s ap traffic: " & To_Hex (S_AP));
   end Test_Ladder;

   --  Traffic keys/IVs and finished key from the server handshake-traffic
   --  secret (RFC 8448 §3).
   procedure Test_Keys (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      S_HS : constant Hash_Output := Hash_Output (From_Hex
        ("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"));
      Key : AEAD_Key;
      IV  : AEAD_IV;
      FK  : Hash_Output;
   begin
      Traffic_Key_IV (S_HS, Key, IV);
      Assert (Byte_Buffer (Key) = From_Hex ("3fce516009c21727d0f2e4e86ee403bc"),
              "s hs write key: " & To_Hex (Key));
      Assert (Byte_Buffer (IV) = From_Hex ("5d313eb2671276ee13000b30"),
              "s hs write iv: " & To_Hex (IV));

      Finished_Key (S_HS, FK);
      Assert (Byte_Buffer (FK) = From_Hex
        ("008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8"),
        "server finished_key: " & To_Hex (FK));
   end Test_Keys;

   --  Empty transcript hash = SHA-256("") (RFC 8448 shows e3 b0 c4 42 ...).
   procedure Test_Empty_Hash (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      EH : Hash_Output;
   begin
      Empty_Hash (EH);
      Assert (Byte_Buffer (EH) = From_Hex
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        "SHA-256 of empty: " & To_Hex (EH));
   end Test_Empty_Hash;

   --  Appending messages then hashing equals hashing their concatenation; the
   --  HRR rewrite produces message_hash || 00 00 20 || Hash(CH1).
   procedure Test_Transcript (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Tr : Transcript;
      Ok : Boolean;
      M1 : constant Byte_Buffer := (1, 2, 3, 4, 5);
      M2 : constant Byte_Buffer := (6, 7, 8);
      D1, D2 : Hash_Output;
      Whole : constant Byte_Buffer := (1, 2, 3, 4, 5, 6, 7, 8);
      One_Shot : Hash_Output;
   begin
      Reset (Tr);
      Append (Tr, M1, Ok); Assert (Ok, "append m1");
      Append (Tr, M2, Ok); Assert (Ok, "append m2");
      Hash (Tr, D1);

      declare
         Tr2 : Transcript;
      begin
         Reset (Tr2);
         Append (Tr2, Whole, Ok); Assert (Ok, "append whole");
         Hash (Tr2, D2);
      end;
      Assert (D1 = D2, "incremental hash equals one-shot");

      --  HRR rewrite: transcript holding CH1 becomes the synthetic message.
      Reset (Tr);
      Append (Tr, M1, Ok);
      Replace_With_HRR (Tr);
      Hash (Tr, D1);
      --  Recompute by hand: 254 00 00 20 || SHA256(M1).
      declare
         use SPARK.Network.TLS.Transcript;
         H_M1 : Hash_Output;
         T3 : Transcript;
         Synthetic : Byte_Buffer (1 .. 4 + Hash_Len);
      begin
         Reset (T3);
         Append (T3, M1, Ok);
         Hash (T3, H_M1);
         Synthetic (1) := HT_Message_Hash;
         Synthetic (2) := 0;
         Synthetic (3) := 0;
         Synthetic (4) := Octet (Hash_Len);
         Synthetic (5 .. 4 + Hash_Len) := Byte_Buffer (H_M1);
         Reset (T3);
         Append (T3, Synthetic, Ok);
         Hash (T3, One_Shot);
      end;
      Assert (D1 = One_Shot, "HRR synthetic transcript matches §4.4.1");
   end Test_Transcript;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Ladder'Access, "secret ladder (RFC 8448)");
      Register_Routine (T, Test_Keys'Access, "traffic keys + finished key");
      Register_Routine (T, Test_Empty_Hash'Access, "empty transcript hash");
      Register_Routine (T, Test_Transcript'Access, "transcript + HRR rewrite");
   end Register_Tests;

end Schedule_Tests;

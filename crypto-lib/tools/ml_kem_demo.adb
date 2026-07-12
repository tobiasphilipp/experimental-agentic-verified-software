with Ada.Text_IO;
with Interfaces;
with SPARK.Crypto.ML_KEM;

procedure ML_KEM_Demo is
   use Ada.Text_IO;
   use type SPARK.Crypto.ML_KEM.Byte_Array;

   function Hex (B : SPARK.Crypto.ML_KEM.Byte) return String is
      Hex_Digits : constant String := "0123456789abcdef";
      V      : constant Natural := Natural (B);
   begin
      return Hex_Digits (V / 16 + 1) & Hex_Digits (V mod 16 + 1);
   end Hex;

   procedure Print_Prefix (Label : String; Data : SPARK.Crypto.ML_KEM.Byte_Array) is
   begin
      Put (Label & ": ");
      for I in Data'First .. Data'First + 15 loop
         Put (Hex (Data (I)));
      end loop;
      Put_Line ("...");
   end Print_Prefix;

   Params : constant SPARK.Crypto.ML_KEM.Parameter_Set := SPARK.Crypto.ML_KEM.ML_KEM_768;
   EK     : SPARK.Crypto.ML_KEM.Byte_Array (1 .. SPARK.Crypto.ML_KEM.Encapsulation_Key_Length (Params));
   DK     : SPARK.Crypto.ML_KEM.Byte_Array (1 .. SPARK.Crypto.ML_KEM.Decapsulation_Key_Length (Params));
   CT     : SPARK.Crypto.ML_KEM.Byte_Array (1 .. SPARK.Crypto.ML_KEM.Ciphertext_Length (Params));
   K1     : SPARK.Crypto.ML_KEM.Shared_Secret;
   K2     : SPARK.Crypto.ML_KEM.Shared_Secret;
begin
   SPARK.Crypto.ML_KEM.KeyGen (Params, EK, DK);
   SPARK.Crypto.ML_KEM.Encaps (Params, EK, K1, CT);
   SPARK.Crypto.ML_KEM.Decaps (Params, DK, CT, K2);

   Put_Line ("ML-KEM-768 roundtrip: " & (if K1 = K2 then "ok" else "failed"));
   Print_Prefix ("ek", EK);
   Print_Prefix ("ct", CT);
   Print_Prefix ("shared secret", K1);
end ML_KEM_Demo;

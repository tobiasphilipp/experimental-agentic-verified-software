--  RFC 5869 Appendix A known-answer tests (the SHA-256 cases A.1-A.3).
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.HKDF;
with Test_Support; use Test_Support;

package body HKDF_Tests is
   use type Byte_Buffer;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.Network.TLS.HKDF (RFC 5869 KAT)");
   end Name;

   procedure Check_Case
     (IKM_H, Salt_H, Info_H, PRK_H, OKM_H : String; L : Positive)
   is
      Salt : constant Byte_Buffer := From_Hex (Salt_H);
      IKM  : constant Byte_Buffer := From_Hex (IKM_H);
      Info : constant Byte_Buffer := From_Hex (Info_H);
      PRK  : Hash_Output;
      OKM  : Byte_Buffer (1 .. L) := (others => 0);
   begin
      SPARK.Network.TLS.HKDF.Extract (Salt, IKM, PRK);
      Assert (Byte_Buffer (PRK) = From_Hex (PRK_H),
              "PRK mismatch: " & To_Hex (PRK));
      SPARK.Network.TLS.HKDF.Expand (PRK, Info, OKM);
      Assert (OKM = From_Hex (OKM_H), "OKM mismatch: " & To_Hex (OKM));
   end Check_Case;

   --  A.1: basic case, L = 42 (two output blocks).
   procedure Test_Case_1 (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Check_Case
        (IKM_H  => "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
         Salt_H => "000102030405060708090a0b0c",
         Info_H => "f0f1f2f3f4f5f6f7f8f9",
         PRK_H  => "077709362c2e32df0ddc3f0dc47bba63"
                 & "90b6c73bb50f9c3122ec844ad7c2b3e5",
         OKM_H  => "3cb25f25faacd57a90434f64d0362f2a"
                 & "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                 & "34007208d5b887185865",
         L      => 42);
   end Test_Case_1;

   --  A.2: longer inputs/outputs, L = 82 (three output blocks).
   procedure Test_Case_2 (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Check_Case
        (IKM_H  => "000102030405060708090a0b0c0d0e0f"
                 & "101112131415161718191a1b1c1d1e1f"
                 & "202122232425262728292a2b2c2d2e2f"
                 & "303132333435363738393a3b3c3d3e3f"
                 & "404142434445464748494a4b4c4d4e4f",
         Salt_H => "606162636465666768696a6b6c6d6e6f"
                 & "707172737475767778797a7b7c7d7e7f"
                 & "808182838485868788898a8b8c8d8e8f"
                 & "909192939495969798999a9b9c9d9e9f"
                 & "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
         Info_H => "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
                 & "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
                 & "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
                 & "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
                 & "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
         PRK_H  => "06a6b88c5853361a06104c9ceb35b45c"
                 & "ef760014904671014a193f40c15fc244",
         OKM_H  => "b11e398dc80327a1c8e7f78c596a4934"
                 & "4f012eda2d4efad8a050cc4c19afa97c"
                 & "59045a99cac7827271cb41c65e590e09"
                 & "da3275600c2f09b8367793a9aca3db71"
                 & "cc30c58179ec3e87c14c01d5c1f3434f"
                 & "1d87",
         L      => 82);
   end Test_Case_2;

   --  A.3: zero-length salt and info, L = 42.
   procedure Test_Case_3 (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Check_Case
        (IKM_H  => "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
         Salt_H => "",
         Info_H => "",
         PRK_H  => "19ef24a32c717b167f33a91d6f648bdf"
                 & "96596776afdb6377ac434c1c293ccb04",
         OKM_H  => "8da4e775a563c18f715f802a063c5a31"
                 & "b8a11f5c5ee1879ec3454e5f3c738d2d"
                 & "9d201395faa4b61a96c8",
         L      => 42);
   end Test_Case_3;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Case_1'Access, "RFC 5869 A.1 (L=42)");
      Register_Routine (T, Test_Case_2'Access, "RFC 5869 A.2 (L=82)");
      Register_Routine (T, Test_Case_3'Access, "RFC 5869 A.3 (empty salt/info)");
   end Register_Tests;

end HKDF_Tests;

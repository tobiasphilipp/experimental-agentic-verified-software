with Interfaces;  use Interfaces;
with IKEv2.Wire;  use IKEv2.Wire;

package body IKEv2.ESP
  with SPARK_Mode => On
is
   use type Octet;
   use type Byte_Buffer;

   --  Write the 8-octet associated data SPI | Seq.
   procedure Build_AAD (SPI : Byte_Buffer; Seq : U32; AAD : out Byte_Buffer)
     with Pre => SPI'Length = SPI_Len and then AAD'Length = Hdr_Len
                 and then AAD'First = 1
   is
   begin
      AAD := (others => 0);
      AAD (1 .. 4) := SPI;
      AAD (5) := Octet (Shift_Right (Seq, 24) and 16#FF#);
      AAD (6) := Octet (Shift_Right (Seq, 16) and 16#FF#);
      AAD (7) := Octet (Shift_Right (Seq,  8) and 16#FF#);
      AAD (8) := Octet (Seq and 16#FF#);
   end Build_AAD;

   procedure Encap
     (SK_E, SPI : Byte_Buffer; Seq : U32; Next_Header : Octet;
      Payload, IV : Byte_Buffer;
      Out_Pkt : out Byte_Buffer; Out_Len : out Natural; Ok : out Boolean)
   is
      PL    : constant Positive := Payload'Length;          --  1 .. Max_Payload
      Rem4  : constant Natural  := (PL + 2) mod 4;
      Pad   : constant Natural  := (if Rem4 = 0 then 0 else 4 - Rem4);  -- 0..3
      Plen  : constant Positive := PL + Pad + 2;            --  multiple of 4
      Plain : Byte_Buffer (1 .. Max_ESP_Plain) := (others => 0);
      Ciph  : Byte_Buffer (1 .. Max_ESP_Plain) := (others => 0);
      Tag   : Byte_Buffer (1 .. ICV_Len);
      AAD   : Byte_Buffer (1 .. Hdr_Len);
      C     : Cursor;
   begin
      Out_Pkt := (others => 0);
      Out_Len := 0;
      Ok := False;

      --  Plaintext = payload | padding(1,2,..) | pad-length | next-header.
      Plain (1 .. PL) := Payload;
      for K in 1 .. Pad loop
         Plain (PL + K) := Octet (K);
         pragma Loop_Invariant (PL + K <= Max_ESP_Plain);
      end loop;
      Plain (PL + Pad + 1) := Octet (Pad);
      Plain (PL + Pad + 2) := Next_Header;

      Build_AAD (SPI, Seq, AAD);
      Crypto.AEAD_Encrypt (SK_E, IV, AAD, Plain (1 .. Plen), Ciph (1 .. Plen), Tag);

      --  Assemble SPI | Seq | IV | Ciphertext | ICV.
      Put_Bytes (Out_Pkt, C, SPI);
      Put_U32   (Out_Pkt, C, Seq);
      Put_Bytes (Out_Pkt, C, IV);
      Put_Bytes (Out_Pkt, C, Ciph (1 .. Plen));
      Put_Bytes (Out_Pkt, C, Tag);
      if C.Ok then
         Out_Len := Consumed (C);
         Ok := True;
      end if;
   end Encap;

   procedure Decap
     (SK_E, SPI_Expected : Byte_Buffer; In_Pkt : Byte_Buffer;
      Payload : out Byte_Buffer; Payload_Len : out Payload_Index;
      Next_Header : out Octet; Seq : out U32; Valid : out Boolean)
   is
      CLen  : Natural;
      AAD   : Byte_Buffer (1 .. Hdr_Len);
      Plain : Byte_Buffer (1 .. Max_ESP_Plain) := (others => 0);
      Pad   : Natural;
   begin
      Payload     := (others => 0);
      Payload_Len := 0;
      Next_Header := 0;
      Seq         := 0;
      Valid       := False;

      --  Need SPI(4)+Seq(4)+IV(8)+ICV(16) plus at least a 4-octet ciphertext.
      if In_Pkt'Last < Overhead + 4 then
         return;
      end if;
      --  Reject the (impossible here) over-length packet so CLen stays bounded.
      if In_Pkt'Last > Overhead + Max_ESP_Plain then
         return;
      end if;
      CLen := In_Pkt'Last - Overhead;          --  ciphertext length, >= 4

      --  SPI must match the expected inbound SA.
      if In_Pkt (1 .. 4) /= SPI_Expected then
         return;
      end if;
      Seq := Shift_Left (U32 (In_Pkt (5)), 24) or Shift_Left (U32 (In_Pkt (6)), 16)
             or Shift_Left (U32 (In_Pkt (7)), 8) or U32 (In_Pkt (8));

      Build_AAD (In_Pkt (1 .. 4), Seq, AAD);

      --  Ciphertext = In_Pkt (17 .. 16+CLen); ICV = the trailing 16 octets.
      declare
         IVx    : constant Byte_Buffer := In_Pkt (9 .. 16);
         Cipher : constant Byte_Buffer :=
           In_Pkt (Overhead - ICV_Len + 1 .. Overhead - ICV_Len + CLen);
         Tag    : constant Byte_Buffer :=
           In_Pkt (In_Pkt'Last - ICV_Len + 1 .. In_Pkt'Last);
      begin
         Crypto.AEAD_Decrypt
           (SK_E, IVx, AAD, Cipher, Tag, Plain (1 .. CLen), Valid);
      end;
      if not Valid then
         return;
      end if;

      --  Trailer: ... | padding | pad-length | next-header.
      Next_Header := Plain (CLen);
      Pad := Natural (Plain (CLen - 1));
      if Pad + 2 > CLen then
         Valid := False;
         return;
      end if;
      declare
         PL_Tmp : constant Natural := CLen - 2 - Pad;   --  0 .. CLen-2
      begin
         if PL_Tmp > Max_Payload then
            Valid := False;
            return;
         end if;
         Payload_Len := PL_Tmp;
         if PL_Tmp >= 1 then
            Payload (1 .. PL_Tmp) := Plain (1 .. PL_Tmp);
         end if;
      end;
   end Decap;

end IKEv2.ESP;

with Ada.Streams;
with SSH.Crypto;
with SSH.Session_Vault;
with SSH.Transport.Packets;
with SSH.Transport.Wire;
with SSH.Types;
with Interfaces;

package body SSH.Transport.IO with SPARK_Mode => On is

   use Ada.Streams;
   use Interfaces;
   use type Ada.Streams.Stream_Element_Offset;
   use type SSH.Transport.Packets.Decode_Status;

   --  Big-endian 4-byte length read from B (B'First .. B'First + 3).
   function Read_Be32 (B : Stream_Element_Array) return Stream_Element_Count
   with
     Pre  => B'Length >= 4,
     Post => Read_Be32'Result <= 16#FFFF_FFFF#
   is
   begin
      return Stream_Element_Count (B (B'First))     * 16777216 +
             Stream_Element_Count (B (B'First + 1)) * 65536 +
             Stream_Element_Count (B (B'First + 2)) * 256 +
             Stream_Element_Count (B (B'First + 3));
   end Read_Be32;

   procedure Send_Packet
     (Stream  : not null access Ada.Streams.Root_Stream_Type'Class;
      Payload : Ada.Streams.Stream_Element_Array)
   is
      Block_Size  : constant Stream_Element_Count := 8;
      Padding_Len : Stream_Element_Count;
      Padding     : Stream_Element_Array (1 .. 255) := (others => 0);
      Full_Packet : Stream_Element_Array (1 .. 4096) := (others => 0);
      Last        : Stream_Element_Offset;
   begin
      Padding_Len :=
        4 + (Block_Size - (5 + Payload'Length + 4) mod Block_Size) mod Block_Size;
      pragma Assert (Padding_Len in 4 .. 11);

      SSH.Crypto.Random_Bytes (Padding (1 .. Padding_Len));
      SSH.Transport.Packets.Encode
        (Payload, Padding (1 .. Padding_Len), Full_Packet, Last);
      SSH.Transport.Wire.Write_Bytes
        (Stream, Full_Packet (Full_Packet'First .. Last));
   end Send_Packet;

   procedure Send_Encrypted_Packet
     (Stream  : not null access Ada.Streams.Root_Stream_Type'Class;
      Payload : Ada.Streams.Stream_Element_Array;
      H       : SSH.Session_Vault.Key_Handle;
      Seq_Num : in out Interfaces.Unsigned_32)
   is
      Block_Size  : constant Stream_Element_Count := 16;
      Padding_Len : Stream_Element_Count;
      Padding     : Stream_Element_Array (1 .. 255)  := (others => 0);
      Full_Packet : Stream_Element_Array (1 .. 8192) := (others => 0);
      Encrypted   : Stream_Element_Array (1 .. 8192) := (others => 0);
      Mac_Data    : Stream_Element_Array (1 .. 8200) := (others => 0);
      MAC         : Stream_Element_Array (1 .. 32)   := (others => 0);
      Seq_Buf     : Stream_Element_Array (1 .. 4)    := (others => 0);
      Seq_Off     : Stream_Element_Offset := 1;
      Last        : Stream_Element_Offset;
   begin
      Padding_Len :=
        4 + (Block_Size - (5 + Payload'Length + 4) mod Block_Size) mod Block_Size;
      pragma Assert (Padding_Len in 4 .. 19);
      --  The padding is chosen so the whole record (5 header/pad-count bytes +
      --  payload + padding) is a multiple of the cipher block size.
      pragma Assert ((5 + Payload'Length + Padding_Len) mod Block_Size = 0);

      SSH.Crypto.Random_Bytes (Padding (1 .. Padding_Len));
      SSH.Transport.Packets.Encode
        (Payload, Padding (1 .. Padding_Len), Full_Packet, Last);
      --  Encode's postcondition pins Last to exactly that framed length, so the
      --  record handed to the block cipher below is provably block-aligned.
      pragma Assert (Last mod Block_Size = 0);

      --  The keys, cipher and MAC live in the vault; nothing here ever names a key byte.  `Ready`
      --  gates the crypto-period + key validity so the vault's Encrypt precondition is discharged
      --  by a run-time check rather than threaded up as a proof obligation.
      if SSH.Session_Vault.Ready then
         --  RFC 4253 MAC input is the plaintext packet prefixed by the seq number.
         SSH.Types.Encode_Uint32 (Seq_Num, Seq_Buf, Seq_Off);
         Mac_Data (1 .. 4) := Seq_Buf;
         Mac_Data (5 .. 4 + Last) := Full_Packet (Full_Packet'First .. Last);
         MAC := SSH.Session_Vault.Mac_Out (Mac_Data (1 .. 4 + Last));

         SSH.Session_Vault.Encrypt_Record
           (H, Full_Packet (Full_Packet'First .. Last), Encrypted (1 .. Last));

         SSH.Transport.Wire.Write_Bytes (Stream, Encrypted (1 .. Last));
         SSH.Transport.Wire.Write_Bytes (Stream, MAC);

         Seq_Num := Seq_Num + 1;
      end if;
   end Send_Encrypted_Packet;

   procedure Receive_Packet
     (Stream  : not null access Ada.Streams.Root_Stream_Type'Class;
      Payload : out Ada.Streams.Stream_Element_Array;
      Last    : out Ada.Streams.Stream_Element_Offset)
   is
      Header      : Stream_Element_Array (1 .. 5) := (others => 0);
      Header_Last : Stream_Element_Offset;
      Rest        : Stream_Element_Array (1 .. 4096) := (others => 0);
      Read_Last   : Stream_Element_Offset;
      Packet_Len  : Stream_Element_Count;
      Padding_Len : Stream_Element_Count;
      Payload_Len : Stream_Element_Count;
   begin
      Payload := (others => 0);
      Last    := Payload'First;

      SSH.Transport.Wire.Read_Bytes (Stream, Header, Header_Last);
      if Header_Last /= 5 then
         return;
      end if;

      Packet_Len  := Read_Be32 (Header);
      Padding_Len := Stream_Element_Count (Header (5));

      --  Bound the body so it fits Rest, and require a non-empty payload area.
      if Packet_Len < 2 or else Packet_Len - 1 > Rest'Last then
         return;
      end if;

      SSH.Transport.Wire.Read_Bytes (Stream, Rest (1 .. Packet_Len - 1), Read_Last);
      if Read_Last /= Packet_Len - 1 then
         return;
      end if;

      if Padding_Len < 4 or else Padding_Len > Packet_Len - 1 then
         return;
      end if;

      Payload_Len := Packet_Len - 1 - Padding_Len;
      if Payload_Len > Payload'Length then
         return;
      end if;

      if Payload_Len >= 1 then
         Last := Payload'First + Stream_Element_Offset (Payload_Len) - 1;
         Payload (Payload'First .. Last) :=
           Rest (1 .. Stream_Element_Offset (Payload_Len));
      end if;
   end Receive_Packet;

   procedure Receive_Encrypted_Packet
     (Stream  : not null access Ada.Streams.Root_Stream_Type'Class;
      Payload : out Ada.Streams.Stream_Element_Array;
      Last    : out Ada.Streams.Stream_Element_Offset;
      H       : SSH.Session_Vault.Key_Handle;
      Seq_Num : in out Interfaces.Unsigned_32;
      Success : out Boolean)
   is
      Block_Size   : constant Stream_Element_Count := 16;
      Header_Enc   : Stream_Element_Array (1 .. 16)   := (others => 0);
      Header_Dec   : Stream_Element_Array (1 .. 16)   := (others => 0);
      Enc_Buf      : Stream_Element_Array (1 .. 8192) := (others => 0);
      Dec_Buf      : Stream_Element_Array (1 .. 8192) := (others => 0);
      Full_Packet  : Stream_Element_Array (1 .. 8192) := (others => 0);
      Mac_Data     : Stream_Element_Array (1 .. 8200) := (others => 0);
      MAC          : Stream_Element_Array (1 .. 32)   := (others => 0);
      Expected_MAC : Stream_Element_Array (1 .. 32)   := (others => 0);
      Seq_Buf      : Stream_Element_Array (1 .. 4)    := (others => 0);
      Seq_Off      : Stream_Element_Offset := 1;
      Read_Last    : Stream_Element_Offset;
      Packet_Len   : Stream_Element_Count;
      Remaining    : Stream_Element_Count;
      Pkt          : SSH.Transport.Packets.Binary_Packet;
      St           : SSH.Transport.Packets.Decode_Status;
   begin
      Payload := (others => 0);
      Last    := Payload'First;
      Success := False;

      --  Keys must be present to decrypt; `Ready` establishes Key_Loaded for the vault calls below.
      if not SSH.Session_Vault.Ready then
         return;
      end if;

      SSH.Transport.Wire.Read_Bytes (Stream, Header_Enc, Read_Last);
      if Read_Last /= Block_Size then
         return;  --  end of stream or short read
      end if;

      --  Decrypt the header block in the vault to learn the packet length (keys never leave it).
      SSH.Session_Vault.Decrypt_Record (H, Header_Enc, Header_Dec);

      Packet_Len := Read_Be32 (Header_Dec);
      --  packet_length excludes its own 4 bytes; total = Packet_Len + 4.
      if Packet_Len < Block_Size - 4 or else Packet_Len + 4 > Full_Packet'Last then
         return;
      end if;

      --  RFC 4253 s6: the whole encrypted record (packet_length + 4) is a multiple
      --  of the cipher block size.  Reject a peer that sends a misaligned length,
      --  so the block cipher below is only ever fed whole 16-byte blocks.
      if (Packet_Len + 4) mod Block_Size /= 0 then
         return;
      end if;

      Full_Packet (1 .. Block_Size) := Header_Dec;
      Remaining := Packet_Len + 4 - Block_Size;
      pragma Assert (Remaining mod Block_Size = 0);

      if Remaining > 0 then
         SSH.Transport.Wire.Read_Bytes (Stream, Enc_Buf (1 .. Remaining), Read_Last);
         if Read_Last /= Remaining then
            return;
         end if;
         SSH.Session_Vault.Decrypt_Record
           (H, Enc_Buf (1 .. Remaining), Dec_Buf (1 .. Remaining));
         Full_Packet (Block_Size + 1 .. Packet_Len + 4) := Dec_Buf (1 .. Remaining);
      end if;

      SSH.Transport.Wire.Read_Bytes (Stream, MAC, Read_Last);
      if Read_Last /= MAC'Last then
         return;
      end if;

      --  Verify MAC over seq_num || plaintext_packet.
      SSH.Types.Encode_Uint32 (Seq_Num, Seq_Buf, Seq_Off);
      Mac_Data (1 .. 4) := Seq_Buf;
      Mac_Data (5 .. 4 + (Packet_Len + 4)) := Full_Packet (1 .. Packet_Len + 4);
      Expected_MAC := SSH.Session_Vault.Mac_In (Mac_Data (1 .. 4 + (Packet_Len + 4)));

      if MAC /= Expected_MAC then
         return;
      end if;

      --  Parse padding/payload with the proven packet decoder.
      SSH.Transport.Packets.Decode (Full_Packet (1 .. Packet_Len + 4), Pkt, St);
      if St /= SSH.Transport.Packets.Success then
         return;
      end if;

      if Stream_Element_Count (Pkt.Payload_Length) > Payload'Length then
         return;
      end if;

      if Pkt.Payload_Length >= 1 then
         Last := Payload'First + Stream_Element_Offset (Pkt.Payload_Length) - 1;
         Payload (Payload'First .. Last) :=
           Full_Packet (6 .. 5 + Stream_Element_Offset (Pkt.Payload_Length));
      end if;

      Success := True;
      Seq_Num := Seq_Num + 1;
   end Receive_Encrypted_Packet;

end SSH.Transport.IO;

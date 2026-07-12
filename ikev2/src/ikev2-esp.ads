--  IKEv2.ESP — userspace ESP (RFC 4303) with AES-256-GCM (RFC 4106), the
--  data-plane counterpart to the negotiated CHILD SA.  Pure SPARK over the
--  proven AEAD; only the eventual TUN/socket plumbing (in the IO shell) is
--  outside the verified fragment.
--
--  Packet layout (RFC 4106 §3):
--     SPI(4) | Seq(4) | IV(8) | Ciphertext | ICV(16)
--  where Ciphertext = AES-GCM( payload | padding | pad-length | next-header ),
--  the AEAD nonce is salt(4)|IV(8), and the associated data is SPI|Seq.

with IKEv2.Types;  use IKEv2.Types;
with IKEv2.Crypto;

package IKEv2.ESP
  with SPARK_Mode => On
is
   SPI_Len     : constant := 4;
   Seq_Len     : constant := 4;
   IV_Len      : constant := Crypto.GCM_IV_Len;   --  8
   ICV_Len     : constant := Crypto.ICV_Len;      --  16
   Hdr_Len     : constant := SPI_Len + Seq_Len;   --  8 (the AAD)
   Overhead    : constant := Hdr_Len + IV_Len + ICV_Len;  --  32

   Max_Payload   : constant := 1500;              --  inner packet (MTU)
   --  payload | padding(0..3) | pad-length | next-header (rounded to /4).
   Max_ESP_Plain : constant := Max_Payload + 5;
   Max_ESP_Pkt   : constant := Overhead + Max_ESP_Plain;

   subtype Payload_Index is Natural range 0 .. Max_Payload;

   --  Encapsulate Payload into an ESP packet.  IV must be unique per key (a
   --  per-SA counter is fine for GCM).  Out_Pkt (1 .. Out_Len) holds the result.
   procedure Encap
     (SK_E, SPI : Byte_Buffer; Seq : U32; Next_Header : Octet;
      Payload, IV : Byte_Buffer;
      Out_Pkt : out Byte_Buffer; Out_Len : out Natural; Ok : out Boolean)
     with Pre => SK_E'Length = Crypto.SK_E_Len
                 and then SPI'Length = SPI_Len
                 and then IV'Length = IV_Len
                 and then Payload'Length in 1 .. Max_Payload
                 and then Payload'First = 1
                 and then Out_Pkt'First = 1
                 and then Out_Pkt'Last = Max_ESP_Pkt;

   --  Decapsulate and authenticate an ESP packet.  On Valid, Payload
   --  (1 .. Payload_Len) is the recovered inner packet.
   procedure Decap
     (SK_E, SPI_Expected : Byte_Buffer; In_Pkt : Byte_Buffer;
      Payload : out Byte_Buffer; Payload_Len : out Payload_Index;
      Next_Header : out Octet; Seq : out U32; Valid : out Boolean)
     with Pre => SK_E'Length = Crypto.SK_E_Len
                 and then SPI_Expected'Length = SPI_Len
                 and then In_Pkt'First = 1
                 and then In_Pkt'Last in 1 .. Max_ESP_Pkt
                 and then Payload'First = 1
                 and then Payload'Last = Max_Payload;

end IKEv2.ESP;

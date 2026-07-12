with Ada.Streams;
with SSH.Types;
with Ada.Text_IO;
with Interfaces;

procedure Test_Encoding is
   use Ada.Streams;
   Reply : Stream_Element_Array (1 .. 1024);
   Offset : Stream_Element_Offset := 1;
begin
   Reply (Offset) := 31;
   Offset := Offset + 1;
   
   --  K_S
   declare
      K_S : Stream_Element_Array (1 .. 1024);
      KS_Offset : Stream_Element_Offset := 1;
   begin
      SSH.Types.Encode_String ("ssh-ed25519", K_S, KS_Offset);
      SSH.Types.Encode_String ("mock-host-key-blob", K_S, KS_Offset);
      SSH.Types.Encode_Uint32 (Interfaces.Unsigned_32 (KS_Offset - 1), Reply, Offset);
      Reply (Offset .. Offset + KS_Offset - 2) := K_S (1 .. KS_Offset - 1);
      Offset := Offset + KS_Offset - 1;
   end;
   
   --  Q_S (32 bytes)
   SSH.Types.Encode_String ("12345678901234567890123456789012", Reply, Offset);
   
   --  H (signature)
   declare
      Sig : Stream_Element_Array (1 .. 1024);
      Sig_Offset : Stream_Element_Offset := 1;
   begin
      SSH.Types.Encode_String ("ssh-ed25519", Sig, Sig_Offset);
      SSH.Types.Encode_String ("mock-signature-blob", Sig, Sig_Offset);
      SSH.Types.Encode_Uint32 (Interfaces.Unsigned_32 (Sig_Offset - 1), Reply, Offset);
      Reply (Offset .. Offset + Sig_Offset - 2) := Sig (1 .. Sig_Offset - 1);
      Offset := Offset + Sig_Offset - 1;
   end;
   
   Ada.Text_IO.Put_Line ("Reply size:" & Offset'Image);
   for I in 1 .. Offset - 1 loop
      Ada.Text_IO.Put (Reply (I)'Img);
   end loop;
   Ada.Text_IO.New_Line;
end Test_Encoding;

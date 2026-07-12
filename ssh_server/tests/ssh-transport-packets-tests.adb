with AUnit.Assertions; use AUnit.Assertions;
with AUnit;
with Ada.Streams;

package body SSH.Transport.Packets.Tests is

   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      S : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
      T : constant access Packet_Test := new Packet_Test;
   begin
      AUnit.Test_Suites.Add_Test (S, T);
      return S;
   end Suite;

   overriding function Name (Test : Packet_Test) return AUnit.Message_String is
      (AUnit.Format ("SSH.Transport.Packets Tests"));

   overriding procedure Register_Tests (Test : in out Packet_Test) is
      use AUnit.Test_Cases.Registration;
   begin
      Register_Routine
        (Test, Test_Decode_Simple'Access, "Decode Simple Packet");
      Register_Routine
        (Test, Test_Encode'Access, "Encode Simple Packet");
   end Register_Tests;

   procedure Test_Encode (Test : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (Test);
      use Ada.Streams;
      Payload : constant Stream_Element_Array :=
        (16#68#, 16#65#, 16#6C#, 16#6C#, 16#6F#); -- "hello"
      Padding : constant Stream_Element_Array :=
        (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#);
      Data : Stream_Element_Array (1 .. 20);
      Last : Stream_Element_Offset;
      Expected : constant Stream_Element_Array (1 .. 16) :=
        (16#00#, 16#00#, 16#00#, 16#0C#, -- length
         16#06#,                         -- padding length
         16#68#, 16#65#, 16#6C#, 16#6C#, 16#6F#, -- "hello"
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#); -- padding
   begin
      Packets.Encode (Payload, Padding, Data, Last);
      Assert (Last = 16, "Wrong last index");
      for I in Stream_Element_Offset (1) .. Stream_Element_Offset (16) loop
         Assert (Data (I) = Expected (I), "Mismatch at index" & I'Image);
      end loop;
   end Test_Encode;

   procedure Test_Decode_Simple (Test : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (Test);
      --  Example packet:
      --  packet_length: 12 (00 00 00 0C)
      --  padding_length: 6 (06)
      --  payload: "hello" (68 65 6C 6C 6F)
      --  padding: (00 00 00 00 00 00)
      Data : constant Ada.Streams.Stream_Element_Array :=
        (16#00#, 16#00#, 16#00#, 16#0C#, -- length
         16#06#,                         -- padding length
         16#68#, 16#65#, 16#6C#, 16#6C#, 16#6F#, -- "hello"
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#); -- padding

      Packet : Packets.Binary_Packet;
      Status : Packets.Decode_Status;
   begin
      Packets.Decode (Data, Packet, Status);
      Assert (Status = Packets.Success, "Decoding failed");
      Assert (Packet.Payload_Length = 5, "Wrong payload length");
   end Test_Decode_Simple;

end SSH.Transport.Packets.Tests;

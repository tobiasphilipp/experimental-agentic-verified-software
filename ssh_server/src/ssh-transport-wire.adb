package body SSH.Transport.Wire with SPARK_Mode => On is

   procedure Read_Bytes
     (Stream : not null access Ada.Streams.Root_Stream_Type'Class;
      Buffer : out Ada.Streams.Stream_Element_Array;
      Last   : out Ada.Streams.Stream_Element_Offset)
   is
   begin
      Ada.Streams.Read (Stream.all, Buffer, Last);
      --  Ada.Streams.Read is a predefined classwide primitive with no SPARK
      --  contract, so the prover learns nothing about Last from the call.  Its
      --  behaviour is fixed by the language: RM 13.13.1 requires Last to be the
      --  index of the last element read, and Buffer'First - 1 when none were
      --  read (end of stream) -- hence always within Buffer'First - 1 .. Buffer'Last.
      --  This is the single assumption that lets the raw-stream leaf be analysed.
      pragma Assume
        (Last in Buffer'First - 1 .. Buffer'Last,
         "WIRE_READ_LAST_IN_RANGE: Ada.Streams.Read (RM 13.13.1) sets Last to "
         & "the last index read, or Buffer'First - 1 at end of stream");
   end Read_Bytes;

   procedure Write_Bytes
     (Stream : not null access Ada.Streams.Root_Stream_Type'Class;
      Buffer : Ada.Streams.Stream_Element_Array)
   is
   begin
      Ada.Streams.Write (Stream.all, Buffer);
   end Write_Bytes;

   procedure Read_Byte
     (Stream : not null access Ada.Streams.Root_Stream_Type'Class;
      Byte   : out Ada.Streams.Stream_Element;
      Got    : out Boolean)
   is
      use Ada.Streams;
      Buf  : Stream_Element_Array (1 .. 1);
      Last : Stream_Element_Offset;
   begin
      Ada.Streams.Read (Stream.all, Buf, Last);
      if Last = 1 then
         Byte := Buf (1);
         Got  := True;
      else
         Byte := 0;
         Got  := False;
      end if;
   end Read_Byte;

end SSH.Transport.Wire;

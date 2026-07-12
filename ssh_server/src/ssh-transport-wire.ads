with Ada.Streams;

--  Thin wrapper over the raw classwide stream read/write primitives.
--  This is the single non-SPARK leaf for transport I/O: the spec is
--  SPARK_Mode => On (so SPARK code calls it under contract), but the body
--  is SPARK_Mode => Off, because Ada.Streams.Read/Write on a classwide
--  stream are outside the SPARK subset. Everything above it -- the packet
--  framing, MAC and record cipher in SSH.Transport.IO -- is analysed by SPARK.
package SSH.Transport.Wire with SPARK_Mode => On is
   use type Ada.Streams.Stream_Element_Offset;

   procedure Read_Bytes
     (Stream : not null access Ada.Streams.Root_Stream_Type'Class;
      Buffer : out Ada.Streams.Stream_Element_Array;
      Last   : out Ada.Streams.Stream_Element_Offset)
   with
     Global => null,
     Post   => Last in Buffer'First - 1 .. Buffer'Last;
   --  Reads up to Buffer'Length elements. Last is the index of the last
   --  element read (Buffer'First - 1 when none, e.g. on end of stream).

   procedure Write_Bytes
     (Stream : not null access Ada.Streams.Root_Stream_Type'Class;
      Buffer : Ada.Streams.Stream_Element_Array)
   with
     Global => null;

   procedure Read_Byte
     (Stream : not null access Ada.Streams.Root_Stream_Type'Class;
      Byte   : out Ada.Streams.Stream_Element;
      Got    : out Boolean)
   with
     Global => null;
   --  Reads a single byte. Got is False at end of stream.

end SSH.Transport.Wire;

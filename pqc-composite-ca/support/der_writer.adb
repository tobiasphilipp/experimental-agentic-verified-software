package body Der_Writer is

   use SPARK.Certificates;

   function Empty return Buffer is
   begin
      return (Data => (others => 0), Len => 0);
   end Empty;

   procedure Append (B : in out Buffer; Data : Byte_Array) is
   begin
      for X of Data loop
         B.Len := B.Len + 1;
         B.Data (B.Len) := X;
      end loop;
   end Append;

   function To_Array (B : Buffer) return Byte_Array is
   begin
      return B.Data (1 .. B.Len);
   end To_Array;

   function Encode_Length (N : Natural) return Byte_Array is
   begin
      if N < 16#80# then
         return (1 => Byte (N));
      elsif N < 16#100# then
         return (16#81#, Byte (N));
      elsif N < 16#1_0000# then
         return (16#82#, Byte (N / 256), Byte (N mod 256));
      else
         return (16#83#, Byte (N / 65536), Byte ((N / 256) mod 256), Byte (N mod 256));
      end if;
   end Encode_Length;

   procedure TLV (B : in out Buffer; Tag : Byte; Content : Byte_Array) is
   begin
      Append (B, (1 => Tag));
      Append (B, Encode_Length (Content'Length));
      Append (B, Content);
   end TLV;

   function Wrap (Tag : Byte; Content : Byte_Array) return Byte_Array is
      B : Buffer := Empty;
   begin
      TLV (B, Tag, Content);
      return To_Array (B);
   end Wrap;

   function Integer_TLV (Value : Byte_Array) return Byte_Array is (Wrap (16#02#, Value));
   function OID_TLV (Value : Byte_Array) return Byte_Array is (Wrap (16#06#, Value));
   function Octet_String_TLV (Content : Byte_Array) return Byte_Array is (Wrap (16#04#, Content));
   function Sequence_TLV (Content : Byte_Array) return Byte_Array is (Wrap (16#30#, Content));
   function Set_TLV (Content : Byte_Array) return Byte_Array is (Wrap (16#31#, Content));
   function Explicit_TLV (Tag : Byte; Content : Byte_Array) return Byte_Array is (Wrap (Tag, Content));

   function Bit_String_TLV (Payload : Byte_Array) return Byte_Array is
      With_Unused : Byte_Array (1 .. Payload'Length + 1);
   begin
      With_Unused (1) := 0;  --  0 unused bits
      With_Unused (2 .. With_Unused'Last) := Payload;
      return Wrap (16#03#, With_Unused);
   end Bit_String_TLV;

   function Boolean_TLV (Value : Boolean) return Byte_Array is
   begin
      return Wrap (16#01#, (1 => (if Value then 16#FF# else 16#00#)));
   end Boolean_TLV;

   function Utctime_TLV (Yymmddhhmmssz : String) return Byte_Array is
      V : Byte_Array (1 .. Yymmddhhmmssz'Length);
      P : Natural := 0;
   begin
      for C of Yymmddhhmmssz loop
         P := P + 1;
         V (P) := Byte (Character'Pos (C));
      end loop;
      return Wrap (16#17#, V);
   end Utctime_TLV;

end Der_Writer;

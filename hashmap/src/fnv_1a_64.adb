package body FNV_1A_64
with SPARK_Mode
is

   FNV64_Prime : constant := 16#00000100000001B3#;
   FNV64_Basis : constant := 16#CBF29CE484222325#;

   -----------------------------------------------------------------------------

   function Hash (Bytes : System.Storage_Elements.Storage_Array) return Hash_Type
   is
      Result : Hash_Type := FNV64_Basis;
   begin
      for B of Bytes loop
         Result := FNV64_Prime * (Result xor Hash_Type (B));
      end loop;
      return Result;
   end Hash;

   -----------------------------------------------------------------------------

   function Hash (Item : String) return Hash_Type
   with SPARK_Mode => Off
   is
      subtype Byte_Array is System.Storage_Elements.Storage_Array (1 .. Item'Length);
      Bytes : Byte_Array with Import, Address => Item'Address;
   begin
      return Hash (Bytes);
   end Hash;

   -----------------------------------------------------------------------------

end FNV_1A_64;

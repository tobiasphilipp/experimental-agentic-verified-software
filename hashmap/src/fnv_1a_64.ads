with Interfaces;
with System.Storage_Elements;

package FNV_1A_64
with SPARK_Mode
is

   type Hash_Type is new Interfaces.Unsigned_64;

   function Hash (Item : String) return Hash_Type;

   function Hash (Bytes : System.Storage_Elements.Storage_Array) return Hash_Type;

end FNV_1A_64;

with Hash_Maps;

-- Package that provides a hash map for the purpose of "interning" objects.
-- This allows to
-- - allocate a lightweight handle (called `Reference` below) for newly obtained
--   objects
-- - refer to these objects by these handles, e.g. to save memory

-- Uses an open-addressing hash table. The object is hashed, and an index
-- `Hash_Index` in the `Refs` array of the hash map is computed from the hash.
-- Walk to the right of `Hash_Index` (wrapping around at the array bounds) to
-- find the first cell of the array that is not occupied, and store the
-- reference to the object there. The object itself is stored in the `Keys`
-- array.

-- Main invariant:
-- Whenever there is a reference to an element `Key` at `Refs (I)`, all cells
-- "between" `Hash_Index (Key)` and `I - 1` (mod the array bounds) are occupied.

generic
   -- Max. element count of map
   Map_Size  : Positive;
   -- Size of hash table.  Must be STRICTLY greater than Map_Size: the inner
   -- Hash_Maps instance enforces Hash_Size > Map_Size (a Compile_Time_Error) so
   -- the table always keeps a free slot, which open-addressing deletion needs to
   -- stay correct.  Use a power of 2 for best performance.
   Hash_Size : Positive;
   type Hash_Type is mod <>;
   type Element_Type is private;
   with function Hash (Key : Element_Type) return Hash_Type;
   -- NOTE: `Equal` must have "Annotate => (GNATprove, Logical_Equal)", otherwise
   -- the proofs don't go through!
   -- TODO: try "Equivalent" with proofs instead, like for sets
   with function Equal (L, R : Element_Type) return Boolean;
package Interners
with SPARK_Mode
is

   Max_Size : constant Positive := Map_Size;

   type Dummy_Value_Type is null record;

   package Maps is new Hash_Maps
     (Map_Size   => Map_Size,
      Hash_Size  => Hash_Size,
      Hash_Type  => Hash_Type,
      Key_Type   => Element_Type,
      Value_Type => Dummy_Value_Type,
      Hash       => Hash,
      Equal      => Equal);

   subtype Opt_Reference_Type is Maps.Opt_Reference_Type;
   subtype Reference_Type is Maps.Reference_Type;
   use type Opt_Reference_Type;
   Null_Reference : constant Opt_Reference_Type := Maps.Null_Reference;

   type Interner_Type is private
   with Default_Initial_Condition => Size (Interner_Type) = 0;

   function Size (Interner : Interner_Type) return Natural;

   function Find
     (Interner  : Interner_Type;
      Elem : Element_Type)
     return Opt_Reference_Type;

   procedure Include
     (Interner : in out Interner_Type;
      Elem     :        Element_Type;
      Ref      :    out Reference_Type)
   with
     Pre => Size (Interner) < Max_Size or else Find (Interner, Elem) in Reference_Type;

   procedure Insert
     (Interner : in out Interner_Type;
      Elem     :        Element_Type;
      Ref      :    out Opt_Reference_Type)
   with
     Pre => Size (Interner) < Max_Size,
     Post => (if Find (Interner'Old, Elem) in Reference_Type
              then Ref = Null_Reference
              else Ref = Find (Interner, Elem));

   -- True iff `Ref` currently denotes a live element of `Interner` (a reference
   -- returned by `Find`/`Insert`/`Include` that has not since been invalidated).
   function Has_Reference
     (Interner : Interner_Type; Ref : Reference_Type) return Boolean
   with Ghost;

   function Get (Interner : Interner_Type; Ref : Reference_Type) return Element_Type
   with Pre => Has_Reference (Interner, Ref);

   procedure Clear (Interner : out Interner_Type)
   with Post => Size (Interner) = 0;

private

   type Interner_Type is record
      Map : Maps.Hash_Map_Type;
   end record;

end Interners;

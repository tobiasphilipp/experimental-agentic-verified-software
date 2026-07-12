package Allocators
is

generic
   type Index_Type is (<>);
   type Element_Type is private;
   type Allocator_Type is private;

   Empty_Allocator : Allocator_Type;

   with function Valid (Alloc : Allocator_Type) return Boolean;

   with procedure Store
     (Alloc   : in out Allocator_Type;
      Element :        Element_Type;
      Index   :    out Index_Type);

   with function Get
     (Alloc :  Allocator_Type;
      Index :  Index_Type)
     return Element_Type;

   with procedure Set
     (Alloc   : in out Allocator_Type;
      Element :        Element_Type;
      Index   :        Index_Type);

package Traits
is
end Traits;

end Allocators;

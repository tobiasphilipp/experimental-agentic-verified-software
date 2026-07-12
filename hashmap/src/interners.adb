package body Interners
with SPARK_Mode
is

   -----------------------------------------------------------------------------

   function Size (Interner : Interner_Type) return Natural
   is (Maps.Size (Interner.Map));

   -----------------------------------------------------------------------------

   function Find
     (Interner : Interner_Type;
      Elem     : Element_Type)
     return Opt_Reference_Type
   is (Maps.Find (Interner.Map, Key => Elem));

   -----------------------------------------------------------------------------

   procedure Insert
     (Interner : in out Interner_Type;
      Elem     :        Element_Type;
      Ref      :    out Opt_Reference_Type)
   is
   begin
      Maps.Insert
        (Map   => Interner.Map,
         Key   => Elem,
         Value => (null record),
         Ref   => Ref);
   end Insert;

   -----------------------------------------------------------------------------

   procedure Include
     (Interner : in out Interner_Type;
      Elem     :        Element_Type;
      Ref      :    out Reference_Type)
   is
   begin
      Maps.Include
        (Map   => Interner.Map,
         Key   => Elem,
         Value => (null record),
         Ref   => Ref);
   end Include;

   -----------------------------------------------------------------------------

   function Has_Reference
     (Interner : Interner_Type; Ref : Reference_Type) return Boolean
   is (Maps.Has_Reference (Interner.Map, Ref));

   function Get (Interner : Interner_Type; Ref : Reference_Type) return Element_Type
   is (Maps.Key (Interner.Map, Ref));

   -----------------------------------------------------------------------------

   procedure Clear (Interner : out Interner_Type)
   is
   begin
      Maps.Clear (Interner.Map);
   end Clear;

   -----------------------------------------------------------------------------

end Interners;

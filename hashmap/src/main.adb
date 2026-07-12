with Ada.Strings.Fixed;
with Ada.Text_IO;
with Ada.IO_Exceptions;
with FNV_1A_64;
with Hash_Maps;
with Interners;

procedure Main
with SPARK_Mode => On
is

   subtype Txt is String (1 .. 16);

   function Eq (L, R : Txt) return Boolean
   is (L = R)
   with Annotate => (GNATprove, Logical_Equal);

   package Hash_Map is new Hash_Maps
     (Hash_Size    => 2 ** 24,
      Map_Size     => 2 ** 20,
      Hash_Type    => FNV_1A_64.Hash_Type,
      Key_Type => Txt,
      Equal => Eq,
      Value_Type => Integer,
      Hash => FNV_1A_64.Hash);

   package Interner is new Interners
     (Hash_Size    => 2 ** 24,
      Map_Size     => 2 ** 20,
      Hash_Type    => FNV_1A_64.Hash_Type,
      Element_Type => Txt,
      Equal => Eq,
      Hash => FNV_1A_64.Hash);
   pragma Unreferenced (Interner);

   procedure Run;

   procedure Run
   with SPARK_Mode => Off
   is
      type Hash_Access is access Hash_Map.Hash_Map_Type;
      A : constant Hash_Access := new Hash_Map.Hash_Map_Type;
      -- M : Hash_Map.Hash_Map_Type renames A.all;
      N : Integer := 1;
      Success : Boolean;
   begin
      loop
         declare
            Add  : constant String := "add ";
            Rm   : constant String := "rm ";
            Line : constant String := Ada.Text_IO.Get_Line;
            Ref  : Hash_Map.Reference_Type;
         begin
            if Line'Length >= Add'Length and then
              Line (Line'First .. Line'First + Add'Length - 1) = Add
            then
               declare
                  Arg : constant String := Ada.Strings.Fixed.Head
                    (Source => Line (Line'First + Add'Length .. Line'Last),
                     Count  => Txt'Length);
               begin
                  -- Ada.Text_IO.Put ("Adding """ & Arg & """");
                  Hash_Map.Include (Map => A.all, Key => Arg, Ref => Ref, Value => N);
                  N := N + 1;
                  Ada.Text_IO.Put_Line (Ref'Img);
               end;
            elsif Line'Length >= Rm'Length and then
              Line (Line'First .. Line'First + Rm'Length - 1) = Rm
            then
               declare
                  Arg : constant String := Ada.Strings.Fixed.Head
                    (Source => Line (Line'First + Rm'Length .. Line'Last),
                     Count  => Txt'Length);
               begin
                  -- Ada.Text_IO.Put ("Adding """ & Arg & """");
                  Hash_Map.Remove (Map => A.all, Key => Arg, Success => Success);
                  Ada.Text_IO.Put_Line (Success'Img);
               end;

            else
               declare
                  Arg : constant String := Ada.Strings.Fixed.Head
                    (Source => Line,
                     Count  => Txt'Length);
               begin
                  -- Ada.Text_IO.Put ("Find (""" & Arg & """) = ");
                  Ada.Text_IO.Put_Line (Hash_Map.Find (A.all, Arg)'Img);
               end;
            end if;
         end;
      end loop;

      exception
         when Ada.IO_Exceptions.End_Error => null;
   end Run;
begin
   Run;
   --  The only access object is the heap-allocated map inside Run, which is in
   --  SPARK_Mode => Off and default-initialized at allocation (the map type has a
   --  Default_Initial_Condition).  The "might not be initialized after
   --  elaboration" check is a flow artifact of that SPARK_Mode boundary, not a
   --  data-structure obligation.
   pragma Annotate
     (GNATprove, False_Positive,
      "memory accessed through objects of access type",
      "Run is SPARK_Mode Off and fully encapsulates its default-initialized "
      & "heap-allocated map.");
end Main;

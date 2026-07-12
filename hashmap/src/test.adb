with Ada.Exceptions;
with Ada.Command_Line;
with Ada.Text_IO;
with Ada.Numerics.Discrete_Random;
with Ada.Containers.Ordered_Maps;

procedure Test
is

   Test_Error : exception;

   subtype Txt is String (1 .. 16);

   subtype Visible_Char is Character range Character'Val (16#20#) .. Character'Val (16#7E#);
   package Random_Chars is new Ada.Numerics.Discrete_Random (Visible_Char);

   G : Random_Chars.Generator;

   function Random_String return Txt
   is
      Res : Txt;
   begin
      for C of Res loop
         C := Random_Chars.Random (G);
      end loop;
      return Res;
   end Random_String;

   package Maps is new Ada.Containers.Ordered_Maps
     (Key_Type => Txt, Element_Type => Integer);

   Iteration_Count : constant Natural := Natural'Value (Ada.Command_Line.Argument (1));
   M : Maps.Map;
begin
   for I in 1 .. Iteration_Count loop
      declare
         T : constant Txt := Random_String;
      begin
         Ada.Text_IO.Put_Line ("add " & T);
         M.Include (Key => T, New_Item => Integer'Value (Ada.Text_IO.Get_Line));
      end;
   end loop;

   for C in M.Iterate loop
      declare
         K : constant Txt := Maps.Key (C);
         I : constant Integer := Maps.Element (C);
      begin
         Ada.Text_IO.Put_Line (K);
         declare
            Actual : constant Integer := Integer'Value (Ada.Text_IO.Get_Line);
         begin
            if I /= Actual then
               raise Test_Error with "Expected " & I'Img & " but obtained " & Actual'Img;
            end if;
         end;
      end;
   end loop;

exception
   when E : Test_Error =>
      Ada.Text_IO.Put_Line (Ada.Exceptions.Exception_Message (E));
      Ada.Command_Line.Set_Exit_Status (1);
end Test;

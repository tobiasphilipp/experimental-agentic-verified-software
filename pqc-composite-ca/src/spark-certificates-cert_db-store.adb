with Ada.Directories;
with Ada.Text_IO;
with Ada.Streams;            use Ada.Streams;
with Ada.Streams.Stream_IO;
with Interfaces;             use type Interfaces.Unsigned_8;

package body SPARK.Certificates.Cert_DB.Store
  with SPARK_Mode => Off
is
   package SIO renames Ada.Streams.Stream_IO;
   package TIO renames Ada.Text_IO;
   package Drct renames Ada.Directories;

   function Index_File (Dir : String) return String is (Dir & "/index");
   function Certs_Dir  (Dir : String) return String is (Dir & "/certs");

   function Hex (B : Byte_Array) return String is
      Digits_Lc : constant String := "0123456789abcdef";
      R : String (1 .. 2 * B'Length);
      P : Natural := 1;
   begin
      for I in B'Range loop
         R (P)     := Digits_Lc (Natural (B (I) / 16) + 1);
         R (P + 1) := Digits_Lc (Natural (B (I) mod 16) + 1);
         P := P + 2;
      end loop;
      return R;
   end Hex;

   procedure Open (Dir : String; D : out DB; Ok : out Boolean) is
   begin
      D := Empty_DB;
      Ok := True;
      if not Drct.Exists (Index_File (Dir)) then
         return;                       --  fresh database
      end if;
      declare
         F : TIO.File_Type;
      begin
         TIO.Open (F, TIO.In_File, Index_File (Dir));
         while not TIO.End_Of_File (F) loop
            declare
               Buf  : String (1 .. 1024);
               Last : Natural;
               R    : Cert_Record;
               Pok, Iok : Boolean;
            begin
               TIO.Get_Line (F, Buf, Last);
               if Last >= Line_Len then
                  Parse_Line (Buf (1 .. Last), R, Pok);
                  if Pok then
                     Insert (D, R, Iok);
                  end if;
               end if;
            end;
         end loop;
         TIO.Close (F);
      exception
         when others =>
            Ok := False;
      end;
   end Open;

   procedure Flush (Dir : String; D : DB; Ok : out Boolean) is
      F : TIO.File_Type;
   begin
      Ok := True;
      if not Drct.Exists (Dir) then
         Drct.Create_Path (Dir);
      end if;
      TIO.Create (F, TIO.Out_File, Index_File (Dir));
      for I in 1 .. D.Count loop
         declare
            Line : String (1 .. Line_Len);
            Last : Natural;
         begin
            Format (D.Records (I), Line, Last);
            TIO.Put_Line (F, Line (1 .. Last));
         end;
      end loop;
      TIO.Close (F);
   exception
      when others =>
         Ok := False;
   end Flush;

   procedure Put_Cert
     (Dir : String; Serial : Serial_T; DER : Byte_Array; Ok : out Boolean)
   is
      F   : SIO.File_Type;
      SEA : Stream_Element_Array (1 .. Stream_Element_Offset (DER'Length));
   begin
      Ok := True;
      if not Drct.Exists (Certs_Dir (Dir)) then
         Drct.Create_Path (Certs_Dir (Dir));
      end if;
      for K in 0 .. DER'Length - 1 loop
         SEA (Stream_Element_Offset (K + 1)) := Stream_Element (DER (DER'First + K));
      end loop;
      SIO.Create (F, SIO.Out_File,
                  Certs_Dir (Dir) & "/" & Hex (Serial.Data (1 .. Serial.Len)) & ".der");
      SIO.Write (F, SEA);
      SIO.Close (F);
   exception
      when others =>
         Ok := False;
   end Put_Cert;

   procedure Record_Issued (Dir : String; Cert : Byte_Array; Ok : out Boolean) is
      R : Cert_Record;
      D : DB;
      Fok, Iok, Cok, Flok : Boolean;
   begin
      Ok := False;
      From_Cert (Cert, R, Fok);
      if not Fok then
         return;
      end if;
      Open (Dir, D, Iok);
      Insert (D, R, Iok);
      if not Iok then
         return;                       --  duplicate serial or full
      end if;
      Put_Cert (Dir, R.Serial, Cert, Cok);
      Flush (Dir, D, Flok);
      Ok := Cok and then Flok;
   end Record_Issued;

   procedure Mark_Revoked
     (Dir : String; Serial : Serial_T; At_Time : Time_Str;
      Reason : Natural; Ok : out Boolean)
   is
      D : DB;
      Ook, Rok, Flok : Boolean;
   begin
      Open (Dir, D, Ook);
      Revoke (D, Serial, At_Time, Reason, Rok);
      if not Rok then
         Ok := False;
         return;
      end if;
      Flush (Dir, D, Flok);
      Ok := Flok;
   end Mark_Revoked;

   function Next_CRL_Number (Dir : String) return Natural is
      Path : constant String := Dir & "/crlnumber";
      N    : Natural := 0;
   begin
      if not Drct.Exists (Dir) then
         Drct.Create_Path (Dir);
      end if;
      if Drct.Exists (Path) then
         declare
            F    : TIO.File_Type;
            Line : String (1 .. 32);
            Last : Natural;
         begin
            TIO.Open (F, TIO.In_File, Path);
            if not TIO.End_Of_File (F) then
               TIO.Get_Line (F, Line, Last);
               begin
                  N := Natural'Value (Line (1 .. Last));
               exception
                  when others => N := 0;
               end;
            end if;
            TIO.Close (F);
         end;
      end if;
      N := N + 1;
      declare
         F : TIO.File_Type;
      begin
         TIO.Create (F, TIO.Out_File, Path);
         TIO.Put_Line (F, N'Image);
         TIO.Close (F);
      end;
      return N;
   exception
      when others =>
         return 1;
   end Next_CRL_Number;

end SPARK.Certificates.Cert_DB.Store;

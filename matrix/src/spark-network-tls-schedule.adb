with SPARK.Network.TLS.Wire;
with SPARK.Network.TLS.HKDF;
with SPARK.Crypto.SHA2;

package body SPARK.Network.TLS.Schedule
  with SPARK_Mode => On
is
   package W renames SPARK.Network.TLS.Wire;

   Tls13_Prefix : constant String := "tls13 ";
   Prefix_Len   : constant := 6;  --  Tls13_Prefix'Length

   procedure Expand_Label
     (Secret  : Hash_Output;
      Label   : String;
      Context : Byte_Buffer;
      OKM     : out Byte_Buffer)
   is
      Full_Label_Len : constant Positive := Prefix_Len + Label'Length;
      --  HkdfLabel = length(2) || label_len(1) || label || ctx_len(1) || ctx.
      Info : Byte_Buffer (1 .. 2 + 1 + Full_Label_Len + 1 + Context'Length) :=
        (others => 0);
      C : W.Cursor;
   begin
      W.Put_U16 (Info, C, U16 (OKM'Length));
      W.Put_U8  (Info, C, Octet (Full_Label_Len));
      for I in Tls13_Prefix'Range loop
         W.Put_U8 (Info, C, Octet (Character'Pos (Tls13_Prefix (I))));
      end loop;
      for I in Label'Range loop
         W.Put_U8 (Info, C, Octet (Character'Pos (Label (I))));
      end loop;
      W.Put_U8 (Info, C, Octet (Context'Length));
      W.Put_Bytes (Info, C, Context);

      --  The cursor never advances past the (exactly sized) buffer, so this
      --  Min is a no-op functionally; it discharges the slice-bounds check.
      declare
         Last : constant Natural := Natural'Min (W.Consumed (C), Info'Length);
      begin
         HKDF.Expand (Secret, Info (1 .. Last), OKM);
      end;
   end Expand_Label;

   procedure Derive_Secret
     (Secret        : Hash_Output;
      Label         : String;
      Messages_Hash : Hash_Output;
      Out_Secret    : out Hash_Output)
   is
   begin
      Expand_Label (Secret, Label, Byte_Buffer (Messages_Hash), Out_Secret);
   end Derive_Secret;

   procedure Empty_Hash (Digest : out Hash_Output) is
      Empty : constant Byte_Buffer (1 .. 0) := (others => 0);
   begin
      SPARK.Crypto.SHA2.SHA256 (Empty, Digest);
   end Empty_Hash;

   ---------------------------------------------------------------------------

   procedure Early_Secret (Secret : out Hash_Output) is
      Zeros : constant Hash_Output := (others => 0);  --  salt = 0, PSK = 0
   begin
      HKDF.Extract (Byte_Buffer (Zeros), Byte_Buffer (Zeros), Secret);
   end Early_Secret;

   procedure Handshake_Secret
     (Early : Hash_Output; ECDHE : Byte_Buffer; Secret : out Hash_Output)
   is
      EH      : Hash_Output;
      Derived : Hash_Output;
   begin
      Empty_Hash (EH);
      Derive_Secret (Early, "derived", EH, Derived);
      HKDF.Extract (Byte_Buffer (Derived), ECDHE, Secret);
   end Handshake_Secret;

   procedure Master_Secret
     (Handshake : Hash_Output; Secret : out Hash_Output)
   is
      EH      : Hash_Output;
      Derived : Hash_Output;
      Zeros   : constant Hash_Output := (others => 0);
   begin
      Empty_Hash (EH);
      Derive_Secret (Handshake, "derived", EH, Derived);
      HKDF.Extract (Byte_Buffer (Derived), Byte_Buffer (Zeros), Secret);
   end Master_Secret;

   procedure Client_HS_Traffic
     (Handshake : Hash_Output; TH : Hash_Output; Secret : out Hash_Output) is
   begin
      Derive_Secret (Handshake, "c hs traffic", TH, Secret);
   end Client_HS_Traffic;

   procedure Server_HS_Traffic
     (Handshake : Hash_Output; TH : Hash_Output; Secret : out Hash_Output) is
   begin
      Derive_Secret (Handshake, "s hs traffic", TH, Secret);
   end Server_HS_Traffic;

   procedure Client_AP_Traffic
     (Master : Hash_Output; TH : Hash_Output; Secret : out Hash_Output) is
   begin
      Derive_Secret (Master, "c ap traffic", TH, Secret);
   end Client_AP_Traffic;

   procedure Server_AP_Traffic
     (Master : Hash_Output; TH : Hash_Output; Secret : out Hash_Output) is
   begin
      Derive_Secret (Master, "s ap traffic", TH, Secret);
   end Server_AP_Traffic;

   ---------------------------------------------------------------------------

   procedure Traffic_Key_IV
     (Secret : Hash_Output; Key : out AEAD_Key; IV : out AEAD_IV)
   is
      Empty : constant Byte_Buffer (1 .. 0) := (others => 0);
   begin
      Expand_Label (Secret, "key", Empty, Key);
      Expand_Label (Secret, "iv",  Empty, IV);
   end Traffic_Key_IV;

   procedure Finished_Key (Base : Hash_Output; FK : out Hash_Output) is
      Empty : constant Byte_Buffer (1 .. 0) := (others => 0);
   begin
      Expand_Label (Base, "finished", Empty, FK);
   end Finished_Key;

   procedure Next_Traffic_Secret
     (Secret : Hash_Output; Next : out Hash_Output)
   is
      Empty : constant Byte_Buffer (1 .. 0) := (others => 0);
   begin
      Expand_Label (Secret, "traffic upd", Empty, Next);
   end Next_Traffic_Secret;

end SPARK.Network.TLS.Schedule;

with SPARK.Crypto.X25519;
with SPARK.Crypto.Random;
with SPARK.Crypto.ML_KEM;

package body SPARK.Network.TLS.Groups
  with SPARK_Mode => On
is
   package MK renames SPARK.Crypto.ML_KEM;

   EK_Len : constant Positive := MK.Encapsulation_Key_Length (MLKEM);
   DK_Lng : constant Positive := MK.Decapsulation_Key_Length (MLKEM);
   CT_Len : constant Positive := MK.Ciphertext_Length (MLKEM);

   procedure Reset (St : out Client_KX) is
   begin
      St := (Group => 0, X_Priv => (others => 0), DK_Len => 0,
             DK => (others => 0));
   end Reset;

   --  Generate an ephemeral X25519 key pair into 32-byte buffers.
   procedure X_Keypair (Priv : out Byte_Buffer; Pub : out Byte_Buffer)
     with Pre  => Priv'First = 1 and then Priv'Length = X25519_Len
                  and then Pub'First = 1 and then Pub'Length = X25519_Len,
          Global => (Input => SPARK.Crypto.Random.Entropy), Always_Terminates => True
   is
   begin
      SPARK.Crypto.Random.Random_Bytes (Priv);
      SPARK.Crypto.X25519.Public_Key (Priv, Pub);
   end X_Keypair;

   ---------------------------------------------------------------------------

   procedure Client_Generate
     (Group     : U16;
      St        : out Client_KX;
      Share     : out Byte_Buffer;
      Share_Len : out Natural;
      Success   : out Boolean)
   is
      Priv : Byte_Buffer (1 .. X25519_Len);
      Pub  : Byte_Buffer (1 .. X25519_Len);
   begin
      Share := (others => 0);
      Share_Len := 0;
      St := (Group => 0, X_Priv => (others => 0), DK_Len => 0,
             DK => (others => 0));
      Success := False;

      if Group = Group_X25519 then
         X_Keypair (Priv, Pub);
         Share (1 .. X25519_Len) := Pub;
         Share_Len := X25519_Len;
         St := (Group => Group_X25519, X_Priv => Priv, DK_Len => 0,
                DK => (others => 0));
         Success := True;

      elsif Group = Group_X25519MLKEM768 then
         declare
            EK     : MK.Byte_Array (1 .. EK_Len);
            DK     : MK.Byte_Array (1 .. DK_Lng);
            DK_Buf : Byte_Buffer (1 .. Max_DK) := (others => 0);
         begin
            MK.KeyGen (MLKEM, EK, DK);
            X_Keypair (Priv, Pub);
            --  client share = ek || x25519 public  (draft §3.1.1)
            Share (1 .. EK_Len) := Byte_Buffer (EK);
            Share (EK_Len + 1 .. EK_Len + X25519_Len) := Pub;
            Share_Len := EK_Len + X25519_Len;
            DK_Buf (1 .. DK_Lng) := Byte_Buffer (DK);
            St := (Group  => Group_X25519MLKEM768,
                   X_Priv => Priv,
                   DK_Len => DK_Lng,
                   DK     => DK_Buf);
            Success := True;
         end;
      end if;
   end Client_Generate;

   ---------------------------------------------------------------------------

   procedure Client_Complete
     (St           : Client_KX;
      Server_Share : Byte_Buffer;
      Shared       : out Byte_Buffer;
      Shared_Len   : out Natural;
      Err          : out Error_Kind)
   is
   begin
      Shared := (others => 0);
      Shared_Len := 0;
      Err := No_Error;

      if St.Group = Group_X25519 then
         if Server_Share'Length /= X25519_Len then
            Err := Illegal_Parameter;
            return;
         end if;
         declare
            SS : Byte_Buffer (1 .. X25519_Len);
         begin
            SPARK.Crypto.X25519.X25519
              (St.X_Priv, Server_Share (Server_Share'First .. Server_Share'Last), SS);
            Shared (1 .. X25519_Len) := SS;
            Shared_Len := X25519_Len;
         end;

      elsif St.Group = Group_X25519MLKEM768 then
         if Server_Share'Length /= CT_Len + X25519_Len then
            Err := Illegal_Parameter;
            return;
         end if;
         declare
            CT    : MK.Byte_Array (1 .. CT_Len);
            DK    : MK.Byte_Array (1 .. DK_Lng);
            SS_M  : MK.Shared_Secret;
            SS_X  : Byte_Buffer (1 .. X25519_Len);
            Peer  : Byte_Buffer (1 .. X25519_Len);
         begin
            CT := MK.Byte_Array (Server_Share (1 .. CT_Len));
            DK := MK.Byte_Array (St.DK (1 .. St.DK_Len));   --  DK_Len = DK_Lng (predicate)
            MK.Decaps (MLKEM, DK, CT, SS_M);
            Peer := Server_Share (CT_Len + 1 .. CT_Len + X25519_Len);
            SPARK.Crypto.X25519.X25519 (St.X_Priv, Peer, SS_X);
            --  shared = ML-KEM ss || X25519 ss  (draft §3.1.3)
            Shared (1 .. Hash_Len) := Byte_Buffer (SS_M);
            Shared (Hash_Len + 1 .. Hash_Len + X25519_Len) := SS_X;
            Shared_Len := Hash_Len + X25519_Len;
         end;

      else
         Err := No_Group_Match;
      end if;
   end Client_Complete;

   ---------------------------------------------------------------------------

   procedure Server_Exchange
     (Group            : U16;
      Client_Share     : Byte_Buffer;
      Server_Share     : out Byte_Buffer;
      Server_Share_Len : out Natural;
      Shared           : out Byte_Buffer;
      Shared_Len       : out Natural;
      Err              : out Error_Kind)
   is
      Priv : Byte_Buffer (1 .. X25519_Len);
      Pub  : Byte_Buffer (1 .. X25519_Len);
   begin
      Server_Share := (others => 0);
      Server_Share_Len := 0;
      Shared := (others => 0);
      Shared_Len := 0;
      Err := No_Error;

      if Group = Group_X25519 then
         if Client_Share'Length /= X25519_Len then
            Err := Illegal_Parameter;
            return;
         end if;
         declare
            SS : Byte_Buffer (1 .. X25519_Len);
         begin
            X_Keypair (Priv, Pub);
            SPARK.Crypto.X25519.X25519
              (Priv, Client_Share (Client_Share'First .. Client_Share'Last), SS);
            Server_Share (1 .. X25519_Len) := Pub;
            Server_Share_Len := X25519_Len;
            Shared (1 .. X25519_Len) := SS;
            Shared_Len := X25519_Len;
         end;

      elsif Group = Group_X25519MLKEM768 then
         if Client_Share'Length /= EK_Len + X25519_Len then
            Err := Illegal_Parameter;
            return;
         end if;
         declare
            EK   : MK.Byte_Array (1 .. EK_Len);
            CT   : MK.Byte_Array (1 .. CT_Len);
            SS_M : MK.Shared_Secret;
            SS_X : Byte_Buffer (1 .. X25519_Len);
            Peer : Byte_Buffer (1 .. X25519_Len);
         begin
            EK := MK.Byte_Array (Client_Share (1 .. EK_Len));
            --  FIPS 203 §7.2 encapsulation-key check (hybrid draft §3.1.2).
            if not MK.Encapsulation_Key_Valid (MLKEM, EK) then
               Err := Illegal_Parameter;
               return;
            end if;
            MK.Encaps (MLKEM, EK, SS_M, CT);
            Peer := Client_Share (EK_Len + 1 .. EK_Len + X25519_Len);
            X_Keypair (Priv, Pub);
            SPARK.Crypto.X25519.X25519 (Priv, Peer, SS_X);
            --  server share = ct || x25519 public  (draft §3.1.2)
            Server_Share (1 .. CT_Len) := Byte_Buffer (CT);
            Server_Share (CT_Len + 1 .. CT_Len + X25519_Len) := Pub;
            Server_Share_Len := CT_Len + X25519_Len;
            --  shared = ML-KEM ss || X25519 ss  (draft §3.1.3)
            Shared (1 .. Hash_Len) := Byte_Buffer (SS_M);
            Shared (Hash_Len + 1 .. Hash_Len + X25519_Len) := SS_X;
            Shared_Len := Hash_Len + X25519_Len;
         end;

      else
         Err := No_Group_Match;
      end if;
   end Server_Exchange;

end SPARK.Network.TLS.Groups;

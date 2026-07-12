with Ada.Streams;
with Interfaces;
with Interfaces.C;
with SSH.Crypto;
with SSH.Messages;
with SSH.Session_Vault;
with SSH.Transport.Handshake;
with SSH.Transport.IO;
with SSH.Transport.KEX;
with SSH.Transport.Key_Derivation;
with SSH.Types;

package body SSH.Transport.Kex_Driver with SPARK_Mode => On is

   use Ada.Streams;
   use Interfaces;
   use SSH.Messages;
   use type Ada.Streams.Stream_Element_Offset;
   use type Ada.Streams.Stream_Element_Count;
   use type Interfaces.C.int;
   use type Interfaces.Unsigned_32;

   --  Server Ed25519 host private key (seed) used to sign the exchange hash.
   Host_Priv : constant SSH.Crypto.Key_32 :=
     [16#5d#, 16#ab#, 16#08#, 16#7e#, 16#62#, 16#4a#, 16#8d#, 16#37#,
      16#05#, 16#33#, 16#e3#, 16#d7#, 16#e6#, 16#7f#, 16#96#, 16#e6#,
      16#d4#, 16#00#, 16#25#, 16#68#, 16#12#, 16#2f#, 16#78#, 16#35#,
      16#94#, 16#21#, 16#4e#, 16#33#, 16#a4#, 16#36#, 16#f7#, 16#31#];

   --  Local key-exchange progress: Going -> (Done | Failed).  Kept private to the
   --  driver so it needs no dependency on Connection.Core's Connection_State enum.
   type Kex_State is (Going, Failed, Done);

   type Kex_Method is (Kex_Curve25519, Kex_Mlkem_X25519, Kex_Unknown);

   --  RFC 4253 negotiation: the chosen KEX is the first algorithm in the
   --  client's name-list that the server also implements.
   function Selected_Kex (Algos : SSH.Transport.KEX.Algorithms)
                          return Kex_Method
   is
      Last      : constant Natural :=
        (if Algos.KEX_Len <= Algos.KEX'Length then Algos.KEX_Len else 0);
      Tok_Start : Positive := 1;
   begin
      for I in 1 .. Last + 1 loop
         pragma Loop_Invariant (Tok_Start <= I);
         if I > Last or else Algos.KEX (I) = ',' then
            if I - 1 >= Tok_Start then
               declare
                  Tok : constant String := Algos.KEX (Tok_Start .. I - 1);
               begin
                  if Tok = "mlkem768x25519-sha256" then
                     return Kex_Mlkem_X25519;
                  elsif Tok = "curve25519-sha256" then
                     return Kex_Curve25519;
                  end if;
               end;
            end if;
            Tok_Start := I + 1;
         end if;
      end loop;
      return Kex_Unknown;
   end Selected_Kex;

   procedure Run_Key_Exchange
     (Stream    : not null access Root_Stream_Type'Class;
      Handshake : in out SSH.Transport.Handshake.Handshake_Data;
      H         : out SSH.Session_Vault.Key_Handle;
      Send_Seq  : in out Interfaces.Unsigned_32;
      Recv_Seq  : in out Interfaces.Unsigned_32;
      Success   : out Boolean)
   is
      State          : Kex_State := Going;
      Payload        : Stream_Element_Array (1 .. 4096);
      Last           : Stream_Element_Offset := 0;
      Host_Pub       : SSH.Crypto.Key_32 := (others => 0);
      Algos          : SSH.Transport.KEX.Algorithms := SSH.Transport.KEX.Empty_Algorithms;
      Hash           : SSH.Crypto.Digest_32 := (others => 0);
      Pub_Key        : SSH.Crypto.Key_32 := (others => 0);
      Priv_Key       : SSH.Crypto.Key_32 := (others => 0);
      Secret         : SSH.Crypto.Key_32 := (others => 0);
      Reply          : Stream_Element_Array (1 .. 2048) := (others => 0);
      Reply_Off      : Stream_Element_Offset := 1;
      Kex_Payload    : Stream_Element_Array (1 .. 2048) := (others => 0);
      Kex_Last       : Stream_Element_Offset := 0;
      Sig            : SSH.Crypto.Signature_64 := (others => 0);
      Sig_Buf        : Stream_Element_Array (1 .. 1024) := (others => 0);
      Sig_Off        : Stream_Element_Offset := 1;
      Ks_Raw_Pub     : SSH.Crypto.Key_32 := (others => 0);
      Inner_Blob     : Stream_Element_Array (1 .. 1024) := (others => 0);
      Inner_Off      : Stream_Element_Offset := 1;
      Res            : Interfaces.C.int := 0;

      procedure Send_KEXINIT is
         Cookie : Stream_Element_Array (1 .. 16);
      begin
         SSH.Crypto.Random_Bytes (Cookie);
         pragma Assert (Kex_Payload'First = 1 and Kex_Payload'Length >= 2048);
         SSH.Transport.KEX.Encode_KEXINIT (Cookie, Kex_Payload, Kex_Last);
         SSH.Transport.IO.Send_Packet (Stream, Kex_Payload (1 .. Kex_Last));
         Send_Seq := Send_Seq + 1;
         Handshake.I_S (1 .. Kex_Last) := Kex_Payload (1 .. Kex_Last);
         Handshake.I_S_Len := Stream_Element_Count (Kex_Last);
      end Send_KEXINIT;

      procedure Capture_Client_KEXINIT is
      begin
         SSH.Transport.IO.Receive_Packet (Stream, Payload, Last);
         Recv_Seq := Recv_Seq + 1;
         if Payload (Payload'First) = Msg_KEXINIT
           and then Last >= 17
           and then Last <= 2048
         then
            SSH.Transport.KEX.Negotiate
              (Payload (Payload'First .. Last), Algos);
            Handshake.I_C (1 .. Last) := Payload (Payload'First .. Last);
            Handshake.I_C_Len := Stream_Element_Count (Last);
         else
            State := Failed;
         end if;
      end Capture_Client_KEXINIT;

      --  Build and send SSH_MSG_KEX_ECDH_REPLY. On any crypto failure the
      --  connection is closed (State := Failed) and we return early, so
      --  every failure point is visible as a guard clause rather than a
      --  deeply nested else-branch.
      procedure Emit_Server_KEXDH_REPLY is
         Peer_Key : SSH.Crypto.Key_32 := (others => 0);
      begin
         Reply      := (others => 0);
         Inner_Blob := (others => 0);
         Sig_Buf    := (others => 0);
         Reply_Off  := 1;
         Inner_Off  := 1;
         Sig_Off    := 1;

         case Selected_Kex (Algos) is

            when Kex_Curve25519 =>
               --  Classical: server X25519 ephemeral, ECDH with client Q_C.
               SSH.Crypto.Generate_Ephemeral_Keypair (Pub_Key, Priv_Key, Res);
               if Res <= 0 then
                  State := Failed;
                  return;
               end if;
               Handshake.Q_S (1 .. 32) := Pub_Key;
               Handshake.Q_S_Len := 32;
               if Handshake.Q_C_Len /= 32 then
                  State := Failed;
                  return;
               end if;
               Peer_Key := Handshake.Q_C (1 .. 32);
               SSH.Crypto.Derive_Shared_Secret (Priv_Key, Peer_Key, Secret, Res);
               if Res <= 0 then
                  State := Failed;
                  return;
               end if;
               Handshake.K (1 .. 32) := Secret;
               Handshake.K_Len := 32;
               Handshake.K_As_String := False;

            when Kex_Mlkem_X25519 =>
               --  Hybrid: Q_C = ML-KEM-768 EK (1184) || client X25519 (32).
               if Handshake.Q_C_Len /= 1216 then
                  State := Failed;
                  return;
               end if;
               declare
                  EK       : constant Stream_Element_Array (1 .. 1184) :=
                               Handshake.Q_C (1 .. 1184);
                  Client_X : constant SSH.Crypto.Key_32 :=
                               Handshake.Q_C (1185 .. 1216);
                  CT       : Stream_Element_Array (1 .. 1088) := (others => 0);
                  K_Mlkem  : SSH.Crypto.Key_32 := (others => 0);
                  K_X      : SSH.Crypto.Key_32 := (others => 0);
                  Concat   : Stream_Element_Array (1 .. 64) := (others => 0);
               begin
                  SSH.Crypto.ML_KEM_768_Encaps (EK, CT, K_Mlkem);
                  SSH.Crypto.Generate_Ephemeral_Keypair (Pub_Key, Priv_Key, Res);
                  if Res <= 0 then
                     State := Failed;
                     return;
                  end if;
                  SSH.Crypto.Derive_Shared_Secret
                    (Priv_Key, Client_X, K_X, Res);
                  if Res <= 0 then
                     State := Failed;
                     return;
                  end if;
                  --  Q_S = ciphertext (1088) || server X25519 (32) = 1120.
                  Handshake.Q_S (1 .. 1088) := CT;
                  Handshake.Q_S (1089 .. 1120) := Pub_Key;
                  Handshake.Q_S_Len := 1120;
                  --  Shared secret K = SHA256(K_mlkem || K_x25519), later
                  --  encoded as an SSH string in the exchange hash / KDF.
                  Concat (1 .. 32) := K_Mlkem;
                  Concat (33 .. 64) := K_X;
                  Handshake.K (1 .. 32) := SSH.Crypto.SHA256 (Concat);
                  Handshake.K_Len := 32;
                  Handshake.K_As_String := True;
               end;

            when Kex_Unknown =>
               State := Failed;
               return;
         end case;

         Reply (Reply_Off) := Msg_KEX_ECDH_REPLY;
         Reply_Off := Reply_Off + 1;

         --  Host public key blob (K_S): string "ssh-ed25519" || string key.
         Ks_Raw_Pub := Host_Pub;
         if Inner_Off <= Inner_Blob'Last - 14 then
            SSH.Types.Encode_String ("ssh-ed25519", Inner_Blob, Inner_Off);
         end if;
         if Inner_Off <= Inner_Blob'Last - 35 then
            SSH.Types.Encode_Blob (Ks_Raw_Pub, Inner_Blob, Inner_Off);
         end if;
         Handshake.K_S (1 .. Inner_Off - 1) := Inner_Blob (1 .. Inner_Off - 1);
         Handshake.K_S_Len := Stream_Element_Count (Inner_Off - 1);

         --  Reply so far: K_S blob, then the server ephemeral key Q_S.
         if Reply_Off <= Reply'Last - 4 - Handshake.K_S_Len then
            SSH.Types.Encode_Blob
              (Handshake.K_S (1 .. Handshake.K_S_Len), Reply, Reply_Off);
         end if;
         if Reply_Off <= Reply'Last - 4 - Handshake.Q_S_Len then
            SSH.Types.Encode_Blob
              (Handshake.Q_S (1 .. Handshake.Q_S_Len), Reply, Reply_Off);
         end if;

         --  Sign the exchange hash with the Ed25519 host key (seed = Host_Priv).
         SSH.Transport.Key_Derivation.Compute_Exchange_Hash (Handshake, Hash);
         SSH.Crypto.Sign (Host_Priv, Hash, Sig);

         --  Signature blob: string "ssh-ed25519" || string signature.
         if Sig_Off <= Sig_Buf'Last - 14 then
            SSH.Types.Encode_String ("ssh-ed25519", Sig_Buf, Sig_Off);
         end if;
         if Sig_Off <= Sig_Buf'Last - 67 then
            SSH.Types.Encode_Blob (Sig, Sig_Buf, Sig_Off);
         end if;
         if Reply_Off <= Reply'Last - 3 then
            SSH.Types.Encode_Uint32 (Unsigned_32 (Sig_Off - 1), Reply, Reply_Off);
         end if;
         if Reply_Off <= Reply'Last and then Sig_Off > 1
           and then Sig_Off - 1 <= Reply'Last - Reply_Off + 1
         then
            for I in 1 .. Sig_Off - 1 loop
               pragma Loop_Invariant (Reply_Off = Reply_Off'Loop_Entry);
               pragma Loop_Invariant (Reply_Off + I - 1 <= Reply'Last);
               Reply (Reply_Off + I - 1) := Sig_Buf (I);
            end loop;
            Reply_Off := Reply_Off + Sig_Off - 1;
         end if;

         if State = Going and then Reply_Off > 1 then
            SSH.Transport.IO.Send_Packet (Stream, Reply (1 .. Reply_Off - 1));
            Send_Seq := Send_Seq + 1;
         end if;
      end Emit_Server_KEXDH_REPLY;

      procedure Activate_Encryption is
      begin
         if Handshake.K_Len = 32 then
            --  Derive the session key straight INTO the certified vault from the KEX shared secret,
            --  exchange hash and session id, and take its opaque handle.  No key byte ever exists
            --  outside the vault; the transport carries only H.
            SSH.Session_Vault.Reseed;
            SSH.Session_Vault.Generate
              (Handshake.K (1 .. Handshake.K_Len), Hash, Hash, Handshake.K_As_String, H);
            if State /= Failed then
               State := Done;
            end if;
         else
            State := Failed;
         end if;
      end Activate_Encryption;
   begin
      State := Going;
      H := SSH.Session_Vault.Null_Handle;   --  no key until Activate_Encryption derives one
      SSH.Crypto.Ed25519_Public_Key (Host_Priv, Host_Pub);

      if State = Going then
         Send_KEXINIT;
         Capture_Client_KEXINIT;

         if State = Going
           and then Payload (Payload'First) = Msg_KEXINIT
         then
            SSH.Transport.IO.Receive_Packet (Stream, Payload, Last);
            Recv_Seq := Recv_Seq + 1;

            if Last >= 5 and then Payload (Payload'First) = Msg_KEX_ECDH_INIT then
               declare
                  Q_C_Offset : Stream_Element_Offset := Payload'First + 1;
                  Q_C_Buf    : String (1 .. 2048) := (others => ' ');
                  Q_C_Len    : Natural := 0;
               begin
                  SSH.Types.Decode_String
                    (Q_C_Buf, Q_C_Len, Payload, Q_C_Offset);
                  if Q_C_Len <= 2048 then
                     SSH.Types.Copy_String
                       (Handshake.Q_C,
                        Handshake.Q_C_Len,
                        Q_C_Buf (1 .. Q_C_Len));
                  end if;
               end;

               Emit_Server_KEXDH_REPLY;

               if State = Going then
                  declare
                     Newkeys : Stream_Element_Array (1 .. 1) := [Msg_NEWKEYS];
                  begin
                     SSH.Transport.IO.Send_Packet (Stream, Newkeys);
                     Send_Seq := Send_Seq + 1;
                     SSH.Transport.IO.Receive_Packet (Stream, Payload, Last);
                     Recv_Seq := Recv_Seq + 1;
                     if Last >= 1 and then Payload (Payload'First) = Msg_NEWKEYS then
                        Activate_Encryption;
                     else
                        State := Failed;
                     end if;
                  end;
               end if;
            else
               State := Failed;
            end if;
         end if;
      end if;

      if State /= Done then
         State := Failed;
      end if;
      Success := (State = Done);
   end Run_Key_Exchange;

end SSH.Transport.Kex_Driver;

--  SPARK.Network.TLS.Groups — the (EC)DHE / KEM key-exchange groups
--  (RFC 8446 §4.2.8): x25519 and the post-quantum hybrid X25519MLKEM768
--  (draft-kwiatkowski-tls-ecdhe-mlkem).  Wraps SPARK.Crypto.X25519 and
--  SPARK.Crypto.ML_KEM (ML_KEM_768) behind a uniform client/server interface.
--
--  X25519MLKEM768 (draft §3):
--    client key_share = ML-KEM-768 ek (1184) || X25519 share (32)   = 1216
--    server key_share = ML-KEM-768 ct (1088) || X25519 share (32)   = 1120
--    shared secret    = ML-KEM ss (32) || X25519 ss (32)            = 64
--  The hybrid addresses harvest-now-decrypt-later (it is self-interop only
--  against OpenSSL 3.1.4, which lacks the group).

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;
with SPARK.Crypto.ML_KEM;
with SPARK.Crypto.Random;

package SPARK.Network.TLS.Groups
  with SPARK_Mode => On
is
   use type U16;

   --  Upper bounds for any supported group (ML-KEM-768 parameters in practice).
   Max_Share  : constant := 1_700;   --  >= 1216 / 1120
   Max_Shared : constant := 64;

   --  True for the named groups we support.
   function Supported (Group : U16) return Boolean is
     (Group = Group_X25519 or else Group = Group_X25519MLKEM768);

   --  Static upper bound on an ML-KEM-768 decapsulation key (768*4+96).
   Max_DK : constant := 3_168;

   --  Client ephemeral key-exchange state, retained between sending the
   --  ClientHello key_share and processing the ServerHello key_share.  The
   --  predicate pins the stored decapsulation-key length to the value the
   --  ML-KEM contracts require, so Decaps can be called without re-deriving it.
   type Client_KX is private;

   --  Reset the client key-exchange state to a benign default (used by Init).
   procedure Reset (St : out Client_KX) with Global => null;

   --  Generate the client's key_share for Group.  Share (1 .. Share_Len) holds
   --  the bytes to send; St must be passed unchanged to Client_Complete.
   procedure Client_Generate
     (Group     : U16;
      St        : out Client_KX;
      Share     : out Byte_Buffer;
      Share_Len : out Natural;
      Success   : out Boolean)
     with Global => (Input => SPARK.Crypto.Random.Entropy), Always_Terminates => True,
          Pre  => Share'First = 1 and then Share'Length >= Max_Share,
          Post => Share_Len <= Share'Last;

   --  Given the server's key_share, compute the negotiated shared secret.
   procedure Client_Complete
     (St           : Client_KX;
      Server_Share : Byte_Buffer;
      Shared       : out Byte_Buffer;
      Shared_Len   : out Natural;
      Err          : out Error_Kind)
     with Global => null, Always_Terminates => True,
          Pre  => Server_Share'First = 1
                  and then Server_Share'Length <= Max_Share
                  and then Shared'First = 1
                  and then Shared'Length >= Max_Shared,
          Post => Shared_Len <= Shared'Last;

   --  Server: from the client's key_share for Group, produce the server's
   --  key_share and the shared secret in one step.
   procedure Server_Exchange
     (Group            : U16;
      Client_Share     : Byte_Buffer;
      Server_Share     : out Byte_Buffer;
      Server_Share_Len : out Natural;
      Shared           : out Byte_Buffer;
      Shared_Len       : out Natural;
      Err              : out Error_Kind)
     with Global => (Input => SPARK.Crypto.Random.Entropy), Always_Terminates => True,
          Pre  => Client_Share'First = 1
                  and then Client_Share'Length <= Max_Share
                  and then Server_Share'First = 1
                  and then Server_Share'Length >= Max_Share
                  and then Shared'First = 1
                  and then Shared'Length >= Max_Shared,
          Post => Server_Share_Len <= Server_Share'Last
                  and then Shared_Len <= Shared'Last;

private
   MLKEM : constant SPARK.Crypto.ML_KEM.Parameter_Set :=
     SPARK.Crypto.ML_KEM.ML_KEM_768;

   type Client_KX is record
      Group  : U16 := 0;
      X_Priv : Byte_Buffer (1 .. X25519_Len) := (others => 0);
      DK_Len : Natural := 0;
      DK     : Byte_Buffer (1 .. Max_DK) := (others => 0);
   end record
     with Predicate =>
       DK_Len <= Max_DK
       and then (if Group = Group_X25519MLKEM768 then
                   DK_Len = SPARK.Crypto.ML_KEM.Decapsulation_Key_Length (MLKEM));

end SPARK.Network.TLS.Groups;

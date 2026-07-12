with Ada.Streams;
with Interfaces;
with SSH.Session_Vault;
with SSH.Transport.Handshake;

--  Effectful driver for the SSH transport key exchange (RFC 4253 / RFC 9142).
--
--  This is the OWNER of "how key exchange happens": it runs the whole exchange on
--  the stream -- KEXINIT negotiation, the ECDH (curve25519-sha256) or ML-KEM-768 +
--  X25519 hybrid, the Ed25519 host-key signature over the exchange hash, NEWKEYS,
--  and finally the RFC 4253 session-key derivation.  It was lifted out of the
--  connection orchestrator so that unit is a dispatcher, not a 280-line crypto blob.
--
--  It works on the exchange DATA (Handshake) and returns only the opaque vault handle -- never
--  key bytes -- rather than the whole Connection_Context, so it stays at the transport layer with
--  no dependency cycle back to SSH.Transport.Connection.Core.  Pure encoding/negotiation lives in
--  SSH.Transport.KEX; the exchange hash in SSH.Transport.Key_Derivation.
package SSH.Transport.Kex_Driver with SPARK_Mode => On is

   use Ada.Streams;

   --  Drive the key exchange to completion.  On success the session key has been derived INTO the
   --  vault and H is its handle, and Success is True; any protocol or crypto failure leaves Success
   --  False and H = Null_Handle.  The key bytes are never returned -- only the opaque handle.
   procedure Run_Key_Exchange
     (Stream    : not null access Root_Stream_Type'Class;
      Handshake : in out SSH.Transport.Handshake.Handshake_Data;
      H         : out SSH.Session_Vault.Key_Handle;
      Send_Seq  : in out Interfaces.Unsigned_32;
      Recv_Seq  : in out Interfaces.Unsigned_32;
      Success   : out Boolean);

end SSH.Transport.Kex_Driver;

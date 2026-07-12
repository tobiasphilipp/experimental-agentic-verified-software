with Ada.Streams;
with Interfaces;
with SPARK.Crypto.Random;
with SSH.Session_Vault;

--  Record framing + wire I/O.  The encrypted path frames a record HERE, but the session keys,
--  the cipher and the MAC all live in SSH.Session_Vault -- no key byte ever appears in this unit.
--  H is the opaque vault handle for the session key in use.  The senders draw random padding,
--  so they read the OS entropy source (SPARK.Crypto.Random.Entropy).
package SSH.Transport.IO with SPARK_Mode => On is
   use type Ada.Streams.Stream_Element_Offset;
   use type Interfaces.Unsigned_32;

   procedure Send_Packet
     (Stream  : not null access Ada.Streams.Root_Stream_Type'Class;
      Payload : Ada.Streams.Stream_Element_Array)
   with
     Global => (Input => SPARK.Crypto.Random.Entropy),
     Pre    => Payload'Length <= 4000;

   procedure Send_Encrypted_Packet
     (Stream  : not null access Ada.Streams.Root_Stream_Type'Class;
      Payload : Ada.Streams.Stream_Element_Array;
      H       : SSH.Session_Vault.Key_Handle;
      Seq_Num : in out Interfaces.Unsigned_32)
   with
     Global => (Input  => (SSH.Session_Vault.Key_State, SPARK.Crypto.Random.Entropy),
                In_Out => (SSH.Session_Vault.Nonce_State, SSH.Session_Vault.Cipher_State)),
     Pre    => Payload'Length <= 4096;

   procedure Receive_Packet
     (Stream  : not null access Ada.Streams.Root_Stream_Type'Class;
      Payload : out Ada.Streams.Stream_Element_Array;
      Last    : out Ada.Streams.Stream_Element_Offset)
   with
     Global => null,
     Pre  => Payload'First = 1 and then Payload'Last in 1 .. 100_000,
     Post => Last in Payload'Range;

   procedure Receive_Encrypted_Packet
     (Stream  : not null access Ada.Streams.Root_Stream_Type'Class;
      Payload : out Ada.Streams.Stream_Element_Array;
      Last    : out Ada.Streams.Stream_Element_Offset;
      H       : SSH.Session_Vault.Key_Handle;
      Seq_Num : in out Interfaces.Unsigned_32;
      Success : out Boolean)
   with
     Global => (Input  => (SSH.Session_Vault.Key_State, SSH.Session_Vault.Nonce_State),
                In_Out => SSH.Session_Vault.Cipher_State),
     Pre  => Payload'First = 1 and then Payload'Last in 1 .. 100_000,
     Post => (if Success then Last in Payload'Range);

end SSH.Transport.IO;

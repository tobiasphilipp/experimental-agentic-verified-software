--  SPARK.Network.TLS.Session — the TLS 1.3 handshake state machine and the
--  established-connection API (RFC 8446).  This is the only spec the IO shell
--  needs: it drives both roles through Init / Start / Process and, once
--  connected, Send_App_Data / Recv_App_Data / Request_Key_Update / Close.
--
--  Control state is a SPARK.Network.TLS.Ghost.Protocol_State (RFC 8446
--  Appendix A); Model projects the Session onto the ghost HS_Model and the
--  Contract_Cases of Process require each transition to be a Ghost.Legal_Step,
--  so the implementation is tied to the RFC machine and is provably total.
--
--  No silent failures: every operation reports an explicit Success/Err, and a
--  fatal condition drives the session to S_Error with an alert to emit.
--
--  Scope: cipher suite TLS_AES_128_GCM_SHA256; groups x25519 and
--  X25519MLKEM768; mutual Ed25519 authentication.  No 0-RTT, no resumption.

with SPARK.Network.TLS.Types;  use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Ghost;
with SPARK.Network.TLS.Auth;
with SPARK.Network.TLS.Records;
with SPARK.Network.TLS.Transcript;
with SPARK.Network.TLS.Groups;
with SPARK.Crypto.Random;

package SPARK.Network.TLS.Session
  with SPARK_Mode => On
is
   package G renames SPARK.Network.TLS.Ghost;
   use type G.Role_Type;
   use type G.Protocol_State;

   Max_Cert : constant := 4_096;   --  largest certificate DER we carry

   --  Static configuration for a session.
   type Config is record
      Role         : G.Role_Type := G.Client;
      Offer_Hybrid : Boolean := False;       --  also offer X25519MLKEM768
      Request_Auth : Boolean := False;       --  server: request a client cert
      Cert_Len     : Natural := 0;           --  our certificate DER (0 = none)
      Cert         : Byte_Buffer (1 .. Max_Cert) := (others => 0);
      Seed         : Auth.Ed_Seed := (others => 0);   --  our Ed25519 private seed
      Anchor       : Auth.Public_Key := Auth.No_Key;  --  trust-anchor public key
      --  Client: server name to send in the SNI extension (RFC 6066); empty
      --  (SNI_Len = 0) omits it.  Required to reach name-based virtual hosts.
      SNI_Len      : Natural range 0 .. 255 := 0;
      SNI          : String (1 .. 255) := (others => ' ');
   end record;

   type Session is private;

   --  The ghost projection used by the contracts.
   function Model (S : Session) return G.HS_Model with Ghost;

   --  True once the handshake has completed and application data may flow.
   function Is_Connected (S : Session) return Boolean;
   --  True once the session has failed or been closed.
   function Is_Closed (S : Session) return Boolean;

   --  Initialise a session in its start state for the configured role.
   procedure Init (S : out Session; Cfg : Config)
     with Global => null,
          Post => Model (S).State =
                    (if Cfg.Role = G.Client then G.C_Wait_SH else G.Sv_Start)
                  or else Model (S).State = G.S_Start;

   --  Client only: produce the initial ClientHello record into Out_Buf.
   procedure Start
     (S       : in out Session;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Record_Length;
      Success : out Boolean)
     with Global => (Input => SPARK.Crypto.Random.Entropy), Always_Terminates => True,
          Pre  => Out_Buf'First = 1 and then Out_Buf'Last = Max_Record;

   --  Consume the inbound record stream In_Buf (one or more back-to-back TLS
   --  records) and produce the outbound response records into Out_Buf.  Done is
   --  set once this side reaches CONNECTED.  Success = False (with an alert in
   --  Out_Buf and State = S_Error) on any protocol failure.
   procedure Process
     (S       : in out Session;
      In_Buf  : Byte_Buffer;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Record_Length;
      Success : out Boolean;
      Done    : out Boolean)
     with Global => (Input => SPARK.Crypto.Random.Entropy), Always_Terminates => True,
          Pre  => In_Buf'First = 1 and then In_Buf'Last in 1 .. Max_Record
                  and then Out_Buf'First = 1 and then Out_Buf'Last = Max_Record,
          Post => Out_Len <= Out_Buf'Last;

   --  Encrypt application data into one record (post-handshake).
   procedure Send_App_Data
     (S       : in out Session;
      Plain   : Byte_Buffer;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Record_Length;
      Success : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Plain'Length <= Max_Fragment
                  and then Out_Buf'First = 1 and then Out_Buf'Last = Max_Record,
          Post => Out_Len <= Out_Buf'Last;

   --  Decrypt one inbound application-data record.  Err = No_Error and
   --  Got_App = True yields Plain (1 .. Plain_Len); a KeyUpdate or close_notify
   --  is handled internally (Got_App = False).
   procedure Recv_App_Data
     (S         : in out Session;
      In_Buf    : Byte_Buffer;
      Plain     : out Byte_Buffer;
      Plain_Len : out Natural;
      Got_App   : out Boolean;
      Err       : out Error_Kind)
     with Global => null, Always_Terminates => True,
          Pre  => In_Buf'First = 1 and then In_Buf'Last in 1 .. Max_Record
                  and then Plain'First = 1 and then Plain'Last = Max_Fragment,
          Post => Plain_Len <= Plain'Last;

   --  Emit a KeyUpdate (§4.6.3) and rekey our send direction.
   procedure Request_Key_Update
     (S       : in out Session;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Record_Length;
      Success : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Out_Buf'First = 1 and then Out_Buf'Last = Max_Record,
          Post => Out_Len <= Out_Buf'Last;

   --  Emit a close_notify alert (§6.1) and move to the closed state.
   procedure Close
     (S       : in out Session;
      Out_Buf : out Byte_Buffer;
      Out_Len : out Record_Length;
      Success : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Out_Buf'First = 1 and then Out_Buf'Last = Max_Record,
          Post => Out_Len <= Out_Buf'Last;

private

   subtype Cert_Store is Byte_Buffer (1 .. Max_Cert);

   type Session is record
      Role         : G.Role_Type := G.Client;
      State        : G.Protocol_State := G.S_Start;
      Saw_HRR      : Boolean := False;
      Client_Auth  : Boolean := False;   --  mutual auth in effect
      Have_HS_Keys : Boolean := False;
      Have_AP_Keys : Boolean := False;
      Peer_Fin_OK  : Boolean := False;

      --  configuration carried into the handshake
      Offer_Hybrid : Boolean := False;
      Request_Auth : Boolean := False;
      Cert_Len     : Natural := 0;
      Cert         : Cert_Store := (others => 0);
      Seed         : Auth.Ed_Seed := (others => 0);
      Anchor       : Auth.Public_Key := Auth.No_Key;

      --  negotiated parameters and transcript
      Group        : U16 := 0;
      Legacy_Sid   : Byte_Buffer (1 .. 32) := (others => 0);
      TR           : Transcript.Transcript;

      --  key schedule secrets (§7.1)
      HS_Secret    : Hash_Output := (others => 0);
      Master       : Hash_Output := (others => 0);
      C_HS_Sec     : Hash_Output := (others => 0);
      S_HS_Sec     : Hash_Output := (others => 0);
      C_AP_Sec     : Hash_Output := (others => 0);
      S_AP_Sec     : Hash_Output := (others => 0);

      --  record protection: separate read/write contexts (§5.2)
      Rd           : Records.Rec_Context;
      Wr           : Records.Rec_Context;

      --  ephemeral key exchange (client retains private state)
      KX           : Groups.Client_KX;

      --  client SNI (RFC 6066)
      SNI_Len      : Natural range 0 .. 255 := 0;
      SNI          : String (1 .. 255) := (others => ' ');

      --  peer authentication
      Peer_Key     : Auth.Public_Key := Auth.No_Key;
      Peer_Key_OK  : Boolean := False;
   end record;

   function Model (S : Session) return G.HS_Model is
     (G.HS_Model'(State        => S.State,
                  Role         => S.Role,
                  Saw_HRR      => S.Saw_HRR,
                  Client_Auth  => S.Client_Auth,
                  Have_HS_Keys => S.Have_HS_Keys,
                  Have_AP_Keys => S.Have_AP_Keys,
                  Peer_Fin_OK  => S.Peer_Fin_OK));

   function Is_Connected (S : Session) return Boolean is
     (S.State = G.S_Connected);
   function Is_Closed (S : Session) return Boolean is
     (S.State in G.S_Closed | G.S_Error);

end SPARK.Network.TLS.Session;

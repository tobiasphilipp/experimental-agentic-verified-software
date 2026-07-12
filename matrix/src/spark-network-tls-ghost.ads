--  SPARK.Network.TLS.Ghost — the formal model of the TLS 1.3 handshake state
--  machine, transcribed from RFC 8446 Appendix A so a reviewer can read the RFC
--  diagram and this unit side by side.  Protocol_State enumerates the nodes of
--  the client (A.1) and server (A.2) state machines; Legal_Step is the edge
--  relation.  The concrete Session (SPARK.Network.TLS.Session) carries a
--  Protocol_State as its real control state and uses Legal_Step in its
--  Contract_Cases, so every state transition it performs is checked against
--  this model and the machine is provably total.

with SPARK.Network.TLS.Types; use SPARK.Network.TLS.Types;

package SPARK.Network.TLS.Ghost
  with SPARK_Mode => On
is
   use type Octet;

   type Role_Type is (Client, Server);

   --  RFC 8446 Appendix A.1 (client) and A.2 (server).  0-RTT states are listed
   --  for completeness but are unreachable in our scope (no early data, §2.3).
   type Protocol_State is
     (--  Common start (A.1/A.2 START)
      S_Start,
      --  Client, A.1
      C_Wait_SH,         --  WAIT_SH        (sent ClientHello)
      C_Wait_EE,         --  WAIT_EE        (got ServerHello)
      C_Wait_Cert_CR,    --  WAIT_CERT_CR   (got EncryptedExtensions)
      C_Wait_Cert,       --  WAIT_CERT      (got CertificateRequest)
      C_Wait_CV,         --  WAIT_CV        (got Certificate)
      C_Wait_Finished,   --  WAIT_FINISHED  (got CertificateVerify)
      --  Server, A.2
      Sv_Start,          --  START          (waiting for ClientHello)
      Sv_Recvd_CH,       --  RECVD_CH
      Sv_Negotiated,     --  NEGOTIATED     (sent ServerHello..)
      Sv_Wait_EOED,      --  WAIT_EOED      (unused: no 0-RTT)
      Sv_Wait_Flight2,   --  WAIT_FLIGHT2   (sent server flight, no client auth)
      Sv_Wait_Cert,      --  WAIT_CERT      (client auth: expect Certificate)
      Sv_Wait_CV,        --  WAIT_CV        (got client Certificate)
      Sv_Wait_Finished,  --  WAIT_FINISHED  (expect client Finished)
      --  Common terminal (A.1/A.2 CONNECTED) and our error/closed sinks
      S_Connected,
      S_Closed,
      S_Error);

   --  The model state a node "remembers" (a projection of the real Session).
   type HS_Model is record
      State        : Protocol_State := S_Start;
      Role         : Role_Type      := Client;
      Saw_HRR      : Boolean        := False;  --  at most one HRR (§4.1.4)
      Client_Auth  : Boolean        := False;  --  CertificateRequest in play (§4.3.2)
      Have_HS_Keys : Boolean        := False;  --  handshake traffic keys installed
      Have_AP_Keys : Boolean        := False;  --  application traffic keys (§7.3)
      Peer_Fin_OK  : Boolean        := False;  --  peer Finished verified (§4.4.4)
   end record;

   --  A terminal state performs no further transitions.
   function Terminal (S : Protocol_State) return Boolean is
     (S in S_Connected | S_Closed | S_Error);

   --  Legal_Step (Old, New, Msg): is advancing from Old to New on handshake
   --  message Msg an edge of the RFC 8446 Appendix A machine?  Enumerated edge
   --  by edge; each arm cites its RFC node.  Failure always permits the move to
   --  S_Error (a fatal alert aborts the handshake from any state, §6.2).
   function Legal_Step
     (Old_M : HS_Model; New_M : HS_Model; Msg : Octet) return Boolean
   is
     (--  Any message may drive a handshake to the error sink (fatal alert).
      New_M.State = S_Error
      or else
      (case Old_M.State is
         --  Client A.1 -------------------------------------------------------
         when C_Wait_SH =>
           (Msg = HT_Server_Hello
            and then (New_M.State = C_Wait_EE          --  ServerHello -> WAIT_EE
                      or else (New_M.State = C_Wait_SH --  HelloRetryRequest loop
                               and then New_M.Saw_HRR))),
         when C_Wait_EE =>
           Msg = HT_Encrypted_Extensions
           and then New_M.State in C_Wait_Cert_CR | C_Wait_Finished,
         when C_Wait_Cert_CR =>
           (Msg = HT_Certificate_Request
            and then New_M.State = C_Wait_Cert and then New_M.Client_Auth)
           or else (Msg = HT_Certificate and then New_M.State = C_Wait_CV),
         when C_Wait_Cert =>
           Msg = HT_Certificate and then New_M.State = C_Wait_CV,
         when C_Wait_CV =>
           Msg = HT_Certificate_Verify and then New_M.State = C_Wait_Finished,
         when C_Wait_Finished =>
           Msg = HT_Finished
           and then New_M.State = S_Connected and then New_M.Peer_Fin_OK,
         --  Server A.2 -------------------------------------------------------
         when S_Start | Sv_Start =>
           Msg = HT_Client_Hello
           and then New_M.State in Sv_Recvd_CH | Sv_Negotiated,
         when Sv_Recvd_CH =>
           Msg = HT_Client_Hello and then New_M.State = Sv_Negotiated,
         when Sv_Negotiated =>
           New_M.State in Sv_Wait_Flight2 | Sv_Wait_Cert,
         when Sv_Wait_Cert =>
           Msg = HT_Certificate and then New_M.State = Sv_Wait_CV,
         when Sv_Wait_CV =>
           Msg = HT_Certificate_Verify and then New_M.State = Sv_Wait_Finished,
         when Sv_Wait_Flight2 | Sv_Wait_Finished =>
           Msg = HT_Finished
           and then New_M.State = S_Connected and then New_M.Peer_Fin_OK,
         --  No transitions out of terminal or 0-RTT (unused) states.
         when others => False))
     with Ghost;

end SPARK.Network.TLS.Ghost;

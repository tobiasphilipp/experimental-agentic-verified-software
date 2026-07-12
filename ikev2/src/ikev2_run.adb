--  ikev2_run — the single IO unit (SPARK_Mode Off).
--
--  Everything protocol-related lives in the proven SPARK core (IKEv2.*); this
--  program only does sockets, file loading, and a retransmission timer, then
--  hands datagrams to IKEv2.State_Machine.  It speaks plain IKEv2 over UDP (no
--  NAT-T / port-4500 prefix), enough to complete the handshake with strongSwan.
--
--  Usage:
--    ikev2_run initiator <local_port> <peer_ip> <peer_port> \
--              <seed> <cert.der> <ca.der> <my-id>
--    ikev2_run responder <local_port> - - <seed> <cert.der> <ca.der> <my-id>

with Ada.Command_Line;       use Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;
with Ada.Streams;            use Ada.Streams;
with Ada.Streams.Stream_IO;
with Interfaces;             use Interfaces;
with Interfaces.C;
with System;
with GNAT.Sockets;           use GNAT.Sockets;
with IKEv2.Types;            use IKEv2.Types;
with IKEv2.Cert;
with IKEv2.ESP;
with IKEv2.State_Machine;    use IKEv2.State_Machine;

procedure IKEv2_Run
  with SPARK_Mode => Off
is
   use type Byte_Buffer;
   subtype Big is Byte_Buffer (1 .. Max_Message);

   --  Read a whole file into a Byte_Buffer.
   procedure Load (Path : String; Buf : out Byte_Buffer; Len : out Natural) is
      package SIO renames Ada.Streams.Stream_IO;
      F : SIO.File_Type;
      S : Stream_Element_Array (1 .. Stream_Element_Offset (Buf'Length));
      L : Stream_Element_Offset;
   begin
      Buf := (others => 0);
      SIO.Open (F, SIO.In_File, Path);
      SIO.Read (F, S, L);
      SIO.Close (F);
      Len := Natural (L);
      for I in 1 .. Len loop
         Buf (Buf'First + I - 1) := Octet (S (Stream_Element_Offset (I)));
      end loop;
   end Load;

   --  Convert between Byte_Buffer and Stream_Element_Array for the socket.
   function To_SEA (B : Byte_Buffer) return Stream_Element_Array is
      R : Stream_Element_Array (1 .. Stream_Element_Offset (B'Length));
   begin
      for I in B'Range loop
         R (Stream_Element_Offset (I - B'First + 1)) := Stream_Element (B (I));
      end loop;
      return R;
   end To_SEA;

   procedure From_SEA (S : Stream_Element_Array; Last : Stream_Element_Offset;
                       B : out Byte_Buffer; Len : out Natural) is
   begin
      B := (others => 0);
      Len := Natural (Last - S'First + 1);
      for I in 1 .. Len loop
         B (B'First + I - 1) := Octet (S (S'First + Stream_Element_Offset (I - 1)));
      end loop;
   end From_SEA;

   --  Optional positional-9-and-up arguments are bare tokens ("pq") or
   --  key=value pairs ("tun=ikev2-0", "tsl=10.0.1.0/24", "tsr=10.0.2.0/24").

   function Has_Token (Tok : String) return Boolean is
   begin
      for I in 9 .. Argument_Count loop
         if Argument (I) = Tok then
            return True;
         end if;
      end loop;
      return False;
   end Has_Token;

   function Opt (Key : String) return String is
   begin
      for I in 9 .. Argument_Count loop
         declare
            A : constant String := Argument (I);
         begin
            if A'Length > Key'Length
              and then A (A'First .. A'First + Key'Length - 1) = Key
            then
               return A (A'First + Key'Length .. A'Last);
            end if;
         end;
      end loop;
      return "";
   end Opt;

   --  Parse "a.b.c.d/n" into a traffic selector (whole-protocol, all ports).
   function Parse_CIDR (S : String) return Traffic_Selector is
      Addr : U32 := 0;
      Octs : array (1 .. 4) of U32 := (others => 0);
      Idx  : Natural := 1;
      Cur  : U32 := 0;
      Have : Boolean := False;
      Pfx  : Natural := 32;
      Mask : U32;
      P    : Natural := S'First;
   begin
      --  dotted quad
      while P <= S'Last and then S (P) /= '/' loop
         if S (P) = '.' then
            Octs (Idx) := Cur; Idx := Idx + 1; Cur := 0; Have := False;
         else
            Cur := Cur * 10 + Character'Pos (S (P)) - Character'Pos ('0');
            Have := True;
         end if;
         P := P + 1;
      end loop;
      if Have and then Idx <= 4 then
         Octs (Idx) := Cur;
      end if;
      --  prefix length
      if P <= S'Last and then S (P) = '/' then
         Pfx := 0;
         P := P + 1;
         while P <= S'Last loop
            Pfx := Pfx * 10 + Character'Pos (S (P)) - Character'Pos ('0');
            P := P + 1;
         end loop;
      end if;
      if Pfx > 32 then
         Pfx := 32;
      end if;
      Addr := Octs (1) * 2 ** 24 + Octs (2) * 2 ** 16
              + Octs (3) * 2 ** 8 + Octs (4);
      Mask := (if Pfx = 0 then 0 else not (2 ** (32 - Pfx) - 1));
      return (Protocol   => IP_Proto_Any,
              Start_Port => 0, End_Port => 16#FFFF#,
              Start_Addr => Addr and Mask,
              End_Addr   => Addr or (not Mask));
   end Parse_CIDR;

   --  Build the session configuration from the command line / files.
   procedure Make_Config (Role : Role_Type; Cfg : out Config) is
      SeedB : Byte_Buffer (1 .. 64);
      CertB : Big;
      CAB   : Big;
      SL, CL, AL : Natural;
      CA_Pub : Byte_Buffer (1 .. 32);
      Ok    : Boolean;
      ID    : constant String := Argument (8);
   begin
      Cfg := (Role => Role, others => <>);
      Load (Argument (5), SeedB, SL);
      Load (Argument (6), CertB, CL);
      Load (Argument (7), CAB, AL);
      IKEv2.Cert.Cert_Pubkey (CAB (1 .. AL), CA_Pub, Ok);
      if not Ok then
         Put_Line ("error: cannot read CA public key");
         Set_Exit_Status (Failure);
         raise Program_Error;
      end if;
      Cfg.Seed := SeedB (1 .. 32);
      Cfg.Cert_Len := CL;
      Cfg.Cert (1 .. CL) := CertB (1 .. CL);
      Cfg.CA_Pub := CA_Pub;
      Cfg.ID_Kind := ID_FQDN;
      Cfg.ID_Len := ID'Length;
      for I in ID'Range loop
         Cfg.ID_Data (1 + (I - ID'First)) := Character'Pos (ID (I));
      end loop;
      --  Optional "pq" token enables the post-quantum (ML-KEM) additional key
      --  exchange via IKE_INTERMEDIATE (RFC 9370).
      Cfg.Use_PQ := Has_Token ("pq");
      --  Gateway policy: local/remote protected subnets (default any/any).
      if Opt ("tsl=") /= "" then
         Cfg.TS_Local := Parse_CIDR (Opt ("tsl="));
      end if;
      if Opt ("tsr=") /= "" then
         Cfg.TS_Remote := Parse_CIDR (Opt ("tsr="));
      end if;
   end Make_Config;

   Role_Str : constant String := (if Argument_Count >= 1 then Argument (1) else "");
   Role     : constant Role_Type :=
     (if Role_Str = "responder" then Responder else Initiator);

   Sock     : Socket_Type;
   Local    : Sock_Addr_Type;
   Peer     : Sock_Addr_Type;
   Cfg      : Config;
   S        : Session;

   In_Buf, Out_Buf : Big;
   In_Len   : Natural;
   Out_Len  : Message_Length;
   Succ, Done : Boolean;

   Recv_SEA : Stream_Element_Array (1 .. Stream_Element_Offset (Max_Message));
   Recv_Last : Stream_Element_Offset;
   From     : Sock_Addr_Type;

   --  Initiator retransmission (RFC 7296 §2.1): keep the last request we sent
   --  and resend it on a receive timeout, up to Max_Retries times.
   Max_Retries : constant := 4;
   Last_Sent   : Big;
   Last_Len    : Message_Length := 0;
   Retries     : Natural := 0;

   --  Responder SA table: multiplex concurrent IKE handshakes, keyed by the
   --  initiator SPI in the IKE header (RFC 7296 §2.1).  A new IKE_SA_INIT
   --  allocates a slot; later messages dispatch to the matching session.
   Max_SA : constant := 8;
   type SA_Slot is record
      Used : Boolean := False;
      Sess : Session;
      Peer : Sock_Addr_Type;
      Key  : SPI := (others => 0);   --  initiator SPI
   end record;
   Tab : array (1 .. Max_SA) of SA_Slot;

   ----------------------------------------------------------------------------
   --  Userspace ESP data plane over a Linux TUN device (RFC 4303 / 4106).
   --  ESP packets are carried as UDP payloads to the peer (RFC 3948-style
   --  UDP encapsulation), so two of these gateways interoperate without root
   --  XFRM.  The crypto and packet format are the proven IKEv2.ESP core; only
   --  the TUN file descriptor and the poll loop live here, outside SPARK.
   ----------------------------------------------------------------------------

   use type Interfaces.C.int;
   use type Interfaces.C.long;
   use type Interfaces.C.size_t;
   use type Interfaces.C.unsigned_short;
   subtype C_int  is Interfaces.C.int;
   subtype C_long is Interfaces.C.long;

   function C_Open (Path : Interfaces.C.char_array; Flags : C_int) return C_int
     with Import, Convention => C, External_Name => "open";
   function C_Ioctl (Fd : C_int; Req : Interfaces.C.unsigned_long;
                     Arg : System.Address) return C_int
     with Import, Convention => C, External_Name => "ioctl";
   function C_Read (Fd : C_int; Buf : System.Address;
                    N : Interfaces.C.size_t) return C_long
     with Import, Convention => C, External_Name => "read";
   function C_Write (Fd : C_int; Buf : System.Address;
                     N : Interfaces.C.size_t) return C_long
     with Import, Convention => C, External_Name => "write";

   type Pollfd is record
      Fd      : C_int                       := 0;
      Events  : Interfaces.C.unsigned_short := 0;
      Revents : Interfaces.C.unsigned_short := 0;
   end record with Convention => C;
   type Pollfd_Array is array (Natural range <>) of Pollfd with Convention => C;
   function C_Poll (Fds : System.Address; N : Interfaces.C.unsigned_long;
                    Timeout : C_int) return C_int
     with Import, Convention => C, External_Name => "poll";

   --  /dev/net/tun ioctl + flags (Linux <linux/if_tun.h>).
   TUNSETIFF : constant Interfaces.C.unsigned_long := 16#400454CA#;
   IFF_TUN   : constant := 16#0001#;
   IFF_NO_PI : constant := 16#1000#;
   O_RDWR    : constant C_int := 2;
   POLLIN    : constant Interfaces.C.unsigned_short := 1;

   --  struct ifreq: char name[16]; short flags; padding to 40 octets.
   type Ifreq is record
      Name  : Interfaces.C.char_array (0 .. 15) := (others => Interfaces.C.nul);
      Flags : Interfaces.C.short := 0;
      Pad   : Interfaces.C.char_array (0 .. 21) := (others => Interfaces.C.nul);
   end record with Convention => C;

   --  Send a datagram on the IKE/ESP socket to the current peer.
   procedure Send_To_Peer (Buf : Byte_Buffer) is
      SEA : constant Stream_Element_Array := To_SEA (Buf);
      L   : Stream_Element_Offset;
   begin
      Send_Socket (Sock, SEA, L, Peer);
   end Send_To_Peer;

   procedure Run_Data_Plane (CP : Child_SA_Params; Dev : String) is
      Tun_Fd  : C_int;
      Ifr     : aliased Ifreq;
      Fds     : aliased Pollfd_Array (0 .. 1);
      Seq_Out : U32 := 1;
      --  Current CHILD SA: refreshed from the session after every rekey.
      Cur     : Child_SA_Params := CP;
      Idle    : Natural := 0;
      Inner   : Byte_Buffer (1 .. IKEv2.ESP.Max_Payload);
      Pkt     : Byte_Buffer (1 .. IKEv2.ESP.Max_ESP_Pkt);
      PLen    : Natural;
      Ok      : Boolean;
      Got_Del : Boolean;
      N       : C_long;
      RC      : C_int;
      Nm      : constant Interfaces.C.char_array := Interfaces.C.To_C (Dev);
   begin
      Tun_Fd := C_Open (Interfaces.C.To_C ("/dev/net/tun"), O_RDWR);
      if Tun_Fd < 0 then
         Put_Line ("data plane: cannot open /dev/net/tun (need CAP_NET_ADMIN)");
         return;
      end if;
      for I in Nm'Range loop
         exit when I > 15;
         Ifr.Name (I) := Nm (I);
      end loop;
      Ifr.Flags := Interfaces.C.short (IFF_TUN + IFF_NO_PI);
      if C_Ioctl (Tun_Fd, TUNSETIFF, Ifr'Address) < 0 then
         Put_Line ("data plane: TUNSETIFF failed for " & Dev);
         return;
      end if;
      Put_Line ("data plane: TUN " & Dev & " up; ESP over UDP to peer");

      loop
         Fds (0) := (Fd => C_int (To_C (Sock)), Events => POLLIN, Revents => 0);
         Fds (1) := (Fd => Tun_Fd, Events => POLLIN, Revents => 0);
         RC := C_Poll (Fds'Address, 2, 30_000);
         exit when RC < 0;

         --  Idle timeout: send a dead-peer-detection probe (RFC 7296 §2.4) and,
         --  on the initiator, periodically rekey the CHILD SA (RFC 7296 §2.8).
         if RC = 0 then
            Build_DPD (S, Out_Buf, Out_Len, Ok);
            if Ok and then Out_Len > 0 then
               Send_To_Peer (Out_Buf (1 .. Out_Len));
            end if;
            Idle := Idle + 1;
            if Role = Initiator and then Idle mod 10 = 0 then
               Build_Rekey_Child (S, Out_Buf, Out_Len, Ok);
               if Ok and then Out_Len > 0 then
                  Send_To_Peer (Out_Buf (1 .. Out_Len));
                  Put_Line ("data plane: sent CHILD SA rekey request");
               end if;
            end if;
         end if;

         --  Outbound: inner IP packet from TUN -> ESP -> UDP to peer.
         if (Fds (1).Revents and POLLIN) /= 0 then
            N := C_Read (Tun_Fd, Inner'Address,
                         Interfaces.C.size_t (Inner'Length));
            if N > 0 and then Natural (N) <= IKEv2.ESP.Max_Payload then
               declare
                  IV : Byte_Buffer (1 .. 8) := (others => 0);
               begin
                  IV (5) := Octet (Shift_Right (Seq_Out, 24) and 16#FF#);
                  IV (6) := Octet (Shift_Right (Seq_Out, 16) and 16#FF#);
                  IV (7) := Octet (Shift_Right (Seq_Out, 8) and 16#FF#);
                  IV (8) := Octet (Seq_Out and 16#FF#);
                  IKEv2.ESP.Encap (Cur.Send_Key, Cur.Send_SPI, Seq_Out, 4,
                                   Inner (1 .. Natural (N)), IV, Pkt, PLen, Ok);
                  Seq_Out := Seq_Out + 1;
                  if Ok then
                     Send_To_Peer (Pkt (1 .. PLen));
                  end if;
               end;
            end if;
         end if;

         --  Inbound: demultiplex on the same UDP socket by the IKE exchange-type
         --  byte (control plane: INFORMATIONAL / CREATE_CHILD_SA) versus an ESP
         --  data packet (which begins with our SPI).
         if (Fds (0).Revents and POLLIN) /= 0 then
            Receive_Socket (Sock, Recv_SEA, Recv_Last, From);
            From_SEA (Recv_SEA, Recv_Last, In_Buf, In_Len);

            if In_Len >= Header_Size
              and then In_Buf (19) = Exch_INFORMATIONAL
              and then (In_Buf (20) and Flag_Response) = 0
            then
               Handle_Informational (S, In_Buf (1 .. In_Len),
                                     Out_Buf, Out_Len, Got_Del, Ok);
               if Ok and then Out_Len > 0 then
                  Send_To_Peer (Out_Buf (1 .. Out_Len));
               end if;
               if Is_Closing (S) then
                  Put_Line ("data plane: peer deleted the SA; closing");
                  exit;
               end if;

            elsif In_Len >= Header_Size
              and then In_Buf (19) = Exch_CREATE_CHILD_SA
            then
               if (In_Buf (20) and Flag_Response) = 0 then
                  --  Peer is rekeying: install the new CHILD SA and answer.
                  Handle_Rekey_Child (S, In_Buf (1 .. In_Len),
                                      Out_Buf, Out_Len, Ok);
                  if Ok and then Out_Len > 0 then
                     Send_To_Peer (Out_Buf (1 .. Out_Len));
                     Cur := Child_SA (S);
                     Put_Line ("data plane: rekeyed CHILD SA (responder)");
                  end if;
               else
                  --  Response to our own rekey request.
                  Recv_Rekey_Child_Resp (S, In_Buf (1 .. In_Len), Ok);
                  if Ok then
                     Cur := Child_SA (S);
                     Put_Line ("data plane: rekeyed CHILD SA (initiator)");
                  end if;
               end if;

            elsif In_Len in 1 .. IKEv2.ESP.Max_ESP_Pkt then
               declare
                  Payload : Byte_Buffer (1 .. IKEv2.ESP.Max_Payload);
                  PL      : IKEv2.ESP.Payload_Index;
                  NH      : Octet;
                  Sq      : U32;
                  Valid   : Boolean;
               begin
                  IKEv2.ESP.Decap (Cur.Recv_Key, Cur.Recv_SPI,
                                   In_Buf (1 .. In_Len), Payload, PL, NH, Sq,
                                   Valid);
                  if Valid and then PL > 0 then
                     N := C_Write (Tun_Fd, Payload'Address,
                                   Interfaces.C.size_t (PL));
                  end if;
               end;
            end if;
         end if;
      end loop;
   end Run_Data_Plane;

begin
   if Argument_Count < 8 then
      Put_Line ("usage: ikev2_run <initiator|responder> <local_port> "
                & "<peer_ip> <peer_port> <seed> <cert.der> <ca.der> <my-id>");
      Set_Exit_Status (Failure);
      return;
   end if;

   Make_Config (Role, Cfg);

   Create_Socket (Sock, Family_Inet, Socket_Datagram);
   Set_Socket_Option (Sock, Socket_Level, (Reuse_Address, True));
   Local := (Family_Inet, Any_Inet_Addr, Port_Type'Value (Argument (2)));
   Bind_Socket (Sock, Local);
   --  5-second receive timeout, so retransmission can kick in.
   Set_Socket_Option (Sock, Socket_Level, (Receive_Timeout, 5.0));

   if Role = Initiator then
      ------------------------------------------------------------------------
      --  Initiator: a single session, with request retransmission.
      ------------------------------------------------------------------------
      Init (S, Cfg);
      Peer := (Family_Inet, Inet_Addr (Argument (3)),
               Port_Type'Value (Argument (4)));
      Start (S, Out_Buf, Out_Len, Succ);
      if not Succ then
         Put_Line ("initiator: failed to build IKE_SA_INIT");
         Set_Exit_Status (Failure);
         return;
      end if;
      Send_To_Peer (Out_Buf (1 .. Out_Len));
      Last_Sent (1 .. Out_Len) := Out_Buf (1 .. Out_Len);
      Last_Len := Out_Len;
      Put_Line ("initiator: sent IKE_SA_INIT (" & Out_Len'Image & " octets)");

      loop
         declare
            Timed_Out : Boolean := False;
         begin
            begin
               Receive_Socket (Sock, Recv_SEA, Recv_Last, From);
            exception
               when Socket_Error =>
                  Timed_Out := True;
            end;
            if Timed_Out then
               if Last_Len > 0 and then Retries < Max_Retries then
                  Retries := Retries + 1;
                  Send_To_Peer (Last_Sent (1 .. Last_Len));
                  Put_Line ("initiator: retransmit #" & Retries'Image);
                  goto Continue_I;
               else
                  Put_Line ("timeout / socket error; stopping");
                  exit;
               end if;
            end if;
         end;

         From_SEA (Recv_SEA, Recv_Last, In_Buf, In_Len);
         if In_Len >= Header_Size then
            Process (S, In_Buf (1 .. In_Len), Out_Buf, Out_Len, Succ, Done);
            if not Succ then
               Put_Line ("handshake failed");
               Set_Exit_Status (Failure);
               exit;
            end if;
            if Out_Len > 0 then
               Send_To_Peer (Out_Buf (1 .. Out_Len));
               Last_Sent (1 .. Out_Len) := Out_Buf (1 .. Out_Len);
               Last_Len := Out_Len;
               Retries  := 0;
               Put_Line ("sent reply (" & Out_Len'Image & " octets)");
            end if;
            if Done then
               Put_Line ("IKE SA ESTABLISHED");
               declare
                  CP  : constant Child_SA_Params := Child_SA (S);
                  Dev : constant String := Opt ("tun=");
               begin
                  if CP.Ready and then Dev /= "" then
                     Run_Data_Plane (CP, Dev);
                  end if;
               end;
               exit;
            end if;
         end if;
         <<Continue_I>> null;
      end loop;

   else
      ------------------------------------------------------------------------
      --  Responder: multiplex concurrent handshakes through the SA table.
      ------------------------------------------------------------------------
      Put_Line ("responder: listening on port " & Argument (2));
      loop
         begin
            Receive_Socket (Sock, Recv_SEA, Recv_Last, From);
         exception
            when Socket_Error =>
               Put_Line ("responder: idle timeout; stopping");
               exit;
         end;

         From_SEA (Recv_SEA, Recv_Last, In_Buf, In_Len);
         if In_Len >= Header_Size then
            declare
               Key : SPI := (others => 0);
               Idx : Natural := 0;
            begin
               Key := In_Buf (1 .. 8);
               for J in Tab'Range loop
                  if Tab (J).Used and then Tab (J).Key = Key then
                     Idx := J;
                     exit;
                  end if;
               end loop;
               --  A fresh IKE_SA_INIT opens a new session slot.
               if Idx = 0 and then In_Buf (19) = Exch_IKE_SA_INIT then
                  for J in Tab'Range loop
                     if not Tab (J).Used then
                        Idx := J;
                        Tab (J).Used := True;
                        Tab (J).Key  := Key;
                        Init (Tab (J).Sess, Cfg);
                        exit;
                     end if;
                  end loop;
               end if;

               if Idx /= 0 then
                  Tab (Idx).Peer := From;
                  Peer := From;
                  Process (Tab (Idx).Sess, In_Buf (1 .. In_Len),
                           Out_Buf, Out_Len, Succ, Done);
                  if not Succ then
                     Put_Line ("slot" & Idx'Image & ": handshake failed");
                     Tab (Idx).Used := False;   --  free the slot
                  else
                     if Out_Len > 0 then
                        Send_To_Peer (Out_Buf (1 .. Out_Len));
                        Put_Line ("slot" & Idx'Image & ": sent reply ("
                                  & Out_Len'Image & " octets)");
                     end if;
                     if Done then
                        Put_Line ("slot" & Idx'Image & ": IKE SA ESTABLISHED");
                        declare
                           CP  : constant Child_SA_Params :=
                             Child_SA (Tab (Idx).Sess);
                           Dev : constant String := Opt ("tun=");
                        begin
                           if CP.Ready and then Dev /= "" then
                              S := Tab (Idx).Sess;   --  data plane uses S
                              Run_Data_Plane (CP, Dev);
                              exit;
                           end if;
                        end;
                     end if;
                  end if;
               end if;
            end;
         end if;
      end loop;
   end if;

   Close_Socket (Sock);
end IKEv2_Run;

--  End-to-end in-process handshake (RFC 8446): a SPARK client and a SPARK
--  server complete a full 1-RTT handshake and exchange application data, for
--  server-only auth, mutual auth, and the X25519MLKEM768 hybrid group.  This is
--  the "establish and maintain a TLS transport" demonstration.
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types;   use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Ghost;
with SPARK.Network.TLS.Auth;
with SPARK.Network.TLS.Session; use SPARK.Network.TLS.Session;
with Test_Support; use Test_Support;

package body SM_Tests is
   use type Byte_Buffer;
   use type Octet;
   package G renames SPARK.Network.TLS.Ghost;

   function Make_Cfg
     (Role : G.Role_Type; Cert_File, Seed_File : String;
      Offer_Hybrid, Request_Auth, With_Cert : Boolean) return Config
   is
      Cfg : Config;
      CA  : constant Byte_Buffer := Load_File ("tests/certs/ca.der");
      Ok  : Boolean;
   begin
      Cfg.Role := Role;
      Cfg.Offer_Hybrid := Offer_Hybrid;
      Cfg.Request_Auth := Request_Auth;
      SPARK.Network.TLS.Auth.Extract_Public_Key (CA, Cfg.Anchor, Ok);
      if With_Cert then
         declare
            D : constant Byte_Buffer := Load_File (Cert_File);
            S : constant Byte_Buffer := Load_File (Seed_File);
         begin
            Cfg.Cert_Len := D'Length;
            Cfg.Cert (1 .. D'Length) := D;
            Cfg.Seed := SPARK.Network.TLS.Auth.Ed_Seed (S);
         end;
      end if;
      return Cfg;
   end Make_Cfg;

   function To_Bytes (S : String) return Byte_Buffer is
      R : Byte_Buffer (1 .. S'Length) := (others => 0);
   begin
      for I in S'Range loop
         R (1 + (I - S'First)) := Octet (Character'Pos (S (I)));
      end loop;
      return R;
   end To_Bytes;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.Network.TLS.Session (in-process handshake)");
   end Name;

   --  Drive a full handshake to completion, then exchange app data each way.
   procedure Run (Mutual, Hybrid : Boolean) is
      Sv, Cl : Session;
      R1, R2, R3 : Byte_Buffer (1 .. Max_Record);
      L1, L2, L3 : Record_Length;
      Ok, Done   : Boolean;
   begin
      Init (Sv, Make_Cfg (G.Server, "tests/certs/server.der",
            "tests/certs/server.seed", Hybrid, Mutual, True));
      Init (Cl, Make_Cfg (G.Client, "tests/certs/client.der",
            "tests/certs/client.seed", Hybrid, False, Mutual));

      Start (Cl, R1, L1, Ok);
      Assert (Ok and L1 > 0, "ClientHello produced");

      Process (Sv, R1 (1 .. L1), R2, L2, Ok, Done);
      Assert (Ok and L2 > 0, "server flight produced");

      Process (Cl, R2 (1 .. L2), R3, L3, Ok, Done);
      Assert (Ok, "client processes server flight");
      Assert (Done and Is_Connected (Cl), "client CONNECTED");
      Assert (L3 > 0, "client flight produced");

      declare
         R4 : Byte_Buffer (1 .. Max_Record);
         L4 : Record_Length;
      begin
         Process (Sv, R3 (1 .. L3), R4, L4, Ok, Done);
         Assert (Ok and Done and Is_Connected (Sv), "server CONNECTED");
      end;

      --  Application data: client -> server.
      declare
         Msg  : constant Byte_Buffer := To_Bytes ("hello from the client");
         Rec  : Byte_Buffer (1 .. Max_Record);
         RLen : Record_Length;
         Got  : Byte_Buffer (1 .. Max_Fragment);
         GLen : Natural;
         GApp : Boolean;
         Err  : Error_Kind;
      begin
         Send_App_Data (Cl, Msg, Rec, RLen, Ok);
         Assert (Ok, "client sends app data");
         Recv_App_Data (Sv, Rec (1 .. RLen), Got, GLen, GApp, Err);
         Assert (Err = No_Error and GApp, "server receives app data");
         Assert (Got (1 .. GLen) = Msg, "app data client->server matches");
      end;

      --  Application data: server -> client.
      declare
         Msg  : constant Byte_Buffer := To_Bytes ("and hello back from the server");
         Rec  : Byte_Buffer (1 .. Max_Record);
         RLen : Record_Length;
         Got  : Byte_Buffer (1 .. Max_Fragment);
         GLen : Natural;
         GApp : Boolean;
         Err  : Error_Kind;
      begin
         Send_App_Data (Sv, Msg, Rec, RLen, Ok);
         Assert (Ok, "server sends app data");
         Recv_App_Data (Cl, Rec (1 .. RLen), Got, GLen, GApp, Err);
         Assert (Err = No_Error and GApp, "client receives app data");
         Assert (Got (1 .. GLen) = Msg, "app data server->client matches");
      end;
   end Run;

   procedure Test_Server_Auth (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Run (Mutual => False, Hybrid => False);
   end Test_Server_Auth;

   procedure Test_Mutual_Auth (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Run (Mutual => True, Hybrid => False);
   end Test_Mutual_Auth;

   procedure Test_Hybrid (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Run (Mutual => True, Hybrid => True);
   end Test_Hybrid;

   --  A corrupted server flight must abort the client, not crash it.
   procedure Test_Tamper (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Sv, Cl : Session;
      R1, R2, R3 : Byte_Buffer (1 .. Max_Record);
      L1, L2, L3 : Record_Length;
      Ok, Done   : Boolean;
   begin
      Init (Sv, Make_Cfg (G.Server, "tests/certs/server.der",
            "tests/certs/server.seed", False, False, True));
      Init (Cl, Make_Cfg (G.Client, "tests/certs/client.der",
            "tests/certs/client.seed", False, False, False));
      Start (Cl, R1, L1, Ok);
      Process (Sv, R1 (1 .. L1), R2, L2, Ok, Done);
      --  Corrupt the last byte of the server flight (a tag octet).
      R2 (L2) := R2 (L2) xor 16#FF#;
      Process (Cl, R2 (1 .. L2), R3, L3, Ok, Done);
      Assert (not Ok and not Is_Connected (Cl), "tampered flight aborts client");
   end Test_Tamper;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Server_Auth'Access, "server-auth handshake + data");
      Register_Routine (T, Test_Mutual_Auth'Access, "mutual-auth handshake + data");
      Register_Routine (T, Test_Hybrid'Access, "hybrid X25519MLKEM768 handshake");
      Register_Routine (T, Test_Tamper'Access, "tampered flight aborts");
   end Register_Tests;

end SM_Tests;

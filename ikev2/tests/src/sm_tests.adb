with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with Ada.Streams.Stream_IO; use Ada.Streams.Stream_IO;
with Ada.Streams;          use Ada.Streams;
with IKEv2.Types;         use IKEv2.Types;
with IKEv2.Cert;
with IKEv2.State_Machine; use IKEv2.State_Machine;

package body SM_Tests is
   use type Octet;
   use type Byte_Buffer;

   subtype Big is Byte_Buffer (1 .. Max_Message);

   procedure Load (Path : String; Buf : out Byte_Buffer; Len : out Natural) is
      F : File_Type;
      S : Stream_Element_Array (1 .. 4096);
      L : Stream_Element_Offset;
   begin
      Buf := (others => 0);
      Open (F, In_File, Path);
      Read (Stream (F).all, S, L);
      Close (F);
      Len := Natural (L);
      for I in 1 .. Len loop
         Buf (Buf'First + I - 1) := Octet (S (Stream_Element_Offset (I)));
      end loop;
   end Load;

   --  Assemble a peer configuration from its seed/cert files and the CA key.
   procedure Make_Config
     (Role : Role_Type; Seed_File, Cert_File : String;
      CA_Pub : Byte_Buffer; ID : String; Cfg : out Config)
   is
      SeedB : Byte_Buffer (1 .. 64);
      CertB : Byte_Buffer (1 .. 4096);
      SL, CL : Natural;
   begin
      Cfg := (Role => Role, others => <>);
      Load (Seed_File, SeedB, SL);
      Load (Cert_File, CertB, CL);
      Cfg.Seed := SeedB (1 .. 32);
      Cfg.Cert_Len := CL;
      Cfg.Cert (1 .. CL) := CertB (1 .. CL);
      Cfg.CA_Pub := CA_Pub;
      Cfg.ID_Kind := ID_FQDN;
      Cfg.ID_Len := ID'Length;
      for I in ID'Range loop
         Cfg.ID_Data (1 + (I - ID'First)) := Character'Pos (ID (I));
      end loop;
   end Make_Config;

   --  Full IKE_SA_INIT + IKE_AUTH handshake between two in-process sessions.
   procedure Test_Full_Handshake
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      CA      : Byte_Buffer (1 .. 4096);
      CL      : Natural;
      CA_Pub  : Byte_Buffer (1 .. 32);
      Ok      : Boolean;
      Cfg_I, Cfg_R : Config;
      S_I, S_R : Session;
      A, B    : Big := (others => 0);
      La, Lb  : Message_Length;
      Succ, Done : Boolean;
   begin
      Load ("tests/certs/ca.crt", CA, CL);
      IKEv2.Cert.Cert_Pubkey (CA (1 .. CL), CA_Pub, Ok);
      Assert (Ok, "CA public key loaded");

      Make_Config (Initiator, "tests/certs/seed_init.bin",
                   "tests/certs/init.crt", CA_Pub, "initiator.ikev2.test", Cfg_I);
      Make_Config (Responder, "tests/certs/seed_resp.bin",
                   "tests/certs/resp.crt", CA_Pub, "responder.ikev2.test", Cfg_R);

      Init (S_I, Cfg_I);
      Init (S_R, Cfg_R);

      --  1. Initiator -> IKE_SA_INIT request
      Start (S_I, A, La, Succ);
      Assert (Succ and La > 0, "IKE_SA_INIT request built");

      --  2. Responder handles it, replies with IKE_SA_INIT response
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);
      Assert (Succ and Lb > 0, "IKE_SA_INIT response built");

      --  3. Initiator handles response, sends IKE_AUTH request
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);
      Assert (Succ and La > 0 and not Done, "IKE_AUTH request built");

      --  4. Responder verifies AUTH, replies, becomes established
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);
      Assert (Succ and Lb > 0 and Done, "responder established");

      --  5. Initiator verifies AUTH response, becomes established
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);
      Assert (Succ and Done, "initiator established");

      Assert (Is_Established (S_I) and Is_Established (S_R),
              "both sides established");

      --  Both sides derived the same IKE SA key schedule.
      Assert (S_I.Keys.SK_d = S_R.Keys.SK_d, "SK_d agrees");
      Assert (S_I.Keys.SK_ei = S_R.Keys.SK_ei, "SK_ei agrees");
      Assert (S_I.Keys.SK_er = S_R.Keys.SK_er, "SK_er agrees");
      Assert (S_I.Keys.SK_pi = S_R.Keys.SK_pi, "SK_pi agrees");
      Assert (S_I.Keys.SK_pr = S_R.Keys.SK_pr, "SK_pr agrees");
   end Test_Full_Handshake;

   --  Full post-quantum handshake: IKE_SA_INIT + IKE_INTERMEDIATE (ML-KEM-768)
   --  + IKE_AUTH between two in-process sessions (RFC 9370 / RFC 9242).
   procedure Test_PQ_Handshake
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      CA      : Byte_Buffer (1 .. 4096);
      CL      : Natural;
      CA_Pub  : Byte_Buffer (1 .. 32);
      Ok      : Boolean;
      Cfg_I, Cfg_R : Config;
      S_I, S_R : Session;
      A, B    : Big := (others => 0);
      La, Lb  : Message_Length;
      Succ, Done : Boolean;
   begin
      Load ("tests/certs/ca.crt", CA, CL);
      IKEv2.Cert.Cert_Pubkey (CA (1 .. CL), CA_Pub, Ok);
      Assert (Ok, "CA public key loaded");

      Make_Config (Initiator, "tests/certs/seed_init.bin",
                   "tests/certs/init.crt", CA_Pub, "initiator.ikev2.test", Cfg_I);
      Make_Config (Responder, "tests/certs/seed_resp.bin",
                   "tests/certs/resp.crt", CA_Pub, "responder.ikev2.test", Cfg_R);
      Cfg_I.Use_PQ := True;
      Cfg_R.Use_PQ := True;

      Init (S_I, Cfg_I);
      Init (S_R, Cfg_R);

      Start (S_I, A, La, Succ);                       --  1. IKE_SA_INIT req
      Assert (Succ and La > 0, "PQ IKE_SA_INIT request");
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);  --  2. IKE_SA_INIT resp
      Assert (Succ and Lb > 0, "PQ IKE_SA_INIT response");
      Assert (S_R.PQ_Active, "responder negotiated PQ");
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);  --  3. IKE_INTERMEDIATE req
      Assert (Succ and La > 0 and not Done, "IKE_INTERMEDIATE request (KEi)");
      Assert (S_I.PQ_Active, "initiator negotiated PQ");
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);  --  4. IKE_INTERMEDIATE resp
      Assert (Succ and Lb > 0 and not Done, "IKE_INTERMEDIATE response (KEr)");
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);  --  5. IKE_AUTH req
      Assert (Succ and La > 0 and not Done, "PQ IKE_AUTH request");
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);  --  6. IKE_AUTH resp
      Assert (Succ and Lb > 0 and Done, "PQ responder established");
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);  --  7. initiator done
      Assert (Succ and Done, "PQ initiator established");

      Assert (Is_Established (S_I) and Is_Established (S_R),
              "both PQ sides established");
      Assert (S_I.Have_Inter and S_R.Have_Inter, "intermediate exchange happened");
      --  Keys after the ML-KEM re-key agree on both sides.
      Assert (S_I.Keys.SK_d = S_R.Keys.SK_d, "post-quantum SK_d agrees");
      Assert (S_I.Keys.SK_ei = S_R.Keys.SK_ei, "post-quantum SK_ei agrees");
      Assert (S_I.IntAuth_I = S_R.IntAuth_I, "IntAuth_i agrees");
      Assert (S_I.IntAuth_R = S_R.IntAuth_R, "IntAuth_r agrees");
   end Test_PQ_Handshake;

   --  Gateway traffic-selector negotiation: each side configured for a /24,
   --  the responder narrows, and both end up agreeing on TSi=A, TSr=B.
   procedure Test_TS_Negotiation
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      use type U32;
      CA      : Byte_Buffer (1 .. 4096);
      CL      : Natural;
      CA_Pub  : Byte_Buffer (1 .. 32);
      Ok      : Boolean;
      Cfg_I, Cfg_R : Config;
      S_I, S_R : Session;
      A, B    : Big := (others => 0);
      La, Lb  : Message_Length;
      Succ, Done : Boolean;
      Net_A : constant Traffic_Selector :=     --  10.0.1.0/24
        (Protocol => 0, Start_Port => 0, End_Port => 16#FFFF#,
         Start_Addr => 16#0A00_0100#, End_Addr => 16#0A00_01FF#);
      Net_B : constant Traffic_Selector :=     --  10.0.2.0/24
        (Protocol => 0, Start_Port => 0, End_Port => 16#FFFF#,
         Start_Addr => 16#0A00_0200#, End_Addr => 16#0A00_02FF#);
   begin
      Load ("tests/certs/ca.crt", CA, CL);
      IKEv2.Cert.Cert_Pubkey (CA (1 .. CL), CA_Pub, Ok);
      Make_Config (Initiator, "tests/certs/seed_init.bin",
                   "tests/certs/init.crt", CA_Pub, "initiator.ikev2.test", Cfg_I);
      Make_Config (Responder, "tests/certs/seed_resp.bin",
                   "tests/certs/resp.crt", CA_Pub, "responder.ikev2.test", Cfg_R);
      --  Initiator protects net A, peer net B; responder is the mirror image.
      Cfg_I.TS_Local := Net_A;  Cfg_I.TS_Remote := Net_B;
      Cfg_R.TS_Local := Net_B;  Cfg_R.TS_Remote := Net_A;

      Init (S_I, Cfg_I);
      Init (S_R, Cfg_R);
      Start (S_I, A, La, Succ);
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);
      Assert (Succ and Done, "responder established with narrowed TS");
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);
      Assert (Succ and Done, "initiator established with narrowed TS");

      Assert (S_R.Neg_TSi.Start_Addr = Net_A.Start_Addr
              and S_R.Neg_TSi.End_Addr = Net_A.End_Addr, "responder TSi = net A");
      Assert (S_R.Neg_TSr.Start_Addr = Net_B.Start_Addr
              and S_R.Neg_TSr.End_Addr = Net_B.End_Addr, "responder TSr = net B");
      Assert (S_I.Neg_TSi.Start_Addr = Net_A.Start_Addr
              and S_I.Neg_TSr.Start_Addr = Net_B.Start_Addr,
              "initiator adopted the same narrowed selectors");

      --  CHILD SA installed on both sides: SPIs cross over and the directional
      --  keys agree (initiator's send key = responder's receive key).
      declare
         Ci : constant Child_SA_Params := Child_SA (S_I);
         Cr : constant Child_SA_Params := Child_SA (S_R);
      begin
         Assert (Ci.Ready and Cr.Ready, "both CHILD SAs ready");
         Assert (Ci.Send_SPI = Cr.Recv_SPI and Cr.Send_SPI = Ci.Recv_SPI,
                 "ESP SPIs cross over between peers");
         Assert (Ci.Send_Key = Cr.Recv_Key and Cr.Send_Key = Ci.Recv_Key,
                 "directional ESP keys agree");
      end;
   end Test_TS_Negotiation;

   --  After the handshake, exercise the INFORMATIONAL exchange: a DPD probe is
   --  answered, and a DELETE tears the peer's SA down (RFC 7296 §1.4).
   procedure Test_Informational
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      CA      : Byte_Buffer (1 .. 4096);
      CL      : Natural;
      CA_Pub  : Byte_Buffer (1 .. 32);
      Ok      : Boolean;
      Cfg_I, Cfg_R : Config;
      S_I, S_R : Session;
      A, B    : Big := (others => 0);
      La, Lb  : Message_Length;
      Succ, Done, Got_Del : Boolean;
   begin
      Load ("tests/certs/ca.crt", CA, CL);
      IKEv2.Cert.Cert_Pubkey (CA (1 .. CL), CA_Pub, Ok);
      Make_Config (Initiator, "tests/certs/seed_init.bin",
                   "tests/certs/init.crt", CA_Pub, "initiator.ikev2.test", Cfg_I);
      Make_Config (Responder, "tests/certs/seed_resp.bin",
                   "tests/certs/resp.crt", CA_Pub, "responder.ikev2.test", Cfg_R);
      Init (S_I, Cfg_I);
      Init (S_R, Cfg_R);
      Start (S_I, A, La, Succ);
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);
      Assert (Is_Established (S_I) and Is_Established (S_R), "established");

      --  DPD: initiator probes, responder answers (empty INFORMATIONAL).
      Build_DPD (S_I, A, La, Ok);
      Assert (Ok and La > 0, "DPD request built");
      Handle_Informational (S_R, A (1 .. La), B, Lb, Got_Del, Ok);
      Assert (Ok and not Got_Del and Lb > 0, "DPD answered, no delete");
      Assert (not Is_Closing (S_R), "DPD does not close the SA");

      --  DELETE: initiator tears down; responder notices and closes.
      Build_Delete (S_I, A, La, Ok);
      Assert (Ok and La > 0, "DELETE request built");
      Assert (Is_Closing (S_I), "initiator marks itself closing");
      Handle_Informational (S_R, A (1 .. La), B, Lb, Got_Del, Ok);
      Assert (Ok and Got_Del, "DELETE recognised by responder");
      Assert (Is_Closing (S_R), "responder closes on DELETE");
   end Test_Informational;

   --  After the handshake, rekey the CHILD SA (CREATE_CHILD_SA, RFC 7296 §2.8):
   --  both sides install fresh, matching keys and SPIs distinct from the old.
   procedure Test_Rekey_Child
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      CA      : Byte_Buffer (1 .. 4096);
      CL      : Natural;
      CA_Pub  : Byte_Buffer (1 .. 32);
      Ok      : Boolean;
      Cfg_I, Cfg_R : Config;
      S_I, S_R : Session;
      A, B    : Big := (others => 0);
      La, Lb  : Message_Length;
      Succ, Done : Boolean;
   begin
      Load ("tests/certs/ca.crt", CA, CL);
      IKEv2.Cert.Cert_Pubkey (CA (1 .. CL), CA_Pub, Ok);
      Make_Config (Initiator, "tests/certs/seed_init.bin",
                   "tests/certs/init.crt", CA_Pub, "initiator.ikev2.test", Cfg_I);
      Make_Config (Responder, "tests/certs/seed_resp.bin",
                   "tests/certs/resp.crt", CA_Pub, "responder.ikev2.test", Cfg_R);
      Init (S_I, Cfg_I);
      Init (S_R, Cfg_R);
      Start (S_I, A, La, Succ);
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);
      Assert (Is_Established (S_I) and Is_Established (S_R), "established");

      declare
         Old_I : constant Child_SA_Params := Child_SA (S_I);
      begin
         --  Initiator rekeys; responder installs + answers; initiator installs.
         Build_Rekey_Child (S_I, A, La, Ok);
         Assert (Ok and La > 0, "CREATE_CHILD_SA request built");
         Handle_Rekey_Child (S_R, A (1 .. La), B, Lb, Ok);
         Assert (Ok and Lb > 0, "responder rekeyed and answered");
         Recv_Rekey_Child_Resp (S_I, B (1 .. Lb), Ok);
         Assert (Ok, "initiator installed rekeyed CHILD SA");

         declare
            New_I : constant Child_SA_Params := Child_SA (S_I);
            New_R : constant Child_SA_Params := Child_SA (S_R);
         begin
            Assert (New_I.Send_SPI = New_R.Recv_SPI
                    and New_R.Send_SPI = New_I.Recv_SPI,
                    "rekeyed ESP SPIs cross over");
            Assert (New_I.Send_Key = New_R.Recv_Key
                    and New_R.Send_Key = New_I.Recv_Key,
                    "rekeyed directional keys agree");
            Assert (New_I.Send_Key /= Old_I.Send_Key,
                    "rekey produced fresh keying material");
            Assert (New_I.Send_SPI /= Old_I.Send_SPI, "rekey produced a fresh SPI");
         end;
      end;
   end Test_Rekey_Child;

   --  A tampered IKE_AUTH request must be rejected by the responder.
   procedure Test_Tampered_Auth
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      CA      : Byte_Buffer (1 .. 4096);
      CL      : Natural;
      CA_Pub  : Byte_Buffer (1 .. 32);
      Ok      : Boolean;
      Cfg_I, Cfg_R : Config;
      S_I, S_R : Session;
      A, B    : Big := (others => 0);
      La, Lb  : Message_Length;
      Succ, Done : Boolean;
   begin
      Load ("tests/certs/ca.crt", CA, CL);
      IKEv2.Cert.Cert_Pubkey (CA (1 .. CL), CA_Pub, Ok);
      Make_Config (Initiator, "tests/certs/seed_init.bin",
                   "tests/certs/init.crt", CA_Pub, "initiator.ikev2.test", Cfg_I);
      Make_Config (Responder, "tests/certs/seed_resp.bin",
                   "tests/certs/resp.crt", CA_Pub, "responder.ikev2.test", Cfg_R);
      Init (S_I, Cfg_I);
      Init (S_R, Cfg_R);

      Start (S_I, A, La, Succ);
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);
      Process (S_I, B (1 .. Lb), A, La, Succ, Done);  --  IKE_AUTH request in A

      --  Corrupt a ciphertext octet (offset 40 is inside the encrypted body).
      A (40) := A (40) xor 16#FF#;
      Process (S_R, A (1 .. La), B, Lb, Succ, Done);
      Assert (not Succ, "tampered IKE_AUTH rejected by responder");
   end Test_Tampered_Auth;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("IKEv2.State_Machine handshake");
   end Name;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Full_Handshake'Access, "full handshake");
      Register_Routine (T, Test_PQ_Handshake'Access, "PQ handshake (ML-KEM)");
      Register_Routine (T, Test_TS_Negotiation'Access, "traffic-selector narrowing");
      Register_Routine (T, Test_Informational'Access, "INFORMATIONAL DPD + delete");
      Register_Routine (T, Test_Rekey_Child'Access, "CHILD SA rekey");
      Register_Routine (T, Test_Tampered_Auth'Access, "tampered auth rejected");
   end Register_Tests;

end SM_Tests;

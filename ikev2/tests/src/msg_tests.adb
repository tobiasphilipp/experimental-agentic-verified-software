with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with IKEv2.Types;    use IKEv2.Types;
with IKEv2.Wire;     use IKEv2.Wire;
with IKEv2.Message;  use IKEv2.Message;
with IKEv2.Payloads; use IKEv2.Payloads;

package body Msg_Tests is
   use type Octet;
   use type U16;
   use type Byte_Buffer;

   --  Build IKE_SA_INIT-like message (SA, KE, Nonce), parse it back and check
   --  the header, the chain, and extracted KE / Nonce fields.
   procedure Test_Message_Roundtrip
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      Buf  : Byte_Buffer (1 .. 4096) := (others => 0);
      Body_Buf : Byte_Buffer (1 .. 1024) := (others => 0);
      B    : Builder;
      BL   : Message_Length;
      BOk  : Boolean;
      Total : Message_Length;
      Ok   : Boolean;

      SPIi : constant SPI := (1, 2, 3, 4, 5, 6, 7, 8);
      SPIr : constant SPI := (others => 0);
      KE_Pub : constant Byte_Buffer (1 .. 32) := (others => 16#AA#);
      Nonce  : constant Byte_Buffer (1 .. 32) := (others => 16#5A#);

      H     : Header;
      List  : Payload_Array;
      Count : Payload_Count;
      Err   : Error_Kind;
   begin
      Start_Message (Buf, B, SPIi, SPIr, Exch_IKE_SA_INIT, Flag_Initiator, 0);

      Build_SA_IKE (Body_Buf, BL, BOk, 1);
      Assert (BOk, "SA build ok");
      Add_Payload (Buf, B, PL_SA, Body_Buf (1 .. BL));

      Build_KE (Body_Buf, BL, BOk, DH_Curve25519, KE_Pub);
      Assert (BOk, "KE build ok");
      Add_Payload (Buf, B, PL_KE, Body_Buf (1 .. BL));

      Build_Nonce (Body_Buf, BL, BOk, Nonce);
      Assert (BOk, "Nonce build ok");
      Add_Payload (Buf, B, PL_Nonce, Body_Buf (1 .. BL));

      Finish_Message (Buf, B, Total, Ok);
      Assert (Ok, "message finished");
      Assert (Total >= Header_Size, "message at least header size");

      --  Parse it back.
      Parse_Header (Buf (1 .. Total), H, Err);
      Assert (Err = No_Error, "header parses");
      Assert (H.Exchange = Exch_IKE_SA_INIT, "exchange type preserved");
      Assert (H.Next_Payload = PL_SA, "first payload is SA");
      Assert (H.SPIi = SPIi, "initiator SPI preserved");
      Assert (Natural (H.Length) = Total, "header length matches total");

      Parse_Payloads (Buf (1 .. Total), H.Next_Payload, 1 + Header_Size,
                      List, Count, Err);
      Assert (Err = No_Error, "payloads parse");
      Assert (Count = 3, "three payloads");
      Assert (Find (List, Count, PL_SA) = 1, "SA first");
      Assert (Find (List, Count, PL_KE) = 2, "KE second");
      Assert (Find (List, Count, PL_Nonce) = 3, "Nonce third");

      declare
         KE_Idx : constant Payload_Count := Find (List, Count, PL_KE);
         Grp    : U16;
         DF     : Cursor_Pos;
         DL     : Message_Length;
         E      : Error_Kind;
      begin
         Get_KE (Buf (1 .. Total), List (KE_Idx), Grp, DF, DL, E);
         Assert (E = No_Error, "KE extracts");
         Assert (Grp = DH_Curve25519, "KE group is 31");
         Assert (DL = 32, "KE data length 32");
         Assert (Buf (DF) = 16#AA#, "KE data content");
      end;

      declare
         N_Idx : constant Payload_Count := Find (List, Count, PL_Nonce);
         DF    : Cursor_Pos;
         DL    : Message_Length;
         E     : Error_Kind;
      begin
         Get_Nonce (Buf (1 .. Total), List (N_Idx), DF, DL, E);
         Assert (E = No_Error, "nonce extracts");
         Assert (DL = 32, "nonce length 32");
         Assert (Buf (DF) = 16#5A#, "nonce content");
      end;
   end Test_Message_Roundtrip;

   --  An SA proposal we build must be accepted by our own selector.
   procedure Test_SA_Select_IKE
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      SA   : Byte_Buffer (1 .. 256) := (others => 0);
      Len  : Message_Length;
      Ok   : Boolean;
      D    : Payload_Desc;
      Found : Boolean;
      PN   : Octet;
      Has_PQ : Boolean;
      Got_SPI : Byte_Buffer (1 .. 4);
   begin
      Build_SA_IKE (SA, Len, Ok, 7);
      Assert (Ok, "SA build ok");
      D := (PType => PL_SA, Body_First => 1, Body_Len => Len);
      SA_Select (SA, D, Proto_IKE, Found, PN, Has_PQ, Got_SPI);
      Assert (Found, "our IKE proposal is acceptable to us");
      Assert (PN = 7, "proposal number echoed");

      --  ESP selector must reject an IKE-only proposal.
      SA_Select (SA, D, Proto_ESP, Found, PN, Has_PQ, Got_SPI);
      Assert (not Found, "IKE proposal not an ESP match");
   end Test_SA_Select_IKE;

   procedure Test_SA_Select_ESP
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      SA   : Byte_Buffer (1 .. 256) := (others => 0);
      Len  : Message_Length;
      Ok   : Boolean;
      D    : Payload_Desc;
      Found : Boolean;
      PN   : Octet;
      Has_PQ : Boolean;
      SPI  : constant Byte_Buffer (1 .. 4) := (16#DE#, 16#AD#, 16#BE#, 16#EF#);
      Got_SPI : Byte_Buffer (1 .. 4);
   begin
      Build_SA_ESP (SA, Len, Ok, 1, SPI);
      Assert (Ok, "ESP SA build ok");
      D := (PType => PL_SA, Body_First => 1, Body_Len => Len);
      SA_Select (SA, D, Proto_ESP, Found, PN, Has_PQ, Got_SPI);
      Assert (Found, "our ESP proposal is acceptable to us");
      Assert (PN = 1, "ESP proposal number");
      Assert (Got_SPI = SPI, "ESP SPI extracted from proposal");
   end Test_SA_Select_ESP;

   --  A truncated message must be rejected, not crash.
   procedure Test_Truncated_Message
     (T : in out AUnit.Test_Cases.Test_Case'Class)
   is
      pragma Unreferenced (T);
      Buf : constant Byte_Buffer (1 .. 10) := (others => 0);
      H   : Header;
      Err : Error_Kind;
   begin
      Parse_Header (Buf, H, Err);
      Assert (Err /= No_Error, "10-byte buffer is not a valid header");
   end Test_Truncated_Message;

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("IKEv2.Message / IKEv2.Payloads");
   end Name;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Message_Roundtrip'Access, "message round-trip");
      Register_Routine (T, Test_SA_Select_IKE'Access, "SA select IKE");
      Register_Routine (T, Test_SA_Select_ESP'Access, "SA select ESP");
      Register_Routine (T, Test_Truncated_Message'Access, "truncated message");
   end Register_Tests;

end Msg_Tests;

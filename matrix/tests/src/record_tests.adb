--  Record layer (RFC 8446 §5) tests: nonce construction, seal/open round-trip,
--  and the failure paths (bad MAC, wrong sequence number, malformed framing).
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Cases; use AUnit.Test_Cases;
use AUnit.Test_Cases.Registration;
with SPARK.Network.TLS.Types;   use SPARK.Network.TLS.Types;
with SPARK.Network.TLS.Records; use SPARK.Network.TLS.Records;
with Test_Support; use Test_Support;

package body Record_Tests is
   use type Byte_Buffer;
   use type Octet;
   use type U64;

   --  RFC 8448 server handshake-traffic key/iv.
   Key : constant AEAD_Key := AEAD_Key (From_Hex ("3fce516009c21727d0f2e4e86ee403bc"));
   IV  : constant AEAD_IV  := AEAD_IV  (From_Hex ("5d313eb2671276ee13000b30"));

   overriding function Name (T : Test) return AUnit.Message_String is
      pragma Unreferenced (T);
   begin
      return AUnit.Format ("SPARK.Network.TLS.Records (RFC 8446 §5)");
   end Name;

   --  nonce = write_iv XOR seq (§5.3): seq 0 is the identity; seq 1 flips the
   --  low octet.
   procedure Test_Nonce (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      N0, N1 : AEAD_IV;
   begin
      Build_Nonce (IV, 0, N0);
      Assert (Byte_Buffer (N0) = Byte_Buffer (IV), "seq 0 nonce = iv");
      Build_Nonce (IV, 1, N1);
      Assert (N1 (12) = (IV (12) xor 1), "seq 1 flips low octet");
      Assert (N1 (1 .. 11) = IV (1 .. 11), "seq 1 leaves high octets");
   end Test_Nonce;

   procedure Roundtrip_Size
     (Len : Natural; CType : Octet; Seq : U64)
   is
      Content : Byte_Buffer (1 .. Natural'Max (Len, 1)) := (others => 16#5A#);
      Rec     : Byte_Buffer (1 .. Max_Record);
      Out_Len : Record_Length;
      Ok      : Boolean;
      Got     : Byte_Buffer (1 .. Max_Record);
      Got_Len : Natural;
      Got_T   : Octet;
      Err     : Error_Kind;
   begin
      Seal (Key, IV, Seq, Content (1 .. Len), CType, Rec, Out_Len, Ok);
      Assert (Ok, "seal succeeds");
      Assert (Out_Len = Record_Header + Len + 1 + Tag_Len, "record length");
      Assert (Rec (1) = CT_Application_Data, "outer type is app data");

      Open (Key, IV, Seq, Rec (1 .. Out_Len), Got, Got_Len, Got_T, Err);
      Assert (Err = No_Error, "open succeeds");
      Assert (Got_T = CType, "inner content type recovered");
      Assert (Got_Len = Len, "content length recovered");
      Assert (Got (1 .. Len) = Content (1 .. Len), "content recovered");
   end Roundtrip_Size;

   procedure Test_Roundtrip (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
   begin
      Roundtrip_Size (0,    CT_Handshake,        0);   --  empty content
      Roundtrip_Size (1,    CT_Alert,            7);
      Roundtrip_Size (32,   CT_Handshake,        0);
      Roundtrip_Size (1024, CT_Application_Data, 42);
   end Test_Roundtrip;

   --  Flipping a tag octet makes Open report Bad_Record_MAC, not garbage.
   procedure Test_Bad_MAC (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Content : constant Byte_Buffer := (1, 2, 3, 4);
      Rec     : Byte_Buffer (1 .. Max_Record);
      Out_Len : Record_Length;
      Ok      : Boolean;
      Got     : Byte_Buffer (1 .. Max_Record);
      Got_Len : Natural;
      Got_T   : Octet;
      Err     : Error_Kind;
   begin
      Seal (Key, IV, 0, Content, CT_Handshake, Rec, Out_Len, Ok);
      Rec (Out_Len) := Rec (Out_Len) xor 16#FF#;        --  corrupt last tag byte
      Open (Key, IV, 0, Rec (1 .. Out_Len), Got, Got_Len, Got_T, Err);
      Assert (Err = Bad_Record_MAC, "corrupted tag => Bad_Record_MAC");
      Assert (Got_Len = 0, "no content returned on MAC failure");
   end Test_Bad_MAC;

   --  Opening with the wrong sequence number changes the nonce => tag fails.
   procedure Test_Wrong_Seq (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Content : constant Byte_Buffer := (1, 2, 3, 4);
      Rec     : Byte_Buffer (1 .. Max_Record);
      Out_Len : Record_Length;
      Ok      : Boolean;
      Got     : Byte_Buffer (1 .. Max_Record);
      Got_Len : Natural;
      Got_T   : Octet;
      Err     : Error_Kind;
   begin
      Seal (Key, IV, 0, Content, CT_Handshake, Rec, Out_Len, Ok);
      Open (Key, IV, 1, Rec (1 .. Out_Len), Got, Got_Len, Got_T, Err);
      Assert (Err = Bad_Record_MAC, "wrong seq => Bad_Record_MAC");
   end Test_Wrong_Seq;

   --  Malformed framing is rejected without raising.
   procedure Test_Malformed (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Got     : Byte_Buffer (1 .. Max_Record);
      Got_Len : Natural;
      Got_T   : Octet;
      Err     : Error_Kind;
      Short   : constant Byte_Buffer := (23, 3, 3);     --  header truncated
      --  Outer type 22 (not application_data) with consistent length but no tag.
      Bad_Typ : constant Byte_Buffer := (22, 3, 3, 0, 1, 0);
   begin
      Open (Key, IV, 0, Short, Got, Got_Len, Got_T, Err);
      Assert (Err = Decode_Error, "short record => Decode_Error");
      Open (Key, IV, 0, Bad_Typ, Got, Got_Len, Got_T, Err);
      Assert (Err = Unexpected_Message, "outer type /= 23 => Unexpected_Message");
   end Test_Malformed;

   --  The context wrappers advance the sequence number in lockstep.
   procedure Test_Context (T : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (T);
      Wr, Rd  : Rec_Context;
      Rec     : Byte_Buffer (1 .. Max_Record);
      Out_Len : Record_Length;
      Ok      : Boolean;
      Got     : Byte_Buffer (1 .. Max_Record);
      Got_Len : Natural;
      Got_T   : Octet;
      Err     : Error_Kind;
   begin
      Set_Keys (Wr, Key, IV);
      Set_Keys (Rd, Key, IV);
      for I in 1 .. 4 loop
         declare
            Msg : constant Byte_Buffer := (Octet (I), Octet (I), Octet (I));
         begin
            Protect (Wr, Msg, CT_Application_Data, Rec, Out_Len, Ok);
            Assert (Ok, "protect succeeds");
            Unprotect (Rd, Rec (1 .. Out_Len), Got, Got_Len, Got_T, Err);
            Assert (Err = No_Error, "unprotect succeeds");
            Assert (Got_Len = 3 and then Got (1 .. 3) = Msg, "payload matches");
         end;
      end loop;
      Assert (Wr.Seq = 4 and Rd.Seq = 4, "sequence numbers advanced in step");
   end Test_Context;

   overriding procedure Register_Tests (T : in out Test) is
   begin
      Register_Routine (T, Test_Nonce'Access, "nonce = iv XOR seq (§5.3)");
      Register_Routine (T, Test_Roundtrip'Access, "seal/open round-trip");
      Register_Routine (T, Test_Bad_MAC'Access, "bad MAC rejected");
      Register_Routine (T, Test_Wrong_Seq'Access, "wrong seq rejected");
      Register_Routine (T, Test_Malformed'Access, "malformed framing rejected");
      Register_Routine (T, Test_Context'Access, "context seq lockstep");
   end Register_Tests;

end Record_Tests;

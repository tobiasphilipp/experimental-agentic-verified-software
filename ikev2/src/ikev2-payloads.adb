with Interfaces; use Interfaces;
with IKEv2.Wire; use IKEv2.Wire;

package body IKEv2.Payloads
  with SPARK_Mode => On
is
   use type Octet;
   use type U16;

   --  Substructure "Last" markers (RFC 7296 §3.3.1 / §3.3.2).
   Last_Proposal  : constant Octet := 0;
   More_Proposals : constant Octet := 2;
   Last_Transform : constant Octet := 0;
   More_Transform : constant Octet := 3;

   --  Key Length attribute in TV form: high bit set | type 14 (§3.3.5).
   KeyLen_Attr_TV : constant U16 := 16#8000# or Attr_Key_Length;

   --  Read a big-endian 16-bit field at absolute position P.
   function RU16 (Buf : Byte_Buffer; P : Positive) return U16 is
     (Shift_Left (U16 (Buf (P)), 8) or U16 (Buf (P + 1)))
     with Pre => Valid_Message_Buffer (Buf) and then P <= Buf'Last - 1;

   --  Read a big-endian 32-bit field at absolute position P.
   function RU32 (Buf : Byte_Buffer; P : Positive) return U32 is
     (Shift_Left (U32 (Buf (P)),     24) or Shift_Left (U32 (Buf (P + 1)), 16)
      or Shift_Left (U32 (Buf (P + 2)), 8) or U32 (Buf (P + 3)))
     with Pre => Valid_Message_Buffer (Buf) and then P <= Buf'Last - 3;

   ----------------------------------------------------------------------------
   --  Body builders
   ----------------------------------------------------------------------------

   --  Append one transform substructure (no attributes) to C.
   procedure Put_Transform
     (Buf : in out Byte_Buffer; C : in out Cursor;
      Last : Octet; T_Type : Octet; T_ID : U16)
     with Pre  => Valid_Message_Buffer (Buf) and then C.Pos <= Buf'Last + 1,
          Post => C.Pos <= Buf'Last + 1
   is
   begin
      Put_U8  (Buf, C, Last);
      Put_U8  (Buf, C, 0);
      Put_U16 (Buf, C, 8);          --  transform length, no attributes
      Put_U8  (Buf, C, T_Type);
      Put_U8  (Buf, C, 0);
      Put_U16 (Buf, C, T_ID);
   end Put_Transform;

   --  Append the AES-GCM-16 encryption transform with the Key Length=256
   --  attribute (length 12).
   procedure Put_Transform_GCM
     (Buf : in out Byte_Buffer; C : in out Cursor; Last : Octet)
     with Pre  => Valid_Message_Buffer (Buf) and then C.Pos <= Buf'Last + 1,
          Post => C.Pos <= Buf'Last + 1
   is
   begin
      Put_U8  (Buf, C, Last);
      Put_U8  (Buf, C, 0);
      Put_U16 (Buf, C, 12);         --  8 header + 4 attribute
      Put_U8  (Buf, C, TT_ENCR);
      Put_U8  (Buf, C, 0);
      Put_U16 (Buf, C, ENCR_AES_GCM_16);
      Put_U16 (Buf, C, KeyLen_Attr_TV);
      Put_U16 (Buf, C, AES_256_Key_Bits);
   end Put_Transform_GCM;

   procedure Build_SA_IKE
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Proposal_Num : Octet; With_PQ : Boolean := False)
   is
      C : Cursor;
   begin
      Out_Body := (others => 0);  --  definite initialisation; prefix overwritten
      --  Proposal header: Last, RESERVED, Proposal Length, Num, Protocol,
      --  SPI Size, Num Transforms.  Classic length = 8 + 12 + 8 + 8 = 36;
      --  with the ADDKE1 (ML-KEM) transform add 8 -> 44, four transforms.
      Put_U8  (Out_Body, C, Last_Proposal);
      Put_U8  (Out_Body, C, 0);
      Put_U16 (Out_Body, C, (if With_PQ then 44 else 36));
      Put_U8  (Out_Body, C, Proposal_Num);
      Put_U8  (Out_Body, C, Proto_IKE);
      Put_U8  (Out_Body, C, 0);             --  SPI size 0 for initial IKE SA
      Put_U8  (Out_Body, C, (if With_PQ then 4 else 3));
      Put_Transform_GCM (Out_Body, C, More_Transform);
      Put_Transform     (Out_Body, C, More_Transform, TT_PRF, PRF_HMAC_SHA2_256);
      if With_PQ then
         Put_Transform  (Out_Body, C, More_Transform, TT_DH, DH_Curve25519);
         Put_Transform  (Out_Body, C, Last_Transform, TT_ADDKE1, KE_ML_KEM_768);
      else
         Put_Transform  (Out_Body, C, Last_Transform, TT_DH, DH_Curve25519);
      end if;
      Len := Consumed (C);
      Ok  := C.Ok;
   end Build_SA_IKE;

   procedure Build_SA_ESP
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Proposal_Num : Octet; Child_SPI : Byte_Buffer)
   is
      C : Cursor;
   begin
      Out_Body := (others => 0);  --  definite initialisation; prefix overwritten
      --  Length = 8 + 4 (SPI) + 12 + 8 = 32.
      Put_U8    (Out_Body, C, Last_Proposal);
      Put_U8    (Out_Body, C, 0);
      Put_U16   (Out_Body, C, 32);
      Put_U8    (Out_Body, C, Proposal_Num);
      Put_U8    (Out_Body, C, Proto_ESP);
      Put_U8    (Out_Body, C, 4);            --  ESP SPI size
      Put_U8    (Out_Body, C, 2);            --  two transforms
      Put_Bytes (Out_Body, C, Child_SPI);
      Put_Transform_GCM (Out_Body, C, More_Transform);
      Put_Transform     (Out_Body, C, Last_Transform, TT_ESN, ESN_No);
      Len := Consumed (C);
      Ok  := C.Ok;
   end Build_SA_ESP;

   procedure Build_KE
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Group : U16; Key_Data : Byte_Buffer)
   is
      C : Cursor;
   begin
      Out_Body := (others => 0);  --  definite initialisation; prefix overwritten
      Put_U16   (Out_Body, C, Group);
      Put_U16   (Out_Body, C, 0);            --  RESERVED
      Put_Bytes (Out_Body, C, Key_Data);
      Len := Consumed (C);
      Ok  := C.Ok;
   end Build_KE;

   procedure Build_Nonce
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Nonce_Data : Byte_Buffer)
   is
      C : Cursor;
   begin
      Out_Body := (others => 0);  --  definite initialisation; prefix overwritten
      Put_Bytes (Out_Body, C, Nonce_Data);
      Len := Consumed (C);
      Ok  := C.Ok;
   end Build_Nonce;

   procedure Build_ID
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      ID_Type : Octet; ID_Data : Byte_Buffer)
   is
      C : Cursor;
   begin
      Out_Body := (others => 0);  --  definite initialisation; prefix overwritten
      Put_U8    (Out_Body, C, ID_Type);
      Put_U8    (Out_Body, C, 0);            --  RESERVED (3 octets)
      Put_U16   (Out_Body, C, 0);
      Put_Bytes (Out_Body, C, ID_Data);
      Len := Consumed (C);
      Ok  := C.Ok;
   end Build_ID;

   procedure Build_Cert
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Encoding : Octet; Cert_Data : Byte_Buffer)
   is
      C : Cursor;
   begin
      Out_Body := (others => 0);  --  definite initialisation; prefix overwritten
      Put_U8    (Out_Body, C, Encoding);
      Put_Bytes (Out_Body, C, Cert_Data);
      Len := Consumed (C);
      Ok  := C.Ok;
   end Build_Cert;

   procedure Build_CertReq
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Encoding : Octet; CA_Data : Byte_Buffer)
   is
      C : Cursor;
   begin
      Out_Body := (others => 0);  --  definite initialisation; prefix overwritten
      Put_U8    (Out_Body, C, Encoding);
      Put_Bytes (Out_Body, C, CA_Data);
      Len := Consumed (C);
      Ok  := C.Ok;
   end Build_CertReq;

   procedure Build_Auth
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Method : Octet; Auth_Data : Byte_Buffer)
   is
      C : Cursor;
   begin
      Out_Body := (others => 0);  --  definite initialisation; prefix overwritten
      Put_U8    (Out_Body, C, Method);
      Put_U8    (Out_Body, C, 0);            --  RESERVED (3 octets)
      Put_U16   (Out_Body, C, 0);
      Put_Bytes (Out_Body, C, Auth_Data);
      Len := Consumed (C);
      Ok  := C.Ok;
   end Build_Auth;

   procedure Build_Notify
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      Protocol : Octet; Notify_Type : U16; Notify_Data : Byte_Buffer)
   is
      C : Cursor;
   begin
      Out_Body := (others => 0);  --  definite initialisation; prefix overwritten
      Put_U8    (Out_Body, C, Protocol);
      Put_U8    (Out_Body, C, 0);            --  SPI size 0
      Put_U16   (Out_Body, C, Notify_Type);
      Put_Bytes (Out_Body, C, Notify_Data);
      Len := Consumed (C);
      Ok  := C.Ok;
   end Build_Notify;

   procedure Build_TS
     (Out_Body : out Byte_Buffer; Len : out Message_Length; Ok : out Boolean;
      TS : Traffic_Selector)
   is
      C : Cursor;
   begin
      Out_Body := (others => 0);  --  definite initialisation; prefix overwritten
      Put_U8  (Out_Body, C, 1);              --  one traffic selector
      Put_U8  (Out_Body, C, 0);              --  RESERVED (3 octets)
      Put_U16 (Out_Body, C, 0);
      --  One IPv4 selector: type 7, length 16 (RFC 7296 §3.13.1).
      Put_U8  (Out_Body, C, TS_IPV4_ADDR_RANGE);
      Put_U8  (Out_Body, C, TS.Protocol);
      Put_U16 (Out_Body, C, 16);             --  selector length
      Put_U16 (Out_Body, C, TS.Start_Port);
      Put_U16 (Out_Body, C, TS.End_Port);
      Put_U32 (Out_Body, C, TS.Start_Addr);
      Put_U32 (Out_Body, C, TS.End_Addr);
      Len := Consumed (C);
      Ok  := C.Ok;
   end Build_TS;

   ----------------------------------------------------------------------------
   --  Field extractors
   ----------------------------------------------------------------------------

   procedure Get_KE
     (Buf : Byte_Buffer; D : Payload_Desc;
      Group : out U16; Data_First : out Cursor_Pos; Data_Len : out Message_Length;
      Err : out Error_Kind)
   is
      F : constant Cursor_Pos := D.Body_First;
   begin
      Group := 0; Data_First := 1; Data_Len := 0; Err := No_Error;
      if D.Body_Len < 4 then
         Err := Bad_KE;
         return;
      end if;
      Group      := RU16 (Buf, F);
      Data_First := F + 4;
      Data_Len   := D.Body_Len - 4;
   end Get_KE;

   procedure Get_Nonce
     (Buf : Byte_Buffer; D : Payload_Desc;
      Data_First : out Cursor_Pos; Data_Len : out Message_Length;
      Err : out Error_Kind)
   is
      pragma Unreferenced (Buf);
   begin
      Data_First := D.Body_First; Data_Len := D.Body_Len; Err := No_Error;
      if D.Body_Len < 16 or else D.Body_Len > 256 then
         Err := Bad_Nonce;   --  RFC 7296 §3.9: nonce is 16..256 octets
      end if;
   end Get_Nonce;

   procedure Get_ID
     (Buf : Byte_Buffer; D : Payload_Desc;
      ID_Type : out Octet; Data_First : out Cursor_Pos;
      Data_Len : out Message_Length; Err : out Error_Kind)
   is
      F : constant Cursor_Pos := D.Body_First;
   begin
      ID_Type := 0; Data_First := 1; Data_Len := 0; Err := No_Error;
      if D.Body_Len < 4 then
         Err := Unexpected_Payload;
         return;
      end if;
      ID_Type    := Buf (F);
      Data_First := F + 4;
      Data_Len   := D.Body_Len - 4;
   end Get_ID;

   procedure Get_Auth
     (Buf : Byte_Buffer; D : Payload_Desc;
      Method : out Octet; Data_First : out Cursor_Pos;
      Data_Len : out Message_Length; Err : out Error_Kind)
   is
      F : constant Cursor_Pos := D.Body_First;
   begin
      Method := 0; Data_First := 1; Data_Len := 0; Err := No_Error;
      if D.Body_Len < 4 then
         Err := Auth_Failed;
         return;
      end if;
      Method     := Buf (F);
      Data_First := F + 4;
      Data_Len   := D.Body_Len - 4;
   end Get_Auth;

   procedure Get_Cert
     (Buf : Byte_Buffer; D : Payload_Desc;
      Encoding : out Octet; Data_First : out Cursor_Pos;
      Data_Len : out Message_Length; Err : out Error_Kind)
   is
      F : constant Cursor_Pos := D.Body_First;
   begin
      Encoding := 0; Data_First := 1; Data_Len := 0; Err := No_Error;
      if D.Body_Len < 1 then
         Err := Cert_Failed;
         return;
      end if;
      Encoding   := Buf (F);
      Data_First := F + 1;
      Data_Len   := D.Body_Len - 1;
   end Get_Cert;

   procedure Get_TS
     (Buf : Byte_Buffer; D : Payload_Desc; TS : out Traffic_Selector;
      Err : out Error_Kind)
   is
      F : constant Cursor_Pos := D.Body_First;
   begin
      TS := TS_Any;
      Err := No_Error;
      --  Number(1) | RESERVED(3) | one IPv4 selector (16 octets).
      if D.Body_Len < 20 then
         Err := Unexpected_Payload;
         return;
      end if;
      if Buf (F + 4) /= TS_IPV4_ADDR_RANGE then
         Err := Unexpected_Payload;
         return;
      end if;
      TS.Protocol   := Buf (F + 5);
      TS.Start_Port := RU16 (Buf, F + 8);
      TS.End_Port   := RU16 (Buf, F + 10);
      TS.Start_Addr := RU32 (Buf, F + 12);
      TS.End_Addr   := RU32 (Buf, F + 16);
   end Get_TS;

   procedure TS_Intersect
     (A, B : Traffic_Selector; Result : out Traffic_Selector;
      Found : out Boolean)
   is
   begin
      Result := TS_Any;
      Found := False;
      --  Protocol: equal, or one side "any".
      if A.Protocol = IP_Proto_Any then
         Result.Protocol := B.Protocol;
      elsif B.Protocol = IP_Proto_Any or else A.Protocol = B.Protocol then
         Result.Protocol := A.Protocol;
      else
         return;
      end if;
      Result.Start_Addr := U32'Max (A.Start_Addr, B.Start_Addr);
      Result.End_Addr   := U32'Min (A.End_Addr, B.End_Addr);
      Result.Start_Port := U16'Max (A.Start_Port, B.Start_Port);
      Result.End_Port   := U16'Min (A.End_Port, B.End_Port);
      if Result.Start_Addr > Result.End_Addr
        or else Result.Start_Port > Result.End_Port
      then
         return;
      end if;
      Found := True;
   end TS_Intersect;

   ----------------------------------------------------------------------------
   --  SA proposal/transform selection
   ----------------------------------------------------------------------------

   --  Scan the data-attribute list in Buf (A .. E-1) for the Key Length = 256
   --  TV attribute (RFC 7296 §3.3.5).  Bounded to 8 attributes.
   function Attr_Has_KeyLen256 (Buf : Byte_Buffer; A, E : Positive)
     return Boolean
     with Pre => Valid_Message_Buffer (Buf) and then E <= Buf'Last + 1
   is
      Y : Positive := A;
   begin
      for K in 1 .. 8 loop
         exit when Y > E - 4;            --  need 4 octets for one TV attribute
         declare
            AType : constant U16 := RU16 (Buf, Y);
            AVal  : constant U16 := RU16 (Buf, Y + 2);
         begin
            if AType = KeyLen_Attr_TV and then AVal = AES_256_Key_Bits then
               return True;
            end if;
            exit when (AType and 16#8000#) = 0;  --  TLV form: stop (we use TV)
            Y := Y + 4;
         end;
      end loop;
      return False;
   end Attr_Has_KeyLen256;

   procedure SA_Select
     (Buf : Byte_Buffer; D : Payload_Desc; Want_Proto : Octet;
      Found : out Boolean; Prop_Num : out Octet; Has_ADDKE : out Boolean;
      Peer_SPI : out Byte_Buffer)
   is
      End_Pos : constant Positive :=
        (if D.Body_Len = 0 then D.Body_First else D.Body_First + D.Body_Len);
      Off : Positive := D.Body_First;
   begin
      Found     := False;
      Prop_Num  := 0;
      Has_ADDKE := False;
      Peer_SPI  := (others => 0);

      for P_Idx in 1 .. 16 loop
         exit when Off > End_Pos - 8;   --  need 8 octets for a proposal header

         declare
            Last_Sub : constant Octet   := Buf (Off);
            Prop_Len : constant Natural := Natural (RU16 (Buf, Off + 2));
            P_Num    : constant Octet   := Buf (Off + 4);
            Proto    : constant Octet   := Buf (Off + 5);
            SPI_Size : constant Natural := Natural (Buf (Off + 6));
            P_End    : Positive;
            T_Off    : Positive;
            Have_Encr, Have_Prf, Have_DH, Have_ESN : Boolean := False;
            Have_ADDKE : Boolean := False;
         begin
            if Prop_Len < 8 or else Off > End_Pos - Prop_Len then
               return;                  --  malformed proposal length
            end if;
            P_End := Off + Prop_Len;    --  one past this proposal, <= End_Pos
            if SPI_Size > Prop_Len - 8 then
               return;
            end if;
            T_Off := Off + 8 + SPI_Size;

            if Proto = Want_Proto then
               declare
                  X : Positive := T_Off;
               begin
                  for T_Idx in 1 .. 16 loop
                     exit when X > P_End - 8;   --  transform header is 8 octets
                     declare
                        T_Last : constant Octet   := Buf (X);
                        T_Len  : constant Natural := Natural (RU16 (Buf, X + 2));
                        T_Type : constant Octet   := Buf (X + 4);
                        T_ID   : constant U16     := RU16 (Buf, X + 6);
                     begin
                        exit when T_Len < 8 or else X > P_End - T_Len;
                        if T_Type = TT_ENCR and then T_ID = ENCR_AES_GCM_16 then
                           if Attr_Has_KeyLen256 (Buf, X + 8, X + T_Len) then
                              Have_Encr := True;
                           end if;
                        elsif T_Type = TT_PRF
                          and then T_ID = PRF_HMAC_SHA2_256
                        then
                           Have_Prf := True;
                        elsif T_Type = TT_DH and then T_ID = DH_Curve25519 then
                           Have_DH := True;
                        elsif T_Type = TT_ESN and then T_ID = ESN_No then
                           Have_ESN := True;
                        elsif T_Type = TT_ADDKE1 and then T_ID = KE_ML_KEM_768 then
                           Have_ADDKE := True;
                        end if;
                        exit when T_Last /= More_Transform;
                        X := X + T_Len;
                     end;
                  end loop;
               end;

               if (Want_Proto = Proto_IKE
                   and then Have_Encr and then Have_Prf and then Have_DH)
                 or else (Want_Proto = Proto_ESP
                          and then Have_Encr and then Have_ESN)
               then
                  Found     := True;
                  Prop_Num  := P_Num;
                  Has_ADDKE := Have_ADDKE;
                  if SPI_Size = 4 then
                     Peer_SPI (1) := Buf (Off + 8);
                     Peer_SPI (2) := Buf (Off + 9);
                     Peer_SPI (3) := Buf (Off + 10);
                     Peer_SPI (4) := Buf (Off + 11);
                  end if;
                  return;
               end if;
            end if;

            exit when Last_Sub /= More_Proposals;
            Off := P_End;
         end;
      end loop;
   end SA_Select;

end IKEv2.Payloads;

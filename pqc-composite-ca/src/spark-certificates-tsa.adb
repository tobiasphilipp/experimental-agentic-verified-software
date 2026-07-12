with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.CMS;
with SPARK.Certificates.Writer;

package body SPARK.Certificates.TSA
  with SPARK_Mode => On
is
   package D renames SPARK.Certificates.DER;
   use SPARK.Certificates.Writer;

   --  id-ct-TSTInfo  =  1.2.840.113549.1.9.16.1.4
   TSTInfo_OID : constant Byte_Array :=
     (16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#09#, 16#10#,
      16#01#, 16#04#);
   --  A demo TSA policy OID (1.3.6.1.4.1.99); a deployment would use its own.
   Policy_OID : constant Byte_Array :=
     (16#2B#, 16#06#, 16#01#, 16#04#, 16#01#, 16#63#);

   procedure Step
     (Buf : Byte_Array; Cur : D.Buf_Pos; Limit : D.Buf_Pos;
      E : out D.Element; Ok : out Boolean)
     with Pre  => Valid_Buffer (Buf),
          Post => (if Ok then D.In_Bounds (Buf, E)
                              and then E.Content_First > Cur
                              and then E.Next <= Limit)
   is
   begin
      if Cur >= Limit or else Cur > Buf'Last then
         E := (others => <>); Ok := False; return;
      end if;
      E := D.Read (Buf, Cur);
      Ok := D.Is_OK (E) and then E.Next <= Limit;
      if not Ok then
         E := (others => <>);
      end if;
   end Step;

   procedure First_Child
     (Buf : Byte_Array; Parent : D.Element; Child : out D.Element; Ok : out Boolean)
     with Pre  => Valid_Buffer (Buf)
                  and then D.In_Bounds (Buf, Parent),
          Post => (if Ok then D.In_Bounds (Buf, Child))
   is
   begin
      Child := (others => <>);
      Ok := False;
      if Parent.Length = 0 then
         return;
      end if;
      Step (Buf, Parent.Content_First, Parent.Next, Child, Ok);
   end First_Child;

   --  Copy up to Dst'Length value octets of E into Dst; report how many.
   procedure Copy_Out
     (Buf : Byte_Array; E : D.Element; Dst : out Byte_Array; Len : out Natural)
     with Pre  => Valid_Buffer (Buf)
                  and then D.In_Bounds (Buf, E) and then Dst'First = 1,
          Post => Len <= Dst'Length
   is
      L : constant Natural := Natural'Min (E.Length, Dst'Length);
   begin
      Dst := (others => 0);
      for K in 0 .. L - 1 loop
         Dst (Dst'First + K) := Buf (E.Content_First + K);
      end loop;
      Len := L;
   end Copy_Out;

   ------------------------------------------------------------- Request_Imprint

   procedure Request_Imprint
     (Buf         : Byte_Array;
      Hash_OID    : out Byte_Array;
      Hash_Len    : out Natural;
      Imprint     : out Byte_Array;
      Imprint_Len : out Natural;
      Nonce       : out Byte_Array;
      Nonce_Len   : out Natural;
      Has_Nonce   : out Boolean;
      Ok          : out Boolean)
   is
      Req, MI, HA, HOID, HMsg : D.Element;
      Ok1 : Boolean;
   begin
      Hash_OID    := (others => 0);
      Hash_Len    := 0;
      Imprint     := (others => 0);
      Imprint_Len := 0;
      Nonce       := (others => 0);
      Nonce_Len   := 0;
      Has_Nonce   := False;
      Ok          := False;

      Req := D.Read (Buf, 1);
      if not D.Is_OK (Req) or else Req.Tag /= D.Tag_Sequence then
         return;
      end if;

      --  messageImprint = first SEQUENCE child of TimeStampReq (after version).
      declare
         Cur   : D.Buf_Pos := Req.Content_First;
         E     : D.Element;
         Got   : Boolean;
         Found : Boolean := False;
      begin
         while Cur < Req.Next loop
            pragma Loop_Invariant (Cur <= Req.Next);
            pragma Loop_Variant (Decreases => Req.Next - Cur);
            Step (Buf, Cur, Req.Next, E, Got);
            exit when not Got;
            if E.Tag = D.Tag_Sequence then
               MI := E; Found := True;
               exit;
            end if;
            Cur := E.Next;
         end loop;
         if not Found then
            return;
         end if;
      end;

      --  messageImprint ::= { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }
      First_Child (Buf, MI, HA, Ok1);
      if not Ok1 or else HA.Tag /= D.Tag_Sequence then
         return;
      end if;
      First_Child (Buf, HA, HOID, Ok1);
      if not Ok1 or else HOID.Tag /= D.Tag_OID or else HOID.Length = 0 then
         return;
      end if;
      Copy_Out (Buf, HOID, Hash_OID, Hash_Len);

      --  hashedMessage = the OCTET STRING sibling after hashAlgorithm.
      declare
         Cur : D.Buf_Pos := HA.Next;
         E   : D.Element;
         Got : Boolean;
      begin
         Step (Buf, Cur, MI.Next, E, Got);
         if not Got or else E.Tag /= D.Tag_Octet_String or else E.Length = 0 then
            return;
         end if;
         HMsg := E;
      end;
      Copy_Out (Buf, HMsg, Imprint, Imprint_Len);
      Ok := True;

      --  Optional nonce: the first INTEGER child of TimeStampReq AFTER the
      --  messageImprint (skips reqPolicy if present).
      declare
         Cur : D.Buf_Pos := MI.Next;
         E   : D.Element;
         Got : Boolean;
      begin
         while Cur < Req.Next loop
            pragma Loop_Invariant (Cur <= Req.Next);
            pragma Loop_Variant (Decreases => Req.Next - Cur);
            Step (Buf, Cur, Req.Next, E, Got);
            exit when not Got;
            if E.Tag = D.Tag_Integer and then E.Length > 0 then
               Copy_Out (Buf, E, Nonce, Nonce_Len);
               Has_Nonce := True;
               exit;
            end if;
            Cur := E.Next;
         end loop;
      end;
   end Request_Imprint;

   -------------------------------------------------------------- Build_Response

   procedure Build_Response
     (Responder_SK  : Byte_Array;
      Responder_Ed  : Byte_Array;
      Issuer_DN     : Byte_Array;
      Signer_Serial : Byte_Array;
      Cert_DER      : Byte_Array;
      Include_Cert  : Boolean;
      Hash_OID      : Byte_Array;
      Imprint       : Byte_Array;
      Token_Serial  : Byte_Array;
      Gen_Time      : String;
      Nonce         : Byte_Array;
      Has_Nonce     : Boolean;
      Resp          : out Writer.Builder;
      Ok            : out Boolean)
   is
      Msg_Imprint : constant Builder :=
        Seq (Seq (OID_V (Hash_OID) & Raw ((16#05#, 16#00#))) & Oct (Raw (Imprint)));
      TST : constant Builder :=
        Seq (Int_V ((1 => 1))
             & OID_V (Policy_OID)
             & Msg_Imprint
             & Int_V (Token_Serial)
             & Wrap (16#18#, Raw_String (Gen_Time))
             & (if Has_Nonce then Int_V (Nonce) else Writer.Empty));
   begin
      Resp := Writer.Empty;
      Ok   := False;
      if not Writer.Ok (TST) then
         return;
      end if;
      declare
         TST_Buf : Byte_Array (1 .. Writer.Max_Len) := (others => 0);
         TST_Len : Writer.Count;
         Token : Builder;
         Tok_Ok : Boolean;
      begin
         To_Bytes (TST, TST_Buf, TST_Len);
       declare
         TST_B : constant Byte_Array := TST_Buf (1 .. TST_Len);
       begin
         CMS.Sign_Encap
           (EContent_Type => TSTInfo_OID,
            EContent      => TST_B,
            Issuer_DN     => Issuer_DN,
            Serial        => Signer_Serial,
            Signer_SK     => Responder_SK,
            Signer_Ed     => Responder_Ed,
            Signing_Time  => Gen_Time,
            Cert_DER      => Cert_DER,
            Include_Cert  => Include_Cert,
            Resp          => Token,
            Ok            => Tok_Ok);
         --  TimeStampResp ::= { status PKIStatusInfo(granted), timeStampToken }
         Resp := Seq (Seq (Int_V ((1 => 0))) & Token);
         Ok := Tok_Ok and then Writer.Ok (Resp);
       end;
      end;
   end Build_Response;

end SPARK.Certificates.TSA;

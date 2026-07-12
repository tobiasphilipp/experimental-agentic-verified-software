with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Certificates.OID;

package body SPARK.Certificates.CSR
  with SPARK_Mode => On
is
   package D renames SPARK.Certificates.DER;
   use SPARK.Certificates.Writer;

   CN_OID    : constant Byte_Array := (16#55#, 16#04#, 16#03#);
   Comp_OID  : Byte_Array renames OID.Composite_MLDSA65_Ed25519;
   Empty_Ctx : constant Byte_Array (1 .. 0)  := (others => 0);
   Zero_Rnd  : constant Byte_Array (1 .. 32) := (others => 0);

   -------------------------------------------------------------------- Create

   function Name (CN : String) return Builder is
     (Seq (Set_TLV (Seq (OID_V (CN_OID) & Wrap (16#13#, Raw_String (CN))))))
     with Pre => CN'Length <= Issue.Max_Name;

   procedure Create
     (SK      : Byte_Array;
      Ed_Seed : Byte_Array;
      CN      : String;
      PK      : Byte_Array;
      CSR     : out Writer.Builder;
      Ok      : out Boolean)
   is
      Alg   : constant Builder := Seq (OID_V (Comp_OID));
      SPKI  : constant Builder := Seq (Alg & Bits (PK));
      Attrs : constant Builder := Wrap (16#A0#, Empty);   --  empty attributes [0]
      CRI   : constant Builder := Seq (Int_V ((1 => 0)) & Name (CN) & SPKI & Attrs);
   begin
      CSR := Empty;
      Ok  := False;
      if not Writer.Ok (CRI) then
         return;
      end if;
      declare
         CRI_Buf : Byte_Array (1 .. Writer.Max_Len) := (others => 0);
         CRI_Len : Writer.Count;
         Sig     : Byte_Array (1 .. Composite_Sig.Composite_Sig_Len);
         Sign_Ok : Boolean;
         C       : Builder;
      begin
         To_Bytes (CRI, CRI_Buf, CRI_Len);
         declare
            CRI_Bytes : constant Byte_Array := CRI_Buf (1 .. CRI_Len);
         begin
            Composite_Sig.Sign (SK, Ed_Seed, CRI_Bytes, Empty_Ctx, Zero_Rnd, Sig, Sign_Ok);
            C   := Seq (Raw (CRI_Bytes) & Alg & Bits (Sig));
            CSR := C;
            Ok  := Sign_Ok and then Writer.Ok (C);
         end;
      end;
   end Create;

   --------------------------------------------------------- Parse_And_Verify

   procedure Parse_And_Verify (Buf : Byte_Array; R : out Request) is

      procedure Step
        (Cur : D.Buf_Pos; Limit : D.Buf_Pos; E : out D.Element; Ok : out Boolean)
        with Pre  => Buf'First = 1 and then Buf'Last <= Max_Object,
             Post =>
               (if Ok then D.Is_OK (E)
                           and then E.Content_First > Cur
                           and then E.Length <= Buf'Last
                           and then E.Content_First <= Buf'Last - E.Length + 1
                           and then E.Next = E.Content_First + E.Length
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
        (Parent : D.Element; Child : out D.Element; Ok : out Boolean)
        with Pre  => Buf'First = 1 and then Buf'Last <= Max_Object
                     and then D.Is_OK (Parent)
                     and then Parent.Length <= Buf'Last
                     and then Parent.Content_First <= Buf'Last - Parent.Length + 1
                     and then Parent.Next = Parent.Content_First + Parent.Length,
             Post =>
               (if Ok then D.Is_OK (Child)
                           and then Child.Length <= Buf'Last
                           and then Child.Content_First <= Buf'Last - Child.Length + 1
                           and then Child.Next = Child.Content_First + Child.Length)
      is
      begin
         if Parent.Length = 0 then
            Child := (others => <>); Ok := False; return;
         end if;
         Step (Parent.Content_First, Parent.Next, Child, Ok);
      end First_Child;

      Outer, CRI, E, Alg, Bits : D.Element;
      Ok2   : Boolean;
      Cur, Limit, Start : D.Buf_Pos;
   begin
      R := (Status => Unexpected, others => <>);

      --  CertificationRequest ::= SEQUENCE { CRI, sigAlg, signature }
      Outer := D.Read (Buf, 1);
      if not D.Is_OK (Outer) or else Outer.Tag /= D.Tag_Sequence
        or else Outer.Content_First > Buf'Last
      then
         return;
      end if;

      CRI := D.Read (Buf, Outer.Content_First);
      if not D.Is_OK (CRI) or else CRI.Tag /= D.Tag_Sequence then
         return;
      end if;
      R.CRI := (First => Outer.Content_First, Length => CRI.Next - Outer.Content_First);

      --  Within CertificationRequestInfo: version, subject, subjectPKInfo, [0].
      Cur := CRI.Content_First;
      Limit := CRI.Next;

      Step (Cur, Limit, E, Ok2);
      if not Ok2 or else E.Tag /= D.Tag_Integer then return; end if;
      Cur := E.Next;

      Start := Cur;
      Step (Cur, Limit, E, Ok2);
      if not Ok2 or else E.Tag /= D.Tag_Sequence then return; end if;
      R.Subject := (First => Start, Length => E.Next - Start);
      Cur := E.Next;

      Step (Cur, Limit, E, Ok2);
      if not Ok2 or else E.Tag /= D.Tag_Sequence then return; end if;
      First_Child (E, Alg, Ok2);
      if not Ok2 or else Alg.Tag /= D.Tag_Sequence then return; end if;
      Step (Alg.Next, E.Next, Bits, Ok2);
      if not Ok2 or else Bits.Tag /= D.Tag_Bit_String or else Bits.Length = 0 then
         return;
      end if;
      R.Pub_Key := (First => Bits.Content_First + 1, Length => Bits.Length - 1);

      --  Back at the outer level: signatureAlgorithm, signature.
      Cur := CRI.Next;
      Limit := Outer.Next;
      Step (Cur, Limit, E, Ok2);
      if not Ok2 or else E.Tag /= D.Tag_Sequence then return; end if;
      Cur := E.Next;
      Step (Cur, Limit, E, Ok2);
      if not Ok2 or else E.Tag /= D.Tag_Bit_String or else E.Length = 0 then
         return;
      end if;
      R.Sig_Value := (First => E.Content_First + 1, Length => E.Length - 1);

      R.Status := Parse_OK;

      --  Proof of possession: the CSR is self-signed by the subject's key.
      R.Valid_PoP := Composite_Sig.Verify
        (PK      => Buf (R.Pub_Key.First .. R.Pub_Key.First + R.Pub_Key.Length - 1),
         Message => Buf (R.CRI.First .. R.CRI.First + R.CRI.Length - 1),
         Sig     => Buf (R.Sig_Value.First .. R.Sig_Value.First + R.Sig_Value.Length - 1),
         Ctx     => Empty_Ctx);
   end Parse_And_Verify;

   ----------------------------------------------------------- Issue_From_CSR

   procedure Issue_From_CSR
     (Buf            : Byte_Array;
      Issuer_SK      : Byte_Array;
      Issuer_Ed_Seed : Byte_Array;
      Issuer_CN      : String;
      Not_Before     : String;
      Not_After      : String;
      Spec           : Issue.Cert_Spec;
      Cert           : out Writer.Builder;
      Ok             : out Boolean)
   is
      R : Request;
   begin
      Cert := Empty;
      Ok   := False;
      Parse_And_Verify (Buf, R);
      if R.Status /= Parse_OK or else not R.Valid_PoP
        or else R.Pub_Key.Length /= Composite_Sig.Composite_PK_Len
      then
         return;
      end if;
      declare
         Subj : constant Builder := Raw (Buf (R.Subject.First .. R.Subject.First + R.Subject.Length - 1));
         PK   : constant Byte_Array (1 .. Composite_Sig.Composite_PK_Len) :=
           Buf (R.Pub_Key.First .. R.Pub_Key.First + R.Pub_Key.Length - 1);
      begin
         Issue.Issue_With_Subject
           (Issuer_SK, Issuer_Ed_Seed, Issuer_CN, Subj, PK,
            Serial => (1 => 16#2A#),
            Not_Before => Not_Before, Not_After => Not_After,
            Spec => Spec, SAN_DNS => "", Cert => Cert, Ok => Ok);
      end;
   end Issue_From_CSR;

end SPARK.Certificates.CSR;
